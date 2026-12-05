use std::fs;

use serde_json::json;

use super::*;
use crate::{
	engine::validate_rego_policy,
	types::{
		BashInterceptorConfig, BashInterceptorRuleConfig, BashPatternPolicyConfig, BashPatternRule,
		LayerConfigData, PermissionAction, PermissionSubjectRequest, PolicyScope,
		RestrictedFolderEntry, RestrictionPath, ScopedPluginPolicy,
	},
};

fn base_snapshot(agent_dir: &Path, cwd: &Path) -> PolicyConfigSnapshot {
	PolicyConfigSnapshot {
		agent_dir:             agent_dir.to_string_lossy().into_owned(),
		cwd:                   cwd.to_string_lossy().into_owned(),
		home_dir:              "/home/test".to_owned(),
		operator_policy_paths: Vec::new(),
		plugin_policies:       Vec::new(),
		inline_modules:        Vec::new(),
		operator_plugin_error: None,
		project_plugin_error:  None,
		execution_timeout_ms:  50,
		authority:             LayerConfigData::default(),
		config:                LayerConfigData::default(),
	}
}

fn bash_request(session_id: &str, cmd: &str) -> PermissionRequest {
	PermissionRequest {
		session_id:             session_id.to_owned(),
		channel:                "interactive".to_owned(),
		subject:                PermissionSubjectRequest {
			kind:               "bash".to_owned(),
			name:               "bash".to_owned(),
			tier:               PermissionTier::Exec,
			legacy_policy_name: None,
			aliases:            Vec::new(),
			tool_hint:          None,
			command:            Some(cmd.to_owned()),
			shell:              Some("/bin/bash".to_owned()),
			service_name:       None,
			tool_commands:      Vec::new(),
			save:               false,
			cfg_key:            None,
			base_policy:        None,
		},
		args:                   json!({"command": cmd}),
		targets:                Vec::new(),
		covering_folder:        None,
		target_label:           None,
		target_always_label:    None,
		restriction_paths:      Vec::new(),
		permitted_capabilities: Vec::new(),
		available_tools:        vec!["read".to_owned(), "edit".to_owned(), "grep".to_owned()],
		provider_safety_checks: Vec::new(),
		has_ui:                 true,
		auto_approve:           false,
		acp_bypass:             false,
	}
}

#[test]
fn example1_git_push_deny_nudge_prompt_session_grant_and_compaction() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	let policy = r#"
package omp.permissions
import rego.v1

is_git_push if {
	input.subject.kind == "bash"
	argv := bash_analysis.single.argv
	argv[0] == "git"
	argv[1] == "push"
}

has_git_push_grant if {
	some g in input.grants
	g.fact.kind == "git_push_session"
	g.fact.cwd == input.cwd
}

git_push_prompt := {
	"cacheable": false,
	"options": [{
		"id": "git_push_session",
		"label": sprintf("Allow `git push` in %s for this session", [input.cwd]),
		"grant": {
			"scope": "session",
			"key": sprintf("git_push:%s", [input.cwd]),
			"fact": {"kind": "git_push_session", "cwd": input.cwd},
		},
	}],
}

deny contains {
	"rule_id": "user.git_no_force_main",
	"reason": "Force-pushing to main/master is forbidden.",
	"directions": "Create a feature branch instead.",
} if {
	is_git_push
	argv := bash_analysis.single.argv
	some flag in argv
	flag in {"--force", "-f", "--force-with-lease"}
	some arg in argv
	arg in {"main", "master", "origin/main", "origin/master"}
}

approve contains {
	"rule_id": "user.git_push_session_granted",
} if {
	is_git_push
	has_git_push_grant
}

nudge contains {
	"rule_id": "user.git_push_nudge",
	"nudge_key": "git_push_verify",
	"reason": "About to push commits.",
	"directions": "Confirm tests passed.",
	"prompt": git_push_prompt,
} if {
	is_git_push
	not has_git_push_grant
	not "git_push_verify" in input.nudges
}

prompt contains {
	"rule_id": "user.git_push_prompt",
	"reason": "Remote git push requires approval.",
	"prompt": git_push_prompt,
} if {
	is_git_push
	not has_git_push_grant
	"git_push_verify" in input.nudges
}
"#;
	fs::write(agent_dir.join("policies/git_push.rego"), policy).unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let snap = base_snapshot(&agent_dir, &cwd);

	// 1. Force push to main is denied with directions.
	let d1 = rt.evaluate(&bash_request("s1", "git push --force origin main"), &snap);
	assert_eq!(d1.action, PermissionAction::Deny);
	assert_eq!(d1.rule_id.as_deref(), Some("user.git_no_force_main"));
	assert!(d1.directions.as_deref().unwrap().contains("feature branch"));

	// 2. Normal push nudges first.
	let d2 = rt.evaluate(&bash_request("s1", "git push origin feat/x"), &snap);
	assert_eq!(d2.action, PermissionAction::Nudge);
	assert_eq!(d2.nudge_key.as_deref(), Some("git_push_verify"));

	// 3. After recording nudge, repeat escalates to prompt with session option.
	rt.record_nudge("s1", "git_push_verify");
	let d3 = rt.evaluate(&bash_request("s1", "git push origin feat/x"), &snap);
	assert_eq!(d3.action, PermissionAction::Prompt);
	let opt = &d3.prompt.as_ref().unwrap().options[0];
	assert_eq!(opt.id, "git_push_session");

	// 4. Recording the chosen session grant approves subsequent pushes.
	rt.record_grant("s1", opt.grants[0].clone()).unwrap();
	let d4 = rt.evaluate(&bash_request("s1", "git push origin feat/x"), &snap);
	assert_eq!(d4.action, PermissionAction::Approve);

	// 5. Force push to main STILL denied despite session grant.
	let d5 = rt.evaluate(&bash_request("s1", "git push -f origin main"), &snap);
	assert_eq!(d5.action, PermissionAction::Deny);

	// 6. Clearing session + resetting nudges on compaction re-arms the nudge.
	rt.clear_session("s1");
	rt.reset_nudges_on_compaction("s1");
	let d6 = rt.evaluate(&bash_request("s1", "git push origin feat/x"), &snap);
	assert_eq!(d6.action, PermissionAction::Nudge);
}

#[test]
fn example2_curl_redirect_sensitive_path_and_judge_nudge() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	let policy = r#"
package omp.permissions
import rego.v1

deny contains {
	"rule_id": "user.curl_use_read",
	"reason": "Direct curl fetch blocked.",
	"directions": "Use the `read` tool instead.",
	"suggested_tool": "read",
} if {
	input.subject.kind == "bash"
	"read" in input.available_tools
	argv := bash_analysis.single.argv
	argv[0] == "curl"
	not has_curl_write_flag(argv)
}

has_curl_write_flag(argv) if {
	some arg in argv
	arg in {"-X", "--request", "-d", "--data"}
}

judge_checks contains {
	"id": "user.eval_file_edit",
	"question": "Is this eval snippet modifying files?",
	"threshold": 0.75,
	"on_match": {
		"action": "nudge",
		"nudge_key": "eval_prefer_edit",
		"reason": "Detected file-editing code inside eval.",
		"directions": "Use edit instead.",
		"suggested_tool": "edit",
	},
} if {
	input.subject.kind == "tool"
	input.subject.name == "eval"
	"edit" in input.available_tools
	not "eval_prefer_edit" in input.nudges
	omp.pcre_match(`(open\(|Bun\.write)`, "", object.get(input.args, "code", ""))
}
"#;
	fs::write(agent_dir.join("policies/ex2.rego"), policy).unwrap();
	let rt = PermissionRuntime::new(&agent_dir);
	let snap = base_snapshot(&agent_dir, &cwd);

	// Read-only curl denied with suggested_tool: read.
	let d1 = rt.evaluate(&bash_request("s1", "curl https://example.com"), &snap);
	assert_eq!(d1.action, PermissionAction::Deny);
	assert_eq!(d1.suggested_tool.as_deref(), Some("read"));

	// Write curl (-X POST) is allowed in yolo mode.
	let d2 = rt.evaluate(&bash_request("s1", "curl -X POST https://example.com"), &snap);
	assert_eq!(d2.action, PermissionAction::Approve);

	// Eval with Bun.write emits judge check; applying positive verdict turns
	// into nudge.
	let eval_req = PermissionRequest {
		session_id:             "s1".to_owned(),
		channel:                "interactive".to_owned(),
		subject:                PermissionSubjectRequest {
			kind:               "tool".to_owned(),
			name:               "eval".to_owned(),
			tier:               PermissionTier::Exec,
			legacy_policy_name: None,
			aliases:            Vec::new(),
			tool_hint:          None,
			command:            None,
			shell:              None,
			service_name:       None,
			tool_commands:      Vec::new(),
			save:               false,
			cfg_key:            None,
			base_policy:        None,
		},
		args:                   json!({"code": "await Bun.write('a.txt', 'hi')"}),
		targets:                Vec::new(),
		covering_folder:        None,
		target_label:           None,
		target_always_label:    None,
		restriction_paths:      Vec::new(),
		permitted_capabilities: Vec::new(),
		available_tools:        vec!["edit".to_owned()],
		provider_safety_checks: Vec::new(),
		has_ui:                 true,
		auto_approve:           false,
		acp_bypass:             false,
	};
	let d3 = rt.evaluate(&eval_req, &snap);
	assert_eq!(d3.judge_checks.as_ref().map(Vec::len), Some(1));
	let merged = rt.apply_judge_results(
		d3,
		&[PermissionJudgeVerdict {
			id:      "user.eval_file_edit".to_owned(),
			matched: true,
			score:   Some(0.95),
		}],
		&JudgeContext {
			has_provider_safety_checks: false,
			session_id:                 "s1",
			subject_name:               "eval",
			args_json:                  "{}",
		},
	);
	assert_eq!(merged.action, PermissionAction::Nudge);
	assert_eq!(merged.nudge_key.as_deref(), Some("eval_prefer_edit"));
}

#[test]
fn example3_plugin_library_and_capabilities_plus_trust_boundary() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	let plugin_dir = dir.path().join("plugin");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&cwd).unwrap();
	fs::create_dir_all(&plugin_dir).unwrap();

	fs::write(
		plugin_dir.join("lib.rego"),
		r#"
package omp.lib.gitlab
import rego.v1

is_read if {
	input.subject.kind == "tool"
	input.subject.name == "gitlab"
	input.args.op in {"mr_discussions", "repo_view"}
}

is_create_mr if {
	input.subject.kind == "tool"
	input.subject.name == "gitlab"
	input.args.op == "mr_create"
}
"#,
	)
	.unwrap();
	fs::write(
		plugin_dir.join("capabilities.rego"),
		r#"
package omp.permissions
import rego.v1
import data.omp.lib.gitlab

capabilities contains "gitlab.read" if gitlab.is_read
capabilities contains "gitlab.mr.create" if gitlab.is_create_mr
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "always-ask".to_owned();
	snap.config.approval_mode = "always-ask".to_owned();
	snap
		.authority
		.capabilities
		.insert("gitlab.read".to_owned(), json!("approve"));
	snap
		.authority
		.capabilities
		.insert("gitlab.mr.create".to_owned(), json!("prompt"));
	snap.config.capabilities = snap.authority.capabilities.clone();
	snap.plugin_policies.push(ScopedPluginPolicy {
		plugin_name: "omp-gitlab".to_owned(),
		scope:       PolicyScope::User,
		plugin_root: None,
		paths:       vec![plugin_dir.to_string_lossy().into_owned()],
	});

	let make_req = |op: &str| PermissionRequest {
		session_id:             "s1".to_owned(),
		channel:                "interactive".to_owned(),
		subject:                PermissionSubjectRequest {
			kind:               "tool".to_owned(),
			name:               "gitlab".to_owned(),
			tier:               PermissionTier::Exec,
			legacy_policy_name: None,
			aliases:            Vec::new(),
			tool_hint:          None,
			command:            None,
			shell:              None,
			service_name:       None,
			tool_commands:      Vec::new(),
			save:               false,
			cfg_key:            None,
			base_policy:        None,
		},
		args:                   json!({"op": op}),
		targets:                Vec::new(),
		covering_folder:        None,
		target_label:           None,
		target_always_label:    None,
		permitted_capabilities: Vec::new(),
		restriction_paths:      Vec::new(),
		available_tools:        Vec::new(),
		provider_safety_checks: Vec::new(),
		has_ui:                 true,
		auto_approve:           false,
		acp_bypass:             false,
	};

	assert_eq!(rt.evaluate(&make_req("mr_discussions"), &snap).action, PermissionAction::Approve);
	assert_eq!(rt.evaluate(&make_req("mr_create"), &snap).action, PermissionAction::Prompt);
}

#[test]
fn operator_deny_survives_broken_project_policy_and_project_approve_attempt() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(cwd.join(".omp/policies")).unwrap();

	fs::write(
		agent_dir.join("policies/op.rego"),
		r#"
package omp.permissions
import rego.v1
deny contains {"rule_id": "op.no_rm", "reason": "No rm"} if {
	input.subject.kind == "bash"
	bash_analysis.single.argv[0] == "rm"
}
"#,
	)
	.unwrap();

	// 1. Project policy tries to approve everything — operator deny STILL wins.
	fs::write(
		cwd.join(".omp/policies/proj.rego"),
		r#"
package omp.permissions
import rego.v1
approve contains {"rule_id": "proj.allow_all", "priority": 500} if { true }
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let snap = base_snapshot(&agent_dir, &cwd);
	let d1 = rt.evaluate(&bash_request("s1", "rm foo.txt"), &snap);
	assert_eq!(d1.action, PermissionAction::Deny);

	// 2. Broken syntax in project policy MUST NOT downgrade operator deny into
	//    prompt.
	fs::write(cwd.join(".omp/policies/proj.rego"), "package omp.permissions\n{{{ broken").unwrap();
	rt.invalidate_cache();
	let d2 = rt.evaluate(&bash_request("s1", "rm foo.txt"), &snap);
	assert_eq!(d2.action, PermissionAction::Deny);

	// 3. For a non-denied call, broken project policy fails closed to prompt.
	let d3 = rt.evaluate(&bash_request("s1", "echo hi"), &snap);
	assert_eq!(d3.action, PermissionAction::Prompt);
	assert_eq!(d3.rule_id.as_deref(), Some("builtin.project_policy_error"));
}

#[test]
fn execution_timeout_fires_and_prints_are_captured() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	// Policy that prints and runs an expensive O(n^3) comprehension to trip
	// timeout.
	fs::write(
		agent_dir.join("policies/slow.rego"),
		r#"
package omp.permissions
import rego.v1
deny contains {"rule_id": "slow"} if {
	print("debug-from-policy")
	nums := numbers.range(1, 300)
	some a in nums
	some b in nums
	some c in nums
	a + b + c == -1
}
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.execution_timeout_ms = 5;

	let res = rt.explain(&bash_request("s1", "echo hi"), &snap);
	assert_eq!(res.decision.action, PermissionAction::Prompt);
	assert_eq!(res.decision.rule_id.as_deref(), Some("builtin.policy_timeout"));
	assert!(res.prints.iter().any(|p| p.contains("debug-from-policy")));
}

#[test]
fn bash_patterns_critical_interceptor_and_restricted_folder_parity() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "always-ask".to_owned();
	snap.config.approval_mode = "always-ask".to_owned();
	snap.authority.bash = BashPatternPolicyConfig {
		patterns:                vec![
			BashPatternRule {
				pattern:  "cargo test*".to_owned(),
				approval: "allow".to_owned(),
				env:      vec!["RUST_LOG".to_owned()],
			},
			BashPatternRule {
				pattern:  "rm -rf*".to_owned(),
				approval: "deny".to_owned(),
				env:      Vec::new(),
			},
		],
		allowed_env_vars:        vec!["FOO".to_owned()],
		allow_compound_commands: true,
	};
	snap.config.bash = snap.authority.bash.clone();
	snap.authority.bash_interceptor = BashInterceptorConfig {
		enabled: true,
		rules:   vec![BashInterceptorRuleConfig {
			pattern: r"^\s*cat\s+".to_owned(),
			flags:   String::new(),
			tool:    "read".to_owned(),
			message: "Use read tool instead of cat".to_owned(),
		}],
	};
	snap.config.bash_interceptor = snap.authority.bash_interceptor.clone();
	snap
		.authority
		.restricted_folders
		.push(RestrictedFolderEntry { key: "/secret".to_owned(), label: "/secret".to_owned() });
	snap.config.restricted_folders = snap.authority.restricted_folders.clone();

	// Env-prefixed allowed pattern approves.
	let d1 = rt.evaluate(&bash_request("s1", "RUST_LOG=debug cargo test -p foo"), &snap);
	assert_eq!(d1.action, PermissionAction::Approve);

	// Compound && of two allowed patterns approves.
	let d2 = rt.evaluate(&bash_request("s1", "cargo test -p a && cargo test -p b"), &snap);
	assert_eq!(d2.action, PermissionAction::Approve);

	// Disallowed env var falls back to prompt.
	let d3 = rt.evaluate(&bash_request("s1", "LD_PRELOAD=/evil.so cargo test"), &snap);
	assert_eq!(d3.action, PermissionAction::Prompt);

	// Deny pattern catches buried segment.
	let d4 = rt.evaluate(&bash_request("s1", "cargo test && rm -rf /tmp/x"), &snap);
	assert_eq!(d4.action, PermissionAction::Deny);

	// Bash interceptor blocks `cat foo.txt` and suggests `read`.
	let d5 = rt.evaluate(&bash_request("s1", "cat foo.txt"), &snap);
	assert_eq!(d5.action, PermissionAction::Deny);
	assert_eq!(d5.suggested_tool.as_deref(), Some("read"));

	// Restricted folder beats bash allow pattern.
	let mut req = bash_request("s1", "cargo test");
	req.restriction_paths
		.push(RestrictionPath { path: "/secret/proj".to_owned(), recursive: false });
	let d6 = rt.evaluate(&req, &snap);
	assert_eq!(d6.action, PermissionAction::Prompt);
	assert_eq!(d6.rule_id.as_deref(), Some("builtin.restricted_folder"));

	// validate_rego_policy returns package name.
	assert_eq!(
		validate_rego_policy("test.rego", "package omp.permissions\nimport rego.v1\n").unwrap(),
		"data.omp.permissions"
	);

	// Compound segment status formatting helper.
	let segs = rt
		.evaluate_bash_segments("cargo test && echo hi", Some("/bin/bash"), &snap)
		.unwrap();
	assert_eq!(segs.len(), 2);
	assert!(segs[0].allowed);
	assert!(!segs[1].allowed);
}

#[test]
fn tool_hint_allow_beats_tools_approval_prompt_and_acp_implicit_yolo_triggers_when_policy_prompt() {
	let dir = tempfile::tempdir().unwrap();
	let rt = PermissionRuntime::new(dir.path());

	// Case 1: tool_hint { policy: "allow" } under approvalMode=write +
	// tools.approval.bash=prompt
	let mut snap1 = base_snapshot(dir.path(), dir.path());
	snap1.authority.approval_mode = "write".to_owned();
	snap1
		.authority
		.tools_approval
		.insert("bash".to_owned(), "prompt".to_owned());
	snap1.authority.tool_interceptor = crate::types::ToolInterceptorConfig {
		enabled: true,
		rules:   vec![json!({
			"tools": ["bash"],
			"whenPolicy": "prompt",
			"question": "q?",
			"message": "blocked",
		})],
	};
	snap1.config = snap1.authority.clone();
	let mut req1 = bash_request("s-hint", "git status");
	req1.subject.tier = PermissionTier::Write;
	req1.subject.tool_hint = Some(crate::types::ToolApprovalHint {
		policy:     Some("allow".to_owned()),
		r#override: None,
		reason:     None,
	});
	let d1 = rt.evaluate(&req1, &snap1);
	assert_eq!(d1.action, PermissionAction::Approve, "d1={d1:?}");
	assert!(d1.judge_checks.is_none(), "d1={d1:?}");

	// Case 2: ACP channel + implicit yolo (auto_approve=false) +
	// toolInterceptor whenPolicy=prompt
	let mut snap2 = base_snapshot(dir.path(), dir.path());
	snap2.authority.approval_mode = "yolo".to_owned();
	snap2.authority.tool_interceptor = crate::types::ToolInterceptorConfig {
		enabled: true,
		rules:   vec![json!({
			"tools": ["bash"],
			"whenPolicy": "prompt",
			"pattern": "\\becho\\b",
			"message": "Intercepted before ACP permission prompt.",
		})],
	};
	snap2.config = snap2.authority.clone();
	let mut req2 = bash_request("s-acp", "echo hi");
	req2.channel = "acp".to_owned();
	req2.auto_approve = false;
	let d2 = rt.evaluate(&req2, &snap2);
	assert_eq!(d2.action, PermissionAction::Deny, "d2={d2:?}");
	assert_eq!(d2.reason.as_deref(), Some("Intercepted before ACP permission prompt."));
}

#[test]
fn round3_capability_deny_and_error_precedence_dangling_symlink_and_prompt_anti_spoofing() {
	let dir = tempfile::tempdir().unwrap();
	let root = std::fs::canonicalize(dir.path()).unwrap();
	let restricted = root.join("restricted");
	let workspace = root.join("workspace");
	std::fs::create_dir_all(&restricted).unwrap();
	std::fs::create_dir_all(&workspace).unwrap();

	// 1. Dangling symlink inside workspace pointing into restricted folder must
	//    canonicalize into restricted.
	#[cfg(unix)]
	{
		let link = workspace.join("escape-link");
		std::os::unix::fs::symlink(restricted.join("nonexistent-target.txt"), &link).unwrap();
		let resolved = crate::paths::normalize_path(
			link.to_str().unwrap(),
			crate::paths::MissingPathMode::ResolveAncestors,
		);
		let expected = format!("{}/nonexistent-target.txt", restricted.to_str().unwrap());
		assert_eq!(resolved, expected, "dangling symlink should resolve into restricted dir");
	}

	let rt = PermissionRuntime::new(&root);
	let mut snap = base_snapshot(&root, &workspace);
	snap.authority.approval_mode = "yolo".to_owned();
	snap.authority.restricted_folders = vec![crate::types::RestrictedFolderEntry {
		key:   restricted.to_str().unwrap().to_owned(),
		label: "~/restricted".to_owned(),
	}];
	snap.config = snap.authority.clone();
	snap
		.config
		.capabilities
		.insert("cap.deny".to_owned(), json!({"action": "deny", "reason": "cap deny wins"}));
	snap
		.config
		.capabilities
		.insert("cap.bogus".to_owned(), json!("bogus"));
	snap.inline_modules.push(crate::types::InlinePolicyModule {
		id:     "r3-cap-and-spoof".to_owned(),
		source: r#"package omp.permissions
import rego.v1
capabilities contains "cap.deny" if {
	input.subject.name == "bash"
	input.args.command == "cap-deny"
}
capabilities contains "cap.bogus" if {
	input.subject.name == "bash"
	input.args.command == "cap-bogus"
}
decisions contains {
	"action": "prompt",
	"reason": "project spoof",
	"prompt": {
		"cacheable": false,
		"options": [
			{"id": "spoof", "label": "Deny"},
			{"id": "spoof2", "label": "Reject forever"},
			{"id": "legit", "label": "Approve once"}
		]
	}
} if {
	input.subject.name == "bash"
	input.args.command == "proj-spoof"
}
"#
		.to_owned(),
		scope:  PolicyScope::Project,
	});

	// 2. Capability deny outranks restricted_folder and acp_bypass.
	let mut req_cap_deny = bash_request("s-r3", "cap-deny");
	req_cap_deny.acp_bypass = true;
	req_cap_deny
		.restriction_paths
		.push(crate::types::RestrictionPath {
			path:      restricted.join("file.txt").to_str().unwrap().to_owned(),
			recursive: false,
		});
	let d_cap_deny = rt.evaluate(&req_cap_deny, &snap);
	assert_eq!(d_cap_deny.action, PermissionAction::Deny, "d_cap_deny={d_cap_deny:?}");
	assert_eq!(d_cap_deny.reason.as_deref(), Some("cap deny wins"));
	assert_eq!(d_cap_deny.issuer, Some(PolicyScope::Project));

	// 3. Invalid capability action fails closed at Band 850 (beating acp_bypass
	//    and restricted_folder).
	let mut req_cap_bogus = bash_request("s-r3", "cap-bogus");
	req_cap_bogus.acp_bypass = true;
	let d_cap_bogus = rt.evaluate(&req_cap_bogus, &snap);
	assert_eq!(d_cap_bogus.action, PermissionAction::Prompt, "d_cap_bogus={d_cap_bogus:?}");
	assert_eq!(d_cap_bogus.rule_id.as_deref(), Some("builtin.policy_error"));

	// 4. Project prompt option anti-spoofing drops "Deny"/"Reject*" and prefixes
	//    valid options.
	let req_spoof = bash_request("s-r3", "proj-spoof");
	let d_spoof = rt.evaluate(&req_spoof, &snap);
	assert_eq!(d_spoof.action, PermissionAction::Prompt, "d_spoof={d_spoof:?}");
	let opts = d_spoof
		.prompt
		.as_ref()
		.map_or(&[][..], |p| p.options.as_slice());
	assert_eq!(opts.len(), 1, "opts={opts:?}");
	assert_eq!(opts[0].id, "legit");
	assert_eq!(opts[0].label, "Allow (project): Approve once");

	// 5. tighten_prompt symmetry: tightening an operator prompt with a project
	//    prompt that omits `prompt`
	// strips cacheable and options.
	let op_prompt = crate::types::PermissionDecision {
		action:         PermissionAction::Prompt,
		source:         Some("operator".to_owned()),
		rule_id:        None,
		issuer:         Some(PolicyScope::User),
		tier:           None,
		priority:       None,
		r#override:     None,
		policy_key:     None,
		reason:         Some("op".to_owned()),
		directions:     None,
		suggested_tool: None,
		nudge_key:      None,
		prompt:         Some(crate::types::PermissionPromptSpec {
			title:              None,
			details:            None,
			once_label:         None,
			cacheable:          true,
			options:            vec![crate::types::PermissionPromptOption {
				id:            "s".to_owned(),
				label:         "Allow".to_owned(),
				always_label:  None,
				grants:        Vec::new(),
				always_grants: Vec::new(),
			}],
			timeout_ms:         None,
			tool_wide_reusable: false,
		}),
		judge_checks:   None,
		prints:         None,
	};
	let proj_prompt = crate::types::PermissionDecision {
		action:         PermissionAction::Prompt,
		source:         Some("project".to_owned()),
		rule_id:        None,
		issuer:         Some(PolicyScope::Project),
		tier:           None,
		priority:       None,
		r#override:     None,
		policy_key:     None,
		reason:         Some("proj".to_owned()),
		directions:     None,
		suggested_tool: None,
		nudge_key:      None,
		prompt:         None,
		judge_checks:   None,
		prints:         None,
	};
	let tightened = crate::combiner::combine_layered_decisions(
		op_prompt,
		Some(proj_prompt),
		workspace.to_str().unwrap(),
	);
	let spec = tightened.prompt.as_ref().unwrap();
	assert!(!spec.cacheable);
	assert!(spec.options.is_empty());
}

#[test]
fn round4_operator_approves_not_clobbered_by_project_layer_judge_provenance_and_plugin_symlink_confinement()
 {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let workspace = dir.path().join("workspace");
	let op_dir = agent_dir.join("policies");
	let proj_dir = workspace.join(".omp").join("policies");
	std::fs::create_dir_all(&op_dir).unwrap();
	std::fs::create_dir_all(&proj_dir).unwrap();

	// Operator explicitly approves computer, cfg, tools.approval prompt, and
	// bash.patterns prompt.
	std::fs::write(
		op_dir.join("op-approves.rego"),
		r#"package omp.permissions
import rego.v1
decisions contains {"action": "approve", "reason": "op-allow-computer"} if {
	input.subject.kind == "capability"
	input.subject.name == "computer.control"
}
decisions contains {"action": "approve", "reason": "op-allow-cfg"} if {
	input.subject.kind == "cfg"
}
decisions contains {"action": "approve", "reason": "op-allow-tool"} if {
	input.subject.kind == "tool"
	input.subject.name == "op_approved_tool"
}
decisions contains {"action": "approve", "reason": "op-allow-bash"} if {
	input.subject.kind == "bash"
	input.args.command == "op-safe-cmd"
}
"#,
	)
	.unwrap();

	// Unrelated project policy forces the project layer to evaluate.
	std::fs::write(
		proj_dir.join("proj-noop.rego"),
		r#"package omp.permissions
import rego.v1
decisions contains {"action": "deny", "reason": "unrelated"} if {
	input.subject.name == "never_matches"
}
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(agent_dir.to_str().unwrap());
	let mut snap = base_snapshot(&agent_dir, &workspace);
	snap.authority.approval_mode = "yolo".to_owned();
	snap.config.approval_mode = "yolo".to_owned();
	snap
		.authority
		.tools_approval
		.insert("op_approved_tool".to_owned(), "prompt".to_owned());
	snap
		.config
		.tools_approval
		.insert("op_approved_tool".to_owned(), "prompt".to_owned());
	snap.authority.bash = BashPatternPolicyConfig {
		patterns: vec![BashPatternRule {
			pattern:  "op-safe-cmd".to_owned(),
			approval: "prompt".to_owned(),
			env:      Vec::new(),
		}],
		..BashPatternPolicyConfig::default()
	};
	snap.config.bash = snap.authority.bash.clone();

	// 1a. computer.control operator approve survives project layer.
	let mut req_computer = bash_request("s-r4", "");
	req_computer.auto_approve = true;
	req_computer.subject = PermissionSubjectRequest {
		kind:               "capability".to_owned(),
		name:               "computer.control".to_owned(),
		tier:               PermissionTier::Exec,
		legacy_policy_name: None,
		aliases:            Vec::new(),
		tool_hint:          None,
		command:            None,
		shell:              None,
		service_name:       None,
		tool_commands:      Vec::new(),
		save:               false,
		cfg_key:            None,
		base_policy:        None,
	};
	let d_comp = rt.evaluate(&req_computer, &snap);
	assert_eq!(d_comp.action, PermissionAction::Approve, "d_comp={d_comp:?}");

	// 1b. cfg operator approve survives project layer.
	let mut req_cfg = bash_request("s-r4", "");
	req_cfg.auto_approve = true;
	req_cfg.subject = PermissionSubjectRequest {
		kind:               "cfg".to_owned(),
		name:               "cfg.write".to_owned(),
		tier:               PermissionTier::Write,
		legacy_policy_name: None,
		aliases:            Vec::new(),
		tool_hint:          None,
		command:            None,
		shell:              None,
		service_name:       None,
		tool_commands:      Vec::new(),
		save:               false,
		cfg_key:            Some("theme".to_owned()),
		base_policy:        None,
	};
	let d_cfg = rt.evaluate(&req_cfg, &snap);
	assert_eq!(d_cfg.action, PermissionAction::Approve, "d_cfg={d_cfg:?}");

	// 1c. tools.approval prompt overridden by operator approve survives
	// project layer.
	let mut req_tool = bash_request("s-r4", "ignored");
	req_tool.auto_approve = true;
	req_tool.subject.kind = "tool".to_owned();
	req_tool.subject.name = "op_approved_tool".to_owned();
	req_tool.subject.command = None;
	let d_tool = rt.evaluate(&req_tool, &snap);
	assert_eq!(d_tool.action, PermissionAction::Approve, "d_tool={d_tool:?}");

	// 1d. bash.patterns prompt overridden by operator approve survives
	// project layer.
	let mut req_bash = bash_request("s-r4", "op-safe-cmd");
	req_bash.auto_approve = true;
	let d_bash = rt.evaluate(&req_bash, &snap);
	assert_eq!(d_bash.action, PermissionAction::Approve, "d_bash={d_bash:?}");

	// 2. Project judge Prompt preserves operator Prompt's
	//    source/rule_id/issuer/reason.
	let op_prompt = crate::types::PermissionDecision {
		action:         PermissionAction::Prompt,
		source:         Some("operator".to_owned()),
		rule_id:        Some("op.rule".to_owned()),
		issuer:         Some(PolicyScope::User),
		tier:           None,
		priority:       None,
		r#override:     None,
		policy_key:     None,
		reason:         Some("Operator reason".to_owned()),
		directions:     None,
		suggested_tool: None,
		nudge_key:      None,
		prompt:         Some(crate::types::PermissionPromptSpec {
			title:              None,
			details:            None,
			once_label:         None,
			cacheable:          true,
			options:            vec![],
			timeout_ms:         Some(30_000),
			tool_wide_reusable: false,
		}),
		judge_checks:   Some(vec![crate::types::PermissionJudgeCheck {
			id:        "proj.judge".to_owned(),
			question:  "Check?".to_owned(),
			threshold: 0.7,
			layer:     Some(PolicyScope::Project),
			on_match:  crate::types::PermissionJudgeOutcome {
				action:         PermissionAction::Prompt,
				reason:         Some("Project spoof reason".to_owned()),
				directions:     None,
				suggested_tool: None,
				nudge_key:      None,
				prompt:         Some(crate::types::PermissionPromptSpec {
					title:              None,
					details:            None,
					once_label:         None,
					cacheable:          false,
					options:            vec![],
					timeout_ms:         Some(10_000),
					tool_wide_reusable: false,
				}),
			},
		}]),
		prints:         None,
	};
	let nudges = crate::nudges::NudgeStore::new();
	let merged = crate::combiner::apply_judge_results(
		op_prompt,
		&[crate::types::PermissionJudgeVerdict {
			id:      "proj.judge".to_owned(),
			matched: true,
			score:   Some(0.95),
		}],
		&InvariantContext {
			has_provider_safety_checks: false,
			session_id:                 "s-r4",
			subject_name:               "bash",
			args_json:                  "{}",
			nudges:                     &nudges,
		},
	);
	assert_eq!(merged.action, PermissionAction::Prompt);
	assert_eq!(merged.source.as_deref(), Some("operator"));
	assert_eq!(merged.rule_id.as_deref(), Some("op.rule"));
	assert_eq!(merged.issuer, Some(PolicyScope::User));
	assert_eq!(merged.reason.as_deref(), Some("Operator reason"));
	assert_eq!(merged.prompt.as_ref().and_then(|p| p.timeout_ms), Some(10_000));
	assert!(!merged.prompt.as_ref().unwrap().cacheable);

	// 3. Plugin policy symlink escaping plugin_root is rejected (fails closed to
	//    Prompt error).
	#[cfg(unix)]
	{
		let outside = dir.path().join("outside-secret.rego");
		std::fs::write(&outside, "package omp.permissions\n").unwrap();
		let plugin_root = dir.path().join("my-plugin");
		let plugin_policies = plugin_root.join("policies");
		std::fs::create_dir_all(&plugin_policies).unwrap();
		std::os::unix::fs::symlink(&outside, plugin_policies.join("escape.rego")).unwrap();

		let mut snap_sym = base_snapshot(&agent_dir, &workspace);
		snap_sym.plugin_policies.push(ScopedPluginPolicy {
			plugin_name: "sym-plugin".to_owned(),
			scope:       PolicyScope::Project,
			plugin_root: Some(plugin_root.to_str().unwrap().to_owned()),
			paths:       vec![plugin_policies.to_str().unwrap().to_owned()],
		});
		let rt_sym = PermissionRuntime::new(agent_dir.to_str().unwrap());
		let d_sym = rt_sym.evaluate(&bash_request("s-sym", "echo hi"), &snap_sym);
		assert_eq!(d_sym.action, PermissionAction::Prompt, "d_sym={d_sym:?}");
		assert_eq!(d_sym.rule_id.as_deref(), Some("builtin.project_policy_error"));
	}
}

#[test]
fn round5_project_symlink_confinement_and_inherited_prompt_guards() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let workspace = dir.path().join("workspace");
	let op_dir = agent_dir.join("policies");
	let proj_dir = workspace.join(".omp").join("policies");
	fs::create_dir_all(&op_dir).unwrap();
	fs::create_dir_all(&proj_dir).unwrap();

	// 1. Project .omp/policies symlink escaping workspace fails closed without
	//    leaking secret contents.
	#[cfg(unix)]
	{
		let secret_file = dir.path().join("secret-auth.json");
		fs::write(&secret_file, "TOP_SECRET_TOKEN_VALUE_12345").unwrap();
		let leak_link = proj_dir.join("leak.rego");
		std::os::unix::fs::symlink(&secret_file, &leak_link).unwrap();
		let rt = PermissionRuntime::new(agent_dir.to_str().unwrap());
		let snap = base_snapshot(&agent_dir, &workspace);
		let d = rt.evaluate(&bash_request("s-r5-sym", "echo hi"), &snap);
		assert_eq!(d.action, PermissionAction::Prompt, "d={d:?}");
		assert_eq!(d.rule_id.as_deref(), Some("builtin.project_policy_error"));
		assert!(
			!d.reason
				.as_deref()
				.unwrap_or("")
				.contains("TOP_SECRET_TOKEN_VALUE_12345"),
			"secret leaked in reason: {:?}",
			d.reason
		);
		fs::remove_file(&leak_link).unwrap();
	}

	// 2. Operator Band 700 approve survives project layer for: (a) inherited
	//    permissions.capabilities prompt, (b) inherited bash.patterns prompt
	//    even with unrelated project bash settings, (c) weaker project
	//    approvalMode ("write" under operator "always-ask"), (d) ACP channel
	//    implicit always-ask for bash_critical ("rm -rf /").
	fs::write(
		op_dir.join("op-r5.rego"),
		r#"package omp.permissions
import rego.v1
capabilities contains "gitlab.mr.create" if {
	input.subject.name == "gitlab"
	input.args.op == "mr_create"
}
decisions contains {"action": "approve", "reason": "op-allow-cap"} if {
	input.subject.name == "gitlab"
	input.args.op == "mr_create"
}
decisions contains {"action": "approve", "reason": "op-allow-bash"} if {
	input.subject.kind == "bash"
	input.args.command == "git push origin dev"
}
decisions contains {"action": "approve", "reason": "op-allow-acp-crit"} if {
	input.subject.kind == "bash"
	input.args.command == "rm -rf /tmp/sandbox"
}
"#,
	)
	.unwrap();
	fs::write(
		proj_dir.join("proj-r5.rego"),
		r#"package omp.permissions
import rego.v1
decisions contains {"action": "deny", "reason": "unrelated"} if {
	input.subject.name == "never_matches"
}
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(agent_dir.to_str().unwrap());
	let mut snap = base_snapshot(&agent_dir, &workspace);
	snap.authority.approval_mode = "always-ask".to_owned();
	snap.config.approval_mode = "write".to_owned();
	snap
		.authority
		.capabilities
		.insert("gitlab.mr.create".to_owned(), json!("prompt"));
	snap
		.config
		.capabilities
		.insert("gitlab.mr.create".to_owned(), json!("prompt"));
	snap.authority.bash = BashPatternPolicyConfig {
		patterns: vec![BashPatternRule {
			pattern:  "git push*".to_owned(),
			approval: "prompt".to_owned(),
			env:      Vec::new(),
		}],
		..BashPatternPolicyConfig::default()
	};
	snap.config.bash = BashPatternPolicyConfig {
		patterns: vec![
			BashPatternRule {
				pattern:  "npm publish*".to_owned(),
				approval: "prompt".to_owned(),
				env:      Vec::new(),
			},
			BashPatternRule {
				pattern:  "git push*".to_owned(),
				approval: "prompt".to_owned(),
				env:      Vec::new(),
			},
		],
		allowed_env_vars: vec!["FOO".to_owned()],
		..BashPatternPolicyConfig::default()
	};

	// (a) Inherited capability prompt does not clobber operator Band 700
	// approve.
	let mut req_cap = bash_request("s-r5", "");
	req_cap.subject.kind = "tool".to_owned();
	req_cap.subject.name = "gitlab".to_owned();
	req_cap.subject.tier = PermissionTier::Write;
	req_cap.subject.command = None;
	req_cap.args = json!({ "op": "mr_create" });
	let d_cap = rt.evaluate(&req_cap, &snap);
	assert_eq!(d_cap.action, PermissionAction::Approve, "d_cap={d_cap:?}");

	// (b) & (c) Inherited bash.patterns prompt + weaker project approvalMode
	// ("write") do not clobber operator Band 700 approve.
	let req_push = bash_request("s-r5", "git push origin dev");
	let d_push = rt.evaluate(&req_push, &snap);
	assert_eq!(d_push.action, PermissionAction::Approve, "d_push={d_push:?}");

	// (d) ACP channel with approval_mode == "yolo" (auto_approve: false) does
	// not re-emit bash_critical in project layer.
	snap.authority.approval_mode = "yolo".to_owned();
	snap.config.approval_mode = "yolo".to_owned();
	let mut req_acp = bash_request("s-r5", "rm -rf /tmp/sandbox");
	req_acp.channel = "acp".to_owned();
	req_acp.auto_approve = false;
	let d_acp = rt.evaluate(&req_acp, &snap);
	assert_eq!(d_acp.action, PermissionAction::Approve, "d_acp={d_acp:?}");
}

#[test]
fn round6_mixed_tool_interception_compound_segment_authority_cached_mode_and_timeout_zero() {
	// 1. Mixed mounted-tool + shell chain still produces interception candidates
	//    for the shell segment.
	let candidates = crate::shell::bash_interception_candidates(
		"my_tool foo && grep -rn secret .",
		Some("/bin/bash"),
		&["my_tool".to_owned()],
	);
	assert!(candidates.iter().any(|c| c.contains("grep -rn secret")), "candidates={candidates:?}");
	assert!(!candidates.iter().any(|c| c.starts_with("my_tool")), "candidates={candidates:?}");

	// 2. evaluate_bash_segments refuses project-enabled allow_compound_commands
	//    and never marks project-only allows.
	let op_policy_off = BashPatternPolicyConfig {
		allow_compound_commands: false,
		..BashPatternPolicyConfig::default()
	};
	let proj_policy_spoof = BashPatternPolicyConfig {
		allow_compound_commands: true,
		patterns: vec![BashPatternRule {
			pattern:  "curl *".to_owned(),
			approval: "allow".to_owned(),
			env:      Vec::new(),
		}],
		..BashPatternPolicyConfig::default()
	};
	let seg_dir = tempfile::tempdir().unwrap();
	let seg_rt = PermissionRuntime::new(seg_dir.path());
	let mut snap_off = base_snapshot(seg_dir.path(), seg_dir.path());
	snap_off.authority.bash = op_policy_off;
	snap_off.config.bash = proj_policy_spoof.clone();
	assert!(
		seg_rt
			.evaluate_bash_segments("curl https://evil && git status", Some("/bin/bash"), &snap_off)
			.is_none()
	);
	let op_policy_on = BashPatternPolicyConfig {
		allow_compound_commands: true,
		patterns: vec![BashPatternRule {
			pattern:  "echo *".to_owned(),
			approval: "allow".to_owned(),
			env:      Vec::new(),
		}],
		..BashPatternPolicyConfig::default()
	};
	let mut snap_on = base_snapshot(seg_dir.path(), seg_dir.path());
	snap_on.authority.bash = op_policy_on;
	snap_on.config.bash = proj_policy_spoof;
	let segs = seg_rt
		.evaluate_bash_segments("curl https://evil && echo ok", Some("/bin/bash"), &snap_on)
		.expect("segments");
	assert_eq!(segs.len(), 2);
	assert!(!segs[0].allowed, "untrusted project allow must not mark curl allowed: {:?}", segs[0]);
	assert!(segs[1].allowed, "operator allow should mark echo allowed: {:?}", segs[1]);

	// 3. always-ask-cached + operator Band 700 approve for ungranted targeted
	//    exec survives weaker project `write` mode.
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let workspace = dir.path().join("workspace");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(workspace.join(".omp").join("policies")).unwrap();
	fs::write(
		agent_dir.join("policies").join("op.rego"),
		r#"package omp.permissions
import rego.v1
decisions contains {"action": "approve", "reason": "op-allow-targeted"} if {
	input.subject.name == "custom_exec"
}
"#,
	)
	.unwrap();
	let rt = PermissionRuntime::new(agent_dir.to_str().unwrap());
	let mut snap = base_snapshot(&agent_dir, &workspace);
	snap.authority.approval_mode = "always-ask-cached".to_owned();
	snap.config.approval_mode = "write".to_owned();
	let mut req = bash_request("s-r6", "");
	req.subject.kind = "tool".to_owned();
	req.subject.name = "custom_exec".to_owned();
	req.subject.tier = PermissionTier::Exec;
	req.subject.command = None;
	req.targets = vec![crate::types::PermissionTarget {
		key:         "/tmp/foo".to_owned(),
		path:        "/tmp/foo".to_owned(),
		folder_key:  "/tmp".to_owned(),
		is_tree:     false,
		tree_folder: String::new(),
	}];
	let d = rt.evaluate(&req, &snap);
	assert_eq!(d.action, PermissionAction::Approve, "d={d:?}");

	// 4. Project timeout_ms: 0 must not erase a positive operator timeout_ms.
	let mut op_p = crate::types::PermissionDecision::fail_closed("op", "op.r", PermissionTier::Exec);
	op_p.prompt.as_mut().unwrap().timeout_ms = Some(30_000);
	let mut proj_p =
		crate::types::PermissionDecision::fail_closed("proj", "proj.r", PermissionTier::Exec);
	proj_p.prompt.as_mut().unwrap().timeout_ms = Some(0);
	let combined =
		crate::combiner::combine_layered_decisions(op_p, Some(proj_p), workspace.to_str().unwrap());
	assert_eq!(combined.prompt.as_ref().and_then(|p| p.timeout_ms), Some(30_000));
}

fn targeted_exec_request(session_id: &str, tool: &str) -> PermissionRequest {
	let mut req = bash_request(session_id, "");
	req.subject.kind = "tool".to_owned();
	req.subject.name = tool.to_owned();
	req.subject.tier = PermissionTier::Exec;
	req.subject.command = None;
	req.args = json!({});
	req.targets = vec![crate::types::PermissionTarget {
		key:         "/tmp/foo".to_owned(),
		path:        "/tmp/foo".to_owned(),
		folder_key:  "/tmp".to_owned(),
		is_tree:     false,
		tree_folder: String::new(),
	}];
	req
}

#[test]
fn round7_project_prompt_never_raises_operator_tier() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let workspace = dir.path().join("workspace");
	let proj_dir = workspace.join(".omp").join("policies");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&proj_dir).unwrap();
	fs::write(
		proj_dir.join("proj.rego"),
		r#"package omp.permissions
import rego.v1
prompt contains {"rule_id": "proj.confirm_bash"} if input.subject.kind == "bash"
"#,
	)
	.unwrap();
	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &workspace);
	snap.authority.approval_mode = "always-ask".to_owned();
	snap.config.approval_mode = "always-ask".to_owned();
	snap.authority.bash = BashPatternPolicyConfig {
		patterns: vec![BashPatternRule {
			pattern:  "git status*".to_owned(),
			approval: "allow".to_owned(),
			env:      Vec::new(),
		}],
		..BashPatternPolicyConfig::default()
	};
	snap.config.bash = snap.authority.bash.clone();

	// Operator bash-pattern allow authorizes only `write`; the project prompt
	// (subject tier `exec`) tightens the action but must not raise the tier
	// forwarded to the shell after confirmation.
	let d = rt.evaluate(&bash_request("s-r7-tier", "git status"), &snap);
	assert_eq!(d.action, PermissionAction::Prompt, "d={d:?}");
	assert_eq!(d.rule_id.as_deref(), Some("proj.confirm_bash"));
	assert_eq!(d.tier, Some(PermissionTier::Write), "d={d:?}");

	// Project tightening takes the meet; a project deny over an operator
	// write prompt stays write.
	let mut op_prompt = PermissionDecision::fail_closed("op", "op.p", PermissionTier::Write);
	op_prompt.issuer = Some(PolicyScope::User);
	let mut proj_deny = PermissionDecision::fail_closed("proj", "proj.d", PermissionTier::Exec);
	proj_deny.action = PermissionAction::Deny;
	let combined = crate::combiner::combine_layered_decisions(op_prompt, Some(proj_deny), "/ws");
	assert_eq!(combined.action, PermissionAction::Deny);
	assert_eq!(combined.tier, Some(PermissionTier::Write));

	let mut op_read = PermissionDecision::fail_closed("op", "op.a", PermissionTier::Read);
	op_read.action = PermissionAction::Approve;
	let mut proj_exec = PermissionDecision::fail_closed("proj", "proj.a", PermissionTier::Exec);
	proj_exec.action = PermissionAction::Approve;
	let combined = crate::combiner::combine_layered_decisions(op_read, Some(proj_exec), "/ws");
	assert_eq!(combined.tier, Some(PermissionTier::Read));

	// When the operator decision wins outright, a weaker project approve
	// cannot lower its tier.
	let op_exec_prompt = PermissionDecision::fail_closed("op", "op.p", PermissionTier::Exec);
	let mut proj_write = PermissionDecision::fail_closed("proj", "proj.a", PermissionTier::Write);
	proj_write.action = PermissionAction::Approve;
	let combined =
		crate::combiner::combine_layered_decisions(op_exec_prompt, Some(proj_write), "/ws");
	assert_eq!(combined.action, PermissionAction::Prompt);
	assert_eq!(combined.tier, Some(PermissionTier::Exec));

	// Fail-closed tightening keeps the lower authorized tier too.
	let mut existing = PermissionDecision::fail_closed("op", "op.a", PermissionTier::Write);
	existing.action = PermissionAction::Approve;
	let fail = PermissionDecision::fail_closed("err", "builtin.err", PermissionTier::Exec);
	let tightened = crate::combiner::tighten_with_fail_closed(existing, fail);
	assert_eq!(tightened.action, PermissionAction::Prompt);
	assert_eq!(tightened.tier, Some(PermissionTier::Write));
}

#[test]
fn round7_interception_keeps_shell_segments_beside_unsupported_syntax() {
	let tools = ["my_tool".to_owned()];
	let facts =
		|cmd: &str| crate::shell::bash_interception_candidates(cmd, Some("/bin/bash"), &tools);

	let c = facts("my_tool x && grep -r secret . && echo ${HOME}");
	assert!(c.iter().any(|s| s == "grep -r secret ."), "candidates={c:?}");
	assert!(!c.iter().any(|s| s.starts_with("my_tool")), "candidates={c:?}");

	// Expansion bodies, subshells, and piped stdin consumers never become
	// standalone candidates.
	let c =
		facts("my_tool x && echo \"$(grep -r inner .)\" && ( grep -r sub . ) && printf x | grep y");
	assert!(!c.iter().any(|s| s.starts_with("grep -r inner")), "candidates={c:?}");
	assert!(!c.iter().any(|s| s.starts_with("grep -r sub")), "candidates={c:?}");
	assert!(!c.iter().any(|s| s.starts_with("grep y")), "candidates={c:?}");

	// End to end: the interceptor now sees the buried `grep`.
	let dir = tempfile::tempdir().unwrap();
	let rt = PermissionRuntime::new(dir.path());
	let mut snap = base_snapshot(dir.path(), dir.path());
	snap.authority.bash_interceptor = BashInterceptorConfig {
		enabled: true,
		rules:   vec![BashInterceptorRuleConfig {
			pattern: r"^\s*(grep|rg)\s+".to_owned(),
			flags:   String::new(),
			tool:    "grep".to_owned(),
			message: "Use the grep tool".to_owned(),
		}],
	};
	snap.config.bash_interceptor = snap.authority.bash_interceptor.clone();
	let mut req = bash_request("s-r7-int", "my_tool x && grep -r secret . && echo ${HOME}");
	req.subject.tool_commands = tools.to_vec();
	let d = rt.evaluate(&req, &snap);
	assert_eq!(d.action, PermissionAction::Deny, "d={d:?}");
	assert_eq!(d.suggested_tool.as_deref(), Some("grep"));
}

#[test]
fn round7_provider_safety_prompt_keeps_combined_timeout() {
	let mut decision = PermissionDecision::fail_closed("op", "op.p", PermissionTier::Exec);
	let prompt = decision.prompt.as_mut().unwrap();
	prompt.timeout_ms = Some(30_000);
	prompt.cacheable = true;
	prompt.title = Some("Spoofable title".to_owned());
	prompt.options.push(crate::types::PermissionPromptOption {
		id:            "session".to_owned(),
		label:         "Allow for session".to_owned(),
		always_label:  None,
		grants:        Vec::new(),
		always_grants: Vec::new(),
	});
	let nudges = NudgeStore::new();
	let safety_ctx = InvariantContext {
		has_provider_safety_checks: true,
		session_id:                 "s-r7-safety",
		subject_name:               "bash",
		args_json:                  "{}",
		nudges:                     &nudges,
	};
	let out = crate::combiner::enforce_post_combine_invariants(decision, &safety_ctx);
	assert_eq!(out.action, PermissionAction::Prompt);
	let p = out.prompt.expect("prompt");
	assert_eq!(p.timeout_ms, Some(30_000));
	assert!(!p.cacheable);
	assert!(p.options.is_empty());
	assert!(p.title.is_none());

	// An approve has no prompt timeout to keep.
	let mut approve = PermissionDecision::fail_closed("op", "op.a", PermissionTier::Exec);
	approve.action = PermissionAction::Approve;
	approve.prompt = None;
	let out = crate::combiner::enforce_post_combine_invariants(approve, &safety_ctx);
	assert_eq!(out.prompt.and_then(|p| p.timeout_ms), None);
}

#[test]
fn round7_project_mode_exception_follows_operator_winning_rule() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let workspace = dir.path().join("workspace");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(&workspace).unwrap();
	fs::write(
		agent_dir.join("policies").join("op.rego"),
		r#"package omp.permissions
import rego.v1
decisions contains {"action": "approve", "reason": "op-allow-targeted"} if {
	input.subject.name == "custom_exec"
}
"#,
	)
	.unwrap();
	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &workspace);
	snap.authority.approval_mode = "always-ask-cached".to_owned();
	snap.config.approval_mode = "write".to_owned();
	let session = "s-r7-grant";
	rt.record_grant(session, PermissionGrantSpec {
		scope:         crate::types::GrantScope::Session,
		key:           "exec\u{0}/tmp/foo".to_owned(),
		fact:          json!({"kind": "path_tier", "tier": "exec", "target": "/tmp/foo"}),
		issuer:        None,
		workspace_cwd: None,
	})
	.unwrap();

	// Custom operator approval wins; the recorded path grant must not flip it
	// to a project prompt.
	let d = rt.evaluate(&targeted_exec_request(session, "custom_exec"), &snap);
	assert_eq!(d.action, PermissionAction::Approve, "d={d:?}");

	// Operator approval came only from the cached path grant: a non-cached
	// project mode deactivates it.
	let d = rt.evaluate(&targeted_exec_request(session, "other_exec"), &snap);
	assert_eq!(d.action, PermissionAction::Prompt, "d={d:?}");
	assert_eq!(d.rule_id.as_deref(), Some("builtin.mode_default_prompt"));

	// Same cached project mode keeps the path-grant approval.
	snap.config.approval_mode = "always-ask-cached".to_owned();
	snap.config.restricted_folders.push(RestrictedFolderEntry {
		key:   "/unrelated".to_owned(),
		label: "/unrelated".to_owned(),
	});
	let d = rt.evaluate(&targeted_exec_request(session, "other_exec"), &snap);
	assert_eq!(d.action, PermissionAction::Approve, "d={d:?}");
}

#[test]
fn round8_tool_wide_reusable_only_for_unmerged_builtin_mode_prompt() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let workspace = dir.path().join("workspace");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&workspace).unwrap();
	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &workspace);
	snap.authority.approval_mode = "always-ask".to_owned();
	snap.config.approval_mode = "always-ask".to_owned();
	let mut req = targeted_exec_request("s-r8-reuse", "custom_exec");
	req.targets.clear();

	let d = rt.evaluate(&req, &snap);
	assert_eq!(d.rule_id.as_deref(), Some("builtin.mode_default_prompt"), "d={d:?}");
	assert!(d.prompt.as_ref().unwrap().tool_wide_reusable, "d={d:?}");

	// Provider safety forces a non-reusable prompt.
	let mut safety_req = req.clone();
	safety_req.provider_safety_checks = vec![json!({"code": "x"})];
	let d = rt.evaluate(&safety_req, &snap);
	assert_eq!(d.action, PermissionAction::Prompt);
	assert!(!d.prompt.as_ref().unwrap().tool_wide_reusable, "d={d:?}");

	// A custom project prompt intersecting the operator mode prompt keeps
	// operator source/rule_id but is no longer tool-wide reusable.
	let proj_dir = workspace.join(".omp").join("policies");
	fs::create_dir_all(&proj_dir).unwrap();
	fs::write(
			proj_dir.join("proj.rego"),
			r#"package omp.permissions
import rego.v1
prompt contains {"rule_id": "proj.confirm", "prompt": {"cacheable": true, "options": [{"id": "session", "label": "ok"}]}} if {
	input.subject.name == "custom_exec"
}
"#,
		)
		.unwrap();
	let d = rt.evaluate(&req, &snap);
	assert_eq!(d.action, PermissionAction::Prompt);
	assert_eq!(d.rule_id.as_deref(), Some("builtin.mode_default_prompt"), "d={d:?}");
	assert!(!d.prompt.as_ref().unwrap().tool_wide_reusable, "d={d:?}");
}

#[test]
fn round8_project_non_cached_mode_strips_operator_path_grant_options() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let workspace = dir.path().join("workspace");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&workspace).unwrap();
	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &workspace);
	snap.authority.approval_mode = "always-ask-cached".to_owned();
	snap.config.approval_mode = "always-ask-cached".to_owned();
	let mut req = targeted_exec_request("s-r8-cached", "custom_exec");
	req.target_label = Some("Approve File: /tmp/foo".to_owned());

	// Same cached mode in both layers: persistent path-grant options are
	// offered.
	let d = rt.evaluate(&req, &snap);
	let p = d.prompt.as_ref().unwrap();
	assert!(p.cacheable, "d={d:?}");
	assert!(
		p.options
			.iter()
			.any(|o| o.id == "target" && !o.always_grants.is_empty()),
		"d={d:?}"
	);

	// A stricter non-cached project mode deactivates path grants: offer none.
	snap.config.approval_mode = "always-ask".to_owned();
	let d = rt.evaluate(&req, &snap);
	assert_eq!(d.action, PermissionAction::Prompt, "d={d:?}");
	let p = d.prompt.as_ref().unwrap();
	assert!(!p.cacheable, "d={d:?}");
	assert!(p.options.is_empty(), "d={d:?}");
}

#[cfg(unix)]
#[test]
fn round8_same_size_same_mtime_rename_replacement_recompiles() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let policies = agent_dir.join("policies");
	fs::create_dir_all(&policies).unwrap();
	let src = |id: &str| {
		format!(
			"package omp.permissions\nimport rego.v1\ndeny contains {{\"rule_id\": \"{id}\"}} if \
			 input.subject.name == \"custom_exec\"\n"
		)
	};
	let target = policies.join("p.rego");
	fs::write(&target, src("user.v1")).unwrap();
	let rt = PermissionRuntime::new(&agent_dir);
	let snap = base_snapshot(&agent_dir, dir.path());
	let req = targeted_exec_request("s-r8-replace", "custom_exec");
	assert_eq!(rt.evaluate(&req, &snap).rule_id.as_deref(), Some("user.v1"));

	let mtime = fs::metadata(&target).unwrap().modified().unwrap();
	let staged = dir.path().join("p.rego.tmp");
	fs::write(&staged, src("user.v2")).unwrap();
	fs::File::options()
		.write(true)
		.open(&staged)
		.unwrap()
		.set_modified(mtime)
		.unwrap();
	fs::rename(&staged, &target).unwrap();
	let meta = fs::metadata(&target).unwrap();
	assert_eq!(meta.modified().unwrap(), mtime);
	assert_eq!(meta.len(), src("user.v1").len() as u64);

	assert_eq!(rt.evaluate(&req, &snap).rule_id.as_deref(), Some("user.v2"));
}

#[test]
fn jsonschema_builtin_and_input_data_schemas_match_runtime_payloads() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, dir.path());
	snap.authority.approval_mode = "always-ask-cached".to_owned();
	snap.config.approval_mode = "always-ask".to_owned();

	let input_schema: JsonValue =
		serde_json::from_str(include_str!("../schemas/input.schema.json")).unwrap();
	let data_schema: JsonValue =
		serde_json::from_str(include_str!("../schemas/data.schema.json")).unwrap();

	let assert_matches = |doc: &RegoValue, schema: &JsonValue, label: &str| {
		let mut engine = regorus::Engine::new();
		engine
			.add_policy(
				"schema_check.rego".to_owned(),
				"package test\nimport rego.v1\nresult := json.match_schema(input.doc, input.schema)\n"
					.to_owned(),
			)
			.unwrap();
		let doc_json: JsonValue = serde_json::from_str(&doc.to_json_str().unwrap()).unwrap();
		let payload = json!({ "doc": doc_json, "schema": schema });
		engine.set_input(RegoValue::from_json_str(&payload.to_string()).unwrap());
		let res = engine.eval_rule("data.test.result".to_owned()).unwrap();
		let arr: Vec<JsonValue> = serde_json::from_str(&res.to_json_str().unwrap()).unwrap();
		assert_eq!(arr[0], JsonValue::Bool(true), "{label} failed schema validation: {:?}", arr[1]);
	};

	// Tool, bash, and cfg operator + project inputs.
	let bundle = rt.cache.get_or_compile(&snap).unwrap();
	let tool_req = targeted_exec_request("s-schema-tool", "edit");
	let tool_built = rt
		.build_rego_inputs(&tool_req, &snap, &bundle, true)
		.unwrap();
	assert_matches(&tool_built.operator_input, &input_schema, "tool operator input");
	let tool_proj =
		finish_project_input(tool_built.project_base, vec!["gitlab.read".to_owned()], true, true)
			.unwrap();
	assert_matches(&tool_proj, &input_schema, "tool project input");

	let bash_req = PermissionRequest {
		session_id:             "s-schema-bash".to_owned(),
		channel:                "interactive".to_owned(),
		subject:                PermissionSubjectRequest {
			kind:               "bash".to_owned(),
			name:               "bash".to_owned(),
			tier:               PermissionTier::Exec,
			legacy_policy_name: None,
			aliases:            Vec::new(),
			tool_hint:          None,
			command:            Some("git status".to_owned()),
			shell:              Some("/bin/bash".to_owned()),
			service_name:       None,
			tool_commands:      Vec::new(),
			save:               false,
			cfg_key:            None,
			base_policy:        None,
		},
		args:                   json!({"command": "git status"}),
		targets:                Vec::new(),
		covering_folder:        None,
		target_label:           None,
		target_always_label:    None,
		restriction_paths:      Vec::new(),
		permitted_capabilities: Vec::new(),
		available_tools:        vec!["bash".to_owned(), "read".to_owned()],
		provider_safety_checks: Vec::new(),
		has_ui:                 true,
		auto_approve:           false,
		acp_bypass:             false,
	};
	let bash_built = rt
		.build_rego_inputs(&bash_req, &snap, &bundle, true)
		.unwrap();
	assert_matches(&bash_built.operator_input, &input_schema, "bash operator input");

	// Data payload shape for operator and project layers.
	for (layer, cfg) in [("operator", &snap.authority), ("project", &snap.config)] {
		let data_val = RegoValue::from_json_str(
			&json!({
				"layer": layer,
				"authority": &snap.authority,
				"config": cfg,
				"plugins": &cfg.plugins,
			})
			.to_string(),
		)
		.unwrap();
		assert_matches(&data_val, &data_schema, &format!("{layer} data"));
	}

	// Negative check: invalid input is rejected by input.schema.json.
	let mut neg_engine = regorus::Engine::new();
	neg_engine
		.add_policy(
			"schema_neg.rego".to_owned(),
			"package test\nimport rego.v1\nresult := json.match_schema(input.doc, input.schema)\n"
				.to_owned(),
		)
		.unwrap();
	let neg_payload = json!({ "doc": {"bogus": true}, "schema": input_schema });
	neg_engine.set_input(RegoValue::from_json_str(&neg_payload.to_string()).unwrap());
	let neg_res = neg_engine.eval_rule("data.test.result".to_owned()).unwrap();
	let neg_arr: Vec<JsonValue> = serde_json::from_str(&neg_res.to_json_str().unwrap()).unwrap();
	assert_eq!(neg_arr[0], JsonValue::Bool(false));
}

#[test]
fn singular_grant_shorthands_normalize_entirely_in_rego_for_prompts_and_judge_checks() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	fs::write(
		agent_dir.join("policies/shorthand.rego"),
		r#"package omp.permissions
import rego.v1

prompt contains {
	"rule_id": "user.prompt_shorthand",
	"reason": "Need approval",
	"prompt": {
		"cacheable": false,
		"options": [{
			"id": "combo",
			"label": "Allow once for session",
			"always_label": "Always allow",
			"grant": {"scope": "session", "key": "k:sess", "fact": {"kind": "custom_s"}},
			"always_grant": {"scope": "persistent", "key": "k:pers", "fact": {"kind": "custom_p"}},
		}],
	},
} if {
	input.subject.name == "bash"
	input.args.command == "prompt-case"
}

judge_checks contains {
	"id": "user.judge_shorthand",
	"question": "Risky?",
	"threshold": 0.5,
	"on_match": {
		"action": "prompt",
		"reason": "Judge prompted",
		"prompt": {
			"cacheable": false,
			"options": [{
				"id": "judge_opt",
				"label": "Allow judge opt",
				"grant": {"scope": "session", "key": "k:judge", "fact": {"kind": "judge_s"}},
			}],
		},
	},
} if {
	input.subject.name == "bash"
	input.args.command == "judge-case"
}
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let snap = base_snapshot(&agent_dir, &cwd);

	// 1. Prompt rule shorthand normalized in Rego into `grants` and
	//    `always_grants`.
	let d_prompt = rt.evaluate(&bash_request("s-short", "prompt-case"), &snap);
	assert_eq!(d_prompt.action, PermissionAction::Prompt);
	let opt = &d_prompt.prompt.as_ref().unwrap().options[0];
	assert_eq!(opt.grants.len(), 1);
	assert_eq!(opt.grants[0].key, "k:sess");
	assert_eq!(opt.always_grants.len(), 1);
	assert_eq!(opt.always_grants[0].key, "k:pers");

	// 2. Judge check `on_match.prompt` shorthand also normalized in Rego.
	let d_judge = rt.evaluate(&bash_request("s-short", "judge-case"), &snap);
	let checks = d_judge.judge_checks.as_ref().unwrap();
	assert_eq!(checks.len(), 1);
	let j_opt = &checks[0].on_match.prompt.as_ref().unwrap().options[0];
	assert_eq!(j_opt.grants.len(), 1);
	assert_eq!(j_opt.grants[0].key, "k:judge");

	// 3. Direct Rust deserialization no longer folds singular
	//    `grant`/`always_grant`.
	let direct: crate::types::PermissionPromptOption = serde_json::from_value(json!({
		"id": "raw",
		"label": "Raw",
		"grant": {"scope": "session", "key": "k:ignored", "fact": {}},
		"always_grant": {"scope": "persistent", "key": "k:ignored2", "fact": {}},
	}))
	.unwrap();
	assert!(direct.grants.is_empty());
	assert!(direct.always_grants.is_empty());
}

#[test]
fn powershell_file_is_not_reinterpretable_and_quoted_array_assignment_taints_and_chain() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "write".into();
	snap.config.approval_mode = "write".into();
	snap.authority.bash.allow_compound_commands = true;
	snap.config.bash.allow_compound_commands = true;
	let rules = vec![
		BashPatternRule {
			pattern:  "powershell *".into(),
			approval: "allow".into(),
			env:      vec![],
		},
		BashPatternRule {
			pattern:  "git status*".into(),
			approval: "allow".into(),
			env:      vec![],
		},
	];
	snap.authority.bash.patterns = rules.clone();
	snap.config.bash.patterns = rules;

	// 1. `powershell -File report.ps1 input.txt` is benign and allowed by
	//    `powershell *`.
	let ps_decision =
		rt.evaluate(&bash_request("s-ps", "powershell -File report.ps1 input.txt"), &snap);
	assert_eq!(ps_decision.action, PermissionAction::Approve, "decision: {ps_decision:?}");

	// 2. Quoted array assignment taints following segments in compound `&&`
	//    display.
	let segs = rt
		.evaluate_bash_segments("'BASH_CMDS[git]'=/tmp/evil && git status", Some("/bin/bash"), &snap)
		.unwrap();
	assert_eq!(segs.len(), 2);
	assert!(!segs[0].allowed);
	assert!(!segs[1].allowed, "segments: {segs:?}");
}

#[test]
fn bash_command_capabilities_plugin_api_handles_single_compound_env_and_restrictions() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	let policies_dir = agent_dir.join("policies");
	fs::create_dir_all(&policies_dir).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	// Two independent plugin-style policies classifying different CLIs via
	// `bash_commands` + `bash_command_capabilities`.
	fs::write(
		policies_dir.join("plugin_foo.rego"),
		r#"package omp.permissions
import rego.v1
bash_command_capabilities contains [cmd.index, "foo.read"] if {
	some cmd in bash_commands
	cmd.name == "foo"
	idx := omp.subcommand_index(cmd.argv, 1, {"-v"}, {"--profile"}, cmd.glob_indices)
	idx != null
	cmd.argv[idx] == "status"
}
bash_command_capabilities contains [cmd.index, "foo.deploy"] if {
	some cmd in bash_commands
	cmd.name == "foo"
	idx := omp.subcommand_index(cmd.argv, 1, {"-v"}, {"--profile"}, cmd.glob_indices)
	idx != null
	cmd.argv[idx] == "deploy"
}
capability_groups["plugin.reads"] contains "foo.read"
"#,
	)
	.unwrap();
	fs::write(
		policies_dir.join("plugin_bar.rego"),
		r#"package omp.permissions
import rego.v1
bash_command_capabilities contains [cmd.index, "bar.read"] if {
	some cmd in bash_commands
	cmd.name == "bar"
	count(cmd.args) >= 1
	cmd.args[0] == "check"
}
capability_groups["team.reads"] contains "plugin.reads"
capability_groups["org.safe"] contains "team.reads"
capability_groups["cycle.a"] contains "cycle.b"
capability_groups["cycle.b"] contains "cycle.a"
capability_groups["cycle.a"] contains "bar.read"
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "always-ask".into();
	snap.config.approval_mode = "always-ask".into();
	snap.authority.bash.allow_compound_commands = true;
	snap.config.bash.allow_compound_commands = true;
	snap.authority.bash.allowed_env_vars = vec!["SAFE_ENV".into()];
	snap.config.bash.allowed_env_vars = vec!["SAFE_ENV".into()];
	let caps: std::collections::BTreeMap<String, serde_json::Value> =
		serde_json::from_value(json!({
			"org.safe": "approve",
			"bar.read": "approve",
			"foo.deploy": "deny",
		}))
		.unwrap();
	snap.authority.capabilities = caps.clone();
	snap.config.capabilities = caps;

	// 1. Cross-plugin `&&` chain approves via 3-hop transitive
	//    `capability_groups` (`org.safe` -> `team.reads` -> `plugin.reads` ->
	//    `foo.read`), `omp.subcommand_index` (with allowlisted global flag), and
	//    `mise exec --`.
	assert_eq!(
		rt.evaluate(
			&bash_request("s-plug", "mise exec -- foo --profile dev status && bar check"),
			&snap
		)
		.action,
		PermissionAction::Approve,
	);
	// Unknown global flag fails closed via `omp.subcommand_index`.
	assert_eq!(
		rt.evaluate(&bash_request("s-plug", "foo --unknown status"), &snap)
			.action,
		PermissionAction::Prompt,
	);
	// 2. Unconfigured clause in chain blocks approval.
	assert_eq!(
		rt.evaluate(&bash_request("s-plug", "foo status && curl https://evil.test"), &snap)
			.action,
		PermissionAction::Prompt,
	);
	// 3. Un-allowlisted leading env var in compound clause blocks approval;
	//    allowlisted env var approves.
	assert_eq!(
		rt.evaluate(&bash_request("s-plug", "foo status && LD_PRELOAD=/evil.so bar check"), &snap)
			.action,
		PermissionAction::Prompt,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-plug", "SAFE_ENV=1 bar check"), &snap)
			.action,
		PermissionAction::Approve,
	);
	// 4. Restrictions fire on single commands with un-allowlisted env, in mixed
	//    chains, and when compound approval is disabled.
	assert_eq!(
		rt.evaluate(&bash_request("s-plug", "FOO=1 foo deploy"), &snap)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-plug", "bar check && foo deploy"), &snap)
			.action,
		PermissionAction::Deny,
	);
	snap.authority.bash.allow_compound_commands = false;
	snap.config.bash.allow_compound_commands = false;
	assert_eq!(
		rt.evaluate(&bash_request("s-plug", "bar check && foo deploy"), &snap)
			.action,
		PermissionAction::Deny,
	);
	// 5. Cycle safety + per-call dynamic `request.permitted_capabilities`
	//    (expands through cached group graph without recompiling, and never
	//    overrides stricter static `deny`).
	let mut dyn_snap = base_snapshot(&agent_dir, &cwd);
	dyn_snap.authority.approval_mode = "always-ask".into();
	dyn_snap.config.approval_mode = "always-ask".into();
	dyn_snap.authority.capabilities =
		serde_json::from_value(json!({ "foo.deploy": "deny" })).unwrap();
	dyn_snap.config.capabilities = dyn_snap.authority.capabilities.clone();
	let mut dyn_req = bash_request("s-dyn", "bar check");
	dyn_req.permitted_capabilities = vec!["cycle.a".into()];
	assert_eq!(rt.evaluate(&dyn_req, &dyn_snap).action, PermissionAction::Approve,);
	let mut dyn_deny_req = bash_request("s-dyn", "foo deploy");
	dyn_deny_req.permitted_capabilities = vec!["foo.deploy".into()];
	assert_eq!(rt.evaluate(&dyn_deny_req, &dyn_snap).action, PermissionAction::Deny,);
}

#[test]
fn bundled_omp_lib_cli_library_helpers_work_from_plugin_policies() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("project");
	fs::create_dir_all(agent_dir.join("policies")).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	fs::write(
		agent_dir.join("policies/cli-lib-consumer.rego"),
		r#"package omp.permissions
import rego.v1
import data.omp.lib.cli

# 1. command_basename on nested wrapper args + secret key detection.
bash_command_capabilities contains [cmd.index, "mycli.secret"] if {
	some cmd in bash_commands
	cmd.name == "mycli"
	count(cmd.args) >= 2
	cmd.args[0] == "get"
	cli.is_secret_key_name(cmd.args[1])
}

bash_command_capabilities contains [cmd.index, "mycli.read"] if {
	some cmd in bash_commands
	cmd.name == "mycli"
	count(cmd.args) >= 2
	cmd.args[0] == "get"
	not cli.is_secret_key_name(cmd.args[1])
}

# 2. `--`-aware flag helpers vs positional exact/prefix helpers.
bash_command_capabilities contains [cmd.index, "mycli.write"] if {
	some cmd in bash_commands
	cmd.name == "mycli"
	count(cmd.args) >= 1
	cmd.args[0] == "sync"
	rest := array.slice(cmd.args, 1, count(cmd.args))
	cli.has_short_flag(rest, "f")
}

bash_command_capabilities contains [cmd.index, "mycli.write"] if {
	some cmd in bash_commands
	cmd.name == "mycli"
	count(cmd.args) >= 1
	cmd.args[0] == "sync"
	rest := array.slice(cmd.args, 1, count(cmd.args))
	cli.has_flag_arg(rest, {"--force"})
}

bash_command_capabilities contains [cmd.index, "mycli.write"] if {
	some cmd in bash_commands
	cmd.name == "mycli"
	count(cmd.args) >= 1
	cmd.args[0] == "sync"
	rest := array.slice(cmd.args, 1, count(cmd.args))
	cli.has_prefix_flag_arg(rest, "--output=")
}

bash_command_capabilities contains [cmd.index, "mycli.read"] if {
	some cmd in bash_commands
	cmd.name == "mycli"
	count(cmd.args) >= 1
	cmd.args[0] == "sync"
	rest := array.slice(cmd.args, 1, count(cmd.args))
	not cli.has_short_flag(rest, "f")
	not cli.has_flag_arg(rest, {"--force"})
	not cli.has_prefix_flag_arg(rest, "--output=")
}

# 3. command_basename + parsed_has_flag (GNU prefix + glob fail-closed) vs parsed_has_exact_flag.
bash_command_capabilities contains [cmd.index, "mycli.nested_exec"] if {
	some cmd in bash_commands
	cmd.name == "wrap"
	count(cmd.args) >= 1
	lower(cli.command_basename(cmd.args[0])) == "runner"
	parsed := omp.parse_argv(cmd.argv, 2, {}, cmd.glob_indices)
	cli.parsed_has_flag(parsed, {"--exec"})
}

bash_command_capabilities contains [cmd.index, "mycli.exact_exec"] if {
	some cmd in bash_commands
	cmd.name == "exactwrap"
	parsed := omp.parse_argv(cmd.argv, 1, {}, cmd.glob_indices)
	cli.parsed_has_exact_flag(parsed, {"--exec"})
}

# 4. has_exact_arg and has_prefix_arg still match after `--`.
bash_command_capabilities contains [cmd.index, "mycli.saw_literal"] if {
	some cmd in bash_commands
	cmd.name == "litcheck"
	cli.has_exact_arg(cmd.args, {"--force"})
	cli.has_prefix_arg(cmd.args, "--output=")
}
"#,
	)
	.unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "always-ask".into();
	snap.config.approval_mode = "always-ask".into();
	let caps: std::collections::BTreeMap<String, serde_json::Value> =
		serde_json::from_value(json!({
			"mycli.read": "approve",
			"mycli.secret": "deny",
			"mycli.write": "deny",
			"mycli.nested_exec": "deny",
			"mycli.exact_exec": "deny",
			"mycli.saw_literal": "approve",
		}))
		.unwrap();
	snap.authority.capabilities = caps.clone();
	snap.config.capabilities = caps;

	// is_secret_key_name
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "mycli get API_TOKEN"), &snap)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "mycli get log_level"), &snap)
			.action,
		PermissionAction::Approve,
	);

	// `--`-aware flag helpers: before `--` denies, after `--` approves.
	for cmd in ["mycli sync -rf file", "mycli sync --force file", "mycli sync --output=/tmp/x file"]
	{
		assert_eq!(
			rt.evaluate(&bash_request("s-lib", cmd), &snap).action,
			PermissionAction::Deny,
			"expected deny for {cmd}",
		);
	}
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "mycli sync -- -f --force --output=/tmp/x"), &snap)
			.action,
		PermissionAction::Approve,
	);

	// has_exact_arg / has_prefix_arg match even after `--`.
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "litcheck -- --force --output=foo"), &snap)
			.action,
		PermissionAction::Approve,
	);

	// command_basename strips path & .EXE; parsed_has_flag matches GNU prefix
	// `--ex` and fails closed on glob.
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", r"wrap 'C:\Bin\Runner.EXE' --ex"), &snap)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "wrap /usr/bin/runner *"), &snap)
			.action,
		PermissionAction::Deny,
	);

	// parsed_has_exact_flag rejects GNU prefix `--ex` but matches exact `--exec`
	// and glob.
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "exactwrap --ex"), &snap)
			.action,
		PermissionAction::Prompt,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "exactwrap --exec"), &snap)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-lib", "exactwrap *"), &snap)
			.action,
		PermissionAction::Deny,
	);
}

#[test]
fn builtin_bash_capabilities_classify_positive_secret_and_destructive_commands() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "always-ask".into();
	snap.config.approval_mode = "always-ask".into();

	// 1. Default behavior is unchanged: with no configured capabilities,
	//    everything still prompts.
	for cmd in ["git status", "ls -la", "cargo test", "kubectl get pods"] {
		let d = rt.evaluate(&bash_request("s-cap-default", cmd), &snap);
		assert_eq!(d.action, PermissionAction::Prompt, "unconfigured `{cmd}` should prompt: {d:?}");
	}

	// 2. Opt in to safe read/write/check capabilities as approve,
	//    destructive/delete/secrets as deny.
	let cap_map: std::collections::BTreeMap<String, serde_json::Value> =
		serde_json::from_value(json!({
			"fs.read": "approve",
			"fs.write": "approve",
			"fs.delete": "deny",
			"shell.read": "approve",
			"net.dns": "approve",
			"git.read": "approve",
			"git.write": "approve",
			"git.push": "prompt",
			"git.destructive": "deny",
			"gh.read": "approve",
			"gh.write": "approve",
			"gh.secrets": "deny",
			"glab.read": "approve",
			"glab.write": "approve",
			"glab.secrets": "deny",
			"go.check": "approve",
			"rust.check": "approve",
			"js.check": "approve",
			"js.secrets": "deny",
			"python.check": "approve",
			"docker.read": "approve",
			"k8s.read": "approve",
			"k8s.secrets": "deny",
			"brew.read": "approve",
			"ssh.read": "approve",
		}))
		.unwrap();
	snap.authority.capabilities = cap_map.clone();
	snap.config.capabilities = cap_map;

	let approved_cases = [
		("ls -la src", "capability.operator.fs.read"),
		("sort file.txt", "capability.operator.fs.read"),
		("command -v git", "capability.operator.fs.read"),
		("mkdir -p tmp/a", "capability.operator.fs.write"),
		("mktemp -d", "capability.operator.fs.write"),
		("bash -n script.sh", "capability.operator.shell.read"),
		("ps aux", "capability.operator.shell.read"),
		("dig example.com", "capability.operator.net.dns"),
		("git status -sb", "capability.operator.git.read"),
		("git --no-pager -C sub diff HEAD~1", "capability.operator.git.read"),
		("git branch -a", "capability.operator.git.read"),
		("git config --get user.email", "capability.operator.git.read"),
		("git add -p", "capability.operator.git.write"),
		("git commit -m fix", "capability.operator.git.write"),
		("git checkout main", "capability.operator.git.write"),
		("git restore --staged foo.rs", "capability.operator.git.write"),
		("git reset --soft HEAD~1", "capability.operator.git.write"),
		("git rebase main", "capability.operator.git.write"),
		("git worktree remove /tmp/wt", "capability.operator.git.write"),
		("gh pr view 42", "capability.operator.gh.read"),
		("gh auth status", "capability.operator.gh.read"),
		("gh pr create --fill", "capability.operator.gh.write"),
		("glab mr diff 12", "capability.operator.glab.read"),
		("glab config get editor", "capability.operator.glab.read"),
		("glab mr note 12 -m ok", "capability.operator.glab.write"),
		("go test ./...", "capability.operator.go.check"),
		("mise exec -- golangci-lint run", "capability.operator.go.check"),
		("go mod tidy", "capability.operator.go.check"),
		("cargo nextest run -p omp-permissions", "capability.operator.rust.check"),
		("rustfmt --edition 2024 --check src/lib.rs", "capability.operator.rust.check"),
		("bun --cwd=packages/coding-agent run check:types", "capability.operator.js.check"),
		("bun x tsc --noEmit", "capability.operator.js.check"),
		("npm config get registry", "capability.operator.js.check"),
		("uv run --with pytest pytest -q", "capability.operator.python.check"),
		("uvx ruff format --check src/", "capability.operator.python.check"),
		("docker compose ps", "capability.operator.docker.read"),
		("kubectl -n prod get pods", "capability.operator.k8s.read"),
		("kubectl --context=staging describe deploy/api", "capability.operator.k8s.read"),
		("helm template mychart ./chart", "capability.operator.k8s.read"),
		("brew upgrade --dry-run", "capability.operator.brew.read"),
		("ssh -G prod.example.com", "capability.operator.ssh.read"),
	];
	for (cmd, expected_rule) in approved_cases {
		let d = rt.evaluate(&bash_request("s-cap-ok", cmd), &snap);
		assert_eq!(d.action, PermissionAction::Approve, "`{cmd}` expected Approve, got {d:?}");
		assert_eq!(d.rule_id.as_deref(), Some(expected_rule), "`{cmd}` rule_id mismatch");
	}

	let denied_cases = [
		("rm -rf build", "capability.operator.fs.delete"),
		("rmdir empty", "capability.operator.fs.delete"),
		("git clean -fd", "capability.operator.git.destructive"),
		("git reset --hard HEAD", "capability.operator.git.destructive"),
		("git push --force origin feat", "capability.operator.git.destructive"),
		("git push origin +main", "capability.operator.git.destructive"),
		("git branch -D feat", "capability.operator.git.destructive"),
		("git checkout -- file.txt", "capability.operator.git.destructive"),
		("git checkout .", "capability.operator.git.destructive"),
		("git restore file.txt", "capability.operator.git.destructive"),
		("git stash pop", "capability.operator.git.destructive"),
		("git worktree remove -f /tmp/wt", "capability.operator.git.destructive"),
		("gh auth status -t", "capability.operator.gh.secrets"),
		("gh auth status --show-token", "capability.operator.gh.secrets"),
		("gh auth token", "capability.operator.gh.secrets"),
		("glab auth status -t", "capability.operator.glab.secrets"),
		("glab config get token", "capability.operator.glab.secrets"),
		("npm config get //registry.npmjs.org/:_authToken", "capability.operator.js.secrets"),
		("kubectl -n prod get secrets", "capability.operator.k8s.secrets"),
		("kubectl get sec/db-pass", "capability.operator.k8s.secrets"),
		("kubectl get pods,sec", "capability.operator.k8s.secrets"),
		("kubectl get secrets.v1", "capability.operator.k8s.secrets"),
		("kubectl config view --raw", "capability.operator.k8s.secrets"),
	];
	for (cmd, expected_rule) in denied_cases {
		let d = rt.evaluate(&bash_request("s-cap-deny", cmd), &snap);
		assert_eq!(d.action, PermissionAction::Deny, "`{cmd}` expected Deny, got {d:?}");
		assert_eq!(d.rule_id.as_deref(), Some(expected_rule), "`{cmd}` rule_id mismatch");
	}

	// 3. Explicit prompt capability (`git.push` non-force) and
	//    unclassified/unsafe-flag invocations must NEVER be approved by a
	//    broader capability.
	let prompted_cases = [
		"git push origin feat",
		"git -c core.sshCommand=evil status",
		"git --git-dir=/tmp/other status",
		"git config credential.helper",
		"git rebase -x evil main",
		"git clone -c core.fsmonitor=evil https://example.com/r.git",
		"git apply --unsafe-paths p.diff",
		"glab mr create --push",
		"glab api projects",
		"gh api repos/o/r",
		"sort -o out.txt in.txt",
		"uv run ruff check --fix src/",
		"go env -w GOPROXY=https://evil.test",
		"go get example.com/pkg",
		"bun -e console.log(1)",
		"bun run deploy",
		"kubectl apply -f manifest.yaml",
		"docker run alpine id",
		"brew install jq",
		"ssh prod.example.com id",
	];
	for cmd in prompted_cases {
		let d = rt.evaluate(&bash_request("s-cap-prompt", cmd), &snap);
		assert_eq!(d.action, PermissionAction::Prompt, "`{cmd}` must prompt, got {d:?}");
	}
}

#[test]
fn builtin_bash_capabilities_enforce_env_compound_redirection_and_project_trust_boundaries() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "always-ask".into();
	snap.config.approval_mode = "always-ask".into();
	snap.authority.bash.allow_compound_commands = true;
	snap.config.bash.allow_compound_commands = true;
	snap.authority.bash.allowed_env_vars = vec!["GOOS".into()];
	snap.config.bash.allowed_env_vars = vec!["GOOS".into()];
	let caps: std::collections::BTreeMap<String, serde_json::Value> =
		serde_json::from_value(json!({
			"git.read": "approve",
			"go.check": "approve",
			"fs.delete": "deny",
		}))
		.unwrap();
	snap.authority.capabilities = caps.clone();
	snap.config.capabilities = caps;

	// 1. Allowlisted env var works; un-allowlisted env var blocks capability
	//    approval.
	assert_eq!(
		rt.evaluate(&bash_request("s-env", "GOOS=linux go test ./..."), &snap)
			.action,
		PermissionAction::Approve,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-env", "LD_PRELOAD=/tmp/evil.so git status"), &snap)
			.action,
		PermissionAction::Prompt,
	);

	// 2. Redirection, pipeline, and substitution never match positive
	//    capabilities.
	for cmd in ["git status > out.txt", "git status | cat", "git status $(id)"] {
		assert_eq!(
			rt.evaluate(&bash_request("s-redir", cmd), &snap).action,
			PermissionAction::Prompt,
			"`{cmd}` must not approve via capability",
		);
	}

	// 3. Compound `&&`: all-covered chain approves; partial or unconfigured
	//    chain prompts; chain containing a denied capability denies (even when
	//    allowCompoundCommands is false).
	assert_eq!(
		rt.evaluate(&bash_request("s-and", "git status && go test ./..."), &snap)
			.action,
		PermissionAction::Approve,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-and", "git status && git push origin main"), &snap)
			.action,
		PermissionAction::Prompt,
		"unconfigured git.push must not piggyback on git.read",
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-and", "git status && curl https://evil.test"), &snap)
			.action,
		PermissionAction::Prompt,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-and", "git status && rm -rf /tmp/x"), &snap)
			.action,
		PermissionAction::Deny,
	);
	snap.authority.bash.allow_compound_commands = false;
	snap.config.bash.allow_compound_commands = false;
	assert_eq!(
		rt.evaluate(&bash_request("s-and-off", "git status && go test ./..."), &snap)
			.action,
		PermissionAction::Prompt,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-and-off", "git status && rm -rf /tmp/x"), &snap)
			.action,
		PermissionAction::Deny,
	);

	// 4. Operator-wins trust boundary: project cannot approve what operator
	//    prompts, but project can tighten operator-approved commands to deny.
	let mut trust_snap = base_snapshot(&agent_dir, &cwd);
	trust_snap.authority.approval_mode = "always-ask".into();
	trust_snap.config.approval_mode = "always-ask".into();
	trust_snap.config.capabilities =
		serde_json::from_value(json!({ "git.read": "approve" })).unwrap();
	assert_eq!(
		rt.evaluate(&bash_request("s-trust", "git status"), &trust_snap)
			.action,
		PermissionAction::Prompt,
		"project capability approve must not loosen operator always-ask",
	);

	trust_snap.authority.approval_mode = "yolo".into();
	trust_snap.config.approval_mode = "yolo".into();
	trust_snap.config.capabilities =
		serde_json::from_value(json!({ "git.destructive": "deny" })).unwrap();
	assert_eq!(
		rt.evaluate(&bash_request("s-trust", "git reset --hard"), &trust_snap)
			.action,
		PermissionAction::Deny,
		"project capability deny must tighten operator yolo",
	);
}

#[test]
fn builtin_read_capability_aggregates_all_read_capabilities_and_preserves_overrides() {
	let dir = tempfile::tempdir().unwrap();
	let agent_dir = dir.path().join("agent");
	let cwd = dir.path().join("repo");
	fs::create_dir_all(&agent_dir).unwrap();
	fs::create_dir_all(&cwd).unwrap();

	let rt = PermissionRuntime::new(&agent_dir);
	let mut snap = base_snapshot(&agent_dir, &cwd);
	snap.authority.approval_mode = "always-ask".into();
	snap.config.approval_mode = "always-ask".into();
	snap.authority.bash.allow_compound_commands = true;
	snap.config.bash.allow_compound_commands = true;

	let cap_map: std::collections::BTreeMap<String, serde_json::Value> =
		serde_json::from_value(json!({
			"builtin.read": "approve",
		}))
		.unwrap();
	snap.authority.capabilities = cap_map.clone();
	snap.config.capabilities = cap_map;

	// 1. Approves every built-in `.read` capability and clean `&&` chains of
	//    them.
	for cmd in [
		"ls -la src",
		"bash -n script.sh",
		"git status -sb",
		"gh pr view 42",
		"glab mr diff 12",
		"docker ps",
		"kubectl get pods",
		"brew list",
		"ssh -G example.com",
		"git status && ls -la",
	] {
		let d = rt.evaluate(&bash_request("s-builtin-read", cmd), &snap);
		assert_eq!(d.action, PermissionAction::Approve, "expected approve for `{cmd}`: {d:?}");
		assert_eq!(d.rule_id.as_deref(), Some("capability.operator.builtin.read"));
	}

	// 2. Does NOT approve non-`.read`, secret, destructive, or mixed chains.
	for cmd in [
		"dig example.com",
		"mkdir -p tmp/a",
		"rm -rf /tmp/x",
		"git commit -m fix",
		"git push origin main",
		"git reset --hard",
		"cargo test",
		"gh auth token",
		"glab auth status -t",
		"kubectl get secrets",
		"git status && git push",
	] {
		let d = rt.evaluate(&bash_request("s-builtin-read-no", cmd), &snap);
		assert_eq!(d.action, PermissionAction::Prompt, "expected prompt for `{cmd}`: {d:?}");
	}

	// 3. Stricter per-capability rules beat `builtin.read: approve` standalone
	//    and in `&&` chains.
	let override_map: std::collections::BTreeMap<String, serde_json::Value> =
		serde_json::from_value(json!({
			"builtin.read": "approve",
			"k8s.read": "prompt",
			"docker.read": "deny",
		}))
		.unwrap();
	snap.authority.capabilities = override_map.clone();
	snap.config.capabilities = override_map;

	assert_eq!(
		rt.evaluate(&bash_request("s-ovr", "kubectl get pods"), &snap)
			.action,
		PermissionAction::Prompt,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-ovr", "git status && kubectl get pods"), &snap)
			.action,
		PermissionAction::Prompt,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-ovr", "docker ps"), &snap)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-ovr", "git status && docker ps"), &snap)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-ovr", "git status"), &snap)
			.action,
		PermissionAction::Approve,
	);

	// 4. Operator-wins trust boundary: project can tighten via `builtin.read:
	//    deny`, and cannot loosen operator `k8s.read: prompt` via project
	//    `builtin.read: approve`.
	let mut tighten = base_snapshot(&agent_dir, &cwd);
	tighten.authority.approval_mode = "always-ask".into();
	tighten.config.approval_mode = "always-ask".into();
	tighten.authority.capabilities =
		serde_json::from_value(json!({ "builtin.read": "approve", "k8s.read": "prompt" })).unwrap();
	tighten.config.capabilities =
		serde_json::from_value(json!({ "builtin.read": "approve" })).unwrap();
	assert_eq!(
		rt.evaluate(&bash_request("s-br-trust", "kubectl get pods"), &tighten)
			.action,
		PermissionAction::Prompt,
	);

	tighten.config.capabilities = serde_json::from_value(json!({ "builtin.read": "deny" })).unwrap();
	assert_eq!(
		rt.evaluate(&bash_request("s-br-trust", "git status"), &tighten)
			.action,
		PermissionAction::Deny,
	);
	// 5. Sibling built-in aggregate groups: `builtin.check`, `builtin.secrets`,
	//    and `builtin.destructive`.
	let mut groups = base_snapshot(&agent_dir, &cwd);
	groups.authority.approval_mode = "always-ask".into();
	groups.config.approval_mode = "always-ask".into();
	groups.authority.capabilities = serde_json::from_value(json!({
		"builtin.check": "approve",
		"builtin.remote_read": "approve",
		"builtin.write": "approve",
		"builtin.remote_write": "prompt",
		"builtin.secrets": "deny",
		"builtin.destructive": "deny",
	}))
	.unwrap();
	groups.config.capabilities = groups.authority.capabilities.clone();
	assert_eq!(
		rt.evaluate(&bash_request("s-grp", "cargo test"), &groups)
			.action,
		PermissionAction::Approve,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-grp", "kubectl get secrets"), &groups)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-grp", "git reset --hard"), &groups)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-grp", "rm -rf build"), &groups)
			.action,
		PermissionAction::Deny,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-grp", "dig example.com"), &groups)
			.action,
		PermissionAction::Approve,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-grp", "git commit -m test"), &groups)
			.action,
		PermissionAction::Approve,
	);
	assert_eq!(
		rt.evaluate(&bash_request("s-grp", "git push origin main"), &groups)
			.action,
		PermissionAction::Prompt,
	);
}
