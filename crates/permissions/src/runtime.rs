//! Single-crossing `PermissionRuntime` orchestrating policy compilation,
//! in-process bash analysis, grant & nudge state, layered evaluation, and
//! post-combine invariants.

use std::{collections::HashSet, path::Path};

use regorus::Value as RegoValue;
use serde::Serialize;
use serde_json::{Value as JsonValue, json};

use crate::{
	bash_facts::is_tool_command_line,
	combiner::{
		InvariantContext, apply_judge_results, combine_layered_decisions,
		enforce_post_combine_invariants, tighten_with_fail_closed,
	},
	engine::{PolicyEngineCache, evaluate_engine},
	grants::{GrantStore, GrantStoreError},
	nudges::NudgeStore,
	types::{
		BashSegmentStatus, CoveringFolder, GrantScope, PermissionAction, PermissionDecision,
		PermissionExplainResult, PermissionGrantSpec, PermissionJudgeVerdict, PermissionRequest,
		PermissionTarget, PermissionTier, PolicyConfigSnapshot, PolicyScope, RestrictionPath,
		ToolApprovalHint,
	},
};

const PRIMARY_ARG_KEYS: &[&str] = &["code", "command", "input", "content", "path", "query"];

/// Evaluation context required when merging async LLM judge verdicts into a
/// prior [`PermissionDecision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JudgeContext<'a> {
	pub has_provider_safety_checks: bool,
	pub session_id:                 &'a str,
	pub subject_name:               &'a str,
	pub args_json:                  &'a str,
}

/// Stateful permissions runtime owning compiled Rego policy cache, persistent
/// (`redb`) + session grant storage, and session nudge memory.
#[derive(Debug)]
pub struct PermissionRuntime {
	cache:  PolicyEngineCache,
	grants: GrantStore,
	nudges: NudgeStore,
}

impl PermissionRuntime {
	/// Create a runtime backed by `<agent_dir>/permissions.redb`.
	#[must_use]
	pub fn new(agent_dir: impl AsRef<Path>) -> Self {
		Self {
			cache:  PolicyEngineCache::new(),
			grants: GrantStore::new(agent_dir),
			nudges: NudgeStore::new(),
		}
	}

	/// Single-crossing evaluation: computes bash facts in-process (for
	/// `subject.kind == "bash"`), injects active grants & session nudges,
	/// evaluates operator + project layers, combines with `tighten_only`, and
	/// enforces hard runtime invariants.
	#[must_use]
	pub fn evaluate(
		&self,
		request: &PermissionRequest,
		snapshot: &PolicyConfigSnapshot,
	) -> PermissionDecision {
		self.evaluate_core(request, snapshot, false).0
	}

	/// Evaluate and return detailed operator/project trace diagnostics.
	#[must_use]
	pub fn explain(
		&self,
		request: &PermissionRequest,
		snapshot: &PolicyConfigSnapshot,
	) -> PermissionExplainResult {
		let (decision, trace) = self.evaluate_core(request, snapshot, true);
		trace.unwrap_or_else(|| PermissionExplainResult {
			operator_decision: decision.clone(),
			decision,
			project_decision: None,
			operator_modules: Vec::new(),
			project_modules: Vec::new(),
			project_error: None,
			prints: Vec::new(),
		})
	}

	fn evaluate_core(
		&self,
		request: &PermissionRequest,
		snapshot: &PolicyConfigSnapshot,
		collect_trace: bool,
	) -> (PermissionDecision, Option<PermissionExplainResult>) {
		let bundle = match self.cache.get_or_compile(snapshot) {
			Ok(bundle) => bundle,
			Err(err) => {
				return fail_closed_result(
					format!("Permission policy compilation failed: {err}"),
					"builtin.policy_compile_error",
					request.subject.tier,
					err,
					collect_trace,
				);
			},
		};

		let has_project_engine = bundle.project_engine.is_some();
		let built = match self.build_rego_inputs(request, snapshot, has_project_engine) {
			Ok(built) => built,
			Err(err) => {
				return fail_closed_result(
					format!("Permission input serialization failed: {err}"),
					"builtin.policy_error",
					request.subject.tier,
					err,
					collect_trace,
				);
			},
		};

		let BuiltRegoInputs { operator_input, project_base, effective_tier, args_json } = built;
		let op_eval = evaluate_engine(
			&bundle.operator_engine,
			operator_input,
			effective_tier,
			"operator",
			has_project_engine,
		);
		let mut prints = op_eval.prints;

		// If operator plugin discovery failed, fail closed WITHOUT downgrading an
		// operator hard Deny and without letting a generic prompt reason hide the
		// discovery error.
		let operator_decision = if let Some(err) = &snapshot.operator_plugin_error {
			let fail = PermissionDecision::fail_closed(
				format!("Operator plugin policy discovery failed: {err}"),
				"builtin.plugin_policy_load_error",
				effective_tier,
			);
			tighten_with_fail_closed(op_eval.decision, fail)
		} else {
			op_eval.decision
		};

		let mut project_decision = if let Some(proj_engine) = &bundle.project_engine {
			let operator_path_grant_approved = is_builtin_path_grant_approval(&operator_decision);
			let operator_offers_path_grants = offers_path_grants(&operator_decision);
			match finish_project_input(
				project_base,
				op_eval.capabilities,
				operator_path_grant_approved,
				operator_offers_path_grants,
			) {
				Ok(proj_input) => {
					let proj_eval =
						evaluate_engine(proj_engine, proj_input, effective_tier, "project", false);
					prints.extend(proj_eval.prints);
					Some(proj_eval.decision)
				},
				Err(err) => Some(PermissionDecision::fail_closed(
					format!("Project input serialization failed: {err}"),
					"builtin.policy_error",
					effective_tier,
				)),
			}
		} else {
			bundle.project_compile_error.as_ref().map(|err| {
				PermissionDecision::fail_closed(
					format!("Project policy failed to load: {err}"),
					"builtin.project_policy_error",
					effective_tier,
				)
			})
		};

		// If project plugin discovery failed, tighten the project layer
		// fail-closed (isolated from operator denies and user plugins).
		if let Some(err) = &snapshot.project_plugin_error {
			let fail = PermissionDecision::fail_closed(
				format!("Project plugin policy discovery failed: {err}"),
				"builtin.project_plugin_policy_error",
				effective_tier,
			);
			project_decision = Some(match project_decision {
				Some(existing) => tighten_with_fail_closed(existing, fail),
				None => fail,
			});
		}
		let op_for_trace = collect_trace.then(|| operator_decision.clone());
		let proj_for_trace = collect_trace.then(|| project_decision.clone()).flatten();

		let combined = combine_layered_decisions(operator_decision, project_decision, &snapshot.cwd);
		let final_decision = enforce_post_combine_invariants(combined, &InvariantContext {
			has_provider_safety_checks: !request.provider_safety_checks.is_empty(),
			session_id:                 &request.session_id,
			subject_name:               &request.subject.name,
			args_json:                  &args_json,
			nudges:                     &self.nudges,
		});

		let trace = collect_trace.then(|| PermissionExplainResult {
			operator_decision: op_for_trace.unwrap_or_else(|| final_decision.clone()),
			decision: final_decision.clone(),
			project_decision: proj_for_trace,
			operator_modules: bundle.operator_modules.clone(),
			project_modules: bundle.project_modules.clone(),
			project_error: bundle
				.project_compile_error
				.clone()
				.or_else(|| snapshot.project_plugin_error.clone()),
			prints,
		});
		(final_decision, trace)
	}

	/// Merge async LLM judge verdicts into a prior decision using the same
	/// Rust precedence and loop-breaker invariants.
	#[must_use]
	pub fn apply_judge_results(
		&self,
		base: PermissionDecision,
		verdicts: &[PermissionJudgeVerdict],
		ctx: &JudgeContext<'_>,
	) -> PermissionDecision {
		apply_judge_results(base, verdicts, &InvariantContext {
			has_provider_safety_checks: ctx.has_provider_safety_checks,
			session_id:                 ctx.session_id,
			subject_name:               ctx.subject_name,
			args_json:                  ctx.args_json,
			nudges:                     &self.nudges,
		})
	}

	/// Evaluate compound `&&` bash segments for approval prompt formatting.
	#[must_use]
	pub fn evaluate_bash_segments(
		&self,
		command: &str,
		shell: Option<&str>,
		snapshot: &PolicyConfigSnapshot,
	) -> Option<Vec<BashSegmentStatus>> {
		if !snapshot.authority.bash.allow_compound_commands
			|| !snapshot.config.bash.allow_compound_commands
		{
			return None;
		}
		let bundle = self.cache.get_or_compile(snapshot).ok()?;
		let mut engine = bundle
			.project_engine
			.as_ref()
			.unwrap_or(&bundle.operator_engine)
			.clone();
		let input_json = serde_json::to_string(&json!({
			"subject": {
				"kind": "bash",
				"command": command,
				"shell": shell.unwrap_or(""),
			}
		}))
		.ok()?;
		let rego_input = RegoValue::from_json_str(&input_json).ok()?;
		engine.set_input(rego_input);
		let val = engine
			.eval_rule("data.omp.permissions.bash_segment_statuses".to_owned())
			.ok()?;
		if matches!(val, RegoValue::Undefined | RegoValue::Null) {
			return None;
		}
		let json_str = val.to_json_str().ok()?;
		serde_json::from_str(&json_str).ok()
	}

	/// Record a session or persistent (`redb`) grant.
	///
	/// # Errors
	/// Returns [`GrantStoreError`] if persisting a
	/// [`crate::GrantScope::Persistent`] grant to disk fails.
	pub fn record_grant(
		&self,
		session_id: &str,
		grant: PermissionGrantSpec,
	) -> Result<(), GrantStoreError> {
		self.grants.record(session_id, grant)
	}

	/// Revoke a single grant by `scope` and `key`, returning `true` if a grant
	/// was removed.
	///
	/// # Errors
	/// Returns [`GrantStoreError`] if removing a
	/// [`GrantScope::Persistent`] grant from disk fails.
	pub fn revoke_grant(
		&self,
		session_id: &str,
		scope: GrantScope,
		key: &str,
	) -> Result<bool, GrantStoreError> {
		self.grants.revoke(session_id, scope, key)
	}

	/// Import legacy `approval-cache.db` grants at most once per
	/// `permissions.redb`; `false` when a prior import or `clear_all_grants`
	/// already ran.
	///
	/// # Errors
	/// Returns [`GrantStoreError`] if opening or committing the grant database
	/// fails.
	pub fn import_legacy_grants_once(
		&self,
		grants: &[PermissionGrantSpec],
	) -> Result<bool, GrantStoreError> {
		self.grants.import_legacy_once(grants)
	}

	/// List all active (persistent + session) grants for `session_id`.
	#[must_use]
	pub fn list_grants(&self, session_id: &str) -> Vec<PermissionGrantSpec> {
		self.grants.list_active(session_id)
	}

	/// Record a nudge key as shown in `session_id` for the operator layer.
	pub fn record_nudge(&self, session_id: &str, nudge_key: impl Into<String>) {
		self.nudges.record(session_id, nudge_key);
	}

	/// Record a nudge key as shown in `session_id` for a specific policy layer.
	pub fn record_nudge_for_layer(
		&self,
		session_id: &str,
		nudge_key: impl Into<String>,
		layer: PolicyScope,
	) {
		self.nudges.record_for_layer(session_id, nudge_key, layer);
	}

	/// Reset all nudges for `session_id` after context compaction.
	pub fn reset_nudges_on_compaction(&self, session_id: &str) {
		self.nudges.reset_on_compaction(session_id);
	}

	/// Clear session-scoped grants and nudges for `session_id`.
	pub fn clear_session(&self, session_id: &str) {
		self.grants.clear_session(session_id);
		self.nudges.delete_session(session_id);
	}

	/// Clear only session-scoped grants whose `key` starts with `prefix`.
	pub fn clear_session_grants_by_prefix(&self, session_id: &str, prefix: &str) {
		self.grants.clear_session_prefix(session_id, prefix);
	}

	/// Clear all persistent (`redb`) and session grants (`/forget-approvals`).
	///
	/// # Errors
	/// Returns [`GrantStoreError`] if clearing the persistent grant database
	/// fails.
	pub fn clear_all_grants(&self) -> Result<(), GrantStoreError> {
		self.grants.clear_all()
	}

	/// Invalidate the compiled policy engine cache (e.g. on plugin
	/// install/toggle).
	pub fn invalidate_cache(&self) {
		self.cache.clear();
	}

	fn build_rego_inputs(
		&self,
		request: &PermissionRequest,
		snapshot: &PolicyConfigSnapshot,
		need_project_input: bool,
	) -> Result<BuiltRegoInputs, String> {
		let (op_grants, proj_grants) =
			self
				.grants
				.list_active_for_layers(&request.session_id, &snapshot.cwd, need_project_input);
		let op_nudges = self
			.nudges
			.list_for_layer(&request.session_id, PolicyScope::User);
		let args_json = serde_json::to_string(&request.args).map_err(|e| e.to_string())?;

		let mut effective_tier = request.subject.tier;
		let is_bash = request.subject.kind == "bash";
		let bash_command = is_bash.then(|| {
			let raw_cmd = request
				.subject
				.command
				.as_deref()
				.or_else(|| {
					request
						.args
						.as_object()
						.and_then(|o| o.get("command"))
						.and_then(JsonValue::as_str)
				})
				.unwrap_or("");
			if !request.subject.tool_commands.is_empty() {
				let tool_set: HashSet<&str> = request
					.subject
					.tool_commands
					.iter()
					.map(String::as_str)
					.collect();
				if is_tool_command_line(raw_cmd, &tool_set) {
					effective_tier = PermissionTier::Read;
				}
			}
			raw_cmd
		});

		let is_cfg = request.subject.kind == "cfg";
		let candidate_strings = extract_candidate_strings(&request.args, &args_json);
		let subject = RegoSubject {
			kind: &request.subject.kind,
			name: &request.subject.name,
			command: bash_command,
			shell: is_bash.then(|| request.subject.shell.as_deref().unwrap_or("")),
			tool_commands: is_bash.then_some(request.subject.tool_commands.as_slice()),
			service_name: is_bash
				.then_some(request.subject.service_name.as_deref())
				.flatten(),
			tier: effective_tier,
			legacy_policy_name: request.subject.legacy_policy_name.as_deref(),
			aliases: (!request.subject.aliases.is_empty())
				.then_some(request.subject.aliases.as_slice()),
			tool_hint: request.subject.tool_hint.as_ref(),
			save: is_cfg.then_some(request.subject.save),
			cfg_key: is_cfg
				.then_some(request.subject.cfg_key.as_deref())
				.flatten(),
			base_policy: request.subject.base_policy.as_deref(),
			candidate_strings,
		};

		let mut input = RegoInput {
			session_id: &request.session_id,
			channel: &request.channel,
			cwd: &snapshot.cwd,
			home_dir: &snapshot.home_dir,
			subject,
			args: &request.args,
			targets: &request.targets,
			restriction_paths: &request.restriction_paths,
			available_tools: &request.available_tools,
			provider_safety_checks: &request.provider_safety_checks,
			grants: op_grants,
			nudges: op_nudges,
			has_ui: request.has_ui,
			auto_approve: request.auto_approve,
			acp_bypass: request.acp_bypass,
			covering_folder: request.covering_folder.as_ref(),
			target_label: request.target_label.as_deref(),
			target_always_label: request.target_always_label.as_deref(),
		};

		let op_json = serde_json::to_string(&input).map_err(|e| e.to_string())?;
		let operator_input = RegoValue::from_json_str(&op_json).map_err(|e| e.to_string())?;

		let project_base = if need_project_input {
			input.grants = proj_grants;
			input.nudges = self
				.nudges
				.list_for_layer(&request.session_id, PolicyScope::Project);
			Some(serde_json::to_value(&input).map_err(|e| e.to_string())?)
		} else {
			None
		};

		Ok(BuiltRegoInputs { operator_input, project_base, effective_tier, args_json })
	}
}

fn fail_closed_result(
	reason: String,
	rule_id: &str,
	tier: PermissionTier,
	project_error: String,
	collect_trace: bool,
) -> (PermissionDecision, Option<PermissionExplainResult>) {
	let dec = PermissionDecision::fail_closed(reason, rule_id, tier);
	let trace = collect_trace.then(|| PermissionExplainResult {
		operator_decision: dec.clone(),
		decision:          dec.clone(),
		project_decision:  None,
		operator_modules:  Vec::new(),
		project_modules:   Vec::new(),
		project_error:     Some(project_error),
		prints:            Vec::new(),
	});
	(dec, trace)
}

#[derive(Serialize)]
struct RegoSubject<'a> {
	kind:               &'a str,
	name:               &'a str,
	#[serde(skip_serializing_if = "Option::is_none")]
	command:            Option<&'a str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	shell:              Option<&'a str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	tool_commands:      Option<&'a [String]>,
	#[serde(skip_serializing_if = "Option::is_none")]
	service_name:       Option<&'a str>,
	tier:               PermissionTier,
	#[serde(skip_serializing_if = "Option::is_none")]
	legacy_policy_name: Option<&'a str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	aliases:            Option<&'a [String]>,
	#[serde(skip_serializing_if = "Option::is_none")]
	tool_hint:          Option<&'a ToolApprovalHint>,
	#[serde(skip_serializing_if = "Option::is_none")]
	save:               Option<bool>,
	#[serde(skip_serializing_if = "Option::is_none")]
	cfg_key:            Option<&'a str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	base_policy:        Option<&'a str>,
	candidate_strings:  Vec<String>,
}

#[derive(Serialize)]
struct RegoInput<'a> {
	session_id:             &'a str,
	channel:                &'a str,
	cwd:                    &'a str,
	home_dir:               &'a str,
	subject:                RegoSubject<'a>,
	args:                   &'a JsonValue,
	targets:                &'a [PermissionTarget],
	restriction_paths:      &'a [RestrictionPath],
	available_tools:        &'a [String],
	provider_safety_checks: &'a [JsonValue],
	grants:                 Vec<PermissionGrantSpec>,
	nudges:                 Vec<String>,
	has_ui:                 bool,
	auto_approve:           bool,
	acp_bypass:             bool,
	#[serde(skip_serializing_if = "Option::is_none")]
	covering_folder:        Option<&'a CoveringFolder>,
	#[serde(skip_serializing_if = "Option::is_none")]
	target_label:           Option<&'a str>,
	#[serde(skip_serializing_if = "Option::is_none")]
	target_always_label:    Option<&'a str>,
}

struct BuiltRegoInputs {
	operator_input: RegoValue,
	project_base:   Option<JsonValue>,
	effective_tier: PermissionTier,
	args_json:      String,
}

/// True when the operator approved solely through a built-in cached path grant.
fn is_builtin_path_grant_approval(decision: &PermissionDecision) -> bool {
	decision.action == PermissionAction::Approve
		&& decision.source.as_deref() == Some("builtin")
		&& decision.rule_id.as_deref() == Some("builtin.path_grant_matched")
}

/// True when the operator prompt offers cached `path_tier` grant options.
fn offers_path_grants(decision: &PermissionDecision) -> bool {
	decision.action == PermissionAction::Prompt
		&& decision.prompt.as_ref().is_some_and(|p| {
			p.cacheable
				&& p.options.iter().any(|opt| {
					opt.all_grants()
						.any(|g| g.fact.get("kind").and_then(JsonValue::as_str) == Some("path_tier"))
				})
		})
}

fn finish_project_input(
	project_base: Option<JsonValue>,
	inherited_capabilities: Vec<String>,
	operator_path_grant_approved: bool,
	operator_offers_path_grants: bool,
) -> Result<RegoValue, String> {
	let mut obj = project_base.ok_or_else(|| "missing project input".to_owned())?;
	if let Some(map) = obj.as_object_mut() {
		if !inherited_capabilities.is_empty() {
			map.insert("inherited_capabilities".to_owned(), json!(inherited_capabilities));
		}
		if operator_path_grant_approved {
			map.insert("operator_path_grant_approved".to_owned(), JsonValue::Bool(true));
		}
		if operator_offers_path_grants {
			map.insert("operator_offers_path_grants".to_owned(), JsonValue::Bool(true));
		}
	}
	let json_str = serde_json::to_string(&obj).map_err(|e| e.to_string())?;
	RegoValue::from_json_str(&json_str).map_err(|e| e.to_string())
}

/// Extract candidate strings from `args` matching `tool-interceptor.ts`'s
/// `extractCandidateStrings`.
fn extract_candidate_strings(args: &JsonValue, serialized: &str) -> Vec<String> {
	let mut out = Vec::new();
	if let Some(s) = args.as_str() {
		if !s.is_empty() {
			out.push(s.to_owned());
		}
		return out;
	}
	if let Some(obj) = args.as_object() {
		for &key in PRIMARY_ARG_KEYS {
			if let Some(val) = obj.get(key).and_then(JsonValue::as_str)
				&& !val.is_empty()
				&& !out.iter().any(|existing| existing == val)
			{
				out.push(val.to_owned());
			}
		}
	}
	if !serialized.is_empty() && !out.iter().any(|existing| existing == serialized) {
		out.push(serialized.to_owned());
	}
	out
}

#[cfg(test)]
mod tests {
	use std::fs;

	use serde_json::json;

	use super::*;
	use crate::{
		engine::validate_rego_policy,
		types::{
			BashInterceptorConfig, BashInterceptorRuleConfig, BashPatternPolicyConfig,
			BashPatternRule, LayerConfigData, PermissionAction, PermissionSubjectRequest, PolicyScope,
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

		// 3. After recording nudge, repeat escalates to prompt with session
		//    option.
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

		// 1. Project policy tries to approve everything — operator deny STILL
		//    wins.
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

		// 2. Broken syntax in project policy MUST NOT downgrade operator deny
		//    into prompt.
		fs::write(cwd.join(".omp/policies/proj.rego"), "package omp.permissions\n{{{ broken")
			.unwrap();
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
	fn tool_hint_allow_beats_tools_approval_prompt_and_acp_implicit_yolo_triggers_when_policy_prompt()
	 {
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

		// 1. Dangling symlink inside workspace pointing into restricted folder
		//    must canonicalize into restricted.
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

		// 3. Invalid capability action fails closed at Band 850 (beating
		//    acp_bypass and restricted_folder).
		let mut req_cap_bogus = bash_request("s-r3", "cap-bogus");
		req_cap_bogus.acp_bypass = true;
		let d_cap_bogus = rt.evaluate(&req_cap_bogus, &snap);
		assert_eq!(d_cap_bogus.action, PermissionAction::Prompt, "d_cap_bogus={d_cap_bogus:?}");
		assert_eq!(d_cap_bogus.rule_id.as_deref(), Some("builtin.policy_error"));

		// 4. Project prompt option anti-spoofing drops "Deny"/"Reject*" and
		//    prefixes valid options.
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

		// 5. tighten_prompt symmetry: tightening an operator prompt with a
		//    project prompt that omits `prompt`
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

		// 3. Plugin policy symlink escaping plugin_root is rejected (fails closed
		//    to Prompt error).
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

		// 1. Project .omp/policies symlink escaping workspace fails closed
		//    without leaking secret contents.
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
		// 1. Mixed mounted-tool + shell chain still produces interception
		//    candidates for the shell segment.
		let candidates = crate::bash_facts::bash_interception_candidates(
			"my_tool foo && grep -rn secret .",
			Some("/bin/bash"),
			&["my_tool".to_owned()],
		);
		assert!(
			candidates.iter().any(|c| c.contains("grep -rn secret")),
			"candidates={candidates:?}",
		);
		assert!(!candidates.iter().any(|c| c.starts_with("my_tool")), "candidates={candidates:?}");

		// 2. evaluate_bash_segments refuses project-enabled
		//    allow_compound_commands and never marks project-only allows.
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
		assert!(
			!segs[0].allowed,
			"untrusted project allow must not mark curl allowed: {:?}",
			segs[0]
		);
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
		let mut op_p =
			crate::types::PermissionDecision::fail_closed("op", "op.r", PermissionTier::Exec);
		op_p.prompt.as_mut().unwrap().timeout_ms = Some(30_000);
		let mut proj_p =
			crate::types::PermissionDecision::fail_closed("proj", "proj.r", PermissionTier::Exec);
		proj_p.prompt.as_mut().unwrap().timeout_ms = Some(0);
		let combined = crate::combiner::combine_layered_decisions(
			op_p,
			Some(proj_p),
			workspace.to_str().unwrap(),
		);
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
		let facts = |cmd: &str| {
			crate::bash_facts::bash_interception_candidates(cmd, Some("/bin/bash"), &tools)
		};

		let c = facts("my_tool x && grep -r secret . && echo ${HOME}");
		assert!(c.iter().any(|s| s == "grep -r secret ."), "candidates={c:?}");
		assert!(!c.iter().any(|s| s.starts_with("my_tool")), "candidates={c:?}");

		// Expansion bodies, subshells, and piped stdin consumers never become
		// standalone candidates.
		let c = facts(
			"my_tool x && echo \"$(grep -r inner .)\" && ( grep -r sub . ) && printf x | grep y",
		);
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
					"package test\nimport rego.v1\nresult := json.match_schema(input.doc, \
					 input.schema)\n"
						.to_owned(),
				)
				.unwrap();
			let doc_json: JsonValue = serde_json::from_str(&doc.to_json_str().unwrap()).unwrap();
			let payload = json!({ "doc": doc_json, "schema": schema });
			engine.set_input(RegoValue::from_json_str(&payload.to_string()).unwrap());
			let res = engine.eval_rule("data.test.result".to_owned()).unwrap();
			let arr: Vec<JsonValue> = serde_json::from_str(&res.to_json_str().unwrap()).unwrap();
			assert_eq!(
				arr[0],
				JsonValue::Bool(true),
				"{label} failed schema validation: {:?}",
				arr[1]
			);
		};

		// Tool, bash, and cfg operator + project inputs.
		let tool_req = targeted_exec_request("s-schema-tool", "edit");
		let tool_built = rt.build_rego_inputs(&tool_req, &snap, true).unwrap();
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
			available_tools:        vec!["bash".to_owned(), "read".to_owned()],
			provider_safety_checks: Vec::new(),
			has_ui:                 true,
			auto_approve:           false,
			acp_bypass:             false,
		};
		let bash_built = rt.build_rego_inputs(&bash_req, &snap, true).unwrap();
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
}
