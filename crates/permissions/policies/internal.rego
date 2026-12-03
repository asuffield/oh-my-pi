# Internal evaluation engine for bundled permission policies.
#
# Kept in `package omp.permissions.internal` so local helper rules, constants,
# and aggregation machinery cannot collide with user or plugin rules authored in
# `package omp.permissions`.
#
# Priority bands (highest `priority * 100 + action_weight` wins within a layer):
#   950      hard denies: tool hint `policy: deny`, tools.approval `deny`          modes.rego
#   851-949  custom `deny` rules (default 900), capability `deny` (851)            this file
#   900      bashInterceptor, bash.patterns deny, cfg:// without a UI              bash_*.rego, cfg.rego
#   850      invalid custom/capability action (fail-closed prompt),
#            ACP pre-approved bypass, toolInterceptor deny                         this file, modes.rego,
#                                                                                  tool_interceptor.rego
#   800      restricted folders                                                    restricted_folders.rego
#   651-799  custom non-deny rules (default 700)                                   this file
#   650      permissions.capabilities non-deny                                     this file
#   600      forced tool-hint prompt/allow, bash.patterns prompt, critical bash    modes.rego, bash_patterns.rego, bash_critical.rego
#   500      tool hint prompt/allow, bash.patterns allow, cfg:// session grant     modes.rego, bash_patterns.rego,
#                                                                                  cfg.rego
#   400      tools.approval prompt/allow, cfg:// prompt                            modes.rego, cfg.rego
#   350      computer.control prompt                                               computer.rego
#   300      grants chosen in earlier prompts                                      grants.rego
#   200      approval-mode defaults                                                modes.rego

package omp.permissions.internal

import rego.v1
import data.omp.lib.cli

# Detected atomic capabilities for this call (direct `capabilities` plus
# bash-derived capabilities). Group membership is pre-expanded by Rust at
# bundle compile time and supplied in `input.capability_policies`.
detected_capabilities contains cap if {
	some cap in data.omp.permissions.capabilities
}

detected_capabilities contains cap if {
	some cap in derived_bash_capabilities
}

bash_cap_allowed_env_vars := object.get(object.get(data.authority, "bash", {}), "allowed_env_vars", [])

bash_assign_names_allowed(names) if {
	every name in names {
		name in bash_cap_allowed_env_vars
	}
}

bash_single_assign_names_allowed if {
	valid_single_command != null
	bash_assign_names_allowed(valid_single_command.assign_names)
}

bash_single_assign_names_allowed if {
	bash_analysis.non_posix
	bash_assign_names_allowed(object.get(object.get(bash_analysis, "non_posix_simple", {}), "assign_names", []))
}

# Build a normalized `bash_commands` entry, transparently unwrapping `mise exec -- <cmd...>`.
make_bash_command(idx, raw_argv, raw_globs) := {
	"index": idx,
	"argv": unwrapped,
	"name": cli.command_basename(unwrapped[0]),
	"args": array.slice(unwrapped, 1, count(unwrapped)),
	"glob_indices": [shifted | some g in raw_globs; g >= 3; shifted := g - 3],
} if {
	count(raw_argv) >= 4
	cli.command_basename(raw_argv[0]) == "mise"
	raw_argv[1] == "exec"
	raw_argv[2] == "--"
	unwrapped := array.slice(raw_argv, 3, count(raw_argv))
} else := {
	"index": idx,
	"argv": raw_argv,
	"name": cli.command_basename(raw_argv[0]),
	"args": array.slice(raw_argv, 1, count(raw_argv)),
	"glob_indices": raw_globs,
}

bash_commands := [make_bash_command(0, valid_single_command.argv, object.get(valid_single_command, "glob_word_indices", []))] if {
	input.subject.kind == "bash"
	not is_tool_command_line
	bash_analysis.and_chain == null
	valid_single_command != null
	count(valid_single_command.argv) > 0
} else := [make_bash_command(0, bash_analysis.non_posix_argv, [])] if {
	input.subject.kind == "bash"
	not is_tool_command_line
	bash_analysis.and_chain == null
	bash_analysis.non_posix
	count(bash_analysis.non_posix_argv) > 0
} else := [
	make_bash_command(i, clause.simple.argv, object.get(clause.simple, "glob_word_indices", [])) |
	input.subject.kind == "bash"
	not is_tool_command_line
	bash_analysis.and_chain != null
	some i, clause in bash_analysis.and_chain
	clause.simple != null
	count(clause.simple.argv) > 0
]

# Single allow-eligible command: emit all capabilities matched for clause 0.
derived_bash_capabilities contains cap if {
	input.subject.kind == "bash"
	not is_tool_command_line
	bash_analysis.and_chain == null
	is_simple_allow_eligible
	bash_single_assign_names_allowed
	some pair in data.omp.permissions.bash_command_capabilities
	pair[0] == 0
	cap := pair[1]
}

# Restrictions (deny/prompt/nudge) and invalid configured actions always fire on any parsed
# single or compound clause, even in mixed chains or with un-allowlisted leading env vars.
derived_bash_capabilities contains cap if {
	input.subject.kind == "bash"
	cap_policies := object.get(input, "capability_policies", {})
	some pair in data.omp.permissions.bash_command_capabilities
	cap := pair[1]
	entry := cap_policies[cap]
	capability_action(entry.policy) != "approve"
}

# Compound `&&` chain: emit all clause capabilities only when compound approval is enabled
# and every clause has allowlisted leading env vars plus at least one configured capability.
derived_bash_capabilities contains cap if {
	input.subject.kind == "bash"
	not is_tool_command_line
	compound_clauses_eligible(object.get(data.config, "bash", {}))
	cap_policies := object.get(input, "capability_policies", {})
	every i, clause in bash_analysis.and_chain {
		bash_assign_names_allowed(clause.simple.assign_names)
		bash_clause_has_configured_capability(i, cap_policies)
	}
	some pair in data.omp.permissions.bash_command_capabilities
	cap := pair[1]
}

bash_clause_has_configured_capability(idx, cap_policies) if {
	some pair in data.omp.permissions.bash_command_capabilities
	pair[0] == idx
	entry := cap_policies[pair[1]]
	action_weight[capability_action(entry.policy)]
}

builtin_decisions contains x if {
	false
	x := {}
}

interceptor_decisions contains x if {
	false
	x := {}
}

internal_judge_checks contains x if {
	false
	x := {}
}

# Within the same priority band, stricter actions win: deny > prompt > nudge > approve.
action_weight := {
	"deny": 40,
	"prompt": 30,
	"nudge": 20,
	"approve": 10,
}

# Custom rules take an optional `priority` offset, clamped into their action's band:
# - deny: 900 + [-49, 49] = [851, 949]. Above restricted folders (800), ACP bypass and
#   toolInterceptor (850); below the Band 950 hard denies.
# - non-deny: 700 + [-49, 99] = [651, 799]. Above capabilities (650); below restricted folders (800).
custom_priority_for("deny", raw) := 900 + min([max([object.get(raw, "priority", 0), -49]), 49])

custom_priority_for(action, raw) := 700 + min([max([object.get(raw, "priority", 0), -49]), 99]) if {
	action != "deny"
}

# Fail closed if a custom `decisions` rule emits a missing or unrecognized action.
builtin_decisions contains {
	"action": "prompt",
	"source": "error",
	"rule_id": "builtin.policy_error",
	"priority": 850,
	"override": true,
	"tier": input.subject.tier,
	"reason": sprintf("Custom %s decision has invalid or missing action: %v", [data.layer, object.get(raw, "action", null)]),
	"prompt": {"cacheable": false, "options": []},
} if {
	some raw in data.omp.permissions.decisions
	not action_weight[object.get(raw, "action", "")]
}

# A `permissions.capabilities` entry is either an action string ("approve") or an object with an
# `action` plus optional decision fields (reason, directions, prompt, ...).
capability_action(raw) := raw if {
	is_string(raw)
} else := object.get(raw, "action", "") if {
	is_object(raw)
} else := ""

# Capability denies sit just above restricted folders and ACP bypass; other capability actions sit
# below custom rules, so a hand-written policy can refine a capability mapping.
capability_priority(action) := 851 if {
	action == "deny"
} else := 650

# Fail closed if a capability entry has an invalid or missing action.
builtin_decisions contains {
	"action": "prompt",
	"source": "error",
	"rule_id": "builtin.policy_error",
	"priority": 850,
	"override": true,
	"tier": input.subject.tier,
	"reason": sprintf("Capability %s.%s has invalid or missing action: %v", [data.layer, entry.source_cap, capability_action(entry.policy)]),
	"prompt": {"cacheable": false, "options": []},
} if {
	some cap in detected_capabilities
	entry := object.get(input, "capability_policies", {})[cap]
	not action_weight[capability_action(entry.policy)]
}

# Custom rules from user/project/plugin policies.
custom_candidates contains d if {
	some raw in data.omp.permissions.decisions
	act := object.get(raw, "action", "")
	action_weight[act]
	d := normalize_decision(raw, custom_priority_for(act, raw))
}

custom_candidates contains d if {
	some act, rules in {
		"deny": data.omp.permissions.deny,
		"nudge": data.omp.permissions.nudge,
		"prompt": data.omp.permissions.prompt,
		"approve": data.omp.permissions.approve,
	}
	some raw in rules
	d := normalize_decision(object.union(raw, {"action": act}), custom_priority_for(act, raw))
}

# The project layer applies a capability mapping only when project config introduced it.
inherited_unchanged_capability(cap, source_cap, raw) if {
	cap in object.get(input, "inherited_capabilities", [])
	raw == object.get(object.get(data.authority, "capabilities", {}), source_cap, null)
}

capability_applies(_, _, _) if {
	data.layer == "operator"
}

capability_applies(_, _, raw) if {
	data.layer == "project"
	capability_action(raw) == "deny"
}

capability_applies(cap, source_cap, raw) if {
	data.layer == "project"
	capability_action(raw) != "deny"
	not inherited_unchanged_capability(cap, source_cap, raw)
}

# One candidate per detected capability that has a valid configured action.
capability_candidates contains d if {
	some cap in detected_capabilities
	entry := object.get(input, "capability_policies", {})[cap]
	action_weight[capability_action(entry.policy)]
	capability_applies(cap, entry.source_cap, entry.policy)
	d := normalize_capability_decision(entry.source_cap, entry.policy)
}

capability_object(raw) := {"action": raw} if {
	is_string(raw)
} else := raw

# Stamp rule id, layer, and band. A rich object may override `rule_id`/`tier`, never `source` or
# `priority`.
normalize_capability_decision(cap, raw) := normalize_decision(
	object.union(
		{"rule_id": sprintf("capability.%s.%s", [data.layer, cap])},
		capability_object(raw),
	),
	capability_priority(capability_action(raw)),
)

# Stamp layer provenance and band.
normalize_decision(raw, priority) := object.union(
	object.union({"tier": input.subject.tier}, raw),
	{"source": data.layer, "priority": priority},
)

pre_interceptor_candidates := (custom_candidates | capability_candidates) | builtin_decisions
all_candidates := ((custom_candidates | capability_candidates) | builtin_decisions) | interceptor_decisions

# Band first, then strictness. Exact score ties resolve by Rego's deterministic set order.
candidate_score(c) := (object.get(c, "priority", 0) * 100) + action_weight[c.action]

winning_candidate(candidates) := winners[0] if {
	best := max([candidate_score(c) | some c in candidates])
	winners := [c | some c in candidates; candidate_score(c) == best]
	count(winners) > 0
}

# No candidate: the operator layer fails safe to a prompt; the project layer abstains with an
# approve, which the combiner can never let loosen the operator decision.
base_decision := winner if {
	winner := winning_candidate(all_candidates)
} else := {
	"action": "approve",
	"source": "project",
	"rule_id": "builtin.project_abstain",
	"tier": input.subject.tier,
} if {
	data.layer == "project"
} else := {
	"action": "prompt",
	"source": "builtin",
	"rule_id": "builtin.fallback_prompt",
	"tier": input.subject.tier,
}

# Fold singular `grant` / `always_grant` shorthands on prompt options into `grants` /
# `always_grants` so Rust only deserializes the plural arrays.
normalize_option_grant_list(opt, singular, plural) := array.concat(
	object.get(opt, plural, []),
	[opt[singular]],
) if {
	is_object(object.get(opt, singular, null))
} else := object.get(opt, plural, [])

normalize_prompt_option(opt) := object.union(
	object.remove(opt, ["grant", "always_grant"]),
	{
		"grants": normalize_option_grant_list(opt, "grant", "grants"),
		"always_grants": normalize_option_grant_list(opt, "always_grant", "always_grants"),
	},
)

normalize_prompt(prompt_spec) := object.union(
	prompt_spec,
	{"options": [normalize_prompt_option(opt) | some opt in prompt_spec.options]},
) if {
	is_array(object.get(prompt_spec, "options", null))
} else := prompt_spec

normalize_outcome_prompt(obj) := object.union(obj, {"prompt": normalize_prompt(obj.prompt)}) if {
	is_object(object.get(obj, "prompt", null))
} else := obj

normalize_judge_check(jc) := object.union(
	jc,
	{"on_match": normalize_outcome_prompt(jc.on_match)},
) if {
	is_object(object.get(jc, "on_match", null))
} else := jc

all_judge_checks := data.omp.permissions.judge_checks | internal_judge_checks

# Judge checks are pointless once the layer already denies.
collected_judge_checks := [normalize_judge_check(jc) | some jc in all_judge_checks] if {
	base_decision.action != "deny"
} else := []

# Per-layer result consumed by Rust (`data.omp.permissions.internal.decision`).
decision := object.union(normalize_outcome_prompt(base_decision), {"judge_checks": collected_judge_checks}) if {
	count(collected_judge_checks) > 0
} else := normalize_outcome_prompt(base_decision)

default operator_path_grant_approved := false

operator_path_grant_approved if {
	decision.action == "approve"
	object.get(decision, "source", "") == "builtin"
	object.get(decision, "rule_id", "") == "builtin.path_grant_matched"
}

default operator_offers_path_grants := false

operator_offers_path_grants if {
	decision.action == "prompt"
	prompt_spec := object.get(decision, "prompt", {})
	object.get(prompt_spec, "cacheable", false) == true
	some opt in object.get(prompt_spec, "options", [])
	some g in array.concat(object.get(opt, "grants", []), object.get(opt, "always_grants", []))
	object.get(object.get(g, "fact", {}), "kind", "") == "path_tier"
}

# Single-evaluation bundle returning both the winning decision and declared capabilities.
eval_result := {
	"decision": decision,
	"capabilities": [c | some c in detected_capabilities],
	"operator_path_grant_approved": operator_path_grant_approved,
	"operator_offers_path_grants": operator_offers_path_grants,
}
