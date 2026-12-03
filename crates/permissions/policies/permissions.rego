# Entry point of the bundled permission policies: collects candidate decisions from every
# bundled, user, project, and plugin rule in `package omp.permissions` and picks one winner.
#
# Each request is evaluated once per trust layer, in separate engines:
#   - operator: bundled policies, ~/.omp/agent/policies, `--policy` paths, user-scoped plugins.
#     `data.config` and `data.authority` are both the operator settings.
#   - project (only when project policies, plugins, or settings exist): bundled policies,
#     <cwd>/.omp/policies, project-scoped plugins. `data.config` is the merged project settings;
#     `data.authority` is still the operator settings.
# Rust (`combiner.rs`) merges the two winners operator-wins: the project layer can only make the
# outcome stricter, never approve what the operator prompts for or denies.
#
# Within a layer, the candidate with the highest `priority * 100 + action_weight` wins, so the
# priority band decides first and the stricter action breaks ties inside a band:
#
#   950      hard denies: tool hint `policy: deny`, tools.approval `deny`          modes.rego
#   851-949  custom `deny` rules (default 900), capability `deny` (851)            this file
#   900      bashInterceptor, bash.patterns deny, cfg:// without a UI             bash_*.rego, cfg.rego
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
#
# The project engine re-runs the bundled policies but not the operator's own decision rules. A
# prompt it re-derived from operator config would therefore override an operator approve rule once
# the layers are merged. Bundled rules whose outcome depends only on operator config or on the tool
# itself are thus gated by `*_applies` helpers: the project layer emits them only when project
# config is what introduced the decision.

package omp.permissions

import rego.v1

# Extension points that user/project/plugin policies add to. Each is declared with an
# always-false body so it exists as an empty set when nothing contributes to it.
decisions contains x if {
	false
	x := {}
}

deny contains x if {
	false
	x := {}
}

nudge contains x if {
	false
	x := {}
}

prompt contains x if {
	false
	x := {}
}

approve contains x if {
	false
	x := {}
}

# Capability IDs (e.g. "gitlab.read") that policy libraries attach to this call; operators map
# them to actions with zero Rego via `permissions.capabilities`. The project layer also receives
# the IDs the operator layer detected (`input.inherited_capabilities`, set by Rust), because the
# operator's capability rules are not loaded into the project engine.
capabilities contains c if {
	some c in object.get(input, "inherited_capabilities", [])
}

# `judge_checks`: async LLM checks the host runs before the call; matches merge back through Rust.
# `builtin_decisions`: candidates from the bundled policies.
# `interceptor_decisions`: toolInterceptor candidates, kept apart so `whenPolicy` can see the
# decision that would apply without them (see `pre_interceptor_candidates`).
judge_checks contains x if {
	false
	x := {}
}

builtin_decisions contains x if {
	false
	x := {}
}

interceptor_decisions contains x if {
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
# Priority 850 (score 85030) beats Band 850 `acp_bypass` (85010), Band 800 `restricted_folder` (80030),
# and all custom non-deny rules (<=79930) while preserving custom/capability/hard denies (>=85140).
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
	some raw in decisions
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
	"reason": sprintf("Capability %s.%s has invalid or missing action: %v", [data.layer, cap, capability_action(raw)]),
	"prompt": {"cacheable": false, "options": []},
} if {
	some cap in capabilities
	raw := object.get(data.config, "capabilities", {})[cap]
	not action_weight[capability_action(raw)]
}

# Custom rules from user/project/plugin policies. The shorthand sets (`deny`, `nudge`, `prompt`,
# `approve`) imply their action; `decisions` entries carry it and are skipped when it is invalid
# (the fail-closed rule above handles those).
custom_candidates contains d if {
	some raw in decisions
	act := object.get(raw, "action", "")
	action_weight[act]
	d := normalize_decision(raw, custom_priority_for(act, raw))
}

custom_candidates contains d if {
	some act, rules in {"deny": deny, "nudge": nudge, "prompt": prompt, "approve": approve}
	some raw in rules
	d := normalize_decision(object.union(raw, {"action": act}), custom_priority_for(act, raw))
}

# The project layer applies a capability mapping only when project config introduced it: a project
# deny always applies (harmless if duplicated), while a non-deny entry identical to the operator's
# mapping for a capability the operator already detected is left to the operator layer.
inherited_unchanged_capability(cap, raw) if {
	cap in object.get(input, "inherited_capabilities", [])
	raw == object.get(object.get(data.authority, "capabilities", {}), cap, null)
}

capability_applies(_, _) if {
	data.layer == "operator"
}

capability_applies(_, raw) if {
	data.layer == "project"
	capability_action(raw) == "deny"
}

capability_applies(cap, raw) if {
	data.layer == "project"
	capability_action(raw) != "deny"
	not inherited_unchanged_capability(cap, raw)
}

# One candidate per detected capability that has a valid configured action.
capability_candidates contains d if {
	some cap in capabilities
	raw := object.get(data.config, "capabilities", {})[cap]
	action_weight[capability_action(raw)]
	capability_applies(cap, raw)
	d := normalize_capability_decision(cap, raw)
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

# Stamp layer provenance and band. `source` and `priority` always overwrite the rule's own values, so
# a policy cannot claim another layer or escape its band; `tier` defaults to the subject's tier.
normalize_decision(raw, priority) := object.union(
	object.union({"tier": input.subject.tier}, raw),
	{"source": data.layer, "priority": priority},
)

# toolInterceptor `whenPolicy` compares against the winner of `pre_interceptor_candidates`; scoring
# interceptor candidates separately keeps that comparison from depending on its own output.
pre_interceptor_candidates := custom_candidates | capability_candidates | builtin_decisions
all_candidates := pre_interceptor_candidates | interceptor_decisions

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

# Judge checks are pointless once the layer already denies.
collected_judge_checks := [normalize_judge_check(jc) | some jc in judge_checks] if {
	base_decision.action != "deny"
} else := []

normalized_decision := normalize_outcome_prompt(base_decision)

# Per-layer result consumed by Rust (`data.omp.permissions.decision`).
decision := object.union(normalized_decision, {"judge_checks": collected_judge_checks}) if {
	count(collected_judge_checks) > 0
} else := normalized_decision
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
	"capabilities": [c | some c in capabilities],
	"operator_path_grant_approved": operator_path_grant_approved,
	"operator_offers_path_grants": operator_offers_path_grants,
}
