# Band 300: approve calls covered by grants the user picked in earlier prompts. Rust injects the
# active session and persistent grants as `input.grants`. Band 300 sits just above mode defaults,
# so a grant only replaces the mode-default prompt; explicit prompts (tools.approval, tool hints,
# bash patterns, restricted folders, custom rules) still ask.

package omp.permissions.internal

import rego.v1

# A grant for a higher tier covers lower tiers: exec ⊇ write ⊇ read.
tier_covers("exec", _) := true
tier_covers("write", "write") := true
tier_covers("write", "read") := true
tier_covers("read", "read") := true

# Built-in path_tier grants (both session and persistent) only apply while effective_mode is `always-ask-cached`.
# Switching to `always-ask` deactivates cached path grants without invalidating deliberate session tool_tier grants.
path_grant_active(g) if {
	effective_mode == "always-ask-cached"
	g.scope in {"session", "persistent"}
}

# "Approve <tool> for this session": same tool at exactly the same tier.
tool_grant_matched if {
	some g in input.grants
	g.scope == "session"
	g.fact.kind == "tool_tier"
	g.fact.tool == input.subject.name
	g.fact.tier == input.subject.tier
}

# A target is covered by a grant for its exact path or for its covering folder (one level up).
target_match_key(t, key) if {
	key == t.key
}

target_match_key(t, key) if {
	folder_key := object.get(t, "folder_key", "")
	folder_key != ""
	key == folder_key
}

target_covered_by_grant(t) if {
	some g in input.grants
	path_grant_active(g)
	g.fact.kind == "path_tier"
	tier_covers(g.fact.tier, input.subject.tier)
	target_match_key(t, g.fact.target)
}

# Every target must be covered; one uncovered target keeps the prompt.
path_grant_matched if {
	count(input.targets) > 0
	every t in input.targets {
		target_covered_by_grant(t)
	}
}

builtin_decisions contains {
	"action": "approve",
	"source": "builtin",
	"rule_id": "builtin.grant_matched",
	"priority": 300,
	"tier": input.subject.tier,
} if {
	tool_grant_matched
}

# A distinct rule id lets Rust tell the project layer when the operator approved only through a path
# grant (see `operator_path_grant_approved` in modes.rego).
builtin_decisions contains {
	"action": "approve",
	"source": "builtin",
	"rule_id": "builtin.path_grant_matched",
	"priority": 300,
	"tier": input.subject.tier,
} if {
	path_grant_matched
}
