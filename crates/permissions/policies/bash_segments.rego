# Compound `&&` per-segment status for approval prompt formatting.
# Queried directly by `PermissionRuntime::evaluate_bash_segments` (`data.omp.permissions.bash_segment_statuses`),
# separate from `builtin_decisions`.

package omp.permissions.internal

import rego.v1

clause_restriction_segments(clause) := array.concat(
	clause.restriction_segments,
	object.get(clause, "fallback_restriction_segments", []),
)

segment_is_critical(clause) if {
	is_critical_bash_text(clause.text)
}

segment_is_critical(clause) if {
	is_compound_literal_clause_eligible(clause)
	clause.simple != null
	is_critical_bash_text(concat(" ", clause.simple.argv))
}

# Unlike `whole_chain_only_restriction` (which checks AST `restriction_segments` only),
# prompt formatting includes `fallback_restriction_segments` so unparsed fragments still match per-clause.
whole_chain_only_restriction_any_layer(cmd, clauses, auth_rules, sess_rules) if {
	some rule in array.concat(auth_rules, sess_rules)
	rule.approval != "allow"
	command_matches_pattern(cmd, rule.pattern)
	not any_clause_matches_full(clauses, rule.pattern)
}

any_clause_matches_full(clauses, pat) if {
	some clause in clauses
	command_segment_matches_pattern(clause.text, pat, clause_restriction_segments(clause))
}

any_segment_critical(clauses) if {
	some clause in clauses
	segment_is_critical(clause)
}

chain_tainted_before(clauses, idx) if {
	some j, prev in clauses
	j < idx
	clause_mutates_shell_state(prev)
}

segment_rule_for_clause(clause, rules, env_vars) := rule if {
	is_compound_literal_clause_eligible(clause)
	rule := match_allow_or_restriction_rule(clause.text, clause.simple, null, clause_restriction_segments(clause), rules, env_vars)
} else := rule if {
	not is_compound_literal_clause_eligible(clause)
	rule := find_non_compound_restriction_rule(clause.text, rules, clause_restriction_segments(clause))
} else := {"approval": "", "pattern": ""}

segment_prompt_pattern(auth_rule, sess_rule) := auth_rule.pattern if {
	auth_rule.approval == "prompt"
} else := sess_rule.pattern if {
	sess_rule.approval == "prompt"
} else := ""

segment_status_for_rules(clauses, idx, clause, auth_rule, sess_rule) := {
	"text": clause.text,
	"allowed": true,
	"reason": sprintf("allowed: %s", [auth_rule.pattern]),
} if {
	not chain_tainted_before(clauses, idx)
	is_compound_literal_clause_eligible(clause)
	not segment_is_critical(clause)
	segment_prompt_pattern(auth_rule, sess_rule) == ""
	sess_rule.approval != "deny"
	auth_rule.approval == "allow"
} else := {
	"text": clause.text,
	"allowed": false,
	"reason": sprintf("prompt: %s", [prompt_pat]),
} if {
	prompt_pat := segment_prompt_pattern(auth_rule, sess_rule)
	prompt_pat != ""
} else := {
	"text": clause.text,
	"allowed": false,
	"reason": "critical pattern",
} if {
	segment_is_critical(clause)
} else := {
	"text": clause.text,
	"allowed": false,
	"reason": "requires approval",
}

segment_status(clauses, idx, clause, auth_rules, auth_env, sess_rules, sess_env) := segment_status_for_rules(
	clauses,
	idx,
	clause,
	segment_rule_for_clause(clause, auth_rules, auth_env),
	segment_rule_for_clause(clause, sess_rules, sess_env),
)

bash_segment_statuses := [
	segment_status(clauses, i, clause, auth_rules, auth_env, sess_rules, sess_env) |
	some i, clause in clauses
] if {
	object.get(data.authority.bash, "allow_compound_commands", false) == true
	object.get(data.config.bash, "allow_compound_commands", false) == true
	not bash_analysis.non_posix
	bash_analysis.valid
	not bash_analysis.has_control_chars
	not bash_analysis.has_comment
	bash_analysis.and_chain != null
	clauses := bash_analysis.and_chain
	auth_rules := normalized_bash_rules(data.authority.bash)
	sess_rules := normalized_bash_rules(data.config.bash)
	auth_env := object.get(data.authority.bash, "allowed_env_vars", [])
	sess_env := object.get(data.config.bash, "allowed_env_vars", [])
	not whole_chain_only_restriction_any_layer(input.subject.command, clauses, auth_rules, sess_rules)
	not whole_chain_only_critical(input.subject.command, clauses)
}

whole_chain_only_critical(cmd, clauses) if {
	is_critical_bash_text(cmd)
	not any_segment_critical(clauses)
}
