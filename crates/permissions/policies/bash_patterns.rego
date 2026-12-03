package omp.permissions

import rego.v1

# `bash.patterns` allow/prompt/deny rules and compound `&&` eligibility.
# Shell AST parsing is invoked lazily via `omp.parse_bash(...)` (cached in Rust
# and memoized here as `bash_analysis`). Command lines led by a session tool
# command are exempt.

bash_analysis := omp.parse_bash(
	object.get(input.subject, "command", ""),
	object.get(input.subject, "shell", ""),
) if {
	input.subject.kind == "bash"
}

is_tool_command_line if {
	input.subject.kind == "bash"
	omp.is_tool_command_line(
		object.get(input.subject, "command", ""),
		object.get(input.subject, "tool_commands", []),
	)
}

# ---------------------------------------------------------------------------
# String & pattern matching helpers
# ---------------------------------------------------------------------------

normalize_bash_pattern(value) := concat(" ", [p | some p in regex.split(`\s+`, trim_space(value)); p != ""])

is_shell_env_assignment_text(s) if {
	regex.match(`^[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=`, s)
}

command_matches_pattern(cmd, pat) if {
	norm := normalize_bash_pattern(cmd)
	norm != ""
	omp.glob_star(pat, norm)
}

command_segment_matches_pattern(cmd, pat, _) if {
	command_matches_pattern(cmd, pat)
}

command_segment_matches_pattern(cmd, pat, segs) if {
	trim_space(cmd) != ""
	some s in segs
	omp.glob_star(pat, s)
}

# ---------------------------------------------------------------------------
# Shell stateful builtins and wrapper commands
# ---------------------------------------------------------------------------

shell_stateful_commands := {
	":", ".", "[", "test", "-", "alias", "autoload", "bg", "bindkey", "break",
	"builtin", "bye", "cd", "chdir", "command", "continue", "declare", "dirs",
	"disable", "disown", "emulate", "enable", "eval", "exec", "exit", "export",
	"fc", "fg", "float", "functions", "getopts", "hash", "history", "integer",
	"jobs", "let", "limit", "local", "logout", "mapfile", "popd", "print",
	"printf", "pushd", "read", "readarray", "readonly", "rehash", "repeat",
	"return", "sched", "set", "setopt", "shift", "shopt", "source", "suspend",
	"time", "times", "trap", "typeset", "ulimit", "umask", "unalias",
	"unfunction", "unhash", "unlimit", "unset", "unsetopt", "vared", "wait",
	"zle", "zmodload", "zparseopts", "zstyle",
}

extra_interpreter_commands := {"busybox", "env", "nocorrect", "noglob", "sudo"}

is_stateful_or_interpreter(cmd_name) if cmd_name in shell_stateful_commands
is_stateful_or_interpreter(cmd_name) if cmd_name in posix_shells
is_stateful_or_interpreter(cmd_name) if cmd_name in extra_interpreter_commands

normalized_bash_rules(bash_cfg) := [
	{
		"pattern": pat,
		"approval": approval,
		"env": [e | some raw_e in object.get(r, "env", []); e := trim_space(raw_e); e != ""],
	} |
	some r in object.get(bash_cfg, "patterns", [])
	pat := normalize_bash_pattern(object.get(r, "match", ""))
	pat != ""
	approval := lower(trim_space(object.get(r, "approval", "")))
	approval in {"allow", "deny", "prompt"}
]

# ---------------------------------------------------------------------------
# Simple-command allow matching (with leading env-var allowlisting):
#   1. Unparsed fallback -> match raw command text.
#   2. No leading env assignments -> match normalized simple command text.
#   3. Pattern explicitly matches `VAR=...` -> match full simple command text.
#   4. Leading env assignments present -> all names must be allowlisted and
#      `without_assigns_text` must match the pattern.
# ---------------------------------------------------------------------------

simple_command_allows_rule(cmd, simple, non_posix_simple, rule, _) if {
	simple == null
	non_posix_simple == null
	command_matches_pattern(cmd, rule.pattern)
}

simple_command_allows_rule(cmd, simple, non_posix_simple, rule, _) if {
	parsed_simple := non_null_simple(simple, non_posix_simple)
	count(parsed_simple.assign_names) == 0
	command_matches_pattern(object.get(parsed_simple, "text", cmd), rule.pattern)
}

simple_command_allows_rule(cmd, simple, non_posix_simple, rule, _) if {
	parsed_simple := non_null_simple(simple, non_posix_simple)
	count(parsed_simple.assign_names) > 0
	is_shell_env_assignment_text(rule.pattern)
	command_matches_pattern(object.get(parsed_simple, "text", cmd), rule.pattern)
}

simple_command_allows_rule(_, simple, non_posix_simple, rule, allowed_env_vars) if {
	parsed_simple := non_null_simple(simple, non_posix_simple)
	count(parsed_simple.assign_names) > 0
	every name in parsed_simple.assign_names {
		env_var_allowed(name, rule.env, allowed_env_vars)
	}
	command_matches_pattern(parsed_simple.without_assigns_text, rule.pattern)
}

non_null_simple(simple, non_posix_simple) := simple if {
	simple != null
} else := non_posix_simple if {
	non_posix_simple != null
}

env_var_allowed(name, rule_env, _) if name in rule_env
env_var_allowed(name, _, allowed_env_vars) if name in allowed_env_vars

# ---------------------------------------------------------------------------
# Rule matching helpers (first-match-wins for allow/restriction, deny > prompt
# for non-compound restrictions)
# ---------------------------------------------------------------------------

# Kept flat (two comprehensions + sort rather than a helper) to stay under Regorus's nesting limit.
match_allow_or_restriction_rule(cmd, simple, non_posix_simple, segs, rules, allowed_env_vars) := rules[idx] if {
	allow_matches := [i |
		some i, r in rules
		r.approval == "allow"
		simple_command_allows_rule(cmd, simple, non_posix_simple, r, allowed_env_vars)
	]
	restriction_matches := [i |
		some i, r in rules
		r.approval != "allow"
		command_segment_matches_pattern(cmd, r.pattern, segs)
	]
	all_matches := sort(array.concat(allow_matches, restriction_matches))
	count(all_matches) > 0
	idx := all_matches[0]
}

whole_command_only_restriction(cmd, segs, rule) if {
	rule.approval != "allow"
	command_matches_pattern(cmd, rule.pattern)
	not any_segment_matches(segs, rule.pattern)
}

any_segment_matches(segs, pat) if {
	some s in segs
	command_matches_pattern(s, pat)
}

first_whole_restriction(cmd, segs, rules, approval) := matches[0] if {
	matches := [r | some r in rules; r.approval == approval; whole_command_only_restriction(cmd, segs, r)]
	count(matches) > 0
}

first_segment_restriction(segs, rules, approval) := matches[0] if {
	matches := [seg_rule |
		some s in segs
		seg_matches := [r | some r in rules; r.approval != "allow"; command_matches_pattern(s, r.pattern)]
		count(seg_matches) > 0
		seg_rule := seg_matches[0]
		seg_rule.approval == approval
	]
	count(matches) > 0
}

# Non-compound restriction rule: deny wins over prompt; whole-command-only rules
# checked before per-segment first-matching restriction rules.
find_non_compound_restriction_rule(cmd, rules, segs) := rule if {
	rule := first_whole_restriction(cmd, segs, rules, "deny")
} else := rule if {
	rule := first_segment_restriction(segs, rules, "deny")
} else := rule if {
	rule := first_whole_restriction(cmd, segs, rules, "prompt")
} else := rule if {
	rule := first_segment_restriction(segs, rules, "prompt")
}

# ---------------------------------------------------------------------------
# Compound `&&` eligibility & shell-state mutation
# ---------------------------------------------------------------------------

has_env_assignment_word(argv) if {
	some w in argv
	is_shell_env_assignment_text(w)
}

is_compound_literal_clause_eligible(clause) if {
	clause.simple != null
	clause.simple.strictly_literal
	count(clause.simple.argv) > 0
	not has_env_assignment_word(clause.simple.argv)
	not is_stateful_or_interpreter(command_basename(clause.simple.argv[0]))
	not is_reinterpretable_argv(clause.simple.argv, clause.simple.glob_word_indices)
}

clause_mutates_shell_state(clause) if {
	not is_compound_literal_clause_eligible(clause)
	clause.syntactically_stateful
}

clause_mutates_shell_state(clause) if {
	not is_compound_literal_clause_eligible(clause)
	count(clause.stage_commands) == 0
}

clause_mutates_shell_state(clause) if {
	not is_compound_literal_clause_eligible(clause)
	some argv in clause.stage_commands
	stage_mutates_shell_state(argv)
}

stage_mutates_shell_state(argv) if count(argv) == 0
stage_mutates_shell_state(argv) if {
	count(argv) > 0
	is_shell_env_assignment_text(argv[0])
}
stage_mutates_shell_state(argv) if {
	count(argv) > 0
	is_stateful_or_interpreter(command_basename(argv[0]))
}
stage_mutates_shell_state(argv) if {
	count(argv) > 0
	is_reinterpretable_argv(argv, [])
}
compound_clauses_eligible(bash_cfg) if {
	count(bash_analysis.extra_restriction_segments) == 0
	object.get(bash_cfg, "allow_compound_commands", false) == true
	not bash_analysis.non_posix
	bash_analysis.valid
	not bash_analysis.has_control_chars
	not bash_analysis.has_comment
	bash_analysis.and_chain != null
	every clause in bash_analysis.and_chain {
		is_compound_literal_clause_eligible(clause)
	}
}

whole_chain_only_restriction(cmd, clauses, rule) if {
	rule.approval != "allow"
	command_matches_pattern(cmd, rule.pattern)
	not any_clause_matches(clauses, rule.pattern)
}

any_clause_matches(clauses, pat) if {
	some c in clauses
	command_segment_matches_pattern(c.text, pat, c.restriction_segments)
}

# ---------------------------------------------------------------------------
# Per-layer bash.patterns resolution
# ---------------------------------------------------------------------------

all_restriction_segments := array.concat(
	base_restriction_segments,
	bash_analysis.extra_restriction_segments,
)

base_restriction_segments := array.concat(
	bash_analysis.restriction_segments,
	bash_analysis.fallback_restriction_segments,
) if {
	not bash_analysis.non_posix
	bash_analysis.valid
} else := bash_analysis.fallback_restriction_segments

is_simple_allow_eligible if {
	count(bash_analysis.extra_restriction_segments) == 0
	not bash_analysis.non_posix
	bash_analysis.valid
	not bash_analysis.has_comment
	bash_analysis.single != null
	bash_analysis.single.expansion_free
	count(bash_analysis.single.argv) > 0
	not is_reinterpretable_argv(bash_analysis.single.argv, bash_analysis.single.glob_word_indices)
}

is_simple_allow_eligible if {
	count(bash_analysis.extra_restriction_segments) == 0
	bash_analysis.non_posix
	not has_non_posix_control(input.subject.command)
	argv := bash_analysis.non_posix_argv
	count(argv) > 0
	not is_reinterpretable_argv(argv, [])
}
first_whole_chain_restriction(cmd, clauses, rules, approval) := matches[0] if {
	matches := [r | some r in rules; r.approval == approval; whole_chain_only_restriction(cmd, clauses, r)]
	count(matches) > 0
}

first_clause_with_approval(clauses, rules, env_vars, approval) := matches[0] if {
	matches := [r |
		some c in clauses
		r := match_allow_or_restriction_rule(c.text, c.simple, null, c.restriction_segments, rules, env_vars)
		r.approval == approval
	]
	count(matches) > 0
}

# Kept intentionally flat (no nested helper chain) to stay well within Regorus's nesting limit.
bash_pattern_eval_for(bash_cfg) := {"decision": r.approval, "matched_pattern": r.pattern} if {
	not compound_clauses_eligible(bash_cfg)
	is_simple_allow_eligible
	rules := normalized_bash_rules(bash_cfg)
	env_vars := object.get(bash_cfg, "allowed_env_vars", [])
	r := match_allow_or_restriction_rule(
		input.subject.command,
		valid_single_command,
		bash_analysis.non_posix_simple,
		all_restriction_segments,
		rules,
		env_vars,
	)
} else := {"decision": r.approval, "matched_pattern": r.pattern} if {
	not compound_clauses_eligible(bash_cfg)
	not is_simple_allow_eligible
	rules := normalized_bash_rules(bash_cfg)
	r := find_non_compound_restriction_rule(input.subject.command, rules, all_restriction_segments)
} else := {"decision": "unmatched", "matched_pattern": ""} if {
	not compound_clauses_eligible(bash_cfg)
} else := {"decision": "deny", "matched_pattern": r.pattern} if {
	r := first_whole_chain_restriction(input.subject.command, bash_analysis.and_chain, normalized_bash_rules(bash_cfg), "deny")
} else := {"decision": "deny", "matched_pattern": r.pattern} if {
	r := first_clause_with_approval(bash_analysis.and_chain, normalized_bash_rules(bash_cfg), object.get(bash_cfg, "allowed_env_vars", []), "deny")
} else := {"decision": "prompt", "matched_pattern": r.pattern} if {
	r := first_whole_chain_restriction(input.subject.command, bash_analysis.and_chain, normalized_bash_rules(bash_cfg), "prompt")
} else := {"decision": "prompt", "matched_pattern": r.pattern} if {
	r := first_clause_with_approval(bash_analysis.and_chain, normalized_bash_rules(bash_cfg), object.get(bash_cfg, "allowed_env_vars", []), "prompt")
} else := {"decision": "allow", "matched_pattern": ""} if {
	rules := normalized_bash_rules(bash_cfg)
	env_vars := object.get(bash_cfg, "allowed_env_vars", [])
	every clause in bash_analysis.and_chain {
		r := match_allow_or_restriction_rule(clause.text, clause.simple, null, clause.restriction_segments, rules, env_vars)
		r.approval == "allow"
	}
} else := {"decision": "unmatched", "matched_pattern": ""}
valid_single_command := bash_analysis.single if {
	not bash_analysis.non_posix
	bash_analysis.valid
} else := null

# ---------------------------------------------------------------------------
# Built-in decisions (Bands 900, 600, 500)
# ---------------------------------------------------------------------------

current_bash_pattern_eval := bash_pattern_eval_for(data.config.bash)
operator_bash_pattern_eval := bash_pattern_eval_for(data.authority.bash)

# Band 900: a `deny` pattern matched.
builtin_decisions contains {
	"action": "deny",
	"source": "tool",
	"rule_id": "builtin.bash_pattern_deny",
	"priority": 900,
	"tier": input.subject.tier,
	"override": true,
	"reason": sprintf("Blocked by bash pattern: %s", [current_bash_pattern_eval.matched_pattern]),
} if {
	input.subject.kind == "bash"
	not is_tool_command_line
	current_bash_pattern_eval.decision == "deny"
}

# The project layer re-emits a pattern prompt only when it comes from project
# patterns (not when the operator layer already prompted for the same pattern).
bash_pattern_prompt_applies if {
	data.layer == "operator"
}

bash_pattern_prompt_applies if {
	data.layer == "project"
	not operator_same_bash_prompt
}

operator_same_bash_prompt if {
	operator_bash_pattern_eval.decision == "prompt"
	operator_bash_pattern_eval.matched_pattern == current_bash_pattern_eval.matched_pattern
}

# Band 600: a `prompt` pattern matched. Uncacheable and forced, so neither
# remembered answers nor grants skip it.
builtin_decisions contains {
	"action": "prompt",
	"source": "tool",
	"rule_id": "builtin.bash_pattern_prompt",
	"priority": 600,
	"tier": input.subject.tier,
	"override": true,
	"reason": sprintf("Prompt required by bash pattern: %s", [current_bash_pattern_eval.matched_pattern]),
	"prompt": {"cacheable": false, "options": []},
} if {
	input.subject.kind == "bash"
	not is_tool_command_line
	current_bash_pattern_eval.decision == "prompt"
	bash_pattern_prompt_applies
}

# Band 500: an `allow` pattern matched. Approved as a `write`-tier call rather
# than `exec`, matching the legacy bash.patterns behavior.
builtin_decisions contains {
	"action": "approve",
	"source": "tool",
	"rule_id": "builtin.bash_pattern_allow",
	"priority": 500,
	"tier": "write",
} if {
	input.subject.kind == "bash"
	not is_tool_command_line
	current_bash_pattern_eval.decision == "allow"
}

