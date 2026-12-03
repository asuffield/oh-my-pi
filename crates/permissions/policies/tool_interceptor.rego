# toolInterceptor: user rules that redirect a non-bash tool call to a better tool or block it.
# A rule matches by tool name glob (`tools`), regex over the call's arguments (`pattern`), and/or
# an LLM judge question (`question`); `whenPolicy` limits it to calls whose decision without the
# interceptor would be allow/prompt/deny; `suggestedTool` must be available for the rule to apply.

package omp.permissions

import rego.v1

# Names a `tools` glob may match: the tool name, its aliases, and its legacy policy name.
tool_name_candidates contains input.subject.name

tool_name_candidates contains a if {
	some a in object.get(input.subject, "aliases", [])
}

tool_name_candidates contains p if {
	p := object.get(input.subject, "legacy_policy_name", "")
	p != ""
}

as_array(v) := v if {
	is_array(v)
} else := [v]

# A rule without `tools` applies to every tool.
tool_rule_matches_name(rule) if {
	not rule.tools
}

tool_rule_matches_name(rule) if {
	some pat in as_array(rule.tools)
	some n in tool_name_candidates
	omp.glob_star(pat, n)
}

# Base policy for `whenPolicy`: the caller-supplied value if any, else the winner of the candidates
# scored without interceptors (see permissions.rego), mapped to allow/prompt/deny.
action_to_policy := {
	"approve": "allow",
	"deny": "deny",
	"prompt": "prompt",
	"nudge": "prompt",
}

effective_base_policy := expected if {
	expected := object.get(input.subject, "base_policy", "")
	expected != ""
} else := action_to_policy[winner.action] if {
	winner := winning_candidate(pre_interceptor_candidates)
} else := "prompt"

# A rule without `whenPolicy` applies regardless of the base policy.
rule_when_ok(rule) if {
	not rule.whenPolicy
}

rule_when_ok(rule) if {
	effective_base_policy in as_array(rule.whenPolicy)
}
# A rule with `suggestedTool` applies only when that tool is available.
suggested_ok(rule) if {
	not rule.suggestedTool
}

suggested_ok(rule) if {
	rule.suggestedTool in input.available_tools
}

# Primary string arguments and full serialized args matched by `toolInterceptor` patterns.
tool_primary_arg_keys := ["code", "command", "input", "content", "path", "query"]

tool_candidate_strings contains input.args if {
	is_string(input.args)
	input.args != ""
}

tool_candidate_strings contains val if {
	is_object(input.args)
	some key in tool_primary_arg_keys
	val := input.args[key]
	is_string(val)
	val != ""
}

tool_candidate_strings contains serialized if {
	not is_string(input.args)
	serialized := json.marshal(input.args)
	serialized != ""
}

tool_candidate_matches(rule) if {
	some candidate in tool_candidate_strings
	omp.pcre_match(rule.pattern, object.get(rule, "flags", ""), candidate)
}

# A rule without `pattern` matches any arguments (question-only rules rely on the judge).
rule_pattern_ok(rule) if {
	not rule.pattern
}

rule_pattern_ok(rule) if {
	rule.pattern
	tool_candidate_matches(rule)
}

# Speculative launch veto: never start a call early while any toolInterceptor rule targets this tool,
# since partially streamed arguments may not contain the matching text yet.
interceptor_decisions contains {
	"action": "deny",
	"source": "tool",
	"rule_id": "builtin.tool_interceptor_speculation",
	"priority": 850,
	"tier": input.subject.tier,
	"reason": "active tool interceptor rule",
} if {
	input.channel == "speculation"
	data.config.tool_interceptor.enabled == true
	some rule in data.config.tool_interceptor.rules
	tool_rule_matches_name(rule)
	suggested_ok(rule)
}

suggested_tool_field(rule) := {"suggested_tool": rule.suggestedTool} if {
	object.get(rule, "suggestedTool", "") != ""
} else := {}

tool_interceptor_active if {
	data.config.tool_interceptor.enabled == true
	not input.acp_bypass
}

tool_rule_applicable(rule) if {
	tool_rule_matches_name(rule)
	suggested_ok(rule)
	rule_when_ok(rule)
}

# Band 850: pattern-only rules deny with the rule's message as directions (first matching rule in
# config order). Skipped for ACP-preapproved calls.
interceptor_decisions contains object.union(
	{
		"action": "deny",
		"source": "tool",
		"rule_id": "builtin.tool_interceptor",
		"priority": 850,
		"tier": input.subject.tier,
		"reason": rule.message,
		"directions": rule.message,
	},
	suggested_tool_field(rule),
) if {
	tool_interceptor_active
	matches := [r |
		some r in data.config.tool_interceptor.rules
		not r.question
		r.pattern
		tool_rule_applicable(r)
		tool_candidate_matches(r)
	]
	count(matches) > 0
	rule := matches[0]
}

# Rules with a `question` (alone or combined with a pattern) become judge checks: the host asks the
# judge, and a match above `threshold` (default 0.7) denies with the rule's message.
judge_checks contains {
	"id": sprintf("builtin.tool_interceptor.%s.%d", [data.layer, i]),
	"question": rule.question,
	"threshold": object.get(rule, "threshold", 0.7),
	"on_match": object.union(
		{
			"action": "deny",
			"reason": rule.message,
			"directions": rule.message,
		},
		suggested_tool_field(rule),
	),
} if {
	tool_interceptor_active
	some i, rule in data.config.tool_interceptor.rules
	rule.question
	tool_rule_applicable(rule)
	rule_pattern_ok(rule)
}
