# Bundled CLI/argv helper library for plugins and custom policies.
#
# Import with `import data.omp.lib.cli` in any policy or plugin module.
# All helpers are pure functions over argv/flag structures and never reference
# `input` or `data.omp.permissions`.

package omp.lib.cli

import rego.v1

strip_exe_suffix(s) := substring(s, 0, count(s) - 4) if {
	endswith(lower(s), ".exe")
} else := s

# Strip POSIX `/` or Windows `\` path prefixes and a trailing `.exe` suffix.
command_basename(exe) := strip_exe_suffix(parts[count(parts) - 1]) if {
	parts := regex.split(`[/\\]`, exe)
}

# True when `parsed` (returned by `omp.parse_argv`) encountered a glob that
# could expand into an option, or any flag in `targets` (including GNU
# `--prefix` abbreviation matching for `--` flags of length >= 3).
parsed_has_flag(parsed, _) if parsed.glob_option

parsed_has_flag(parsed, targets) if {
	some f in parsed.flags
	f in targets
}

parsed_has_flag(parsed, targets) if {
	some f in parsed.flags
	startswith(f, "--")
	count(f) >= 3
	some t in targets
	startswith(t, f)
}

# Exact-only variant of `parsed_has_flag` (no GNU `--prefix` abbreviation,
# e.g. for CLIs like `git` whose global options do not abbreviate).
parsed_has_exact_flag(parsed, _) if parsed.glob_option

parsed_has_exact_flag(parsed, targets) if {
	some f in parsed.flags
	f in targets
}

# True when `"--"` appears in `args` strictly before index `idx`.
prior_double_dash(args, idx) if {
	idx > 0
	some j in numbers.range(0, idx - 1)
	args[j] == "--"
}

# True when any element of `args` is in `wanted` (set or array).
has_exact_arg(args, wanted) if {
	some a in args
	a in wanted
}

# True when any element of `args` starts with `prefix`.
has_prefix_arg(args, prefix) if {
	some a in args
	startswith(a, prefix)
}

# `--`-aware variant of `has_exact_arg`: ignores arguments after `"--"`.
has_flag_arg(args, wanted) if {
	some i, a in args
	not prior_double_dash(args, i)
	a in wanted
}

# `--`-aware variant of `has_prefix_arg`: ignores arguments after `"--"`.
has_prefix_flag_arg(args, prefix) if {
	some i, a in args
	not prior_double_dash(args, i)
	startswith(a, prefix)
}

# True when a short-flag cluster (single `-`, not `--`, before `"--"`) contains `ch`.
has_short_flag(args, ch) if {
	some i, a in args
	not prior_double_dash(args, i)
	startswith(a, "-")
	not startswith(a, "--")
	count(a) > 1
	contains(substring(a, 1, count(a) - 1), ch)
}

# Case-insensitive heuristic for secret-looking config or environment key names.
is_secret_key_name(s) if {
	regex.match("(?i)(token|secret|key|password|oauth|cred|auth)", s)
}
