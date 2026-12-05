package omp.permissions

import rego.v1

# Built-in capability classifiers for widely used developer & systems CLIs.
#
# These rules ONLY attach capability IDs to `capabilities` — they never emit
# decisions on their own. Operators opt in with zero Rego via
# `permissions.capabilities` (e.g. `{ "git.read": "approve", "fs.delete": "deny" }`)
# or reference `capabilities` in custom `.rego` policies.
#
# Security invariants:
# - Single-command capabilities fire only on clean, expansion-free,
#   non-reinterpretable commands (`is_simple_allow_eligible`) whose leading env
#   assignments (if any) are all listed in operator `bash.allowedEnvVars`.
# - Secret-exposing or destructive invocations emit ONLY their stricter
#   capability (e.g. `k8s.secrets`, `git.destructive`), never the matching
#   `.read`/`.write` capability.
# - Compound `&&` commands never let an `approve` capability cover an
#   unclassified or unconfigured clause: positive capabilities emit for a chain
#   only when `compound_clauses_eligible` holds AND every clause has at least
#   one configured capability in `data.config.capabilities`. Any clause whose
#   capability is configured to `deny`/`prompt`/`nudge` always emits so
#   restrictions catch mixed chains.

builtin_bash_capabilities := {
	"fs.read", "fs.write", "fs.delete", "shell.read", "net.dns",
	"git.read", "git.write", "git.push", "git.destructive",
	"gh.read", "gh.write", "gh.secrets",
	"glab.read", "glab.write", "glab.secrets",
	"go.check", "rust.check", "js.check", "js.secrets", "python.check",
	"docker.read", "k8s.read", "k8s.secrets", "brew.read", "ssh.read",
}

# ---------------------------------------------------------------------------
# Entry point: emit capabilities for clean single commands and safe `&&` chains
# ---------------------------------------------------------------------------

cap_allowed_env_vars := object.get(object.get(data.authority, "bash", {}), "allowed_env_vars", [])

cap_clean_single_argv := valid_single_command.argv if {
	input.subject.kind == "bash"
	not is_tool_command_line
	is_simple_allow_eligible
	valid_single_command != null
	every name in valid_single_command.assign_names {
		name in cap_allowed_env_vars
	}
} else := bash_analysis.non_posix_argv if {
	input.subject.kind == "bash"
	not is_tool_command_line
	is_simple_allow_eligible
	bash_analysis.non_posix
	non_posix_assigns := object.get(object.get(bash_analysis, "non_posix_simple", {}), "assign_names", [])
	every name in non_posix_assigns {
		name in cap_allowed_env_vars
	}
}

capabilities contains cap if {
	argv := cap_clean_single_argv
	some cap in builtin_bash_capabilities
	bash_argv_has_cap(argv, cap)
}

# Compound `&&` Rule 1: any clause matching a capability configured as deny/prompt/nudge
# always emits that capability so restrictions apply even in mixed or unapproved chains.
capabilities contains cap if {
	input.subject.kind == "bash"
	not is_tool_command_line
	bash_analysis.and_chain != null
	cap_cfg := object.get(data.config, "capabilities", {})
	some clause in bash_analysis.and_chain
	clause.simple != null
	count(clause.simple.argv) > 0
	some cap in builtin_bash_capabilities
	capability_action(cap_cfg[cap]) in {"deny", "prompt", "nudge"}
	bash_argv_has_cap(clause.simple.argv, cap)
}

# Compound `&&` Rule 2: when compound approval is enabled and every clause is a
# clean literal command covered by at least one configured capability, emit the
# union of all clause capabilities (so stricter actions across clauses still win).
capabilities contains cap if {
	input.subject.kind == "bash"
	not is_tool_command_line
	compound_clauses_eligible(object.get(data.config, "bash", {}))
	cap_cfg := object.get(data.config, "capabilities", {})
	every clause in bash_analysis.and_chain {
		clause_has_configured_capability(clause.simple.argv, cap_cfg)
	}
	some clause in bash_analysis.and_chain
	some cap in builtin_bash_capabilities
	bash_argv_has_cap(clause.simple.argv, cap)
}

clause_has_configured_capability(argv, cap_cfg) if {
	some cap in builtin_bash_capabilities
	action_weight[capability_action(cap_cfg[cap])]
	bash_argv_has_cap(argv, cap)
}

# ---------------------------------------------------------------------------
# Shared argv helpers (flat to stay well under Regorus's nesting limit)
# ---------------------------------------------------------------------------

# Unwrap `mise exec -- <cmd...>` once when present.
unwrap_mise_argv(argv) := array.slice(argv, 3, count(argv)) if {
	count(argv) >= 4
	command_basename(argv[0]) == "mise"
	argv[1] == "exec"
	argv[2] == "--"
} else := argv

has_exact_arg(args, wanted) if {
	some a in args
	a in wanted
}

has_prefix_arg(args, prefix) if {
	some a in args
	startswith(a, prefix)
}

# True when a short-flag cluster (single `-`, not `--`, before `--`) contains `ch`.
has_short_flag(args, ch) if {
	some i, a in args
	not prior_double_dash(args, i)
	startswith(a, "-")
	not startswith(a, "--")
	count(a) > 1
	contains(substring(a, 1, count(a) - 1), ch)
}

range_lt(start, end) := numbers.range(start, end - 1) if {
	start < end
} else := []

prior_double_dash(args, idx) if {
	some j in range_lt(0, idx)
	args[j] == "--"
}

is_secret_key_name(s) if {
	regex.match("(?i)(token|secret|key|password|oauth|cred|auth)", s)
}

# ---------------------------------------------------------------------------
# Filesystem & coreutils: fs.read, fs.write, fs.delete, shell.read, net.dns
# ---------------------------------------------------------------------------

fs_read_commands := {
	"ls", "tree", "stat", "file", "wc", "du", "diff", "cmp", "comm",
	"uniq", "cut", "tr", "paste", "basename", "dirname", "realpath",
	"readlink", "which", "whereis", "shasum", "sha1sum", "sha256sum",
	"sha512sum", "md5", "md5sum", "strings",
}

bash_argv_has_cap(argv, "fs.read") if {
	count(argv) >= 1
	command_basename(argv[0]) in fs_read_commands
}

bash_argv_has_cap(argv, "fs.read") if {
	count(argv) >= 1
	command_basename(argv[0]) == "sort"
	args := array.slice(argv, 1, count(argv))
	not has_short_flag(args, "o")
	not has_exact_arg(args, {"--output"})
	not has_prefix_arg(args, "--output=")
}

bash_argv_has_cap(argv, "fs.read") if {
	count(argv) >= 2
	command_basename(argv[0]) == "command"
	argv[1] in {"-v", "-V"}
}

bash_argv_has_cap(argv, "fs.write") if {
	count(argv) >= 1
	command_basename(argv[0]) in {"mkdir", "touch", "mktemp"}
}

bash_argv_has_cap(argv, "fs.delete") if {
	count(argv) >= 1
	command_basename(argv[0]) in {"rm", "rmdir"}
}

shell_read_commands := {
	"echo", "printf", "true", "false", "uname", "date", "man", "infocmp",
	"ps", "pgrep", "pstree", "pidwait", "sleep",
}

bash_argv_has_cap(argv, "shell.read") if {
	count(argv) >= 1
	command_basename(argv[0]) in shell_read_commands
}

bash_argv_has_cap(argv, "shell.read") if {
	count(argv) >= 2
	command_basename(argv[0]) in {"bash", "sh", "zsh"}
	argv[1] == "-n"
}

bash_argv_has_cap(argv, "net.dns") if {
	count(argv) >= 2
	command_basename(argv[0]) in {"dig", "nslookup", "host"}
}

# ---------------------------------------------------------------------------
# Git: git.read, git.write, git.push, git.destructive
# ---------------------------------------------------------------------------
# Global options before the subcommand are parsed strictly: only known safe
# zero-arg flags and `-C <dir>` are skipped. Dangerous global options (`-c`,
# `--config-env`, `--exec-path`, `--git-dir`, `--work-tree`) or unknown flags
# refuse to resolve a subcommand, keeping the call unclassified (fail-closed).

git_safe_global_zero_arg := {
	"-p", "--paginate", "--no-pager", "--bare",
	"--no-replace-objects", "--literal-pathspecs",
	"--glob-pathspecs", "--noglob-pathspecs", "--icase-pathspecs",
}

git_subcmd_index(argv) := idx if {
	count(argv) >= 2
	command_basename(argv[0]) == "git"
	candidates := [i |
		some i in range_lt(1, count(argv))
		not startswith(argv[i], "-")
		not git_is_c_dir_value(argv, i)
	]
	count(candidates) > 0
	idx := candidates[0]
	every j in range_lt(1, idx) {
		git_allowed_global_token(argv, j)
	}
}

git_is_c_dir_value(argv, i) if {
	i >= 2
	argv[i - 1] == "-C"
}

git_allowed_global_token(argv, j) if argv[j] in git_safe_global_zero_arg
git_allowed_global_token(argv, j) if argv[j] == "-C"
git_allowed_global_token(argv, j) if git_is_c_dir_value(argv, j)

git_always_read_subcmds := {
	"status", "diff", "log", "show", "grep", "rev-parse", "rev-list",
	"describe", "ls-files", "ls-remote", "ls-tree", "merge-base",
	"cat-file", "check-ignore", "blame", "var", "shortlog", "whatchanged",
	"for-each-ref", "name-rev", "show-ref", "count-objects",
}

git_safe_config_prefixes := [
	"user.", "core.", "init.", "branch.", "remote.", "merge.", "pull.",
	"push.", "diff.", "color.", "fetch.", "rebase.", "tag.", "status.", "log.",
]

git_is_safe_config_key(k) if {
	some p in git_safe_config_prefixes
	startswith(k, p)
}

git_is_help(args) if {
	has_exact_arg(args, {"-h", "--help"})
}

# --- git.destructive ---

git_is_destructive("clean", args) if not git_is_help(args)

git_is_destructive("reset", args) if {
	not git_is_help(args)
	has_exact_arg(args, {"--hard", "--merge"})
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	has_exact_arg(args, {"-f", "--force", "--force-with-lease", "--force-if-includes", "--delete", "-d", "--mirror", "--prune"})
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	has_short_flag(args, "f")
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	has_prefix_arg(args, "--force-with-lease=")
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	some a in args
	startswith(a, "+")
}

git_is_destructive("branch", args) if {
	not git_is_help(args)
	has_exact_arg(args, {"-D", "-f", "--force", "-M"})
}

git_is_destructive("branch", args) if {
	not git_is_help(args)
	some flag in {"D", "f", "M"}
	has_short_flag(args, flag)
}

git_is_destructive("tag", args) if {
	not git_is_help(args)
	has_exact_arg(args, {"-d", "--delete", "-f", "--force"})
}

git_is_destructive("tag", args) if {
	not git_is_help(args)
	some flag in {"d", "f"}
	has_short_flag(args, flag)
}

git_is_destructive("checkout", args) if {
	not git_is_help(args)
	has_exact_arg(args, {"-f", "--force", "--", "."})
}

git_is_destructive("checkout", args) if {
	not git_is_help(args)
	has_short_flag(args, "f")
}

git_is_destructive("restore", args) if {
	not git_is_help(args)
	not git_restore_staged_only(args)
}

git_restore_staged_only(args) if {
	has_exact_arg(args, {"--staged", "-S"})
	not has_exact_arg(args, {"--worktree", "-W"})
	not has_short_flag(args, "W")
}

git_is_destructive("stash", args) if {
	not git_is_help(args)
	count(args) >= 1
	args[0] in {"drop", "clear", "pop"}
}

git_is_destructive("worktree", args) if {
	not git_is_help(args)
	count(args) >= 2
	args[0] == "remove"
	has_exact_arg(args, {"-f", "--force"})
}

git_is_destructive("worktree", args) if {
	not git_is_help(args)
	count(args) >= 2
	args[0] == "remove"
	has_short_flag(args, "f")
}

# --- git.read ---

git_is_read(sub, args) if {
	sub != ""
	git_is_help(args)
}

git_is_read(sub, _) if sub in git_always_read_subcmds

git_is_read("reflog", args) if {
	count(args) == 0
}

git_is_read("reflog", args) if {
	count(args) >= 1
	not args[0] in {"expire", "delete"}
}

git_is_read("symbolic-ref", args) if {
	positionals := [a | some a in args; not startswith(a, "-")]
	count(positionals) <= 1
	not has_exact_arg(args, {"-d", "--delete"})
}

git_is_read("remote", args) if count(args) == 0

git_is_read("remote", args) if {
	count(args) >= 1
	args[0] in {"-v", "--verbose", "show", "get-url"}
}

git_is_read("worktree", args) if {
	count(args) >= 1
	args[0] == "list"
}

git_is_read("stash", args) if {
	count(args) >= 1
	args[0] in {"list", "show"}
}

git_branch_mutation_flags := {
	"-d", "-D", "-m", "-M", "-c", "-C", "-f", "--force", "--delete",
	"--move", "--copy", "--set-upstream-to", "-u", "--unset-upstream",
	"--edit-description",
}

git_is_read("branch", args) if {
	not has_exact_arg(args, git_branch_mutation_flags)
	not has_prefix_arg(args, "--set-upstream-to=")
	every flag in {"d", "D", "m", "M", "c", "C", "f", "u"} {
		not has_short_flag(args, flag)
	}
	# Any positional arg without `--list`/`-l` creates a new branch.
	git_branch_is_listing(args)
}

git_branch_is_listing(args) if has_exact_arg(args, {"-l", "--list"})

git_branch_is_listing(args) if {
	every a in args {
		startswith(a, "-")
	}
}

git_is_read("tag", args) if count(args) == 0

git_is_read("tag", args) if {
	not git_is_destructive("tag", args)
	has_exact_arg(args, {"-l", "--list"})
}

git_is_read("config", args) if {
	count(args) == 1
	not startswith(args[0], "-")
	git_is_safe_config_key(args[0])
}

git_is_read("config", args) if {
	count(args) == 2
	args[0] in {"--get", "--get-all", "--get-regexp"}
	git_is_safe_config_key(args[1])
}

# --- git.write ---

git_always_write_subcmds := {"add", "commit", "fetch", "pull", "merge", "cherry-pick", "init"}

git_is_write(sub, args) if {
	sub in git_always_write_subcmds
	not git_is_help(args)
}

git_is_write("switch", args) if {
	not git_is_help(args)
	not has_exact_arg(args, {"-f", "--force", "--discard-changes"})
	not has_short_flag(args, "f")
}

git_is_write("checkout", args) if {
	not git_is_help(args)
	not git_is_destructive("checkout", args)
}

git_is_write("branch", args) if {
	not git_is_help(args)
	not git_is_read("branch", args)
	not git_is_destructive("branch", args)
}

git_is_write("tag", args) if {
	not git_is_help(args)
	not git_is_read("tag", args)
	not git_is_destructive("tag", args)
}

git_is_write("restore", args) if {
	not git_is_help(args)
	git_restore_staged_only(args)
}

git_is_write("stash", args) if {
	not git_is_help(args)
	not git_is_read("stash", args)
	not git_is_destructive("stash", args)
}

git_is_write("reset", args) if {
	not git_is_help(args)
	not git_is_destructive("reset", args)
}

git_is_write("rebase", args) if {
	not git_is_help(args)
	not has_exact_arg(args, {"-x", "--exec", "-i", "--interactive"})
	not has_prefix_arg(args, "--exec=")
	not has_short_flag(args, "x")
	not has_short_flag(args, "i")
}

git_is_write("clone", args) if {
	not git_is_help(args)
	not has_exact_arg(args, {"-c", "--config", "-u", "--upload-pack"})
	not has_prefix_arg(args, "--config=")
	not has_prefix_arg(args, "--upload-pack=")
	not has_short_flag(args, "c")
	not has_short_flag(args, "u")
}

git_is_write("apply", args) if {
	not git_is_help(args)
	not has_exact_arg(args, {"--unsafe-paths"})
}

git_is_write("worktree", args) if {
	not git_is_help(args)
	count(args) >= 1
	args[0] in {"add", "prune", "remove"}
	not git_is_destructive("worktree", args)
}

# --- Emit git capabilities (mutually exclusive per invocation) ---

bash_argv_has_cap(argv, "git.read") if {
	count(argv) == 2
	command_basename(argv[0]) == "git"
	argv[1] in {"--version", "-v", "--help", "-h", "help"}
}

bash_argv_has_cap(argv, "git.destructive") if {
	idx := git_subcmd_index(argv)
	git_is_destructive(argv[idx], array.slice(argv, idx + 1, count(argv)))
}

bash_argv_has_cap(argv, "git.read") if {
	idx := git_subcmd_index(argv)
	args := array.slice(argv, idx + 1, count(argv))
	not git_is_destructive(argv[idx], args)
	git_is_read(argv[idx], args)
}

bash_argv_has_cap(argv, "git.write") if {
	idx := git_subcmd_index(argv)
	args := array.slice(argv, idx + 1, count(argv))
	not git_is_destructive(argv[idx], args)
	not git_is_read(argv[idx], args)
	git_is_write(argv[idx], args)
}

bash_argv_has_cap(argv, "git.push") if {
	idx := git_subcmd_index(argv)
	argv[idx] == "push"
	args := array.slice(argv, idx + 1, count(argv))
	not git_is_help(args)
	not git_is_destructive("push", args)
}

# ---------------------------------------------------------------------------
# GitHub CLI (`gh`): gh.read, gh.write, gh.secrets
# ---------------------------------------------------------------------------

gh_shows_token(argv) if {
	count(argv) >= 3
	command_basename(argv[0]) == "gh"
	argv[1] == "auth"
	argv[2] == "token"
}

gh_shows_token(argv) if {
	count(argv) >= 3
	command_basename(argv[0]) == "gh"
	argv[1] == "auth"
	argv[2] == "status"
	args := array.slice(argv, 3, count(argv))
	has_exact_arg(args, {"-t", "--show-token"})
}

gh_shows_token(argv) if {
	count(argv) >= 3
	command_basename(argv[0]) == "gh"
	argv[1] == "auth"
	argv[2] == "status"
	args := array.slice(argv, 3, count(argv))
	has_short_flag(args, "t")
}

bash_argv_has_cap(argv, "gh.secrets") if gh_shows_token(argv)

bash_argv_has_cap(argv, "gh.read") if {
	count(argv) == 1
	command_basename(argv[0]) == "gh"
}

bash_argv_has_cap(argv, "gh.read") if {
	count(argv) >= 2
	command_basename(argv[0]) == "gh"
	argv[1] in {"--help", "-h", "help", "--version", "version", "search"}
}

bash_argv_has_cap(argv, "gh.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "gh"
	argv[1] == "auth"
	argv[2] == "status"
	not gh_shows_token(argv)
}

gh_read_pairs := {
	["repo", "view"], ["repo", "clone"],
	["pr", "view"], ["pr", "list"], ["pr", "diff"], ["pr", "checks"], ["pr", "status"],
	["issue", "view"], ["issue", "list"],
	["run", "list"], ["run", "view"],
	["release", "list"], ["release", "view"],
}

bash_argv_has_cap(argv, "gh.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "gh"
	[argv[1], argv[2]] in gh_read_pairs
}

gh_write_pairs := {
	["pr", "create"], ["pr", "edit"], ["pr", "ready"], ["pr", "comment"],
	["issue", "create"], ["issue", "edit"], ["issue", "comment"],
}

bash_argv_has_cap(argv, "gh.write") if {
	count(argv) >= 3
	command_basename(argv[0]) == "gh"
	[argv[1], argv[2]] in gh_write_pairs
}

# ---------------------------------------------------------------------------
# GitLab CLI (`glab`): glab.read, glab.write, glab.secrets
# ---------------------------------------------------------------------------

glab_exposes_secret(argv) if {
	count(argv) >= 3
	command_basename(argv[0]) == "glab"
	argv[1] == "auth"
	argv[2] == "status"
	args := array.slice(argv, 3, count(argv))
	has_exact_arg(args, {"-t", "--show-token"})
}

glab_exposes_secret(argv) if {
	count(argv) >= 3
	command_basename(argv[0]) == "glab"
	argv[1] == "auth"
	argv[2] == "status"
	args := array.slice(argv, 3, count(argv))
	has_short_flag(args, "t")
}

glab_exposes_secret(argv) if {
	count(argv) >= 3
	command_basename(argv[0]) == "glab"
	argv[1] == "config"
	argv[2] == "get"
	some a in array.slice(argv, 3, count(argv))
	is_secret_key_name(a)
}

bash_argv_has_cap(argv, "glab.secrets") if glab_exposes_secret(argv)

bash_argv_has_cap(argv, "glab.read") if {
	count(argv) == 1
	command_basename(argv[0]) == "glab"
}

bash_argv_has_cap(argv, "glab.read") if {
	count(argv) >= 2
	command_basename(argv[0]) == "glab"
	argv[1] in {"--help", "-h", "help", "--version", "version"}
}

bash_argv_has_cap(argv, "glab.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "glab"
	has_exact_arg(array.slice(argv, 1, count(argv)), {"--help", "-h"})
}

bash_argv_has_cap(argv, "glab.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "glab"
	[argv[1], argv[2]] in {["auth", "status"], ["config", "get"]}
	not glab_exposes_secret(argv)
}

glab_read_pairs := {
	["mr", "view"], ["mr", "list"], ["mr", "diff"], ["mr", "approvals"], ["mr", "approvers"], ["mr", "ci"],
	["ci", "status"], ["ci", "get"], ["ci", "list"], ["ci", "trace"], ["ci", "lint"],
	["issue", "view"], ["issue", "list"],
	["alias", "list"],
	["repo", "view"], ["repo", "search"], ["repo", "list"], ["repo", "contributors"], ["repo", "clone"],
	["release", "list"], ["release", "view"],
}

bash_argv_has_cap(argv, "glab.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "glab"
	[argv[1], argv[2]] in glab_read_pairs
}

bash_argv_has_cap(argv, "glab.read") if {
	count(argv) >= 4
	command_basename(argv[0]) == "glab"
	argv[1] == "container-registry"
	argv[3] == "list"
}

glab_write_pairs := {
	["mr", "create"], ["mr", "update"], ["mr", "note"],
	["issue", "create"], ["issue", "update"], ["issue", "note"],
}

bash_argv_has_cap(argv, "glab.write") if {
	count(argv) >= 3
	command_basename(argv[0]) == "glab"
	[argv[1], argv[2]] in glab_write_pairs
	args := array.slice(argv, 3, count(argv))
	not has_exact_arg(args, {"--push"})
	not has_prefix_arg(args, "--push=")
}

# ---------------------------------------------------------------------------
# Go toolchain: go.check
# ---------------------------------------------------------------------------

go_check_subcmds := {"test", "vet", "build", "list", "doc", "help", "version"}
go_check_mod_subcmds := {"tidy", "verify", "graph", "why", "download"}

bash_argv_has_cap(raw_argv, "go.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 1
	command_basename(argv[0]) in {"gofmt", "golangci-lint", "goimports", "gofumpt"}
}

bash_argv_has_cap(raw_argv, "go.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 2
	command_basename(argv[0]) == "go"
	argv[1] in go_check_subcmds
}

bash_argv_has_cap(raw_argv, "go.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 2
	command_basename(argv[0]) == "go"
	argv[1] == "env"
	args := array.slice(argv, 2, count(argv))
	not has_short_flag(args, "w")
	not has_short_flag(args, "u")
}

bash_argv_has_cap(raw_argv, "go.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 3
	command_basename(argv[0]) == "go"
	argv[1] == "mod"
	argv[2] in go_check_mod_subcmds
}

bash_argv_has_cap(raw_argv, "go.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 3
	command_basename(argv[0]) == "go"
	argv[1] == "work"
	argv[2] == "sync"
}

bash_argv_has_cap(raw_argv, "go.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 3
	command_basename(argv[0]) == "go"
	argv[1] == "tool"
	argv[2] in {"vet", "cover", "golangci-lint"}
}

# ---------------------------------------------------------------------------
# Rust toolchain: rust.check
# ---------------------------------------------------------------------------

cargo_check_subcmds := {
	"test", "check", "clippy", "fmt", "build", "doc", "metadata",
	"tree", "version", "--version", "search", "info",
}

bash_argv_has_cap(raw_argv, "rust.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 2
	command_basename(argv[0]) == "cargo"
	argv[1] in cargo_check_subcmds
}

bash_argv_has_cap(raw_argv, "rust.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 3
	command_basename(argv[0]) == "cargo"
	argv[1] == "nextest"
	argv[2] in {"run", "list"}
}

bash_argv_has_cap(raw_argv, "rust.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 2
	command_basename(argv[0]) == "rustfmt"
	has_exact_arg(array.slice(argv, 1, count(argv)), {"--check"})
}

bash_argv_has_cap(raw_argv, "rust.check") if {
	argv := unwrap_mise_argv(raw_argv)
	count(argv) >= 3
	command_basename(argv[0]) == "rustup"
	argv[1] == "target"
	argv[2] == "list"
}

# ---------------------------------------------------------------------------
# JS/TS toolchain (bun / npm / yarn / node / tsc / oxlint / oxfmt): js.check, js.secrets
# ---------------------------------------------------------------------------

# Skip leading `--cwd=...` or `--cwd <dir>` on `bun`.
bun_cmd_index(argv) := idx if {
	count(argv) >= 2
	command_basename(argv[0]) == "bun"
	candidates := [i |
		some i in range_lt(1, count(argv))
		not startswith(argv[i], "--cwd=")
		argv[i] != "--cwd"
		not bun_is_cwd_value(argv, i)
	]
	count(candidates) > 0
	idx := candidates[0]
	every j in range_lt(1, idx) {
		bun_allowed_prefix_token(argv, j)
	}
}

bun_is_cwd_value(argv, i) if {
	i >= 2
	argv[i - 1] == "--cwd"
}

bun_allowed_prefix_token(argv, j) if startswith(argv[j], "--cwd=")
bun_allowed_prefix_token(argv, j) if argv[j] == "--cwd"
bun_allowed_prefix_token(argv, j) if bun_is_cwd_value(argv, j)

js_safe_script_prefixes := ["check", "fmt", "lint", "typecheck", "test"]

is_js_safe_script_name(name) if {
	some p in js_safe_script_prefixes
	startswith(name, p)
}

js_tool_is_check(tool, _) if tool == "oxlint"

js_tool_is_check("oxfmt", args) if has_exact_arg(args, {"--check"})

js_tool_is_check(tool, args) if {
	tool in {"tsc", "tsgo"}
	has_exact_arg(args, {"--noEmit"})
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 1
	js_tool_is_check(command_basename(argv[0]), array.slice(argv, 1, count(argv)))
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 2
	command_basename(argv[0]) in {"bunx", "npx"}
	js_tool_is_check(argv[1], array.slice(argv, 2, count(argv)))
}

bash_argv_has_cap(argv, "js.check") if {
	idx := bun_cmd_index(argv)
	argv[idx] in {"test", "check", "build", "version", "--version"}
}

bash_argv_has_cap(argv, "js.check") if {
	idx := bun_cmd_index(argv)
	argv[idx] == "x"
	count(argv) >= idx + 2
	js_tool_is_check(argv[idx + 1], array.slice(argv, idx + 2, count(argv)))
}

bash_argv_has_cap(argv, "js.check") if {
	idx := bun_cmd_index(argv)
	argv[idx] == "run"
	count(argv) >= idx + 2
	script := bun_run_script_name(array.slice(argv, idx + 1, count(argv)))
	is_js_safe_script_name(script)
}

bun_run_script_name(args) := args[2] if {
	count(args) >= 3
	args[0] == "--filter"
} else := args[1] if {
	count(args) >= 2
	startswith(args[0], "--filter=")
} else := args[0] if {
	count(args) >= 1
	not startswith(args[0], "-")
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 2
	command_basename(argv[0]) == "node"
	argv[1] in {"-v", "--version", "--check", "-c"}
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 2
	command_basename(argv[0]) == "npx"
	argv[1] in {"-v", "--version"}
}

npm_config_exposes_secret(argv) if {
	count(argv) >= 4
	command_basename(argv[0]) == "npm"
	argv[1] == "config"
	argv[2] == "get"
	some a in array.slice(argv, 3, count(argv))
	is_secret_key_name(a)
}

bash_argv_has_cap(argv, "js.secrets") if npm_config_exposes_secret(argv)

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 2
	command_basename(argv[0]) == "npm"
	argv[1] in {"-v", "--version", "help", "--help", "view", "test"}
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 3
	command_basename(argv[0]) == "npm"
	argv[1] == "config"
	argv[2] in {"ls", "list"}
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 3
	command_basename(argv[0]) == "npm"
	argv[1] == "config"
	argv[2] == "get"
	not npm_config_exposes_secret(argv)
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 2
	command_basename(argv[0]) == "yarn"
	argv[1] in {"lint", "test"}
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 3
	command_basename(argv[0]) == "yarn"
	argv[1] in {"run", "--silent"}
	argv[2] in {"lint", "test"}
}

bash_argv_has_cap(argv, "js.check") if {
	count(argv) >= 3
	command_basename(argv[0]) == "yarn"
	js_tool_is_check(argv[1], array.slice(argv, 2, count(argv)))
}

# ---------------------------------------------------------------------------
# Python toolchain (pytest / ruff / pyright / uv): python.check
# ---------------------------------------------------------------------------

python_tool_is_check(tool, _) if tool in {"pytest", "pyright"}

python_tool_is_check("ruff", args) if {
	count(args) >= 1
	args[0] == "check"
	not has_exact_arg(args, {"--fix", "--fix-only", "--unsafe-fixes"})
}

python_tool_is_check("ruff", args) if {
	count(args) >= 2
	args[0] == "format"
	has_exact_arg(array.slice(argv_tail(args), 0, count(args) - 1), {"--check"})
}

argv_tail(args) := array.slice(args, 1, count(args))

python_tool_is_check(tool, args) if {
	tool in {"python", "python3"}
	count(args) >= 2
	args[0] == "-m"
	args[1] in {"unittest", "pytest"}
}

bash_argv_has_cap(argv, "python.check") if {
	count(argv) >= 1
	python_tool_is_check(command_basename(argv[0]), array.slice(argv, 1, count(argv)))
}

bash_argv_has_cap(argv, "python.check") if {
	count(argv) >= 2
	command_basename(argv[0]) == "uv"
	argv[1] in {"--version", "version", "--help", "help"}
}

bash_argv_has_cap(argv, "python.check") if {
	count(argv) >= 3
	command_basename(argv[0]) == "uv"
	argv[1] == "run"
	tool_idx := uv_inner_tool_index(argv, 2)
	python_tool_is_check(argv[tool_idx], array.slice(argv, tool_idx + 1, count(argv)))
}

bash_argv_has_cap(argv, "python.check") if {
	count(argv) >= 2
	command_basename(argv[0]) == "uvx"
	tool_idx := uv_inner_tool_index(argv, 1)
	python_tool_is_check(argv[tool_idx], array.slice(argv, tool_idx + 1, count(argv)))
}

# Skip safe `--with <pkg>` / `--from <pkg>` options before the inner tool name.
uv_inner_tool_index(argv, start) := idx if {
	candidates := [i |
		some i in range_lt(start, count(argv))
		not startswith(argv[i], "-")
		not uv_is_flag_value(argv, i, start)
	]
	count(candidates) > 0
	idx := candidates[0]
	every j in range_lt(start, idx) {
		uv_allowed_wrapper_token(argv, j, start)
	}
}

uv_is_flag_value(argv, i, start) if {
	i > start
	argv[i - 1] in {"--with", "--from"}
}

uv_allowed_wrapper_token(argv, j, _) if argv[j] in {"--with", "--from"}
uv_allowed_wrapper_token(argv, j, _) if startswith(argv[j], "--with=")
uv_allowed_wrapper_token(argv, j, _) if startswith(argv[j], "--from=")
uv_allowed_wrapper_token(argv, j, start) if uv_is_flag_value(argv, j, start)

# ---------------------------------------------------------------------------
# Docker: docker.read
# ---------------------------------------------------------------------------

docker_read_subcmds := {"ps", "logs", "info", "inspect", "images", "manifest", "wait"}
docker_compose_read_subcmds := {"ps", "logs", "config", "version", "port"}

bash_argv_has_cap(argv, "docker.read") if {
	count(argv) >= 2
	command_basename(argv[0]) == "docker"
	argv[1] in docker_read_subcmds
}

bash_argv_has_cap(argv, "docker.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "docker"
	argv[1] == "compose"
	argv[2] in docker_compose_read_subcmds
}

# ---------------------------------------------------------------------------
# Kubernetes (`kubectl` / `helm`): k8s.read, k8s.secrets
# ---------------------------------------------------------------------------

kubectl_value_flags := {"-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-l", "--selector"}
kubectl_zero_flags := {"-A", "--all-namespaces"}

kubectl_subcmd_index(argv) := idx if {
	count(argv) >= 2
	command_basename(argv[0]) == "kubectl"
	candidates := [i |
		some i in range_lt(1, count(argv))
		not startswith(argv[i], "-")
		not kubectl_is_flag_value(argv, i)
	]
	count(candidates) > 0
	idx := candidates[0]
	every j in range_lt(1, idx) {
		kubectl_allowed_global_token(argv, j)
	}
}

kubectl_is_flag_value(argv, i) if {
	i >= 2
	argv[i - 1] in kubectl_value_flags
}

kubectl_allowed_global_token(argv, j) if argv[j] in kubectl_zero_flags
kubectl_allowed_global_token(argv, j) if argv[j] in kubectl_value_flags
kubectl_allowed_global_token(argv, j) if kubectl_is_flag_value(argv, j)
kubectl_allowed_global_token(argv, j) if {
	some f in kubectl_value_flags
	startswith(argv[j], sprintf("%s=", [f]))
}

kubectl_arg_targets_secret(arg) if {
	lo := lower(arg)
	regex.match(`(^|,)(?:secrets?|sec)(?:$|/|,|\.)`, lo)
}

kubectl_exposes_secret(argv) if {
	count(argv) >= 2
	command_basename(argv[0]) == "kubectl"
	some a in array.slice(argv, 1, count(argv))
	kubectl_arg_targets_secret(a)
}

kubectl_exposes_secret(argv) if {
	idx := kubectl_subcmd_index(argv)
	argv[idx] == "config"
	count(argv) >= idx + 2
	argv[idx + 1] == "view"
	has_exact_arg(array.slice(argv, idx + 2, count(argv)), {"--raw"})
}

bash_argv_has_cap(argv, "k8s.secrets") if kubectl_exposes_secret(argv)

kubectl_read_subcmds := {"get", "describe", "logs", "top", "explain", "version", "api-resources", "api-versions", "cluster-info"}

bash_argv_has_cap(argv, "k8s.read") if {
	idx := kubectl_subcmd_index(argv)
	argv[idx] in kubectl_read_subcmds
	not kubectl_exposes_secret(argv)
}

bash_argv_has_cap(argv, "k8s.read") if {
	idx := kubectl_subcmd_index(argv)
	argv[idx] == "config"
	count(argv) >= idx + 2
	kubectl_config_read_subcmd(argv[idx + 1])
	not kubectl_exposes_secret(argv)
}

kubectl_config_read_subcmd(sub) if sub in {"view", "current-context"}
kubectl_config_read_subcmd(sub) if startswith(sub, "get-")

bash_argv_has_cap(argv, "k8s.read") if {
	count(argv) >= 2
	command_basename(argv[0]) == "helm"
	argv[1] in {"template", "version", "--version", "help", "--help", "list", "search", "status"}
}

# ---------------------------------------------------------------------------
# Package managers & SSH inspection: brew.read, ssh.read
# ---------------------------------------------------------------------------

brew_read_subcmds := {
	"config", "info", "--repo", "list", "leaves", "outdated",
	"doctor", "--version", "version", "search",
}

bash_argv_has_cap(argv, "brew.read") if {
	count(argv) >= 2
	command_basename(argv[0]) == "brew"
	argv[1] in brew_read_subcmds
}

bash_argv_has_cap(argv, "brew.read") if {
	count(argv) == 2
	command_basename(argv[0]) == "brew"
	argv[1] == "tap"
}

bash_argv_has_cap(argv, "brew.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "brew"
	argv[1] == "upgrade"
	has_exact_arg(array.slice(argv, 2, count(argv)), {"-n", "--dry-run"})
}

bash_argv_has_cap(argv, "ssh.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "ssh"
	argv[1] == "-G"
}

bash_argv_has_cap(argv, "ssh.read") if {
	count(argv) == 2
	command_basename(argv[0]) == "ssh-add"
	argv[1] == "-l"
}

bash_argv_has_cap(argv, "ssh.read") if {
	count(argv) >= 3
	command_basename(argv[0]) == "ssh-keygen"
	argv[1] == "-lf"
}
