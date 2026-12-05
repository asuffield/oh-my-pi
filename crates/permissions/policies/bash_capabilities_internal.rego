package omp.permissions.internal

import rego.v1
import data.omp.lib.cli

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

core_cap_commands := (fs_read_commands | shell_read_commands) | {
	"sort", "command", "mkdir", "touch", "mktemp", "rm", "rmdir",
	"bash", "sh", "zsh", "dig", "nslookup", "host",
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

cap_core_cmd(cmd, _) := "fs.read" if cmd in fs_read_commands

cap_core_cmd("sort", argv) := "fs.read" if {
	args := array.slice(argv, 1, count(argv))
	not cli.has_short_flag(args, "o")
	not cli.has_exact_arg(args, {"--output"})
	not cli.has_prefix_arg(args, "--output=")
}

cap_core_cmd("command", argv) := "fs.read" if {
	count(argv) >= 2
	argv[1] in {"-v", "-V"}
}

cap_core_cmd(cmd, _) := "fs.write" if cmd in {"mkdir", "touch", "mktemp"}

cap_core_cmd(cmd, _) := "fs.delete" if cmd in {"rm", "rmdir"}

shell_read_commands := {
	"echo", "printf", "true", "false", "uname", "date", "man", "infocmp",
	"ps", "pgrep", "pstree", "pidwait", "sleep",
}

cap_core_cmd(cmd, _) := "shell.read" if cmd in shell_read_commands

cap_core_cmd(cmd, argv) := "shell.read" if {
	cmd in {"bash", "sh", "zsh"}
	count(argv) >= 2
	argv[1] == "-n"
}

cap_core_cmd(cmd, argv) := "net.dns" if {
	cmd in {"dig", "nslookup", "host"}
	count(argv) >= 2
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

git_subcmd_index(argv, globs) := idx if {
	idx := omp.subcommand_index(argv, 1, git_safe_global_zero_arg, {"-C"}, globs)
	idx != null
}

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
	cli.has_exact_arg(args, {"-h", "--help"})
}

# --- git.destructive ---

git_is_destructive("clean", args) if not git_is_help(args)

git_is_destructive("reset", args) if {
	not git_is_help(args)
	cli.has_exact_arg(args, {"--hard", "--merge"})
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	cli.has_exact_arg(args, {"-f", "--force", "--force-with-lease", "--force-if-includes", "--delete", "-d", "--mirror", "--prune"})
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	cli.has_short_flag(args, "f")
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	cli.has_prefix_arg(args, "--force-with-lease=")
}

git_is_destructive("push", args) if {
	not git_is_help(args)
	some a in args
	startswith(a, "+")
}

git_is_destructive("branch", args) if {
	not git_is_help(args)
	cli.has_exact_arg(args, {"-D", "-f", "--force", "-M"})
}

git_is_destructive("branch", args) if {
	not git_is_help(args)
	some flag in {"D", "f", "M"}
	cli.has_short_flag(args, flag)
}

git_is_destructive("tag", args) if {
	not git_is_help(args)
	cli.has_exact_arg(args, {"-d", "--delete", "-f", "--force"})
}

git_is_destructive("tag", args) if {
	not git_is_help(args)
	some flag in {"d", "f"}
	cli.has_short_flag(args, flag)
}

git_is_destructive("checkout", args) if {
	not git_is_help(args)
	cli.has_exact_arg(args, {"-f", "--force", "--", "."})
}

git_is_destructive("checkout", args) if {
	not git_is_help(args)
	cli.has_short_flag(args, "f")
}

git_is_destructive("restore", args) if {
	not git_is_help(args)
	not git_restore_staged_only(args)
}

git_restore_staged_only(args) if {
	cli.has_exact_arg(args, {"--staged", "-S"})
	not cli.has_exact_arg(args, {"--worktree", "-W"})
	not cli.has_short_flag(args, "W")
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
	cli.has_exact_arg(args, {"-f", "--force"})
}

git_is_destructive("worktree", args) if {
	not git_is_help(args)
	count(args) >= 2
	args[0] == "remove"
	cli.has_short_flag(args, "f")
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
	not cli.has_exact_arg(args, {"-d", "--delete"})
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
	not cli.has_exact_arg(args, git_branch_mutation_flags)
	not cli.has_prefix_arg(args, "--set-upstream-to=")
	every flag in {"d", "D", "m", "M", "c", "C", "f", "u"} {
		not cli.has_short_flag(args, flag)
	}
	# Any positional arg without `--list`/`-l` creates a new branch.
	git_branch_is_listing(args)
}

git_branch_is_listing(args) if cli.has_exact_arg(args, {"-l", "--list"})

git_branch_is_listing(args) if {
	every a in args {
		startswith(a, "-")
	}
}

git_is_read("tag", args) if count(args) == 0

git_is_read("tag", args) if {
	not git_is_destructive("tag", args)
	cli.has_exact_arg(args, {"-l", "--list"})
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
	not cli.has_exact_arg(args, {"-f", "--force", "--discard-changes"})
	not cli.has_short_flag(args, "f")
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
	not cli.has_exact_arg(args, {"-x", "--exec", "-i", "--interactive"})
	not cli.has_prefix_arg(args, "--exec=")
	not cli.has_short_flag(args, "x")
	not cli.has_short_flag(args, "i")
}

git_is_write("clone", args) if {
	not git_is_help(args)
	not cli.has_exact_arg(args, {"-c", "--config", "-u", "--upload-pack"})
	not cli.has_prefix_arg(args, "--config=")
	not cli.has_prefix_arg(args, "--upload-pack=")
	not cli.has_short_flag(args, "c")
	not cli.has_short_flag(args, "u")
}

git_is_write("apply", args) if {
	not git_is_help(args)
	not cli.has_exact_arg(args, {"--unsafe-paths"})
}

git_is_write("worktree", args) if {
	not git_is_help(args)
	count(args) >= 1
	args[0] in {"add", "prune", "remove"}
	not git_is_destructive("worktree", args)
}

# --- Emit git capabilities (mutually exclusive per invocation) ---

cap_git_cmd(argv, _) := "git.read" if {
	count(argv) == 2
	argv[1] in {"--version", "-v", "--help", "-h", "help"}
}

cap_git_cmd(argv, globs) := "git.destructive" if {
	idx := git_subcmd_index(argv, globs)
	git_is_destructive(argv[idx], array.slice(argv, idx + 1, count(argv)))
}

cap_git_cmd(argv, globs) := "git.read" if {
	idx := git_subcmd_index(argv, globs)
	args := array.slice(argv, idx + 1, count(argv))
	not git_is_destructive(argv[idx], args)
	git_is_read(argv[idx], args)
}

cap_git_cmd(argv, globs) := "git.write" if {
	idx := git_subcmd_index(argv, globs)
	args := array.slice(argv, idx + 1, count(argv))
	not git_is_destructive(argv[idx], args)
	not git_is_read(argv[idx], args)
	git_is_write(argv[idx], args)
}

cap_git_cmd(argv, globs) := "git.push" if {
	idx := git_subcmd_index(argv, globs)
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
	cli.command_basename(argv[0]) == "gh"
	argv[1] == "auth"
	argv[2] == "token"
}

gh_shows_token(argv) if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "gh"
	argv[1] == "auth"
	argv[2] == "status"
	cli.has_exact_arg(array.slice(argv, 3, count(argv)), {"-t", "--show-token"})
}

gh_shows_token(argv) if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "gh"
	argv[1] == "auth"
	argv[2] == "status"
	cli.has_short_flag(array.slice(argv, 3, count(argv)), "t")
}

cap_gh_cmd(argv) := "gh.secrets" if gh_shows_token(argv)

cap_gh_cmd(argv) := "gh.read" if count(argv) == 1

cap_gh_cmd(argv) := "gh.read" if {
	count(argv) >= 2
	argv[1] in {"--help", "-h", "help", "--version", "version", "search"}
}

cap_gh_cmd(argv) := "gh.read" if {
	count(argv) >= 3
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

cap_gh_cmd(argv) := "gh.read" if {
	count(argv) >= 3
	[argv[1], argv[2]] in gh_read_pairs
}

gh_write_pairs := {
	["pr", "create"], ["pr", "edit"], ["pr", "ready"], ["pr", "comment"],
	["issue", "create"], ["issue", "edit"], ["issue", "comment"],
}

cap_gh_cmd(argv) := "gh.write" if {
	count(argv) >= 3
	[argv[1], argv[2]] in gh_write_pairs
}

# ---------------------------------------------------------------------------
# GitLab CLI (`glab`): glab.read, glab.write, glab.secrets
# ---------------------------------------------------------------------------

glab_exposes_secret(argv) if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "glab"
	argv[1] == "auth"
	argv[2] == "status"
	cli.has_exact_arg(array.slice(argv, 3, count(argv)), {"-t", "--show-token"})
}

glab_exposes_secret(argv) if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "glab"
	argv[1] == "auth"
	argv[2] == "status"
	cli.has_short_flag(array.slice(argv, 3, count(argv)), "t")
}

glab_exposes_secret(argv) if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "glab"
	argv[1] == "config"
	argv[2] == "get"
	some a in array.slice(argv, 3, count(argv))
	cli.is_secret_key_name(a)
}

cap_glab_cmd(argv) := "glab.secrets" if glab_exposes_secret(argv)

cap_glab_cmd(argv) := "glab.read" if count(argv) == 1

cap_glab_cmd(argv) := "glab.read" if {
	count(argv) >= 2
	argv[1] in {"--help", "-h", "help", "--version", "version"}
}

cap_glab_cmd(argv) := "glab.read" if {
	count(argv) >= 3
	not glab_exposes_secret(argv)
	cli.has_exact_arg(array.slice(argv, 1, count(argv)), {"--help", "-h"})
}

cap_glab_cmd(argv) := "glab.read" if {
	count(argv) >= 3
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

cap_glab_cmd(argv) := "glab.read" if {
	count(argv) >= 3
	[argv[1], argv[2]] in glab_read_pairs
}

cap_glab_cmd(argv) := "glab.read" if {
	count(argv) >= 4
	argv[1] == "container-registry"
	argv[3] == "list"
}

glab_write_pairs := {
	["mr", "create"], ["mr", "update"], ["mr", "note"],
	["issue", "create"], ["issue", "update"], ["issue", "note"],
}

cap_glab_cmd(argv) := "glab.write" if {
	count(argv) >= 3
	[argv[1], argv[2]] in glab_write_pairs
	args := array.slice(argv, 3, count(argv))
	not cli.has_exact_arg(args, {"--help", "-h", "--push"})
	not cli.has_prefix_arg(args, "--push=")
}

# ---------------------------------------------------------------------------
# Go toolchain: go.check
# ---------------------------------------------------------------------------

go_check_subcmds := {"test", "vet", "build", "list", "doc", "help", "version"}
go_check_mod_subcmds := {"tidy", "verify", "graph", "why", "download"}

cap_go_cmd(argv) := "go.check" if {
	cli.command_basename(argv[0]) in {"gofmt", "golangci-lint", "goimports", "gofumpt"}
}

cap_go_cmd(argv) := "go.check" if {
	count(argv) >= 2
	cli.command_basename(argv[0]) == "go"
	argv[1] in go_check_subcmds
}

cap_go_cmd(argv) := "go.check" if {
	count(argv) >= 2
	cli.command_basename(argv[0]) == "go"
	argv[1] == "env"
	args := array.slice(argv, 2, count(argv))
	not cli.has_short_flag(args, "w")
	not cli.has_short_flag(args, "u")
}

cap_go_cmd(argv) := "go.check" if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "go"
	argv[1] == "mod"
	argv[2] in go_check_mod_subcmds
}

cap_go_cmd(argv) := "go.check" if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "go"
	argv[1] == "work"
	argv[2] == "sync"
}

cap_go_cmd(argv) := "go.check" if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "go"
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

cap_rust_cmd(argv) := "rust.check" if {
	count(argv) >= 2
	cli.command_basename(argv[0]) == "cargo"
	argv[1] in cargo_check_subcmds
}

cap_rust_cmd(argv) := "rust.check" if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "cargo"
	argv[1] == "nextest"
	argv[2] in {"run", "list"}
}

cap_rust_cmd(argv) := "rust.check" if {
	count(argv) >= 2
	cli.command_basename(argv[0]) == "rustfmt"
	cli.has_exact_arg(array.slice(argv, 1, count(argv)), {"--check"})
}

cap_rust_cmd(argv) := "rust.check" if {
	count(argv) >= 3
	cli.command_basename(argv[0]) == "rustup"
	argv[1] == "target"
	argv[2] == "list"
}

# ---------------------------------------------------------------------------
# JS/TS toolchain (bun / npm / yarn / node / tsc / oxlint / oxfmt): js.check, js.secrets
# ---------------------------------------------------------------------------

# Skip leading `--cwd=...` or `--cwd <dir>` on `bun`.
bun_cmd_index(argv, globs) := idx if {
	idx := omp.subcommand_index(argv, 1, {}, {"--cwd"}, globs)
	idx != null
}

js_safe_script_prefixes := ["check", "fmt", "lint", "typecheck", "test"]

is_js_safe_script_name(name) if {
	some p in js_safe_script_prefixes
	startswith(name, p)
}

js_tool_is_check(tool, _) if tool == "oxlint"

js_tool_is_check("oxfmt", args) if cli.has_exact_arg(args, {"--check"})

js_tool_is_check(tool, args) if {
	tool in {"tsc", "tsgo"}
	cli.has_exact_arg(args, {"--noEmit"})
}

cap_js_cmd(cmd, argv, _) := "js.check" if {
	js_tool_is_check(cmd, array.slice(argv, 1, count(argv)))
}

cap_js_cmd(cmd, argv, _) := "js.check" if {
	cmd in {"bunx", "npx"}
	count(argv) >= 2
	js_tool_is_check(argv[1], array.slice(argv, 2, count(argv)))
}

cap_js_cmd("bun", argv, globs) := "js.check" if {
	idx := bun_cmd_index(argv, globs)
	argv[idx] in {"test", "check", "build", "version", "--version"}
}

cap_js_cmd("bun", argv, globs) := "js.check" if {
	idx := bun_cmd_index(argv, globs)
	argv[idx] == "x"
	count(argv) >= idx + 2
	js_tool_is_check(argv[idx + 1], array.slice(argv, idx + 2, count(argv)))
}

cap_js_cmd("bun", argv, globs) := "js.check" if {
	idx := bun_cmd_index(argv, globs)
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

cap_js_cmd("node", argv, _) := "js.check" if {
	count(argv) >= 2
	argv[1] in {"-v", "--version", "--check", "-c"}
}

cap_js_cmd("npx", argv, _) := "js.check" if {
	count(argv) >= 2
	argv[1] in {"-v", "--version"}
}

npm_config_exposes_secret(argv) if {
	count(argv) >= 4
	cli.command_basename(argv[0]) == "npm"
	argv[1] == "config"
	argv[2] == "get"
	some a in array.slice(argv, 3, count(argv))
	cli.is_secret_key_name(a)
}

cap_js_cmd("npm", argv, _) := "js.secrets" if npm_config_exposes_secret(argv)

cap_js_cmd("npm", argv, _) := "js.check" if {
	count(argv) >= 2
	argv[1] in {"-v", "--version", "help", "--help", "view", "test"}
}

cap_js_cmd("npm", argv, _) := "js.check" if {
	count(argv) >= 3
	argv[1] == "config"
	argv[2] in {"ls", "list"}
}

cap_js_cmd("npm", argv, _) := "js.check" if {
	count(argv) >= 3
	argv[1] == "config"
	argv[2] == "get"
	not npm_config_exposes_secret(argv)
}

cap_js_cmd("yarn", argv, _) := "js.check" if {
	count(argv) >= 2
	argv[1] in {"lint", "test"}
}

cap_js_cmd("yarn", argv, _) := "js.check" if {
	count(argv) >= 3
	argv[1] in {"run", "--silent"}
	argv[2] in {"lint", "test"}
}

cap_js_cmd("yarn", argv, _) := "js.check" if {
	count(argv) >= 3
	js_tool_is_check(argv[1], array.slice(argv, 2, count(argv)))
}

# ---------------------------------------------------------------------------
# Python toolchain (pytest / ruff / pyright / uv): python.check
# ---------------------------------------------------------------------------

python_tool_is_check(tool, _) if tool in {"pytest", "pyright"}

python_tool_is_check("ruff", args) if {
	count(args) >= 1
	args[0] == "check"
	not cli.has_exact_arg(args, {"--fix", "--fix-only", "--unsafe-fixes"})
}

python_tool_is_check("ruff", args) if {
	count(args) >= 2
	args[0] == "format"
	cli.has_exact_arg(array.slice(argv_tail(args), 0, count(args) - 1), {"--check"})
}

argv_tail(args) := array.slice(args, 1, count(args))

python_tool_is_check(tool, args) if {
	tool in {"python", "python3"}
	count(args) >= 2
	args[0] == "-m"
	args[1] in {"unittest", "pytest"}
}

cap_python_cmd(cmd, argv, _) := "python.check" if {
	python_tool_is_check(cmd, array.slice(argv, 1, count(argv)))
}

cap_python_cmd("uv", argv, _) := "python.check" if {
	count(argv) >= 2
	argv[1] in {"--version", "version", "--help", "help"}
}

cap_python_cmd("uv", argv, globs) := "python.check" if {
	count(argv) >= 3
	argv[1] == "run"
	tool_idx := omp.subcommand_index(argv, 2, {}, {"--with", "--from"}, globs)
	tool_idx != null
	python_tool_is_check(argv[tool_idx], array.slice(argv, tool_idx + 1, count(argv)))
}

cap_python_cmd("uvx", argv, globs) := "python.check" if {
	count(argv) >= 2
	tool_idx := omp.subcommand_index(argv, 1, {}, {"--with", "--from"}, globs)
	tool_idx != null
	python_tool_is_check(argv[tool_idx], array.slice(argv, tool_idx + 1, count(argv)))
}

# ---------------------------------------------------------------------------
# Docker: docker.read
# ---------------------------------------------------------------------------

docker_read_subcmds := {"ps", "logs", "info", "inspect", "images", "manifest", "wait"}
docker_compose_read_subcmds := {"ps", "logs", "config", "version", "port"}

cap_docker_cmd(argv) := "docker.read" if {
	count(argv) >= 2
	argv[1] in docker_read_subcmds
}

cap_docker_cmd(argv) := "docker.read" if {
	count(argv) >= 3
	argv[1] == "compose"
	argv[2] in docker_compose_read_subcmds
}

# ---------------------------------------------------------------------------
# Kubernetes (`kubectl` / `helm`): k8s.read, k8s.secrets
# ---------------------------------------------------------------------------

kubectl_value_flags := {"-n", "--namespace", "--context", "--cluster", "--user", "--kubeconfig", "-l", "--selector"}
kubectl_zero_flags := {"-A", "--all-namespaces"}

kubectl_subcmd_index(argv, globs) := idx if {
	idx := omp.subcommand_index(argv, 1, kubectl_zero_flags, kubectl_value_flags, globs)
	idx != null
}

kubectl_arg_targets_secret(arg) if {
	lo := lower(arg)
	regex.match(`(^|,)(?:secrets?|sec)(?:$|/|,|\.)`, lo)
}

kubectl_exposes_secret(argv, _) if {
	count(argv) >= 2
	cli.command_basename(argv[0]) == "kubectl"
	some a in array.slice(argv, 1, count(argv))
	kubectl_arg_targets_secret(a)
}

kubectl_exposes_secret(argv, globs) if {
	idx := kubectl_subcmd_index(argv, globs)
	argv[idx] == "config"
	count(argv) >= idx + 2
	argv[idx + 1] == "view"
	cli.has_exact_arg(array.slice(argv, idx + 2, count(argv)), {"--raw"})
}

cap_k8s_cmd("kubectl", argv, globs) := "k8s.secrets" if kubectl_exposes_secret(argv, globs)

kubectl_read_subcmds := {"get", "describe", "logs", "top", "explain", "version", "api-resources", "api-versions", "cluster-info"}

cap_k8s_cmd("kubectl", argv, globs) := "k8s.read" if {
	idx := kubectl_subcmd_index(argv, globs)
	argv[idx] in kubectl_read_subcmds
	not kubectl_exposes_secret(argv, globs)
}

cap_k8s_cmd("kubectl", argv, globs) := "k8s.read" if {
	idx := kubectl_subcmd_index(argv, globs)
	argv[idx] == "config"
	count(argv) >= idx + 2
	kubectl_config_read_subcmd(argv[idx + 1])
	not kubectl_exposes_secret(argv, globs)
}

kubectl_config_read_subcmd(sub) if sub in {"view", "current-context"}
kubectl_config_read_subcmd(sub) if startswith(sub, "get-")

cap_k8s_cmd("helm", argv, _) := "k8s.read" if {
	count(argv) >= 2
	argv[1] in {"template", "version", "--version", "help", "--help", "list", "search", "status"}
}

# ---------------------------------------------------------------------------
# Package managers & SSH inspection: brew.read, ssh.read
# ---------------------------------------------------------------------------

brew_read_subcmds := {
	"config", "info", "--repo", "list", "leaves", "outdated",
	"doctor", "--version", "version", "search",
}

cap_brew_cmd(argv) := "brew.read" if {
	count(argv) >= 2
	argv[1] in brew_read_subcmds
}

cap_brew_cmd(argv) := "brew.read" if {
	count(argv) == 2
	argv[1] == "tap"
}

cap_brew_cmd(argv) := "brew.read" if {
	count(argv) >= 3
	argv[1] == "upgrade"
	cli.has_exact_arg(array.slice(argv, 2, count(argv)), {"-n", "--dry-run"})
}

cap_ssh_cmd("ssh", argv) := "ssh.read" if {
	count(argv) >= 3
	argv[1] == "-G"
}

cap_ssh_cmd("ssh-add", argv) := "ssh.read" if {
	count(argv) == 2
	argv[1] == "-l"
}

cap_ssh_cmd("ssh-keygen", argv) := "ssh.read" if {
	count(argv) >= 3
	argv[1] == "-lf"
}
