package omp.permissions

import rego.v1

# Reinterpretable-execution and launcher/interpreter flag policy.
#
# Launchers are declared via sparse partial object rules (`launcher_spec[name]`)
# so user and plugin policies can extend them declaratively. Command-specific
# dangerous flags are expressed as plain Rego rules over `omp.parse_argv(...)`.

# ---------------------------------------------------------------------------
# Extensible launcher table (commands that wrap and invoke another command)
# ---------------------------------------------------------------------------

launcher_spec["-"] := {}
launcher_spec["nohup"] := {}
launcher_spec["command"] := {}
launcher_spec["builtin"] := {}
launcher_spec["noglob"] := {}
launcher_spec["nocorrect"] := {}
launcher_spec["busybox"] := {}

launcher_spec["env"] := {
	"value_opts": ["-a", "--argv0", "-u", "--unset", "-C", "--chdir", "-P", "--env0-from"],
	"reject_long": ["--split-string"],
	"reject_short": "S",
	"skip_assignments": true,
	"allow_standalone_dash": true,
}

launcher_spec["sudo"] := {
	"value_opts": [
		"-u", "-g", "-C", "-D", "-h", "-p", "-R", "-r", "-T", "-t", "-U",
		"--user", "--group", "--close-from", "--chdir", "--host", "--prompt",
		"--chroot", "--role", "--command-timeout", "--type", "--other-user",
	],
	"reject_long": ["--shell", "--login"],
	"reject_short": "si",
	"skip_assignments": true,
}

launcher_spec["doas"] := {"value_opts": ["-u", "-C"], "skip_assignments": true}
timeout_launcher_spec := {"value_opts": ["-s", "--signal", "-k", "--kill-after"], "skip_positionals": 1}
launcher_spec["timeout"] := timeout_launcher_spec
launcher_spec["gtimeout"] := timeout_launcher_spec
launcher_spec["nice"] := {"value_opts": ["-n", "--adjustment"]}
launcher_spec["time"] := {"value_opts": ["-o", "--output", "-f", "--format"]}
launcher_spec["stdbuf"] := {"value_opts": ["-i", "-o", "-e", "--input", "--output", "--error"]}
launcher_spec["exec"] := {"value_opts": ["-a"]}

posix_shells := {
	"sh", "bash", "zsh", "dash", "ash", "ksh", "ksh93", "mksh", "pdksh", "csh",
	"tcsh", "fish", "rbash", "osh", "ysh", "nu",
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

strip_exe_suffix(s) := substring(s, 0, count(s) - 4) if {
	endswith(lower(s), ".exe")
} else := s

command_basename(exe) := strip_exe_suffix(parts[count(parts) - 1]) if {
	parts := regex.split(`[/\\]`, exe)
}

is_python_bin(name) if {
	regex.match(`^python(?:\d+(?:\.\d+)*)?$`, name)
}

can_glob_expand_to_option(arg) if {
	regex.match(`^[-*?[]`, arg)
}

has_non_posix_control(s) if {
	regex.match("[\n\r;&|<>`$()]", s)
}

# True when `parsed` (from `omp.parse_argv`) hit a glob-option or any flag in
# `targets` (with GNU `--prefix` abbreviation matching for `--` flags).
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

# Exact-only variant (no GNU `--prefix` abbreviation, e.g. `git` global flags).
parsed_has_exact_flag(parsed, _) if parsed.glob_option

parsed_has_exact_flag(parsed, targets) if {
	some f in parsed.flags
	f in targets
}

pwsh_exec_flags := {"command", "commandwithargs", "cmd", "cwa", "encodedcommand", "enc", "ec"}

pwsh_flag_name(arg) := lower(split(split(substring(arg, 1, count(arg) - 1), ":")[0], "=")[0]) if {
	startswith(arg, "-")
}

pwsh_is_file_flag(arg) if {
	flag := pwsh_flag_name(arg)
	flag != ""
	startswith("file", flag)
}

pwsh_is_exec_flag(arg) if {
	flag := pwsh_flag_name(arg)
	flag != ""
	some f in pwsh_exec_flags
	startswith(f, flag)
}

pwsh_exec_limit(argv, offset) := file_indices[0] if {
	file_indices := [i | some i, arg in argv; i > offset; pwsh_is_file_flag(arg)]
	count(file_indices) > 0
} else := count(argv)
# ---------------------------------------------------------------------------
# Entry point: `is_reinterpretable_argv(argv, glob_indices)`
# Kept intentionally flat (max 2 call frames) for Regorus's nesting limit.
# ---------------------------------------------------------------------------

is_reinterpretable_argv(argv, glob_indices) if {
	unwrap := omp.unwrap_launcher(argv, glob_indices, launcher_spec)
	unwrap.rejected
}

is_reinterpretable_argv(argv, glob_indices) if {
	unwrap := omp.unwrap_launcher(argv, glob_indices, launcher_spec)
	not unwrap.rejected
	unwrap.offset < count(argv)
	unwrap.offset in glob_indices
}

is_reinterpretable_argv(argv, glob_indices) if {
	unwrap := omp.unwrap_launcher(argv, glob_indices, launcher_spec)
	not unwrap.rejected
	offset := unwrap.offset
	offset < count(argv)
	not offset in glob_indices
	name := lower(command_basename(argv[offset]))
	unwrapped_command_reinterpretable(argv, offset, name, glob_indices)
}

# 1. Always-reinterpretable builtins/launchers (`eval`, `xargs`).
unwrapped_command_reinterpretable(_, _, name, _) if name in {"eval", "xargs"}

# 2. POSIX shells (`sh -c`, `bash -c`, ...).
posix_shell_parse_opts := {
	"value_opts": ["-o", "+o", "-O", "+O", "--rcfile", "--init-file"],
	"stop_at_positional": true,
	"allow_plus_options": true,
}

unwrapped_command_reinterpretable(argv, offset, name, glob_indices) if {
	name in posix_shells
	parsed := omp.parse_argv(argv, offset + 1, posix_shell_parse_opts, glob_indices)
	parsed_has_flag(parsed, {"-c", "--command"})
}

# 3. PowerShell (`pwsh` / `powershell`).
unwrapped_command_reinterpretable(argv, offset, name, _) if {
	name in {"pwsh", "powershell"}
	limit := pwsh_exec_limit(argv, offset)
	some i, arg in argv
	i > offset
	i < limit
	pwsh_is_exec_flag(arg)
}

# Windows PowerShell defaults a bare positional arg to -Command; pwsh treats it as -File.
unwrapped_command_reinterpretable(argv, offset, "powershell", _) if {
	limit := pwsh_exec_limit(argv, offset)
	some i, arg in argv
	i > offset
	i < limit
	not startswith(arg, "-")
}

# 4. Windows `cmd.exe` (`/c`, `/k`, `/r`).
unwrapped_command_reinterpretable(argv, offset, "cmd", _) if {
	some i, arg in argv
	i > offset
	regex.match(`(?i)^/[ckr]`, arg)
}

# 5. `git` global flags, pack subcommands, subcommand exec flags, submodule/bisect.
git_global_parse_opts := {
	"value_opts": ["-C", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--list-cmds"],
	"stop_at_positional": true,
	"skip_glob_positional": false,
}

git_global_exec_flags := {"-c", "--config-env", "--exec-path", "--upload-pack", "--receive-pack"}

git_pack_subcommands := {
	"clone", "fetch", "pull", "ls-remote", "push", "archive", "remote",
	"send-pack", "fetch-pack", "receive-pack", "upload-pack",
}

git_subcommand_exec_flags := {
	"clone": {"-c", "-u", "--config"},
	"ls-remote": {"-u"},
	"rebase": {"-x", "--exec"},
	"push": {"--exec"},
	"send-pack": {"--exec"},
	"archive": {"--exec"},
	"difftool": {"-x", "-t", "--extcmd", "--tool"},
	"mergetool": {"-x", "-t", "--extcmd", "--tool"},
	"grep": {"-O", "--open-files-in-pager"},
	"instaweb": {"-d", "--httpd"},
	"filter-branch": {
		"--env-filter", "--tree-filter", "--index-filter", "--parent-filter",
		"--msg-filter", "--commit-filter", "--tag-name-filter",
		"--subdirectory-filter", "--setup",
	},
	"send-email": {"--sendmail-cmd", "--to-cmd", "--cc-cmd"},
}

git_subcommand_value_opts := {
	"grep": ["-e", "-f"],
}

git_nested_exec_subcommands := {
	"submodule": "foreach",
	"bisect": "run",
}

unwrapped_command_reinterpretable(argv, offset, "git", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, git_global_parse_opts, glob_indices)
	parsed_has_exact_flag(parsed, git_global_exec_flags)
}

unwrapped_command_reinterpretable(argv, offset, "git", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, git_global_parse_opts, glob_indices)
	not parsed_has_exact_flag(parsed, git_global_exec_flags)
	parsed.next_index < count(argv)
	parsed.next_index in glob_indices
}

unwrapped_command_reinterpretable(argv, offset, "git", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, git_global_parse_opts, glob_indices)
	sub_idx := parsed.next_index
	sub_idx < count(argv)
	argv[sub_idx] in git_pack_subcommands
	sub_parsed := omp.parse_argv(argv, sub_idx + 1, {}, glob_indices)
	parsed_has_flag(sub_parsed, {"--upload-pack", "--receive-pack"})
}

unwrapped_command_reinterpretable(argv, offset, "git", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, git_global_parse_opts, glob_indices)
	sub_idx := parsed.next_index
	sub_idx < count(argv)
	sub := argv[sub_idx]
	targets := git_subcommand_exec_flags[sub]
	vopts := object.get(git_subcommand_value_opts, sub, [])
	sub_parsed := omp.parse_argv(argv, sub_idx + 1, {"value_opts": vopts}, glob_indices)
	parsed_has_flag(sub_parsed, targets)
}

positional_matches_or_glob(argv, start, opts, glob_indices, _) if {
	parsed := omp.parse_argv(argv, start, opts, glob_indices)
	parsed.glob_option
}

positional_matches_or_glob(argv, start, opts, glob_indices, _) if {
	parsed := omp.parse_argv(argv, start, opts, glob_indices)
	parsed.next_index < count(argv)
	parsed.next_index in glob_indices
}

positional_matches_or_glob(argv, start, opts, glob_indices, target) if {
	parsed := omp.parse_argv(argv, start, opts, glob_indices)
	parsed.next_index < count(argv)
	argv[parsed.next_index] == target
}

# Kept flat (instead of calling `positional_matches_or_glob`) to stay under Regorus's nesting limit.
unwrapped_command_reinterpretable(argv, offset, "git", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, git_global_parse_opts, glob_indices)
	sub_idx := parsed.next_index
	sub_idx < count(argv)
	git_nested_exec_subcommands[argv[sub_idx]]
	sub_parsed := omp.parse_argv(argv, sub_idx + 1, {"stop_at_positional": true, "skip_glob_positional": false}, glob_indices)
	sub_parsed.glob_option
}

unwrapped_command_reinterpretable(argv, offset, "git", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, git_global_parse_opts, glob_indices)
	sub_idx := parsed.next_index
	sub_idx < count(argv)
	git_nested_exec_subcommands[argv[sub_idx]]
	sub_parsed := omp.parse_argv(argv, sub_idx + 1, {"stop_at_positional": true, "skip_glob_positional": false}, glob_indices)
	sub_parsed.next_index < count(argv)
	sub_parsed.next_index in glob_indices
}

unwrapped_command_reinterpretable(argv, offset, "git", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, git_global_parse_opts, glob_indices)
	sub_idx := parsed.next_index
	sub_idx < count(argv)
	target := git_nested_exec_subcommands[argv[sub_idx]]
	sub_parsed := omp.parse_argv(argv, sub_idx + 1, {"stop_at_positional": true, "skip_glob_positional": false}, glob_indices)
	sub_parsed.next_index < count(argv)
	argv[sub_parsed.next_index] == target
}

# 6. `go` (`-toolexec`, `-exec`, `-vettool`).
go_global_parse_opts := {
	"value_opts": ["-C", "--C"],
	"stop_at_positional": true,
	"skip_glob_positional": false,
	"stop_on_unknown_option": true,
}

go_subcommand_exec_flags := {
	"build": {"-toolexec", "--toolexec"},
	"install": {"-toolexec", "--toolexec"},
	"test": {"-toolexec", "--toolexec", "-exec", "--exec"},
	"run": {"-toolexec", "--toolexec", "-exec", "--exec"},
	"vet": {"-toolexec", "--toolexec", "-vettool", "--vettool"},
}

unwrapped_command_reinterpretable(argv, offset, "go", glob_indices) if {
	omp.parse_argv(argv, offset + 1, go_global_parse_opts, glob_indices).glob_option
}

unwrapped_command_reinterpretable(argv, offset, "go", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, go_global_parse_opts, glob_indices)
	parsed.next_index < count(argv)
	parsed.next_index in glob_indices
}

unwrapped_command_reinterpretable(argv, offset, "go", glob_indices) if {
	parsed := omp.parse_argv(argv, offset + 1, go_global_parse_opts, glob_indices)
	sub_idx := parsed.next_index
	sub_idx < count(argv)
	targets := go_subcommand_exec_flags[argv[sub_idx]]
	sub_parsed := omp.parse_argv(argv, sub_idx + 1, {}, glob_indices)
	parsed_has_flag(sub_parsed, targets)
}

# 7. `find` / `gfind` (`-exec`, `-execdir`, `-ok`, `-okdir`).
find_exec_flags := {"-exec", "-execdir", "-ok", "-okdir"}

unwrapped_command_reinterpretable(argv, offset, name, _) if {
	name in {"find", "gfind"}
	some i, arg in argv
	i > offset
	arg in find_exec_flags
}

unwrapped_command_reinterpretable(argv, offset, name, glob_indices) if {
	name in {"find", "gfind"}
	some i, arg in argv
	i > offset
	i in glob_indices
	can_glob_expand_to_option(arg)
}

# 8. `deno eval`.
deno_global_parse_opts := {
	"value_opts": ["-c", "--config", "--import-map", "--lock", "--ext", "-L", "--log-level", "--env-file"],
	"stop_at_positional": true,
	"skip_glob_positional": false,
	"stop_after_dash_dash": true,
}

unwrapped_command_reinterpretable(argv, offset, "deno", glob_indices) if {
	positional_matches_or_glob(argv, offset + 1, deno_global_parse_opts, glob_indices, "eval")
}

# 9. `tar` / `gtar` (legacy bundled key `I`/`F` and exec flags).
unwrapped_command_reinterpretable(argv, offset, name, _) if {
	name in {"tar", "gtar"}
	offset + 1 < count(argv)
	first_arg := argv[offset + 1]
	not startswith(first_arg, "-")
	regex.match(`[IF]`, first_arg)
}

# 10. Extensible flag-based interpreter/utility table (`reinterpret_flag_spec[name]`).
tar_flag_spec := {
	"opts": {"value_opts": ["-f", "-C"]},
	"flags": {
		"-I", "-F", "--to-command", "--checkpoint-action", "--use-compress-program",
		"--rsh-command", "--info-script", "--new-volume-script", "--rmt-command",
	},
}
node_exec_flags := {"-e", "-p", "-r", "--eval", "--print", "--require", "--import", "--loader", "--experimental-loader", "--preload"}
node_parse_opts := {"value_opts": ["-C", "--conditions", "--input-type", "--env-file"], "stop_at_positional": true}
lua_parse_opts := {"value_opts": ["-l"], "stop_at_positional": true}
rg_parse_opts := {"value_opts": ["-e", "-f", "-g", "-t", "-T", "--regexp", "--file", "--glob", "--iglob", "--type", "--type-not"]}

reinterpret_flag_spec["tar"] := tar_flag_spec
reinterpret_flag_spec["gtar"] := tar_flag_spec
reinterpret_flag_spec["node"] := {"opts": node_parse_opts, "flags": node_exec_flags}
reinterpret_flag_spec["nodejs"] := {"opts": node_parse_opts, "flags": node_exec_flags}
reinterpret_flag_spec["bun"] := {
	"opts": {"value_opts": ["-C", "--conditions", "--env-file", "--cwd", "--config"], "stop_at_positional": true},
	"flags": node_exec_flags,
}
reinterpret_flag_spec["ruby"] := {
	"opts": {"value_opts": ["-r", "-I", "-C", "-E"], "stop_at_positional": true},
	"flags": {"-e", "--eval"},
}
reinterpret_flag_spec["perl"] := {
	"opts": {"value_opts": ["-I", "-M", "-m"], "stop_at_positional": true},
	"flags": {"-e", "-E"},
}
reinterpret_flag_spec["php"] := {
	"opts": {"value_opts": ["-d", "-c", "-z"], "stop_at_positional": true},
	"flags": {"-r", "-R", "-B", "-E"},
}
reinterpret_flag_spec["lua"] := {"opts": lua_parse_opts, "flags": {"-e"}}
reinterpret_flag_spec["luajit"] := {"opts": lua_parse_opts, "flags": {"-e"}}
reinterpret_flag_spec["osascript"] := {"opts": lua_parse_opts, "flags": {"-e"}}
reinterpret_flag_spec["rg"] := {"opts": rg_parse_opts, "flags": {"--pre"}}
reinterpret_flag_spec["ripgrep"] := {"opts": rg_parse_opts, "flags": {"--pre"}}
reinterpret_flag_spec["sort"] := {"opts": {}, "flags": {"--compress-program"}}
reinterpret_flag_spec["gsort"] := {"opts": {}, "flags": {"--compress-program"}}

unwrapped_command_reinterpretable(argv, offset, name, glob_indices) if {
	spec := reinterpret_flag_spec[name]
	parsed := omp.parse_argv(argv, offset + 1, spec.opts, glob_indices)
	parsed_has_flag(parsed, spec.flags)
}

unwrapped_command_reinterpretable(argv, offset, name, glob_indices) if {
	is_python_bin(name)
	parsed := omp.parse_argv(argv, offset + 1, {"value_opts": ["-W", "-X", "-m", "-Q"], "stop_at_positional": true}, glob_indices)
	parsed_has_flag(parsed, {"-c"})
}

# `jq` has no shell-exec flag, but a glob before the filter could expand to an option.
unwrapped_command_reinterpretable(argv, offset, "jq", glob_indices) if {
	omp.parse_argv(argv, offset + 1, {"stop_at_positional": true}, glob_indices).glob_option
}

# 11. Commands not in dedicated handlers above: embedded POSIX shell invocation
#     or generic `-c`/`-e`/`--command`/`--eval` paired with shell metacharacters.
dedicated_reinterpretable_commands := {
	"eval", "xargs", "pwsh", "powershell", "cmd", "git", "go", "find", "gfind", "deno",
	"tar", "gtar", "jq",
}

has_dedicated_reinterpretable_handler(name) if name in dedicated_reinterpretable_commands
has_dedicated_reinterpretable_handler(name) if reinterpret_flag_spec[name]
has_dedicated_reinterpretable_handler(name) if name in posix_shells
has_dedicated_reinterpretable_handler(name) if is_python_bin(name)

unwrapped_command_reinterpretable(argv, offset, name, glob_indices) if {
	not has_dedicated_reinterpretable_handler(name)
	some i, arg in argv
	i > offset
	lower(command_basename(arg)) in posix_shells
	parsed := omp.parse_argv(argv, i + 1, posix_shell_parse_opts, glob_indices)
	parsed_has_flag(parsed, {"-c", "--command"})
}

unwrapped_command_reinterpretable(argv, offset, name, _) if {
	not has_dedicated_reinterpretable_handler(name)
	some i, arg in argv
	i > offset
	is_generic_reinterpret_flag_arg(arg)
	some j, other in argv
	j > offset
	has_non_posix_control(other)
}

is_generic_reinterpret_flag_arg(arg) if {
	regex.match(`^(?:-[^-]*[ce]|--(?:command|eval)(?:=|$))`, arg)
}

is_generic_reinterpret_flag_arg(arg) if {
	regex.match(`\s(?:-[^-\s]*[ce]|--(?:command|eval))(?:[=\s]|$)`, arg)
}
