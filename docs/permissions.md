# Permissions System

OMP authorizes every tool call, bash command, `cfg://` write, `computer.control` capability, `eval` prelude, Cursor direct write, speculative launch, and ACP permission gate through a single Rego policy runtime in `crates/permissions` (`omp-permissions`), powered by `regorus`, `omp-shell`, and `redb`.

For the generated Rego `input`, `data`, decision output, and `omp.*` builtin reference, see [`crates/permissions/schemas/README.md`](../crates/permissions/schemas/README.md) (regenerated via `bun scripts/gen-permissions-docs.ts`).
For a full guide to building, packaging, and testing permission policy plugins, see [`docs/permission-plugins.md`](./permission-plugins.md).

---

## Quick Start: Zero-Rego Capabilities

Built-in and plugin capability classifiers tag commands with capability IDs (such as `git.read` or `rust.check`) without imposing decisions on their own. You can map any capability ID to an action in `~/.omp/agent/config.yml` without writing Rego:

```yaml
permissions:
  capabilities:
    fs.read: approve
    git.read: approve
    git.destructive: deny
    rust.check: approve
    go.check: approve
    k8s.secrets:
      action: deny
      reason: "Reading Kubernetes secrets via kubectl is disabled."
    git.push:
      action: nudge
      nudge_key: git_push_verify
      reason: "About to push commits to a remote repository."
      directions: "Verify git status, diff, and tests first. Repeat git push to request approval."
```

Each entry in `permissions.capabilities` accepts:
- A shorthand string: `"approve"`, `"deny"`, or `"prompt"`.
- A structured object: `{ action: "approve" | "deny" | "prompt" | "nudge", reason?, directions?, suggested_tool?, nudge_key?, prompt? }`.

---

## Configuration & Discovery

### Settings

| Setting | Type | Default | Description |
|---|---|---|---|
| `permissions.policies` | `string[]` | `[]` | Extra operator `.rego` file or directory paths (read from operator/grant-authority config only). |
| `permissions.capabilities` | `Record<string, CapabilityPolicyValue>` | `{}` | Maps capability IDs to `"approve" \| "deny" \| "prompt"` or a decision object. |
| `permissions.executionTimeoutMs` | `number` | `50` | Per-evaluation Rego execution timeout in milliseconds (clamped `5..5000`). |

### CLI Flag

- `--policy <path>` (repeatable): loads additional operator `.rego` files or directories for the session, appended to `permissions.policies`.

### Policy Directories

Policies (`*.rego`, sorted recursively) are discovered automatically from:
- **Operator layer:** `~/.omp/agent/policies/`, `permissions.policies` / `--policy` paths, and user-scoped plugins/extensions.
- **Project layer:** `<cwd>/.omp/policies/` and project-scoped plugins/extensions.

### Commands

- `/forget-approvals` clears all persistent grants in `<agentDir>/permissions.redb` (and legacy `approval-cache.db` if present) and all in-memory session grants.

---

## Trust Layers & Precedence

Each request is evaluated in up to two isolated Rego engines and merged by Rust (`crates/permissions/src/combiner.rs`) using an **operator-wins (`tighten_only`)** lattice:

- **Operator engine:** bundled policies, `~/.omp/agent/policies/`, `--policy` paths, user-scoped plugins/extensions. `data.config` and `data.authority` both reflect operator settings.
- **Project engine** (when project policies, plugins, or settings exist): bundled policies, `<cwd>/.omp/policies/`, project-scoped plugins/extensions. `data.config` has merged project settings; `data.authority` still holds operator settings.

**Security rank:** `approve (0) < {prompt, nudge} (1) < deny (2)`.
- The project layer may tighten an operator decision (e.g. `approve` → `prompt`/`nudge`/`deny`, or suppress an operator `nudge` into a direct `prompt`), and can **never** weaken an operator `deny`, `prompt`, or `nudge` into `approve`.
- If a project `.rego` file fails to load or compile, the operator engine still evaluates normally and combines with a fail-closed project error, so a broken project policy can never downgrade an operator `deny`.

### Priority Bands Within a Layer

Within a single layer, the candidate with the highest `priority * 100 + action_weight` wins (stricter action breaks ties within a band):

| Priority | Source |
|---|---|
| `950` | Hard denies: tool hint `policy: deny`, `tools.approval` `deny` |
| `851–949` | Custom `deny` rules (default `900`), capability `deny` (`851`) |
| `900` | `bashInterceptor`, `bash.patterns` deny, `cfg://` without a UI |
| `850` | Fail-closed invalid action, ACP pre-approved bypass, `toolInterceptor` deny |
| `800` | Restricted folders |
| `651–799` | Custom non-deny rules (default `700`) |
| `650` | `permissions.capabilities` non-deny |
| `600` | Forced tool-hint prompt/allow, `bash.patterns` prompt, critical bash patterns |
| `500` | Tool hint prompt/allow, `bash.patterns` allow, `cfg://` session grant |
| `400` | `tools.approval` prompt/allow, `cfg://` prompt |
| `350` | `computer.control` prompt |
| `300` | Active grants chosen in earlier prompts (`input.grants`) |
| `200` | Approval-mode defaults (`default`, `cached`, `yolo`, etc.) |

### Post-Combine Invariants (Enforced in Rust)

1. **Provider safety checks:** if `provider_safety_checks` is non-empty and the action is not `deny`, the decision is forced to an uncacheable `prompt` (`override: true`, `options: []`).
2. **Nudge loop-breaker:** if the decision is `nudge` and its `nudge_key` is already in the session's nudge store, the runtime escalates it to `prompt`.

---

## Built-in Bash Capabilities

`crates/permissions/policies/bash_capabilities.rego` provides **26 built-in bash capability IDs** that opt in via `permissions.capabilities` or custom Rego rules:

| Group | Capability IDs | Notes |
|---|---|---|
| Aggregate | `builtin.read` | Matches every built-in `*.read` capability (`fs.read`, `shell.read`, `git.read`, `gh.read`, `glab.read`, `docker.read`, `k8s.read`, `brew.read`, `ssh.read`). Stricter per-capability rules (e.g. `k8s.read: prompt`, `docker.read: deny`) still override `builtin.read: approve`. |
| Aggregate | `builtin.check` | Matches every built-in `*.check` capability (`go.check`, `rust.check`, `js.check`, `python.check`). |
| Aggregate | `builtin.secrets` | Matches every built-in `*.secrets` capability (`gh.secrets`, `glab.secrets`, `js.secrets`, `k8s.secrets`). |
| Aggregate | `builtin.destructive` | Matches every built-in destructive capability (`fs.delete`, `git.destructive`). |
| Aggregate | `builtin.remote_read` | Matches built-in remote/network read capabilities (`gh.read`, `glab.read`, `k8s.read`, `net.dns`). |
| Aggregate | `builtin.write` | Matches local non-destructive write capabilities (`fs.write`, `git.write`). |
| Aggregate | `builtin.remote_write` | Matches remote non-destructive write capabilities (`git.push`, `gh.write`, `glab.write`). |
| Filesystem / shell / net | `fs.read`, `fs.write`, `fs.delete`, `shell.read`, `net.dns` | `fs.read` excludes `sort -o`/`--output`; `shell.read` includes `bash`/`sh`/`zsh -n`. |
| Git | `git.read`, `git.write`, `git.push`, `git.destructive` | Rejects unsafe global flags (`-c`, `--git-dir`, `--exec-path`, etc.); isolates destructive ops (`clean`, `reset --hard/--merge`, force/delete/`+ref` `push`, `branch -D/-f/-M`, `tag -d/-f`, `checkout -f/--/.`, worktree `restore`, `stash drop/clear/pop`, `worktree remove -f`); excludes `rebase -x/-i`, `clone -c/-u`, `apply --unsafe-paths`, and credential/alias config reads. |
| GitHub / GitLab | `gh.read`, `gh.write`, `gh.secrets`, `glab.read`, `glab.write`, `glab.secrets` | `gh.secrets` covers `auth token` / `auth status -t`; `glab.write` excludes `--push`; `glab.secrets` covers `auth status -t` and secret `config get` keys. |
| Toolchains | `go.check`, `rust.check`, `js.check`, `js.secrets`, `python.check` | Covers `go` (incl. `mise exec --`, excludes `go get`/`env -w/-u`), `cargo`/`rustfmt --check`/`rustup target list`, `bun`/`oxlint`/`oxfmt --check`/`tsc --noEmit`/`node -v/-c`/`npm`/`yarn`, and `pytest`/`pyright`/`ruff` (via `uv run`/`uvx`). `js.secrets` isolates secret `npm config get` keys. |
| Infra / misc | `docker.read`, `k8s.read`, `k8s.secrets`, `brew.read`, `ssh.read` | `k8s.secrets` isolates `secret`/`secrets`/`sec`/`secrets.v1` and `kubectl config view --raw`; `ssh.read` covers `ssh -G`, `ssh-add -l`, `ssh-keygen -lf`. |

### Security Invariants

- **Clean single commands only:** single-command capabilities fire only on expansion-free, non-reinterpretable commands (`is_simple_allow_eligible`) with no redirections/pipes/substitutions, and only when every leading env assignment is listed in operator `bash.allowedEnvVars`.
- **Strict isolation:** secret-exposing or destructive invocations emit only their stricter capability (`*.secrets`, `git.destructive`, `fs.delete`), never `.read`/`.write`.
- **Compound `&&` safety:** positive capabilities emit on an `&&` chain only when `compound_clauses_eligible` holds **and** every clause has at least one configured capability in `permissions.capabilities` (preventing an unconfigured clause from piggybacking on an approved capability). Any clause whose capability is configured as `deny`, `prompt`, or `nudge` always emits.

---

## Authoring Custom Rego Policies

Custom policies use Rego v1 (`import rego.v1`) in `package omp.permissions` and add objects to any of the extension sets: `approve`, `deny`, `prompt`, `nudge`, `decisions`, `capabilities`, or `judge_checks`.

### Example 1: Git Push Guard (Deny + Nudge + Session Grant)

```rego
package omp.permissions

import rego.v1

is_git_push if {
	input.subject.kind == "bash"
	argv := input.subject.analysis.single.argv
	argv[0] == "git"
	argv[1] == "push"
}

has_git_push_grant if {
	some g in input.grants
	g.fact.kind == "git_push_session"
	g.fact.cwd == input.cwd
}

git_push_prompt := {
	"cacheable": false,
	"options": [{
		"id": "git_push_session",
		"label": sprintf("Allow `git push` in %s for this session", [input.cwd]),
		"grant": {
			"scope": "session",
			"key": sprintf("git_push:%s", [input.cwd]),
			"fact": {"kind": "git_push_session", "cwd": input.cwd},
		},
	}],
}

# 1. Hard deny force-pushes to main/master (beats any session grant).
deny contains {
	"rule_id": "user.git_no_force_main",
	"reason": "Force-pushing to main/master is forbidden.",
	"directions": "Create a feature branch and open a PR instead.",
} if {
	is_git_push
	argv := input.subject.analysis.single.argv
	some flag in argv
	flag in {"--force", "-f", "--force-with-lease"}
	some arg in argv
	arg in {"main", "master", "origin/main", "origin/master"}
}

# 2. Auto-approve once the user selected the session grant.
approve contains {"rule_id": "user.git_push_session_granted"} if {
	is_git_push
	has_git_push_grant
}

# 3. Nudge once per session (reset on compaction) before prompting.
nudge contains {
	"rule_id": "user.git_push_nudge",
	"nudge_key": "git_push_verify",
	"reason": "About to push commits to a remote repository.",
	"directions": "Confirm git status, diff, and tests passed. Repeat git push to ask the user.",
	"prompt": git_push_prompt,
} if {
	is_git_push
	not has_git_push_grant
	not "git_push_verify" in input.nudges
}

# 4. Prompt after the nudge has been seen.
prompt contains {
	"rule_id": "user.git_push_prompt",
	"reason": "Remote git push requires approval.",
	"prompt": git_push_prompt,
} if {
	is_git_push
	not has_git_push_grant
	"git_push_verify" in input.nudges
}
```

### Example 2: Redirect `curl` to `read` & Prompt on Sensitive Paths

```rego
package omp.permissions

import rego.v1

deny contains {
	"rule_id": "user.curl_use_read",
	"reason": "Direct curl fetch blocked.",
	"directions": "Use the `read` tool with the URL instead.",
	"suggested_tool": "read",
} if {
	input.subject.kind == "bash"
	"read" in input.available_tools
	argv := input.subject.analysis.single.argv
	argv[0] == "curl"
	not has_curl_write_flag(argv)
}

has_curl_write_flag(argv) if {
	some arg in argv
	arg in {"-X", "--request", "-d", "--data", "--data-raw", "-F", "--form", "-T", "--upload-file"}
}

prompt contains {
	"rule_id": "user.sensitive_path",
	"override": true,
	"reason": sprintf("Sensitive path access: %s", [t.path]),
	"prompt": {"cacheable": false, "options": []},
} if {
	some t in input.targets
	t.path != ""
	is_sensitive_path(t.path)
}

is_sensitive_path(p) if omp.glob_star("*/.env*", p)
is_sensitive_path(p) if omp.path_within(sprintf("%s/.ssh", [input.home_dir]), p)
```

### Custom `omp.*` Builtins

- `omp.glob_star(pattern, text)` — O(n) anchored case-sensitive `*`-only glob match.
- `omp.pcre_match(pattern, flags, text)` — `fancy_regex` match with bounded cache; returns `false` on invalid syntax or backtrack limit.
- `omp.path_within(root, candidate)` — canonical, separator-bounded path containment check.
- `omp.parse_argv(argv, start_index, opts, glob_indices)` — POSIX/GNU getopt parser returning `{flags, glob_option, next_index}`.
- `omp.unwrap_launcher(argv, glob_indices, launcher_specs)` — nested launcher unwrapper returning `{rejected, offset}`.
- `omp.subcommand_index(argv, start_index, zero_flags, value_flags, glob_indices)` — strict fail-closed subcommand scanner that skips only allowlisted global flags (including `--flag=val`) and returns the subcommand index or `null` on unknown flags or glob-options.

---

## Grants & Nudges

- **Persistent grants:** stored in `<agentDir>/permissions.redb` (pure-Rust `redb` B-tree, opened/transacted/dropped per operation with bounded lock retry for multi-process safety). On first boot, existing rows from legacy `<agentDir>/approval-cache.db` are migrated once into `permissions.redb` (leaving `approval-cache.db` untouched).
- **Session grants:** held in memory per session ID inside `PermissionRuntime` and surfaced to Rego in `input.grants`.
- **Nudges:** tracked per session in `input.nudges` and automatically cleared on session compaction.

---

## Plugin Policy Libraries & Extensions

See [`docs/permission-plugins.md`](./permission-plugins.md) for the complete plugin authoring guide (manifest layout, `package omp.lib.<name>` design, `omp.lib.cli`, `launcher_spec`, secret scrubbing, trust boundaries, and `opa check` validation).

Plugins can declare Rego policy modules and capability catalogs in their manifest (`permissions: { policies?, capabilities? }`):
- **User-scoped plugins** load into the operator layer; **project-scoped plugins** load only into the project layer (`tighten_only`).
- Non-secret plugin settings are exposed in `data.authority.plugins[<name>]` and `data.config.plugins[<name>]`; any setting marked `secret: true` is scrubbed before entering Rust.
- Extensions can also register inline `.rego` modules programmatically via `ExtensionAPI.registerPolicy({ id, source })`, inheriting the extension's user/project trust scope.

### Classifying Bash Commands (`bash_commands` & `bash_command_capabilities`)

Plugins and custom policies that classify bash invocations by `argv` should emit `[cmd.index, "<capability>"]` pairs into `bash_command_capabilities` over `bash_commands` instead of inspecting `input.subject` directly:

```rego
package omp.permissions

import rego.v1

bash_command_capabilities contains [cmd.index, "wrangler.read"] if {
	some cmd in bash_commands
	cmd.name == "wrangler"
	idx := omp.subcommand_index(cmd.argv, 1, {}, {"--env", "-e"}, cmd.glob_indices)
	idx != null
	cmd.argv[idx] in {"whoami", "deployments", "tail"}
}
```

Each entry in `bash_commands` provides `{index, argv, name, args, glob_indices}` (with `mise exec -- <cmd...>` transparently unwrapped and `glob_indices` shifted accordingly). Internal bundled rules and local helpers live in `package omp.permissions.internal` so they cannot collide with user or plugin helper names in `package omp.permissions`.

The core policy (`permissions.rego`) automatically bridges `bash_command_capabilities` into `capabilities` while enforcing:
- **Single-command eligibility:** positive approval requires `is_simple_allow_eligible` and allowlisted leading env vars (`bash.allowedEnvVars`).
- **Cross-policy compound `&&` safety:** positive capabilities emit on an `&&` chain only when `compound_clauses_eligible` holds, every clause's leading env vars are allowlisted, and **every** clause has at least one configured capability (from any built-in, plugin, or user policy).
- **Restrictions always fire:** any clause matching a capability configured as `deny`, `prompt`, `nudge`, or an invalid action always emits, even in mixed chains or with un-allowlisted leading env vars.

Plugins and users can also define aggregate capability groups via Rego v1 ref-head partial sets (`capability_groups["<group>"] contains "<member>"`) — Rust computes the full transitive closure once at bundle compile time (arbitrary nesting depth, cycle-safe) and supplies the pre-expanded `input.capability_policies` map and `input.permitted_capabilities` list to policy evaluation.

### Bundled CLI Helper Library (`package omp.lib.cli`)

Plugins and custom policies can import the bundled pure-function helper library via `import data.omp.lib.cli`:

- `cli.command_basename(exe)` — strips POSIX `/` or Windows `\` path prefixes and a trailing `.exe` suffix.
- `cli.parsed_has_flag(parsed, targets)` — pairs with `omp.parse_argv(...)`; returns `true` on `parsed.glob_option` (fail-closed), an exact flag match, or a GNU `--prefix` abbreviation (`count(flag) >= 3`).
- `cli.parsed_has_exact_flag(parsed, targets)` — exact-only variant (fails closed on `parsed.glob_option`, no GNU `--prefix` abbreviation).
- `cli.prior_double_dash(args, idx)` — `true` when `"--"` appears in `args` before index `idx`.
- `cli.has_short_flag(args, ch)` — `true` when a short-flag cluster (single `-`, not `--`, before `"--"`) contains `ch`.
- `cli.has_flag_arg(args, wanted)` / `cli.has_prefix_flag_arg(args, prefix)` — `--`-aware exact/prefix match over arguments before `"--"`.
- `cli.has_exact_arg(args, wanted)` / `cli.has_prefix_arg(args, prefix)` — exact/prefix match across all elements of `args` (including after `"--"`).
- `cli.is_secret_key_name(s)` — case-insensitive match for secret-looking key names (`token|secret|key|password|oauth|cred|auth`).
