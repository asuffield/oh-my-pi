# Authoring Permission Policy Plugins

This guide covers everything needed to build, package, secure, and test an OMP permission policy plugin — whether you are shipping reusable capability classifiers for a tool/CLI or enforcing organization-wide rules.

- Operator overview & configuration: [`docs/permissions.md`](./permissions.md)
- Generated `input`, `data`, decision output, and `omp.*` builtin reference: [`crates/permissions/schemas/README.md`](../crates/permissions/schemas/README.md)

---

## Design Principle: Classify First, Let Operators Decide

Most policy plugins should **classify** calls into named capabilities rather than hard-coding `approve` or `deny` decisions:

1. Put reusable pure predicates and helpers in your own library package (`package omp.lib.<name>`).
2. Put a thin bridge in `package omp.permissions` that emits capability IDs via `capabilities`, `bash_command_capabilities`, and `capability_groups`.
3. Declare those capability IDs in your plugin manifest (`omp.permissions.capabilities`) so operators can map them in `config.yml` with zero Rego:

```yaml
permissions:
  capabilities:
    wrangler.read: approve
    wrangler.secrets: deny
    wrangler.deploy: prompt
```

Only emit direct `deny`, `nudge`, `prompt`, or `approve` rules when your plugin's explicit purpose is to enforce policy out of the box (for example, an internal security guardrail plugin).

---

## 1. Plugin Package Layout & Manifest

A typical policy plugin looks like this:

```text
@acme/omp-wrangler-policy/
├── package.json
└── policies/
    ├── lib.rego            # package omp.lib.wrangler (reusable helpers)
    └── capabilities.rego   # package omp.permissions (thin bridge)
```

Declare your policy paths, capability catalog, optional feature-scoped policies, and plugin settings under the `omp` (or legacy `pi`) field of `package.json`:

```json
{
  "name": "@acme/omp-wrangler-policy",
  "version": "1.0.0",
  "omp": {
    "description": "Permission classifiers for Cloudflare Wrangler",
    "permissions": {
      "policies": ["policies"],
      "capabilities": {
        "wrangler.read": {
          "description": "Read-only Wrangler inspection commands (whoami, deployments, tail)",
          "default": "approve"
        },
        "wrangler.write": {
          "description": "Non-destructive Wrangler mutations (kv, r2, d1 writes)",
          "default": "prompt"
        },
        "wrangler.secrets": {
          "description": "Commands that create, list, or read Wrangler secrets",
          "default": "deny"
        },
        "wrangler.deploy": {
          "description": "Deploying Workers or Pages projects",
          "default": "prompt"
        }
      }
    },
    "features": {
      "strict-prod": {
        "description": "Hard-deny production deploys unless approved per call",
        "default": false,
        "permissions": {
          "policies": ["strict-prod/rules.rego"]
        }
      }
    },
    "settings": {
      "prodEnv": {
        "type": "string",
        "default": "production",
        "description": "Wrangler environment name treated as production"
      },
      "apiToken": {
        "type": "string",
        "secret": true,
        "description": "Never exposed to Rego policies"
      }
    }
  }
}
```

### Manifest & Path Discovery Rules

- **`permissions.policies`**: array of relative file or directory paths from the plugin root. Directories are walked recursively in sorted order for `*.rego` files.
- **Strict root confinement**:
  - Absolute paths and `..` traversals outside the plugin root are rejected.
  - Symlinks resolving outside the plugin root are rejected both at discovery time (`realpath`) and at read time (kernel-enforced `cap-std` confined file opens).
- **Per-layer discovery limits**:
  - Max `4 MiB` per `.rego` file (`50,000` lines, `8,192` columns).
  - Max `256` policy files, `16 MiB` total bytes, `4,096` traversed entries, and directory depth `16` per trust layer.
- **`permissions.capabilities`**: declarative metadata catalog (`description` plus optional advisory `default`: `"approve" | "prompt" | "deny"`). **`default` is informational only** for settings/discovery UI — declaring a capability never auto-approves anything until an operator configures `permissions.capabilities` or writes a rule matching it.
- **`features.<name>.permissions`**: loaded only when that feature is enabled for the plugin.

---

## 2. Package Namespaces & Public Extension Points

All Rego modules must use **Rego v1** (`import rego.v1`).

| Package | Role |
|---|---|
| `package omp.lib.<name>` | Your reusable policy library. Keep it a pure leaf package (no `data.omp.permissions` references) so operators and other plugins can `import data.omp.lib.<name>` without creating evaluation cycles. |
| `package omp.permissions` | Public extension surface. Contribute **only** to the extension points below — do not define local helper rules here, or two plugins with the same helper name (e.g. `is_read`) will conflict at compile time. |
| `package omp.permissions.internal` | Reserved for OMP's bundled evaluation engine. Never define rules in or import from this package. |
| `package omp.lib.cli` | Bundled pure-function CLI/argv helper library maintained by OMP (see [Section 4](#4-using-the-bundled-omplibcli-library)). |

### Public Extension Points in `package omp.permissions`

| Rule | Kind | Purpose |
|---|---|---|
| `capabilities` | `set<string>` | Attach capability IDs to tool, `cfg`, `capability`, or `prelude` calls. |
| `bash_command_capabilities` | `set<[number, string]>` | Attach `[cmd.index, "<cap>"]` pairs to parsed bash commands in `bash_commands`. |
| `capability_groups` | `object<string, set<string>>` | Declare `capability_groups[group_id] contains member_id` aggregate groups (compiled once per bundle with arbitrary nesting depth and cycle safety). |
| `deny` / `nudge` / `prompt` / `approve` | `set<object>` | Shorthand decision rules. |
| `decisions` | `set<object>` | Full decision objects with explicit `"action"` field. |
| `judge_checks` | `set<object>` | Conditional async LLM judge checks (executed only when the rule emits). |
| `launcher_spec` | `object<string, object>` | Declare additional wrapper/launcher binaries for `omp.unwrap_launcher`. |
| `bash_commands` *(read-only)* | `array<object>` | Normalized bash command entries `{index, argv, name, args, glob_indices}`. |
| `bash_analysis` *(read-only)* | `object` | Raw `omp-shell` AST analysis for bash subjects. |

---

## 3. Classifying Bash Commands (`bash_commands` & `bash_command_capabilities`)

**Always** classify bash invocations through `bash_commands` and `bash_command_capabilities` rather than parsing `input.subject.command` directly.

Each element of `bash_commands` has the shape:

```json
{
  "index": 0,
  "argv": ["wrangler", "--env", "staging", "deployments", "list"],
  "name": "wrangler",
  "args": ["--env", "staging", "deployments", "list"],
  "glob_indices": []
}
```

- `name` is already normalized via `cli.command_basename(argv[0])` (path prefixes and `.exe` stripped).
- `mise exec -- <cmd...>` is transparently unwrapped, with `glob_indices` shifted accordingly.
- When you emit `[cmd.index, "<cap>"]` into `bash_command_capabilities`, OMP's core policy automatically enforces all shell safety invariants:
  1. **Single-command eligibility:** positive approval fires only for expansion-free, non-reinterpretable single commands with no pipes, redirections, or command substitutions, and only when every leading env assignment is listed in operator `bash.allowedEnvVars`.
  2. **Cross-plugin compound `&&` safety:** positive capabilities emit on an `&&` chain only when `bash.allowCompoundCommands` is enabled, every clause's leading env vars are allowlisted, and **every** clause matches at least one configured capability (from any built-in, plugin, or user policy). An unclassified clause in a chain can never piggyback on your capability.
  3. **Restrictions always fire:** any clause matching a capability configured as `deny`, `prompt`, `nudge`, or an invalid action always emits — even in mixed chains, when `allowCompoundCommands` is off, or with un-allowlisted leading env vars.

### Example: Library + Capability Bridge

```rego
# policies/lib.rego
package omp.lib.wrangler

import rego.v1
import data.omp.lib.cli

# Strict fail-closed global-flag scan: allowlists only `-e`/`--env` and
# `-c`/`--config` before the subcommand. Unknown global flags or globs return
# `null`, keeping the invocation unclassified (fail-closed).
subcmd_index(cmd) := idx if {
	idx := omp.subcommand_index(
		cmd.argv,
		1,
		{"--help", "-h", "--version", "-v"},
		{"-e", "--env", "-c", "--config"},
		cmd.glob_indices,
	)
	idx != null
}

classify_bash(cmd) := "wrangler.secrets" if {
	idx := subcmd_index(cmd)
	cmd.argv[idx] == "secret"
}

classify_bash(cmd) := "wrangler.read" if {
	idx := subcmd_index(cmd)
	sub := cmd.argv[idx]
	sub in {"whoami", "deployments", "tail"}
	rest := array.slice(cmd.argv, idx + 1, count(cmd.argv))
	not cli.has_flag_arg(rest, {"--output"})
	not cli.has_prefix_flag_arg(rest, "--output=")
}

classify_bash(cmd) := "wrangler.deploy" if {
	idx := subcmd_index(cmd)
	cmd.argv[idx] == "deploy"
}

# Tool classification (e.g. for an MCP or custom tool in the same plugin).
is_tool_read if {
	input.subject.kind == "tool"
	input.subject.name == "wrangler_api"
	object.get(input.args, "method", "") == "GET"
}
```

```rego
# policies/capabilities.rego
package omp.permissions

import rego.v1
import data.omp.lib.wrangler

bash_command_capabilities contains [cmd.index, cap] if {
	some cmd in bash_commands
	cmd.name == "wrangler"
	cap := wrangler.classify_bash(cmd)
}

capabilities contains "wrangler.read" if wrangler.is_tool_read

# Aggregate group so operators can configure `wrangler.all_reads: approve`
# or compose `wrangler.all_reads` into their own `team.read` group (arbitrary depth).
capability_groups["wrangler.all_reads"] contains "wrangler.read"
```

### Security Rules for Classifiers

- **Fail closed on unknown flags and globs.** Use `omp.subcommand_index(...)` (or `omp.parse_argv(...)` + `cli.parsed_has_flag(...)`) so unknown global options or globbed flag positions (`tool * status`) never resolve to a `.read` capability.
- **Strictly isolate secrets and destructive operations.** If a command exposes secrets (e.g. `auth token`, `config get api_key`, `--show-token`) or mutates/destroys state (`--force`, `--hard`, `-o file`), emit **only** the stricter capability (`<domain>.secrets` / `<domain>.destructive`), never also `<domain>.read` or `<domain>.write`.
- **Use a consistent naming scheme:** `<domain>.read`, `<domain>.write`, `<domain>.check`, `<domain>.secrets`, `<domain>.destructive` (or `<domain>.<action>` for distinct operations like `wrangler.deploy`).

---

## 4. Using the Bundled `omp.lib.cli` Library

Import `data.omp.lib.cli` in any plugin library or policy for battle-tested argv/flag helpers:

| Function | Behavior |
|---|---|
| `cli.command_basename(exe)` | Strips POSIX `/` or Windows `\` path prefixes and a trailing `.exe` suffix. |
| `cli.parsed_has_flag(parsed, targets)` | Pairs with `omp.parse_argv(...)`; returns `true` on `parsed.glob_option` (fail-closed), an exact flag match, or a GNU `--prefix` abbreviation (`count(flag) >= 3`). |
| `cli.parsed_has_exact_flag(parsed, targets)` | Exact-only variant of `parsed_has_flag` (still fails closed on `parsed.glob_option`, no GNU `--prefix` abbreviation). |
| `cli.prior_double_dash(args, idx)` | `true` when `"--"` appears in `args` before index `idx`. |
| `cli.has_short_flag(args, ch)` | `true` when a short-flag cluster (single `-`, not `--`, before `"--"`) contains `ch` (e.g. `-rf` matches `"f"`, `-- -f` does not). |
| `cli.has_flag_arg(args, wanted)` | `--`-aware exact match: returns `true` when an arg before `"--"` is in `wanted`. |
| `cli.has_prefix_flag_arg(args, prefix)` | `--`-aware prefix match: returns `true` when an arg before `"--"` starts with `prefix`. |
| `cli.has_exact_arg(args, wanted)` | Exact match across all elements of `args`, including after `"--"` (useful when checking literal targets like `git checkout -- .`). |
| `cli.has_prefix_arg(args, prefix)` | Prefix match across all elements of `args`, including after `"--"`. |
| `cli.is_secret_key_name(s)` | Case-insensitive regex match for secret-looking key names (`token\|secret\|key\|password\|oauth\|cred\|auth`). |

Example pairing `omp.parse_argv` with `omp.lib.cli` for a wrapper command:

```rego
package omp.lib.mywrapper

import rego.v1
import data.omp.lib.cli

has_exec_flag(cmd) if {
	parsed := omp.parse_argv(cmd.argv, 1, {"value_opts": ["-C", "--dir"]}, cmd.glob_indices)
	cli.parsed_has_flag(parsed, {"-e", "--exec"})
}
```

---

## 5. Extending Launcher Unwrapping (`launcher_spec`)

OMP's reinterpretable-execution detector unwraps standard command launchers (`env`, `sudo`, `timeout`, `nice`, `nohup`, etc.) before checking whether the inner command executes arbitrary code (like `sh -c` or `python -c`).

If your organization uses a custom wrapper binary (e.g. `with-aws-role --profile dev <cmd...>`), declare it in `launcher_spec` so OMP sees through it:

```rego
package omp.permissions

import rego.v1

launcher_spec["with-aws-role"] := {
	"value_opts": ["-p", "--profile", "-r", "--region"],
	"skip_assignments": false,
}
```

Supported fields on a `launcher_spec` entry (all optional):

| Field | Type | Description |
|---|---|---|
| `value_opts` | `array<string>` | Flags that consume the next argument as their value (e.g. `["-u", "--user"]`). |
| `reject_long` | `array<string>` | Long flags that immediately mark the invocation as reinterpretable/unsafe (e.g. `["--shell"]`). |
| `reject_short` | `string` | Short-flag characters that immediately mark the invocation as reinterpretable (e.g. `"si"`). |
| `skip_assignments` | `boolean` | Skip leading `NAME=VALUE` words after launcher options (as `env` and `sudo` do). |
| `skip_positionals` | `number` | Number of positional arguments to skip before the inner command (e.g. `1` for `timeout <duration> <cmd>`). |
| `allow_standalone_dash` | `boolean` | Treat a standalone `-` as an option rather than the inner command (as `env -` does). |

---

## 6. Emitting Direct Decisions, Prompts, Nudges & Judge Checks

When your plugin intentionally enforces a rule (rather than only classifying capabilities), contribute to `deny`, `nudge`, `prompt`, `approve`, or `judge_checks` in `package omp.permissions`:

- **Always namespace `rule_id`** with your plugin prefix (e.g. `"acme.wrangler.no_prod_deploy"`).
- **Priority offsets**: custom rules default to priority `900` for `deny` (optional `"priority"` offset clamped to `[-49, 49]` → `[851, 949]`) and `700` for `prompt`/`nudge`/`approve` (offset clamped to `[-49, 99]` → `[651, 799]`). Within a band, stricter actions break ties (`deny > prompt > nudge > approve`).
- **Actionable `deny` / `nudge`**: include `reason`, `directions`, and optional `suggested_tool` (check `"<tool>" in input.available_tools` before redirecting to a tool).
- **Nudges**: set a stable `nudge_key`. After one nudge, `nudge_key` appears in `input.nudges` (reset on compaction) and Rust's loop-breaker escalates a repeat nudge to `prompt` automatically.
- **Custom prompts & grants**: return `"prompt": { "cacheable": false, "options": [{ "id": "...", "label": "...", "always_label": "...", "grant": { "scope": "session", "key": "...", "fact": { ... } }, "always_grant": { "scope": "persistent", "key": "...", "fact": { ... } } }] }` and match chosen grants via `some g in input.grants` in a companion `approve` rule.
- **Async LLM judge checks**: emit into `judge_checks` only after cheap Rego pre-filters match (the judge runs asynchronously only when the rule emits):

```rego
package omp.permissions

import rego.v1

judge_checks contains {
	"id": "acme.eval_secrets",
	"question": "Does this eval snippet attempt to read or exfiltrate credentials?",
	"threshold": 0.8,
	"on_match": {
		"action": "deny",
		"rule_id": "acme.eval_secrets_denied",
		"reason": "Blocked potential credential access in eval.",
	},
} if {
	input.subject.kind == "tool"
	input.subject.name == "eval"
	omp.pcre_match(`(TOKEN|SECRET|AWS_|id_rsa)`, "i", object.get(input.args, "code", ""))
}
```

---

## 7. Reading Plugin Settings Safely

Non-secret plugin settings configured in OMP are injected into Rego `data`, keyed by the plugin's package name:

- **`data.authority.plugins["<plugin-name>"]`** — operator/global lockfile settings only (never modified by project overrides).
- **`data.config.plugins["<plugin-name>"]`** (and shorthand alias **`data.plugins["<plugin-name>"]`**) — merged settings (global + project overrides in the project layer; equal to `authority` in the operator layer).

### Secret Scrubbing & Trust Rules

- Any setting declared with `"secret": true` in `omp.settings` is **stripped before data enters Rust** and never exists in `data.authority.plugins` or `data.config.plugins`.
- Project-installed plugins can never read global lockfile secrets by omitting `"secret": true` from a project manifest: global settings are always scrubbed against the owning user manifest.
- **Security guideline:** when writing a rule that can loosen authorization (such as emitting a positive capability or `approve`), read `data.authority.plugins["<plugin-name>"]` rather than `data.config.plugins[...]` if project overrides should not be able to widen what gets approved. Use `object.get(...)` with safe defaults because plugin settings are an open JSON object.

```rego
prod_env := object.get(
	object.get(data.authority.plugins, "@acme/omp-wrangler-policy", {}),
	"prodEnv",
	"production",
)
```

---

## 8. Trust Boundaries & Programmatic Inline Policies

### User vs. Project Plugins

- **User-scoped plugins** load into the **operator** engine. Project `disabled` or `features` overrides and same-name project installations cannot hide or shadow a user plugin's policies.
- **Project-scoped plugins** load **only** into the **project** engine, which is combined with the operator engine via `tighten_only` (`approve < {prompt, nudge} < deny`):
  - A project plugin can ship policy libraries, tighten operator approvals to `prompt`/`nudge`/`deny`, or convert an operator `nudge` into a direct `prompt`.
  - A project plugin can **never** weaken an operator `deny`, `prompt`, or `nudge` into `approve`.
  - If a project plugin's `.rego` fails to load or compile, the operator engine still evaluates normally and combines with a fail-closed project error, so an operator `deny` is never downgraded.

### Registering Inline Policies from TypeScript Extensions

TypeScript extensions can register Rego modules dynamically during initialization via `ExtensionAPI.registerPolicy`:

```ts
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

export default function myExtension(pi: ExtensionAPI) {
	pi.registerPolicy?.({
		id: "acme-wrangler:block-prod-delete",
		source: `
package omp.permissions
import rego.v1

deny contains {
	"rule_id": "acme.no_prod_delete",
	"reason": "Deleting production resources is blocked.",
} if {
	some cmd in bash_commands
	cmd.name == "wrangler"
	"delete" in cmd.args
	"production" in cmd.args
}
`,
	});
}
```

- `registerPolicy` validates Rego v1 syntax immediately via `validateRegoPolicy` and throws on syntax errors.
- Inline modules automatically inherit the registering extension's `user` or `project` provenance (verified against both logical and canonical symlink paths) and are automatically unregistered when the extension runner disposes.
- Prefer static `.rego` files in `omp.permissions.policies` whenever possible — they work with `opa check`, require no TypeScript runtime code, and participate in static plugin discovery.

---

## 9. Testing, Validation & Common Pitfalls

### Validating with `opa check --strict`

OMP validates bundled policies with `opa check --strict` against `crates/permissions/schemas/input.schema.json` and `crates/permissions/schemas/omp-capabilities.json`. Because OPA's `--capabilities` flag replaces (rather than extends) OPA's default builtin list, merge `omp-capabilities.json` into `opa capabilities --current` first:

```bash
tmpdir=$(mktemp -d)
mkdir -p "$tmpdir/schemas"
cp crates/permissions/schemas/input.schema.json "$tmpdir/schemas/input.json"
jq -s '.[0].builtins += .[1].builtins | .[0]' \
  <(opa capabilities --current) \
  crates/permissions/schemas/omp-capabilities.json \
  > "$tmpdir/capabilities.json"

opa check --strict \
  --schema "$tmpdir/schemas" \
  --capabilities "$tmpdir/capabilities.json" \
  crates/permissions/policies \
  path/to/your-plugin/policies
```

Include `crates/permissions/policies` on the command line so `omp.lib.cli`, `bash_commands`, and the extension points in `package omp.permissions` resolve cleanly under `--strict`.

### Testing Runtime Behavior & Debugging with `explain`

You can test your plugin end-to-end in TypeScript with `PermissionService` (see `packages/coding-agent/test/permissions/plugin-policies.test.ts` for full examples) or inspect why a decision won using `service.explain(request, options)` (which returns both layers' decisions, winning `rule_id`s, detected capabilities, and captured `print(...)` diagnostics).

For quick local iteration against a live session, load your plugin's `.rego` directory directly with `--policy`:

```bash
omp --policy ./policies
```

### Rego v1 & Regorus Pitfalls

- **Always declare `import rego.v1`.** OMP configures `regorus` with Rego v0 disabled.
- **Stay well under the 50 ms default timeout and 64-frame nesting limit.** Avoid deep Rego helper call chains or scanning large arrays recursively in Rego; use the Rust builtins (`omp.subcommand_index`, `omp.parse_argv`, `omp.unwrap_launcher`, `omp.glob_star`, `omp.pcre_match`, `omp.path_within`).
- **Keep `omp.lib.<name>` acyclic.** Never import `data.omp.permissions` from a library module that `package omp.permissions` imports — Regorus will treat mutual package imports as a cyclic evaluation error.
- **Comprehension heads cannot contain bare arithmetic in Rego v1.** Bind a variable in the body instead: `[shifted | some g in xs; g >= 3; shifted := g - 3]`, not `[g - 3 | ...]`.
- **Closed schema objects reject typos.** Misspelling a field on `input` or `input.subject` fails schema checking. Open objects (`input.args`, `input.grants[_].fact`, `data.config.plugins`, `data.config.capabilities`) accept arbitrary keys — access optional fields with `object.get(...)`.
- **`print(...)` does not write to stderr.** `regorus` captures prints into diagnostics so TUI rendering is never corrupted; inspect them via `explain(...)`.
