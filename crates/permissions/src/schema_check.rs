//! Static AST-based validation of Rego `input.*` and `data.*` references
//! against the bundled JSON Schemas (`schemas/input.schema.json` and
//! `schemas/data.schema.json`) and optional plugin manifest settings.

use std::{collections::HashMap, sync::LazyLock};

use regorus::Engine;
use serde_json::Value;

use crate::{
	builtins::register_omp_extensions,
	types::{DiagnosticSeverity, PluginSchemaContext, PolicyDiagnostic, PolicyError},
};

static INPUT_SCHEMA: LazyLock<Value> = LazyLock::new(|| {
	serde_json::from_str(include_str!("../schemas/input.schema.json"))
		.expect("bundled input.schema.json must be valid JSON")
});

static DATA_SCHEMA: LazyLock<Value> = LazyLock::new(|| {
	serde_json::from_str(include_str!("../schemas/data.schema.json"))
		.expect("bundled data.schema.json must be valid JSON")
});

#[derive(Debug, Clone, PartialEq, Eq)]
enum PathSeg {
	Field(String),
	Index,
}

#[derive(Debug, Clone)]
struct RootedPath {
	root:     RootKind,
	segments: Vec<PathSeg>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootKind {
	Input,
	Data,
}

/// Validate a Rego policy module's `input.*` and `data.*` references against
/// the bundled JSON Schemas (and optional plugin manifest setting metadata).
///
/// Returns `Err` only if the policy fails to parse in Regorus; schema issues
/// are returned as structured [`PolicyDiagnostic`] entries.
///
/// # Errors
/// Returns [`PolicyError`] if the policy source fails to parse or AST
/// extraction fails.
pub fn check_policy_schema(
	path: &str,
	source: &str,
	plugin_ctx: Option<&PluginSchemaContext>,
) -> Result<Vec<PolicyDiagnostic>, PolicyError> {
	let mut engine = Engine::new();
	engine.set_rego_v0(false);
	register_omp_extensions(&mut engine);
	engine
		.add_policy(path.to_owned(), source.to_owned())
		.map_err(|err| PolicyError::new(err.to_string()))?;

	let ast_json = engine
		.get_ast_as_json()
		.map_err(|err| PolicyError::new(err.to_string()))?;
	let modules: Value =
		serde_json::from_str(&ast_json).map_err(|err| PolicyError::new(err.to_string()))?;

	let mut diagnostics = Vec::new();
	if let Some(arr) = modules.as_array() {
		for entry in arr {
			if let Some(module) = entry.get("ast") {
				check_module(module, plugin_ctx, &mut diagnostics);
			}
		}
	}
	Ok(diagnostics)
}

fn check_module(
	module: &Value,
	plugin_ctx: Option<&PluginSchemaContext>,
	diagnostics: &mut Vec<PolicyDiagnostic>,
) {
	if let Some(rules) = module.get("rules").and_then(Value::as_array) {
		for rule in rules {
			let mut aliases: HashMap<String, RootedPath> = HashMap::new();
			collect_rule_aliases(rule, &mut aliases);
			walk_node(rule, &aliases, plugin_ctx, diagnostics);
		}
	}
}

/// Single-pass collection of simple local aliases (`x := input.subject`,
/// `some t in input.targets`) within one rule so `x.typo` and `t.typo` are
/// checked against the resolved schema node.
fn collect_rule_aliases(node: &Value, aliases: &mut HashMap<String, RootedPath>) {
	match node {
		Value::Object(map) => {
			if let Some(assign) = map.get("AssignExpr")
				&& let Some(lhs_var) = assign.get("lhs").and_then(extract_var_name)
				&& let Some(rhs_path) = assign
					.get("rhs")
					.and_then(|r| extract_rooted_path(r, aliases))
			{
				aliases.insert(lhs_var, rhs_path);
			}
			if let Some(some_in) = map.get("SomeIn")
				&& let Some(val_var) = some_in.get("value").and_then(extract_var_name)
				&& let Some(mut col_path) = some_in
					.get("collection")
					.and_then(|c| extract_rooted_path(c, aliases))
			{
				col_path.segments.push(PathSeg::Index);
				aliases.insert(val_var, col_path);
			}
			for v in map.values() {
				collect_rule_aliases(v, aliases);
			}
		},
		Value::Array(arr) => {
			for item in arr {
				collect_rule_aliases(item, aliases);
			}
		},
		_ => {},
	}
}

fn walk_node(
	node: &Value,
	aliases: &HashMap<String, RootedPath>,
	plugin_ctx: Option<&PluginSchemaContext>,
	diagnostics: &mut Vec<PolicyDiagnostic>,
) {
	match node {
		Value::Object(map) => {
			// Check top-level ref chains (RefDot / RefBrack) without re-reporting
			// every inner prefix; still walk dynamic index expressions.
			if map.contains_key("RefDot") || map.contains_key("RefBrack") {
				if let Some(path) = extract_rooted_path(node, aliases) {
					let (line, col) = extract_span(node);
					validate_path(&path, line, col, false, plugin_ctx, diagnostics);
				}
				// Walk any non-literal bracket indices inside the chain.
				walk_ref_dynamic_indices(node, aliases, plugin_ctx, diagnostics);
				return;
			}

			// Check `object.get(base, "field", default)` as an optional probe
			// (emits warning rather than error for forward-compatibility).
			if let Some(call) = map.get("Call")
				&& is_object_get_call(call)
				&& let Some(params) = call.get("params").and_then(Value::as_array)
				&& params.len() >= 2
				&& let Some(mut base_path) = extract_rooted_path(&params[0], aliases)
				&& let Some(field) = extract_string_literal(&params[1])
			{
				base_path.segments.push(PathSeg::Field(field));
				let (line, col) = extract_span(node);
				validate_path(&base_path, line, col, true, plugin_ctx, diagnostics);
				for p in params.iter().skip(2) {
					walk_node(p, aliases, plugin_ctx, diagnostics);
				}
				return;
			}

			// Check enum equality comparisons (`input.subject.kind == "shell"`).
			if let Some(bool_expr) = map.get("BoolExpr")
				&& matches!(bool_expr.get("op").and_then(Value::as_str), Some("Eq" | "Ne"))
				&& let (Some(lhs), Some(rhs)) = (bool_expr.get("lhs"), bool_expr.get("rhs"))
			{
				check_enum_comparison(lhs, rhs, aliases, diagnostics);
				check_enum_comparison(rhs, lhs, aliases, diagnostics);
			}

			for v in map.values() {
				walk_node(v, aliases, plugin_ctx, diagnostics);
			}
		},
		Value::Array(arr) => {
			for item in arr {
				walk_node(item, aliases, plugin_ctx, diagnostics);
			}
		},
		_ => {},
	}
}

fn walk_ref_dynamic_indices(
	node: &Value,
	aliases: &HashMap<String, RootedPath>,
	plugin_ctx: Option<&PluginSchemaContext>,
	diagnostics: &mut Vec<PolicyDiagnostic>,
) {
	if let Some(dot) = node.get("RefDot")
		&& let Some(refr) = dot.get("refr")
	{
		walk_ref_dynamic_indices(refr, aliases, plugin_ctx, diagnostics);
	} else if let Some(brack) = node.get("RefBrack") {
		if let Some(index) = brack.get("index")
			&& extract_string_literal(index).is_none()
		{
			walk_node(index, aliases, plugin_ctx, diagnostics);
		}
		if let Some(refr) = brack.get("refr") {
			walk_ref_dynamic_indices(refr, aliases, plugin_ctx, diagnostics);
		}
	}
}

fn is_object_get_call(call: &Value) -> bool {
	let Some(fcn) = call.get("fcn") else {
		return false;
	};
	let Some(dot) = fcn.get("RefDot") else {
		return false;
	};
	let base = dot.get("refr").and_then(extract_var_name);
	let field = dot
		.get("field")
		.and_then(Value::as_array)
		.and_then(|a| a.get(1))
		.and_then(extract_rego_string);
	base.as_deref() == Some("object") && field.as_deref() == Some("get")
}

fn check_enum_comparison(
	ref_expr: &Value,
	lit_expr: &Value,
	aliases: &HashMap<String, RootedPath>,
	diagnostics: &mut Vec<PolicyDiagnostic>,
) {
	let Some(lit) = extract_string_literal(lit_expr) else {
		return;
	};
	let Some(path) = extract_rooted_path(ref_expr, aliases) else {
		return;
	};
	let Some(schema_node) = resolve_path_schema(&path) else {
		return;
	};
	let Some(allowed) = schema_node.get("enum").and_then(Value::as_array) else {
		return;
	};
	let valid = allowed.iter().any(|v| v.as_str() == Some(lit.as_str()));
	if !valid {
		let (line, col) = extract_span(lit_expr);
		let allowed_list: Vec<&str> = allowed.iter().filter_map(Value::as_str).collect();
		diagnostics.push(PolicyDiagnostic {
			severity: DiagnosticSeverity::Error,
			code: "invalid_enum_value".to_owned(),
			message: format!(
				"Value `{lit}` is not valid for `{}`; expected one of: {}",
				format_path(&path),
				allowed_list.join(", ")
			),
			line,
			col,
		});
	}
}

fn validate_path(
	path: &RootedPath,
	line: u32,
	col: u32,
	is_optional_probe: bool,
	plugin_ctx: Option<&PluginSchemaContext>,
	diagnostics: &mut Vec<PolicyDiagnostic>,
) {
	if path.segments.is_empty() {
		return;
	}
	// `data.omp.*` references Rego packages/libraries (e.g.
	// `data.omp.lib.gitlab`), not injected config data.
	if path.root == RootKind::Data
		&& matches!(path.segments.first(), Some(PathSeg::Field(f)) if f == "omp")
	{
		return;
	}

	// Plugin-specific setting checks for `data.plugins.<name>.<key>`,
	// `data.config.plugins.<name>.<key>`, and
	// `data.authority.plugins.<name>.<key>`.
	if path.root == RootKind::Data
		&& let Some(ctx) = plugin_ctx
	{
		check_plugin_setting_path(&path.segments, line, col, ctx, diagnostics);
	}

	let root_schema: &Value = match path.root {
		RootKind::Input => &INPUT_SCHEMA,
		RootKind::Data => &DATA_SCHEMA,
	};
	let mut current = resolve_schema_node(root_schema, root_schema);
	let mut walked = Vec::new();

	for seg in &path.segments {
		current = resolve_schema_node(current, root_schema);
		if let Some(next) = step_schema(current, seg, root_schema) {
			walked.push(seg.clone());
			current = next;
			continue;
		}
		if let PathSeg::Field(field) = seg
			&& current.get("properties").is_some_and(Value::is_object)
			&& current.get("additionalProperties") == Some(&Value::Bool(false))
		{
			let parent = format_path(&RootedPath { root: path.root, segments: walked });
			let (severity, code) = if is_optional_probe {
				(DiagnosticSeverity::Warning, "unknown_optional_field")
			} else if path.root == RootKind::Input {
				(DiagnosticSeverity::Error, "unknown_input_field")
			} else {
				(DiagnosticSeverity::Error, "unknown_data_field")
			};
			diagnostics.push(PolicyDiagnostic {
				severity,
				code: code.to_owned(),
				message: format!("Unknown field `{field}` on `{parent}`"),
				line,
				col,
			});
		}
		return;
	}
}

fn check_plugin_setting_path(
	segments: &[PathSeg],
	line: u32,
	col: u32,
	ctx: &PluginSchemaContext,
	diagnostics: &mut Vec<PolicyDiagnostic>,
) {
	let plugin_slice = match segments {
		[PathSeg::Field(a), PathSeg::Field(p), PathSeg::Field(key), ..] if a == "plugins" => {
			Some((p.as_str(), key.as_str()))
		},
		[PathSeg::Field(a), PathSeg::Field(b), PathSeg::Field(p), PathSeg::Field(key), ..]
			if (a == "config" || a == "authority") && b == "plugins" =>
		{
			Some((p.as_str(), key.as_str()))
		},
		_ => None,
	};
	let Some((plugin_name, key)) = plugin_slice else {
		return;
	};
	if plugin_name != ctx.plugin_name {
		return;
	}
	if ctx.secret_settings.iter().any(|s| s == key) {
		diagnostics.push(PolicyDiagnostic {
			severity: DiagnosticSeverity::Error,
			code: "secret_plugin_setting".to_owned(),
			message: format!(
				"Plugin setting `{plugin_name}.{key}` is marked `secret: true` and is scrubbed from \
				 Rego `data` at runtime"
			),
			line,
			col,
		});
	} else if !ctx.allowed_settings.is_empty() && !ctx.allowed_settings.iter().any(|s| s == key) {
		diagnostics.push(PolicyDiagnostic {
			severity: DiagnosticSeverity::Warning,
			code: "unknown_plugin_setting".to_owned(),
			message: format!(
				"Plugin setting `{plugin_name}.{key}` is not declared in `{plugin_name}` manifest \
				 settings"
			),
			line,
			col,
		});
	}
}

fn step_schema<'a>(current: &'a Value, seg: &PathSeg, root: &'a Value) -> Option<&'a Value> {
	let node = resolve_schema_node(current, root);
	match seg {
		PathSeg::Field(field) => node
			.get("properties")
			.and_then(|p| p.get(field))
			.or_else(|| node.get("additionalProperties").filter(|v| v.is_object())),
		PathSeg::Index => node
			.get("items")
			.or_else(|| node.get("additionalProperties").filter(|v| v.is_object())),
	}
}

fn resolve_path_schema(path: &RootedPath) -> Option<&'static Value> {
	let root_schema: &'static Value = match path.root {
		RootKind::Input => &INPUT_SCHEMA,
		RootKind::Data => &DATA_SCHEMA,
	};
	let mut current = resolve_schema_node(root_schema, root_schema);
	for seg in &path.segments {
		current = step_schema(current, seg, root_schema)?;
	}
	Some(resolve_schema_node(current, root_schema))
}
fn resolve_schema_node<'a>(mut node: &'a Value, root: &'a Value) -> &'a Value {
	for _ in 0..8 {
		if let Some(ref_str) = node.get("$ref").and_then(Value::as_str)
			&& let Some(def_name) = ref_str.strip_prefix("#/definitions/")
			&& let Some(target) = root.get("definitions").and_then(|d| d.get(def_name))
		{
			node = target;
			continue;
		}
		if let Some(any_of) = node.get("anyOf").and_then(Value::as_array)
			&& let Some(non_null) = any_of
				.iter()
				.find(|branch| branch.get("type").and_then(Value::as_str) != Some("null"))
		{
			node = non_null;
			continue;
		}
		break;
	}
	node
}

fn extract_rooted_path(node: &Value, aliases: &HashMap<String, RootedPath>) -> Option<RootedPath> {
	if let Some(var_name) = extract_var_name(node) {
		return match var_name.as_str() {
			"input" => Some(RootedPath { root: RootKind::Input, segments: Vec::new() }),
			"data" => Some(RootedPath { root: RootKind::Data, segments: Vec::new() }),
			_ => aliases.get(&var_name).cloned(),
		};
	}
	if let Some(dot) = node.get("RefDot") {
		let mut base = extract_rooted_path(dot.get("refr")?, aliases)?;
		let field = dot
			.get("field")
			.and_then(Value::as_array)
			.and_then(|a| a.get(1))
			.and_then(extract_rego_string)?;
		base.segments.push(PathSeg::Field(field));
		return Some(base);
	}
	if let Some(brack) = node.get("RefBrack") {
		let mut base = extract_rooted_path(brack.get("refr")?, aliases)?;
		let index = brack.get("index")?;
		if let Some(field) = extract_string_literal(index) {
			base.segments.push(PathSeg::Field(field));
		} else {
			base.segments.push(PathSeg::Index);
		}
		return Some(base);
	}
	None
}

fn extract_var_name(node: &Value) -> Option<String> {
	node
		.get("Var")
		.and_then(|v| v.get("value"))
		.and_then(extract_rego_string)
}

fn extract_string_literal(node: &Value) -> Option<String> {
	node
		.get("String")
		.or_else(|| node.get("RawString"))
		.and_then(|v| v.get("value"))
		.and_then(extract_rego_string)
}

fn extract_rego_string(val: &Value) -> Option<String> {
	if let Some(s) = val.as_str() {
		return Some(s.to_owned());
	}
	val.get("String").and_then(Value::as_str).map(str::to_owned)
}

fn extract_span(node: &Value) -> (u32, u32) {
	let span = node
		.get("RefDot")
		.or_else(|| node.get("RefBrack"))
		.or_else(|| node.get("Call"))
		.or_else(|| node.get("String"))
		.or_else(|| node.get("RawString"))
		.or_else(|| node.get("Var"))
		.and_then(|v| v.get("span"));
	let line = span
		.and_then(|s| s.get("line"))
		.and_then(Value::as_u64)
		.and_then(|n| u32::try_from(n).ok())
		.unwrap_or(0);
	let col = span
		.and_then(|s| s.get("col"))
		.and_then(Value::as_u64)
		.and_then(|n| u32::try_from(n).ok())
		.unwrap_or(0);
	(line, col)
}

fn format_path(path: &RootedPath) -> String {
	let mut out = match path.root {
		RootKind::Input => "input".to_owned(),
		RootKind::Data => "data".to_owned(),
	};
	for seg in &path.segments {
		match seg {
			PathSeg::Field(f) => {
				out.push('.');
				out.push_str(f);
			},
			PathSeg::Index => out.push_str("[_]"),
		}
	}
	out
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn bundled_policies_pass_schema_check_cleanly() {
		let bundled = [
			("permissions.rego", include_str!("../policies/permissions.rego")),
			("restricted_folders.rego", include_str!("../policies/restricted_folders.rego")),
			("grants.rego", include_str!("../policies/grants.rego")),
			("modes.rego", include_str!("../policies/modes.rego")),
			("bash_interceptor.rego", include_str!("../policies/bash_interceptor.rego")),
			("bash_patterns.rego", include_str!("../policies/bash_patterns.rego")),
			("bash_critical.rego", include_str!("../policies/bash_critical.rego")),
			("bash_segments.rego", include_str!("../policies/bash_segments.rego")),
			("bash_reinterpretable.rego", include_str!("../policies/bash_reinterpretable.rego")),
			("tool_interceptor.rego", include_str!("../policies/tool_interceptor.rego")),
			("cfg.rego", include_str!("../policies/cfg.rego")),
			("computer.rego", include_str!("../policies/computer.rego")),
		];
		for (name, src) in bundled {
			let diags = check_policy_schema(name, src, None).unwrap();
			assert!(diags.is_empty(), "bundled policy {name} had schema diagnostics: {diags:?}");
		}
	}

	#[test]
	fn catches_unknown_fields_aliases_enums_and_plugin_secrets() {
		let policy = r#"
package omp.permissions
import rego.v1
import data.omp.lib.gitlab

deny contains {"rule_id": "p.bad"} if {
	input.subject.kind == "shell"
	input.subject.cmd == "rm"
	s := input.subject
	s.nonexistent == true
	some t in input.targets
	t.file == "/etc/passwd"
	data.layer == "user"
	data.config.bogus_setting == true
	data.plugins.gitlab.api_token == "x"
	data.plugins.gitlab.undeclared_key == "y"
	object.get(input.subject, "future_field", "") != ""
}

# Valid open subtrees and bash analysis paths should produce zero diagnostics.
approve contains {"rule_id": "p.ok"} if {
	input.subject.kind == "bash"
	bash_analysis.single.argv[0] == "git"
	input.args.anything.nested == 1
	some g in input.grants
	g.fact.custom_field == "ok"
	gitlab.is_read
}
"#;
		let ctx = PluginSchemaContext {
			plugin_name:      "gitlab".to_owned(),
			allowed_settings: vec!["host".to_owned()],
			secret_settings:  vec!["api_token".to_owned()],
		};
		let diags = check_policy_schema("plugin.rego", policy, Some(&ctx)).unwrap();
		let codes: Vec<&str> = diags.iter().map(|d| d.code.as_str()).collect();
		assert!(codes.contains(&"invalid_enum_value"), "missing invalid_enum_value: {diags:?}");
		assert!(codes.contains(&"unknown_input_field"), "missing unknown_input_field: {diags:?}");
		assert!(codes.contains(&"unknown_data_field"), "missing unknown_data_field: {diags:?}");
		assert!(codes.contains(&"secret_plugin_setting"), "missing secret_plugin_setting: {diags:?}");
		assert!(
			codes.contains(&"unknown_plugin_setting"),
			"missing unknown_plugin_setting: {diags:?}"
		);
		assert!(
			codes.contains(&"unknown_optional_field"),
			"missing unknown_optional_field: {diags:?}"
		);
		// Ensure the optional probe is a warning, not an error.
		let opt = diags
			.iter()
			.find(|d| d.code == "unknown_optional_field")
			.unwrap();
		assert_eq!(opt.severity, DiagnosticSeverity::Warning);
		// Ensure alias (`s.nonexistent`) and `some t in input.targets` (`t.file`)
		// were caught.
		assert!(diags.iter().any(|d| d.message.contains("nonexistent")));
		assert!(diags.iter().any(|d| d.message.contains("file")));
		// Ensure valid open subtrees & bash analysis produced no diagnostics.
		assert!(!diags.iter().any(|d| d.message.contains("argv")));
		assert!(!diags.iter().any(|d| d.message.contains("anything")));
		assert!(!diags.iter().any(|d| d.message.contains("custom_field")));
	}

	#[test]
	fn opa_check_bundled_policies_strict_with_schema() {
		let opa_ok = std::process::Command::new("opa")
			.arg("version")
			.output()
			.is_ok_and(|o| o.status.success());
		if !opa_ok {
			assert!(
				std::env::var_os("OMP_REQUIRE_OPA").is_none(),
				"OMP_REQUIRE_OPA is set, but `opa` binary was not found on PATH"
			);
			return;
		}

		let dir = tempfile::tempdir().unwrap();
		let policies_dir = dir.path().join("policies");
		let schemas_dir = dir.path().join("schemas");
		std::fs::create_dir_all(&policies_dir).unwrap();
		std::fs::create_dir_all(&schemas_dir).unwrap();

		let bundled = [
			("permissions.rego", include_str!("../policies/permissions.rego")),
			("restricted_folders.rego", include_str!("../policies/restricted_folders.rego")),
			("grants.rego", include_str!("../policies/grants.rego")),
			("modes.rego", include_str!("../policies/modes.rego")),
			("bash_interceptor.rego", include_str!("../policies/bash_interceptor.rego")),
			("bash_patterns.rego", include_str!("../policies/bash_patterns.rego")),
			("bash_critical.rego", include_str!("../policies/bash_critical.rego")),
			("bash_segments.rego", include_str!("../policies/bash_segments.rego")),
			("bash_reinterpretable.rego", include_str!("../policies/bash_reinterpretable.rego")),
			("tool_interceptor.rego", include_str!("../policies/tool_interceptor.rego")),
			("cfg.rego", include_str!("../policies/cfg.rego")),
			("computer.rego", include_str!("../policies/computer.rego")),
		];
		for (name, src) in bundled {
			std::fs::write(policies_dir.join(name), src).unwrap();
		}

		// OPA maps `<schemas_dir>/input.json` to `input`.
		std::fs::write(schemas_dir.join("input.json"), include_str!("../schemas/input.schema.json"))
			.unwrap();

		// Merge `omp-capabilities.json` builtins into OPA's current capabilities
		// because `--capabilities` replaces rather than merges the default list.
		let cap_out = std::process::Command::new("opa")
			.args(["capabilities", "--current"])
			.output()
			.expect("opa capabilities --current failed");
		assert!(cap_out.status.success(), "opa capabilities failed");
		let mut caps: Value = serde_json::from_slice(&cap_out.stdout).unwrap();
		let omp_caps: Value =
			serde_json::from_str(include_str!("../schemas/omp-capabilities.json")).unwrap();
		if let (Some(dst), Some(extra)) = (
			caps.get_mut("builtins").and_then(Value::as_array_mut),
			omp_caps.get("builtins").and_then(Value::as_array),
		) {
			dst.extend(extra.iter().cloned());
		}
		let cap_path = dir.path().join("capabilities.json");
		std::fs::write(&cap_path, serde_json::to_vec(&caps).unwrap()).unwrap();

		let out = std::process::Command::new("opa")
			.arg("check")
			.arg("--strict")
			.arg("--schema")
			.arg(&schemas_dir)
			.arg("--capabilities")
			.arg(&cap_path)
			.arg(&policies_dir)
			.output()
			.expect("failed to execute opa check");
		assert!(
			out.status.success(),
			"opa check --strict failed:\nstdout: {}\nstderr: {}",
			String::from_utf8_lossy(&out.stdout),
			String::from_utf8_lossy(&out.stderr),
		);
	}
}
