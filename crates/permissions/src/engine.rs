//! Embedded bundled Rego policies, policy discovery, `xxh64`-keyed engine
//! cache, and configured `regorus::Engine` evaluation.
//!
//! **Critical `regorus 0.15.0` invariant**: `CompiledPolicy::eval_with_input`
//! drops `ExecutionTimerConfig` and resets `gather_prints = false`. Therefore
//! we keep pre-parsed, configured `regorus::Engine` instances (whose internal
//! AST and data structures are `Arc`-backed) and clone them per evaluation to
//! call `set_input` + `eval_rule` while preserving execution timeouts and
//! TUI-safe print capture.

use std::{
	collections::HashSet,
	fmt, fs,
	io::Read,
	num::{NonZeroU32, NonZeroUsize},
	path::{Path, PathBuf},
	sync::Arc,
	time::{Duration, UNIX_EPOCH},
};

use lru::LruCache;
use parking_lot::Mutex;
use regorus::{Engine, PolicyLengthConfig, Value, utils::limits::ExecutionTimerConfig};
use serde::Deserialize;
use serde_json::json;
use walkdir::WalkDir;
use xxhash_rust::xxh64::Xxh64;

use crate::{
	builtins::register_omp_extensions,
	types::{
		InlinePolicyModule, LayerConfigData, PermissionDecision, PermissionTier,
		PolicyConfigSnapshot, PolicyError, PolicyScope,
	},
};

const DEFAULT_MAX_POLICY_LINES: NonZeroUsize = NonZeroUsize::new(50_000).unwrap();
const DEFAULT_MAX_POLICY_COLUMNS: NonZeroU32 = NonZeroU32::new(8_192).unwrap();
const DEFAULT_MAX_POLICY_BYTES: NonZeroUsize = NonZeroUsize::new(4 * 1024 * 1024).unwrap();
const DEFAULT_TIMER_CHECK_INTERVAL: NonZeroU32 = NonZeroU32::new(100).unwrap();
const DECISION_RULE: &str = "data.omp.permissions.decision";
const EVAL_RESULT_RULE: &str = "data.omp.permissions.eval_result";
const MAX_CACHED_BUNDLES: NonZeroUsize = NonZeroUsize::new(16).unwrap();
const MAX_COMPILE_ATTEMPTS: usize = 3;
const MAX_POLICY_DIR_DEPTH: usize = 16;
const MAX_POLICY_FILES_PER_LAYER: usize = 256;
const MAX_TOTAL_POLICY_BYTES_PER_LAYER: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct EvalBundle {
	decision:     PermissionDecision,
	#[serde(default)]
	capabilities: Vec<String>,
}
/// Bundled `.rego` policies embedded directly into the Rust binary via
/// `include_str!`.
pub const BUNDLED_POLICIES: &[(&str, &str)] = &[
	("builtin/permissions.rego", include_str!("../policies/permissions.rego")),
	("builtin/restricted_folders.rego", include_str!("../policies/restricted_folders.rego")),
	("builtin/grants.rego", include_str!("../policies/grants.rego")),
	("builtin/modes.rego", include_str!("../policies/modes.rego")),
	("builtin/bash_patterns.rego", include_str!("../policies/bash_patterns.rego")),
	("builtin/bash_critical.rego", include_str!("../policies/bash_critical.rego")),
	("builtin/bash_segments.rego", include_str!("../policies/bash_segments.rego")),
	("builtin/bash_reinterpretable.rego", include_str!("../policies/bash_reinterpretable.rego")),
	("builtin/bash_interceptor.rego", include_str!("../policies/bash_interceptor.rego")),
	("builtin/tool_interceptor.rego", include_str!("../policies/tool_interceptor.rego")),
	("builtin/cfg.rego", include_str!("../policies/cfg.rego")),
	("builtin/computer.rego", include_str!("../policies/computer.rego")),
];

/// Validate a Rego policy module's syntax and return its package name.
///
/// # Errors
/// Returns [`PolicyError`] if `source` fails to parse as Rego v1.
pub fn validate_rego_policy(path: &str, source: &str) -> Result<String, PolicyError> {
	let mut engine = build_configured_engine(50);
	engine
		.add_policy(path.to_owned(), source.to_owned())
		.map_err(|err| PolicyError::new(err.to_string()))
}

/// Replacement-sensitive stamp of one policy file, taken from a single
/// `stat`/`fstat` (plus the bounded contents on non-Unix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PolicyFileStamp {
	len:         u64,
	mtime_nanos: u128,
	identity:    u64,
}

#[derive(Debug, Clone)]
struct PolicyFile {
	path:          PathBuf,
	confined_root: Option<PathBuf>,
	stamp:         PolicyFileStamp,
}
/// Compiled operator + optional project `regorus::Engine` pair for one cache
/// key.
pub struct CompiledBundle {
	pub operator_engine:       Engine,
	pub project_engine:        Option<Engine>,
	pub project_compile_error: Option<String>,
	pub operator_modules:      Vec<String>,
	pub project_modules:       Vec<String>,
}

/// Result of evaluating one layer's engine.
pub struct LayerEvalResult {
	pub decision:     PermissionDecision,
	pub capabilities: Vec<String>,
	pub prints:       Vec<String>,
}

/// Content-addressed LRU cache of compiled `CompiledBundle` instances.
pub struct PolicyEngineCache {
	entries: Mutex<LruCache<u64, Arc<CompiledBundle>>>,
}

impl fmt::Debug for PolicyEngineCache {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("PolicyEngineCache")
			.field("cached_bundles", &self.entries.lock().len())
			.finish()
	}
}

impl Default for PolicyEngineCache {
	fn default() -> Self {
		Self::new()
	}
}

impl PolicyEngineCache {
	#[must_use]
	pub fn new() -> Self {
		Self { entries: Mutex::new(LruCache::new(MAX_CACHED_BUNDLES)) }
	}

	/// Resolve (or compile and cache) the operator + project `CompiledBundle`
	/// for `snapshot`.
	pub fn get_or_compile(
		&self,
		snapshot: &PolicyConfigSnapshot,
	) -> Result<Arc<CompiledBundle>, String> {
		self.get_or_compile_with(snapshot, || {})
	}

	/// `before_load` runs between discovery and reading the discovered files
	/// (test seam for replacing a policy inside that window).
	fn get_or_compile_with(
		&self,
		snapshot: &PolicyConfigSnapshot,
		mut before_load: impl FnMut(),
	) -> Result<Arc<CompiledBundle>, String> {
		for _ in 0..MAX_COMPILE_ATTEMPTS {
			let op_files = discover_operator_files(snapshot)?;
			let proj_files_res = discover_project_files(snapshot);
			let cache_key = compute_cache_key(
				snapshot,
				&op_files,
				proj_files_res.as_deref().unwrap_or(&[]),
				proj_files_res.as_ref().err(),
			);

			if let Some(hit) = self.entries.lock().get(&cache_key) {
				return Ok(Arc::clone(hit));
			}

			before_load();
			// Compile only bytes whose descriptor stamp equals the one keyed
			// above; a file replaced since discovery restarts discovery instead.
			let Some(op_sources) = load_policy_sources(&op_files, "operator")? else {
				continue;
			};
			let proj_sources_res = match proj_files_res {
				Ok(files) => match load_policy_sources(&files, "project") {
					Ok(Some(sources)) => Ok(sources),
					Ok(None) => continue,
					Err(err) => Err(err),
				},
				Err(err) => Err(err),
			};

			let bundle = Arc::new(compile_bundle(snapshot, op_sources, proj_sources_res)?);
			self.entries.lock().put(cache_key, Arc::clone(&bundle));
			return Ok(bundle);
		}
		Err(format!(
			"policy files changed during compilation on {MAX_COMPILE_ATTEMPTS} consecutive attempts"
		))
	}

	/// Clear all cached compiled engines.
	pub fn clear(&self) {
		self.entries.lock().clear();
	}
}

/// Evaluate `data.omp.permissions.decision` (or `eval_result` when capabilities
/// are needed) in a single Regorus VM invocation.
pub fn evaluate_engine(
	engine: &Engine,
	input: Value,
	tier: PermissionTier,
	layer_name: &str,
	collect_capabilities: bool,
) -> LayerEvalResult {
	let mut eval_engine = engine.clone();
	eval_engine.set_input(input);
	let rule = if collect_capabilities {
		EVAL_RESULT_RULE
	} else {
		DECISION_RULE
	};
	let result = eval_engine.eval_rule(rule.to_owned());
	let prints = eval_engine.take_prints().unwrap_or_default();

	match parse_eval_result(result, collect_capabilities, layer_name) {
		Ok((mut dec, capabilities)) => {
			if !prints.is_empty() {
				dec.prints = Some(prints.clone());
			}
			LayerEvalResult { decision: dec, capabilities, prints }
		},
		Err((rule_id, message)) => LayerEvalResult {
			decision: PermissionDecision::fail_closed(message, rule_id, tier),
			capabilities: Vec::new(),
			prints,
		},
	}
}

fn parse_eval_result(
	result: Result<Value, impl std::fmt::Display>,
	collect_capabilities: bool,
	layer_name: &str,
) -> Result<(PermissionDecision, Vec<String>), (&'static str, String)> {
	let val = result.map_err(|err| {
		let msg = err.to_string();
		let lower = msg.to_ascii_lowercase();
		let rule_id = if lower.contains("time") || lower.contains("limit") {
			"builtin.policy_timeout"
		} else {
			"builtin.policy_error"
		};
		(rule_id, format!("{layer_name} policy evaluation error: {msg}"))
	})?;
	let json_str = val.to_json_str().map_err(|err| {
		("builtin.policy_error", format!("{layer_name} policy serialization error: {err}"))
	})?;
	if collect_capabilities {
		serde_json::from_str::<EvalBundle>(&json_str).map(|mut b| {
			b.capabilities.sort();
			b.capabilities.dedup();
			(b.decision, b.capabilities)
		})
	} else {
		serde_json::from_str::<PermissionDecision>(&json_str).map(|d| (d, Vec::new()))
	}
	.map_err(|err| {
		(
			"builtin.policy_error",
			format!("{layer_name} policy returned invalid decision/capabilities: {err}"),
		)
	})
}

/// Open `rel` strictly confined beneath `root` via `cap-std` (kernel-enforced
/// `openat2(RESOLVE_BENEATH)` on Linux, component `openat(O_NOFOLLOW)` on
/// macOS/BSD, handle/reparse-point confinement on Windows).
fn open_confined_file(root: &Path, rel: &Path) -> Result<fs::File, String> {
	if fs::canonicalize(root).ok().as_deref() != Some(root) {
		return Err(format!("policy root {} is no longer canonical", root.display()));
	}
	let dir = cap_std::fs::Dir::open_ambient_dir(root, cap_std::ambient_authority())
		.map_err(|err| format!("cannot open policy root {}: {err}", root.display()))?;
	let mut opts = cap_std::fs::OpenOptions::new();
	opts.read(true);
	#[cfg(unix)]
	{
		use cap_std::fs::OpenOptionsExt;
		#[expect(clippy::cast_possible_wrap, reason = "POSIX O_NONBLOCK fits in i32")]
		let nonblock = rustix::fs::OFlags::NONBLOCK.bits() as i32;
		opts.custom_flags(nonblock);
	}
	let file = dir
		.open_with(rel, &opts)
		.map_err(|err| format!("cannot open confined policy file {}: {err}", rel.display()))?;
	Ok(file.into_std())
}

/// Open an unconfined policy path without blocking on a FIFO or device.
fn open_policy_file_nonblocking(path: &Path) -> Result<fs::File, String> {
	#[cfg(unix)]
	{
		use rustix::fs::{CWD, Mode, OFlags, openat};
		let fd =
			openat(CWD, path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())
				.map_err(|err| format!("{err}"))?;
		Ok(fs::File::from(fd))
	}
	#[cfg(not(unix))]
	{
		fs::OpenOptions::new()
			.read(true)
			.open(path)
			.map_err(|err| format!("{err}"))
	}
}

/// Read `path` through one open file description and stamp it from that
/// descriptor. The stamp is `None` when the descriptor changed during the read.
fn read_policy_file_bounded(
	path: &Path,
	confined_root: Option<&Path>,
) -> Result<(String, Option<PolicyFileStamp>), String> {
	let max_bytes = DEFAULT_MAX_POLICY_BYTES.get() as u64;
	let file = if let Some(root) = confined_root {
		let canon = fs::canonicalize(path)
			.map_err(|err| format!("cannot resolve policy file {}: {err}", path.display()))?;
		let rel = canon.strip_prefix(root).map_err(|_| {
			format!("policy file {} resolves outside policy root {}", path.display(), root.display())
		})?;
		open_confined_file(root, rel)?
	} else {
		open_policy_file_nonblocking(path)?
	};
	// Validate the opened descriptor itself, not the path, before any read.
	let before = file.metadata().map_err(|err| format!("{err}"))?;
	if !before.is_file() {
		return Err(format!("policy path {} is not a regular file", path.display()));
	}
	if before.len() > max_bytes {
		return Err(format!("exceeds maximum policy file size ({max_bytes} bytes)"));
	}
	let mut buf = String::new();
	let mut limited = (&file).take(max_bytes + 1);
	limited
		.read_to_string(&mut buf)
		.map_err(|err| format!("{err}"))?;
	if (buf.len() as u64) > max_bytes {
		return Err(format!("exceeds maximum policy file size ({max_bytes} bytes)"));
	}
	let after = file.metadata().map_err(|err| format!("{err}"))?;
	#[cfg(unix)]
	let stamp_of = |meta: &fs::Metadata| policy_file_stamp(meta, metadata_identity(meta));
	#[cfg(not(unix))]
	let stamp_of = |meta: &fs::Metadata| policy_file_stamp(meta, contents_identity(&buf));
	let stamp = stamp_of(&after);
	let stamp = (stamp_of(&before) == stamp).then_some(stamp);
	Ok((buf, stamp))
}

/// Read every discovered file through one descriptor each. `None` when any
/// descriptor's stamp differs from discovery, so bytes from a replaced path
/// never compile under the stamp of the file they replaced.
fn load_policy_sources(
	files: &[PolicyFile],
	layer: &str,
) -> Result<Option<Vec<(String, String)>>, String> {
	let mut sources = Vec::with_capacity(files.len());
	for file in files {
		let (src, stamp) = read_policy_file_bounded(&file.path, file.confined_root.as_deref())
			.map_err(|err| format!("failed to read {layer} policy {}: {err}", file.path.display()))?;
		if stamp != Some(file.stamp) {
			return Ok(None);
		}
		sources.push((file.path.to_string_lossy().into_owned(), src));
	}
	Ok(Some(sources))
}

/// Pre-prepare a cached `regorus::Engine` once so `Analyzer`, rule gathering,
/// import processing, and loop hoisting do not repeat on every cloned
/// evaluation.
fn prepare_engine(engine: &mut Engine, layer_label: &str) -> Result<(), String> {
	engine
		.eval_query("true".to_owned(), false)
		.map_err(|err| format!("{layer_label} policy prepare error: {err}"))?;
	let _ = engine.take_prints();
	Ok(())
}

fn build_configured_engine(timeout_ms: u32) -> Engine {
	let mut engine = Engine::new();
	engine.set_rego_v0(false);
	engine.set_strict_builtin_errors(false);
	engine.set_gather_prints(true);
	engine.set_policy_length_config(PolicyLengthConfig {
		max_col:        DEFAULT_MAX_POLICY_COLUMNS,
		max_file_bytes: DEFAULT_MAX_POLICY_BYTES,
		max_lines:      DEFAULT_MAX_POLICY_LINES,
	});
	engine.set_execution_timer_config(ExecutionTimerConfig {
		limit:          Duration::from_millis(u64::from(timeout_ms.clamp(5, 5_000))),
		check_interval: DEFAULT_TIMER_CHECK_INTERVAL,
	});
	register_omp_extensions(&mut engine);
	engine
}

fn load_bundled_policies(engine: &mut Engine) -> Result<(), String> {
	for &(name, src) in BUNDLED_POLICIES {
		engine
			.add_policy(name.to_owned(), src.to_owned())
			.map_err(|err| format!("bundled policy {name}: {err}"))?;
	}
	Ok(())
}

fn layer_data_value(
	layer: &str,
	authority: &LayerConfigData,
	config: &LayerConfigData,
) -> Result<Value, String> {
	let data_json = json!({
		"layer": layer,
		"authority": authority,
		"config": config,
		"plugins": config.plugins,
	});
	Value::from_json_str(&data_json.to_string()).map_err(|err| err.to_string())
}

fn compile_bundle(
	snapshot: &PolicyConfigSnapshot,
	op_sources: Vec<(String, String)>,
	proj_sources_res: Result<Vec<(String, String)>, String>,
) -> Result<CompiledBundle, String> {
	let mut operator_engine = build_configured_engine(snapshot.execution_timeout_ms);
	load_bundled_policies(&mut operator_engine)?;

	let mut operator_modules = Vec::new();
	// Non-`data.omp.permissions` operator modules (e.g. `package omp.lib.*`) are
	// shared with the project engine without re-reading from disk.
	let mut shared_op_libs: Vec<(String, String)> = Vec::new();
	for (name, src) in op_sources {
		let pkg = operator_engine
			.add_policy(name.clone(), src.clone())
			.map_err(|err| format!("operator policy {name}: {err}"))?;
		if pkg != "data.omp.permissions" {
			shared_op_libs.push((name.clone(), src));
		}
		operator_modules.push(name);
	}
	for inline in snapshot
		.inline_modules
		.iter()
		.filter(|m| m.scope == PolicyScope::User)
	{
		let pkg = operator_engine
			.add_policy(inline.id.clone(), inline.source.clone())
			.map_err(|err| format!("operator inline policy {}: {err}", inline.id))?;
		if pkg != "data.omp.permissions" {
			shared_op_libs.push((inline.id.clone(), inline.source.clone()));
		}
		operator_modules.push(inline.id.clone());
	}

	// Operator layer evaluates with `data.config == data.authority` so project
	// config cannot weaken operator decisions.
	let op_data = layer_data_value("operator", &snapshot.authority, &snapshot.authority)?;
	operator_engine
		.add_data(op_data)
		.map_err(|err| format!("operator data error: {err}"))?;
	prepare_engine(&mut operator_engine, "operator")?;
	let proj_inline: Vec<&InlinePolicyModule> = snapshot
		.inline_modules
		.iter()
		.filter(|m| m.scope == PolicyScope::Project)
		.collect();

	let proj_sources = match proj_sources_res {
		Ok(sources) => sources,
		Err(err) => {
			return Ok(CompiledBundle {
				operator_engine,
				project_engine: None,
				project_compile_error: Some(err),
				operator_modules,
				project_modules: Vec::new(),
			});
		},
	};

	let needs_project_engine =
		!proj_sources.is_empty() || !proj_inline.is_empty() || snapshot.config != snapshot.authority;

	if !needs_project_engine {
		return Ok(CompiledBundle {
			operator_engine,
			project_engine: None,
			project_compile_error: None,
			operator_modules,
			project_modules: Vec::new(),
		});
	}

	let mut project_modules = Vec::new();
	match compile_project_engine(
		snapshot,
		&shared_op_libs,
		proj_sources,
		&proj_inline,
		&mut project_modules,
	) {
		Ok(engine) => Ok(CompiledBundle {
			operator_engine,
			project_engine: Some(engine),
			project_compile_error: None,
			operator_modules,
			project_modules,
		}),
		Err(err) => {
			// Preserve `operator_engine` so a broken project `.rego` NEVER
			// downgrades an operator `deny`!
			Ok(CompiledBundle {
				operator_engine,
				project_engine: None,
				project_compile_error: Some(err),
				operator_modules,
				project_modules,
			})
		},
	}
}

fn compile_project_engine(
	snapshot: &PolicyConfigSnapshot,
	shared_op_libs: &[(String, String)],
	proj_sources: Vec<(String, String)>,
	proj_inline: &[&InlinePolicyModule],
	project_modules: &mut Vec<String>,
) -> Result<Engine, String> {
	let mut engine = build_configured_engine(snapshot.execution_timeout_ms);
	load_bundled_policies(&mut engine)?;

	for (name, src) in shared_op_libs {
		engine
			.add_policy(name.clone(), src.clone())
			.map_err(|err| format!("operator policy library {name}: {err}"))?;
	}

	for (name, src) in proj_sources {
		engine
			.add_policy(name.clone(), src)
			.map_err(|err| format!("project policy {name}: {err}"))?;
		project_modules.push(name);
	}
	for inline in proj_inline {
		engine
			.add_policy(inline.id.clone(), inline.source.clone())
			.map_err(|err| format!("project inline policy {}: {err}", inline.id))?;
		project_modules.push(inline.id.clone());
	}

	let proj_data = layer_data_value("project", &snapshot.authority, &snapshot.config)?;
	engine
		.add_data(proj_data)
		.map_err(|err| format!("project data error: {err}"))?;
	prepare_engine(&mut engine, "project")?;
	Ok(engine)
}

const MAX_DISCOVERY_ENTRIES_PER_LAYER: usize = 4096;

fn discover_operator_files(snapshot: &PolicyConfigSnapshot) -> Result<Vec<PolicyFile>, String> {
	let mut files = Vec::new();
	let mut visited = HashSet::new();
	let mut remaining_entries = MAX_DISCOVERY_ENTRIES_PER_LAYER;
	let default_dir = Path::new(&snapshot.agent_dir).join("policies");
	collect_rego_paths(&default_dir, false, None, &mut visited, &mut remaining_entries, &mut files)?;

	for raw in &snapshot.operator_policy_paths {
		let trimmed = raw.trim();
		if trimmed.is_empty() {
			continue;
		}
		let expanded = expand_home(trimmed, &snapshot.home_dir);
		let path = if expanded.is_absolute() {
			expanded
		} else {
			Path::new(&snapshot.agent_dir).join(expanded)
		};
		collect_rego_paths(&path, true, None, &mut visited, &mut remaining_entries, &mut files)?;
	}

	collect_plugin_policies(
		snapshot,
		PolicyScope::User,
		"operator",
		&mut visited,
		&mut remaining_entries,
		&mut files,
	)?;

	dedup_and_sort_files(&mut files);
	Ok(files)
}

fn discover_project_files(snapshot: &PolicyConfigSnapshot) -> Result<Vec<PolicyFile>, String> {
	let mut files = Vec::new();
	let mut visited = HashSet::new();
	let mut remaining_entries = MAX_DISCOVERY_ENTRIES_PER_LAYER;
	if !snapshot.cwd.is_empty() {
		let proj_dir = Path::new(&snapshot.cwd).join(".omp").join("policies");
		match fs::symlink_metadata(&proj_dir) {
			Ok(_) => {
				let canon_cwd = fs::canonicalize(&snapshot.cwd)
					.map_err(|err| format!("cannot resolve workspace root {}: {err}", snapshot.cwd))?;
				let canon_proj = fs::canonicalize(&proj_dir).map_err(|err| {
					format!("cannot resolve project policy directory {}: {err}", proj_dir.display())
				})?;
				if !canon_proj.starts_with(&canon_cwd) {
					return Err(format!(
						"project policy directory {} resolves outside workspace {}",
						proj_dir.display(),
						canon_cwd.display()
					));
				}
				collect_rego_paths(
					&proj_dir,
					false,
					Some(canon_proj.as_path()),
					&mut visited,
					&mut remaining_entries,
					&mut files,
				)?;
			},
			Err(err) if err.kind() == std::io::ErrorKind::NotFound => {},
			Err(err) => {
				return Err(format!(
					"cannot access project policy directory {}: {err}",
					proj_dir.display()
				));
			},
		}
	}

	collect_plugin_policies(
		snapshot,
		PolicyScope::Project,
		"project",
		&mut visited,
		&mut remaining_entries,
		&mut files,
	)?;

	dedup_and_sort_files(&mut files);
	Ok(files)
}

fn collect_plugin_policies(
	snapshot: &PolicyConfigSnapshot,
	scope: PolicyScope,
	label: &str,
	visited: &mut HashSet<PathBuf>,
	remaining_entries: &mut usize,
	files: &mut Vec<PolicyFile>,
) -> Result<(), String> {
	for plugin in snapshot.plugin_policies.iter().filter(|p| p.scope == scope) {
		let confined_root = resolve_plugin_confined_root(plugin)
			.map_err(|err| format!("{label} plugin `{}` policy error: {err}", plugin.plugin_name))?;
		for p in &plugin.paths {
			collect_rego_paths(
				Path::new(p),
				true,
				confined_root.as_deref(),
				visited,
				remaining_entries,
				files,
			)
			.map_err(|err| format!("{label} plugin `{}` policy error: {err}", plugin.plugin_name))?;
		}
	}
	Ok(())
}

fn resolve_plugin_confined_root(
	plugin: &crate::types::ScopedPluginPolicy,
) -> Result<Option<PathBuf>, String> {
	let Some(raw) = plugin.plugin_root.as_deref() else {
		return Ok(None);
	};
	if raw.trim().is_empty() {
		return Ok(None);
	}
	fs::canonicalize(raw)
		.map(Some)
		.map_err(|err| format!("cannot resolve plugin root {raw}: {err}"))
}

fn expand_home(raw: &str, home_dir: &str) -> PathBuf {
	if !home_dir.is_empty() {
		if raw == "~" {
			return PathBuf::from(home_dir);
		}
		if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
			return Path::new(home_dir).join(rest);
		}
	}
	PathBuf::from(raw)
}

fn collect_rego_paths(
	target: &Path,
	required: bool,
	confined_root: Option<&Path>,
	visited: &mut HashSet<PathBuf>,
	remaining_entries: &mut usize,
	out: &mut Vec<PolicyFile>,
) -> Result<(), String> {
	if *remaining_entries == 0 {
		return Err(format!(
			"policy discovery exceeded layer entry scan limit ({MAX_DISCOVERY_ENTRIES_PER_LAYER}) at \
			 {}",
			target.display()
		));
	}
	*remaining_entries -= 1;
	let meta = match fs::metadata(target) {
		Ok(meta) => meta,
		Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
			if !required {
				return Ok(());
			}
			return Err(format!("cannot access policy path {}: {err}", target.display()));
		},
		Err(err) => {
			return Err(format!("cannot access policy path {}: {err}", target.display()));
		},
	};
	if meta.is_file() {
		return push_rego_file(target, &meta, confined_root, out);
	}
	if !meta.is_dir() {
		if target.extension().and_then(|e| e.to_str()) == Some("rego") {
			return Err(format!("policy path {} is not a regular file", target.display()));
		}
		return Ok(());
	}
	let canon = fs::canonicalize(target)
		.map_err(|err| format!("cannot resolve policy directory {}: {err}", target.display()))?;
	if let Some(root) = confined_root
		&& !canon.starts_with(root)
	{
		return Err(format!(
			"policy directory {} resolves outside policy root {}",
			target.display(),
			root.display()
		));
	}
	if !visited.insert(canon) {
		return Ok(());
	}
	let mut walker = WalkDir::new(target)
		.min_depth(1)
		.max_depth(MAX_POLICY_DIR_DEPTH)
		.follow_links(true)
		.sort_by_file_name()
		.into_iter();
	while let Some(entry_res) = walker.next() {
		let entry = entry_res.map_err(|err| {
			format!("cannot read entry in policy directory {}: {err}", target.display())
		})?;
		if *remaining_entries == 0 {
			return Err(format!(
				"policy discovery exceeded layer entry scan limit ({MAX_DISCOVERY_ENTRIES_PER_LAYER}) \
				 at {}",
				target.display()
			));
		}
		*remaining_entries -= 1;
		let path = entry.path();
		let entry_meta = entry
			.metadata()
			.map_err(|err| format!("cannot access policy path {}: {err}", path.display()))?;
		if entry_meta.is_dir() {
			let dir_canon = fs::canonicalize(path)
				.map_err(|err| format!("cannot resolve policy directory {}: {err}", path.display()))?;
			if let Some(root) = confined_root
				&& !dir_canon.starts_with(root)
			{
				return Err(format!(
					"policy directory {} resolves outside policy root {}",
					path.display(),
					root.display()
				));
			}
			if !visited.insert(dir_canon) {
				walker.skip_current_dir();
			}
		} else if entry_meta.is_file() {
			push_rego_file(path, &entry_meta, confined_root, out)?;
		} else if path.extension().and_then(|e| e.to_str()) == Some("rego") {
			return Err(format!("policy path {} is not a regular file", path.display()));
		}
	}
	Ok(())
}

fn push_rego_file(
	path: &Path,
	meta: &fs::Metadata,
	confined_root: Option<&Path>,
	out: &mut Vec<PolicyFile>,
) -> Result<(), String> {
	if path.extension().and_then(|e| e.to_str()) != Some("rego") {
		return Ok(());
	}
	if let Some(root) = confined_root {
		let canon = fs::canonicalize(path)
			.map_err(|err| format!("cannot resolve policy file {}: {err}", path.display()))?;
		if !canon.starts_with(root) {
			return Err(format!(
				"policy file {} resolves outside policy root {}",
				path.display(),
				root.display()
			));
		}
	}
	let max_file = DEFAULT_MAX_POLICY_BYTES.get() as u64;
	if meta.len() > max_file {
		return Err(format!(
			"policy file {} exceeds maximum size ({max_file} bytes)",
			path.display()
		));
	}
	if out.len() >= MAX_POLICY_FILES_PER_LAYER {
		return Err(format!(
			"policy file count exceeded limit ({MAX_POLICY_FILES_PER_LAYER}) at {}",
			path.display()
		));
	}
	let total_bytes: u64 = out
		.iter()
		.map(|f| f.stamp.len)
		.sum::<u64>()
		.saturating_add(meta.len());
	if total_bytes > MAX_TOTAL_POLICY_BYTES_PER_LAYER {
		return Err(format!(
			"aggregate policy size exceeded limit ({MAX_TOTAL_POLICY_BYTES_PER_LAYER} bytes) at {}",
			path.display()
		));
	}
	out.push(PolicyFile {
		path:          path.to_path_buf(),
		confined_root: confined_root.map(Path::to_path_buf),
		stamp:         discovered_stamp(path, meta, confined_root)?,
	});
	Ok(())
}

fn policy_file_stamp(meta: &fs::Metadata, identity: u64) -> PolicyFileStamp {
	let mtime_nanos = meta
		.modified()
		.ok()
		.and_then(|t| t.duration_since(UNIX_EPOCH).ok())
		.map_or(0, |d| d.as_nanos());
	PolicyFileStamp { len: meta.len(), mtime_nanos, identity }
}

/// Replacement-sensitive identity beyond `len`+`mtime`, which any writer can
/// reproduce. Unix: `dev`/`ino` change on rename-replace and `ctime` (not
/// settable without privilege) changes on every write, all without reading
/// contents.
#[cfg(unix)]
fn metadata_identity(meta: &fs::Metadata) -> u64 {
	use std::os::unix::fs::MetadataExt;
	let mut hasher = Xxh64::new(0);
	hasher.update(&meta.dev().to_le_bytes());
	hasher.update(&meta.ino().to_le_bytes());
	hasher.update(&meta.ctime().to_le_bytes());
	hasher.update(&meta.ctime_nsec().to_le_bytes());
	hasher.digest()
}

/// Non-Unix: every timestamp is caller-settable and the handle file index needs
/// unstable std, so hash the bounded contents.
#[cfg(not(unix))]
fn contents_identity(src: &str) -> u64 {
	let mut hasher = Xxh64::new(0);
	hasher.update(src.as_bytes());
	hasher.digest()
}

#[cfg(unix)]
#[expect(clippy::unnecessary_wraps, reason = "non-Unix variant reads the file and can fail")]
fn discovered_stamp(
	_path: &Path,
	meta: &fs::Metadata,
	_confined_root: Option<&Path>,
) -> Result<PolicyFileStamp, String> {
	Ok(policy_file_stamp(meta, metadata_identity(meta)))
}

#[cfg(not(unix))]
fn discovered_stamp(
	path: &Path,
	_meta: &fs::Metadata,
	confined_root: Option<&Path>,
) -> Result<PolicyFileStamp, String> {
	let (_, stamp) = read_policy_file_bounded(path, confined_root)
		.map_err(|err| format!("cannot fingerprint policy file {}: {err}", path.display()))?;
	stamp.ok_or_else(|| format!("policy file {} changed while being fingerprinted", path.display()))
}

fn dedup_and_sort_files(files: &mut Vec<PolicyFile>) {
	files.sort_by(|a, b| a.path.cmp(&b.path));
	files.dedup_by(|a, b| a.path == b.path);
}

fn compute_cache_key(
	snapshot: &PolicyConfigSnapshot,
	op_files: &[PolicyFile],
	proj_files: &[PolicyFile],
	proj_err: Option<&String>,
) -> u64 {
	let mut hasher = Xxh64::new(0);
	hasher.update(snapshot.agent_dir.as_bytes());
	hasher.update(b"\0");
	hasher.update(snapshot.cwd.as_bytes());
	hasher.update(b"\0");
	hasher.update(&snapshot.execution_timeout_ms.to_le_bytes());

	if let Ok(auth_json) = serde_json::to_vec(&snapshot.authority) {
		hasher.update(b"\0A");
		hasher.update(&auth_json);
	}
	if let Ok(cfg_json) = serde_json::to_vec(&snapshot.config) {
		hasher.update(b"\0C");
		hasher.update(&cfg_json);
	}
	hasher.update(b"\0OF");
	for f in op_files {
		hash_policy_file(&mut hasher, f);
	}
	hasher.update(b"\0PF");
	for f in proj_files {
		hash_policy_file(&mut hasher, f);
	}
	hasher.update(b"\0IN");
	for m in &snapshot.inline_modules {
		hasher.update(b"\0");
		hasher.update(m.id.as_bytes());
		hasher.update(b"\0");
		hasher.update(m.source.as_bytes());
		hasher.update(b"\0");
		hasher.update(&[match m.scope {
			PolicyScope::User => 0,
			PolicyScope::Project => 1,
		}]);
	}
	if let Some(err) = proj_err {
		hasher.update(b"\0PE");
		hasher.update(err.as_bytes());
	}
	hasher.digest()
}

fn hash_policy_file(hasher: &mut Xxh64, f: &PolicyFile) {
	hasher.update(b"\0");
	hasher.update(f.path.to_string_lossy().as_bytes());
	hasher.update(b"\0");
	hasher.update(&f.stamp.len.to_le_bytes());
	hasher.update(&f.stamp.mtime_nanos.to_le_bytes());
	hasher.update(&f.stamp.identity.to_le_bytes());
}

#[cfg(all(test, unix))]
mod tests {
	use std::{sync::mpsc, time::Duration};

	use super::*;

	fn mkfifo(path: &Path) {
		let status = std::process::Command::new("mkfifo")
			.arg(path)
			.status()
			.expect("failed to spawn mkfifo");
		assert!(status.success(), "mkfifo failed with {status}");
	}

	#[test]
	fn round7_fifo_policy_returns_error_without_blocking() {
		let dir = tempfile::tempdir().unwrap();
		let root = fs::canonicalize(dir.path()).unwrap();
		let fifo = root.join("swap.rego");
		mkfifo(&fifo);

		let (tx, rx) = mpsc::channel();
		std::thread::spawn(move || {
			let confined = read_policy_file_bounded(&fifo, Some(&root));
			let unconfined = read_policy_file_bounded(&fifo, None);
			tx.send((confined, unconfined)).unwrap();
		});
		let (confined, unconfined) = rx
			.recv_timeout(Duration::from_secs(5))
			.expect("policy read blocked on a FIFO");
		assert!(confined.unwrap_err().contains("not a regular file"));
		assert!(unconfined.unwrap_err().contains("not a regular file"));
	}

	#[test]
	fn round7_confined_open_rejects_swapped_root_and_ancestor() {
		let dir = tempfile::tempdir().unwrap();
		let base = fs::canonicalize(dir.path()).unwrap();
		let root = base.join("parent").join("policies");
		fs::create_dir_all(&root).unwrap();
		fs::write(root.join("a.rego"), "package omp.permissions\n").unwrap();
		let evil = base.join("evil").join("policies");
		fs::create_dir_all(&evil).unwrap();
		fs::write(evil.join("a.rego"), "package evil\n").unwrap();

		assert_eq!(
			read_policy_file_bounded(&root.join("a.rego"), Some(&root))
				.unwrap()
				.0,
			"package omp.permissions\n"
		);

		// Root replaced by a symlink after verification.
		fs::rename(&root, base.join("parent").join("moved")).unwrap();
		std::os::unix::fs::symlink(&evil, &root).unwrap();
		assert!(open_confined_file(&root, Path::new("a.rego")).is_err());
		fs::remove_file(&root).unwrap();
		fs::rename(base.join("parent").join("moved"), &root).unwrap();

		// Ancestor replaced by a symlink after verification.
		fs::rename(base.join("parent"), base.join("parent-moved")).unwrap();
		std::os::unix::fs::symlink(base.join("evil"), base.join("parent")).unwrap();
		assert!(open_confined_file(&root, Path::new("a.rego")).is_err());
	}

	#[test]
	fn round8_fifo_rego_in_policy_dir_is_an_error() {
		let dir = tempfile::tempdir().unwrap();
		let policies = dir.path().join("policies");
		fs::create_dir_all(&policies).unwrap();
		fs::write(policies.join("a.rego"), "package omp.permissions\n").unwrap();
		// Unrelated special files stay ignored.
		mkfifo(&policies.join("editor.sock"));
		let collect = || {
			let mut out = Vec::new();
			let mut remaining = MAX_DISCOVERY_ENTRIES_PER_LAYER;
			collect_rego_paths(&policies, false, None, &mut HashSet::new(), &mut remaining, &mut out)
				.map(|()| out.len())
		};
		assert_eq!(collect().unwrap(), 1);

		mkfifo(&policies.join("b.rego"));
		assert!(collect().unwrap_err().contains("not a regular file"));
	}

	#[test]
	fn round9_policy_swapped_after_discovery_never_caches_under_old_stamp() {
		let dir = tempfile::tempdir().unwrap();
		let agent = dir.path().join("agent");
		let policies = agent.join("policies");
		fs::create_dir_all(&policies).unwrap();
		let restrictive = dir.path().join("restrictive.rego");
		let permissive = dir.path().join("permissive.rego");
		fs::write(&restrictive, "package omp.lib.swap\n\nmarker := \"deny\"\n").unwrap();
		fs::write(&permissive, "package omp.lib.swap\n\nmarker := \"okay\"\n").unwrap();
		let link = policies.join("swap.rego");
		let point_at = |target: &Path| {
			let tmp = policies.join("swap.tmp");
			std::os::unix::fs::symlink(target, &tmp).unwrap();
			fs::rename(&tmp, &link).unwrap();
		};
		point_at(&restrictive);
		let snapshot: PolicyConfigSnapshot =
			serde_json::from_value(json!({ "agent_dir": agent.to_str().unwrap(), "cwd": "" }))
				.unwrap();
		let marker = |bundle: &CompiledBundle| {
			bundle
				.operator_engine
				.clone()
				.eval_rule("data.omp.lib.swap.marker".to_owned())
				.unwrap()
		};

		let cache = PolicyEngineCache::new();
		// Discovery stamps the restrictive target; the link flips before the
		// read.
		let mut swapped = false;
		let first = cache
			.get_or_compile_with(&snapshot, || {
				if !swapped {
					swapped = true;
					point_at(&permissive);
				}
			})
			.unwrap();
		assert_eq!(marker(&first), Value::from("okay"));

		point_at(&restrictive);
		let second = cache.get_or_compile(&snapshot).unwrap();
		assert_eq!(marker(&second), Value::from("deny"));
	}
}
