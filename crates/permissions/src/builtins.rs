//! Custom `omp.*` Rego builtins registered on every `regorus::Engine`.

use std::{
	collections::{BTreeMap, HashMap, HashSet},
	num::NonZeroUsize,
	sync::{Arc, LazyLock},
};

use lru::LruCache;
use parking_lot::Mutex;
use regorus::{Engine, Value};

use crate::{
	argv::{
		ArgvParseOpts, LauncherScanSpec, parse_argv_generic, subcommand_index_generic,
		unwrap_launcher_generic, value_to_string_set, value_to_string_vec, value_to_u32_set,
	},
	paths::path_within,
	shell::{bash_interception_candidates, is_tool_command_line, parse_bash},
};

const PCRE_CACHE_CAP: NonZeroUsize = NonZeroUsize::new(512).unwrap();
const PARSE_BASH_CACHE_CAP: NonZeroUsize = NonZeroUsize::new(64).unwrap();
type PcreCacheMap = LruCache<(String, String), Option<Arc<fancy_regex::Regex>>>;
type ParseBashCacheMap = LruCache<(String, String), Value>;

static PCRE_CACHE: LazyLock<Mutex<PcreCacheMap>> =
	LazyLock::new(|| Mutex::new(LruCache::new(PCRE_CACHE_CAP)));
static PARSE_BASH_CACHE: LazyLock<Mutex<ParseBashCacheMap>> =
	LazyLock::new(|| Mutex::new(LruCache::new(PARSE_BASH_CACHE_CAP)));
/// Register all `omp.*` custom builtins on `engine`.
pub fn register_omp_extensions(engine: &mut Engine) {
	let _ = engine.add_extension(
		"omp.glob_star".to_owned(),
		2,
		Box::new(|params: Vec<Value>| {
			let Ok(pattern) = params[0].as_string() else {
				return Ok(Value::Bool(false));
			};
			let Ok(text) = params[1].as_string() else {
				return Ok(Value::Bool(false));
			};
			Ok(Value::Bool(glob_star_matches(pattern, text)))
		}),
	);

	let _ = engine.add_extension(
		"omp.pcre_match".to_owned(),
		3,
		Box::new(|params: Vec<Value>| {
			let Ok(pattern) = params[0].as_string() else {
				return Ok(Value::Bool(false));
			};
			let Ok(flags) = params[1].as_string() else {
				return Ok(Value::Bool(false));
			};
			let Ok(text) = params[2].as_string() else {
				return Ok(Value::Bool(false));
			};
			Ok(Value::Bool(pcre_match(pattern, flags, text)))
		}),
	);

	let _ = engine.add_extension(
		"omp.path_within".to_owned(),
		2,
		Box::new(|params: Vec<Value>| {
			let Ok(root) = params[0].as_string() else {
				return Ok(Value::Bool(false));
			};
			let Ok(candidate) = params[1].as_string() else {
				return Ok(Value::Bool(false));
			};
			Ok(Value::Bool(path_within(root, candidate)))
		}),
	);

	let _ = engine.add_extension(
		"omp.parse_argv".to_owned(),
		4,
		Box::new(|params: Vec<Value>| {
			let argv = value_to_string_vec(params.first());
			let start_index = params
				.get(1)
				.and_then(|v| v.as_u64().ok())
				.and_then(|n| usize::try_from(n).ok())
				.unwrap_or(0);
			let opts: ArgvParseOpts = params
				.get(2)
				.and_then(|v| v.to_json_str().ok())
				.and_then(|s| serde_json::from_str(&s).ok())
				.unwrap_or_default();
			let glob_indices = value_to_u32_set(params.get(3));
			let res = parse_argv_generic(&argv, start_index, &opts, &glob_indices);
			let mut map = BTreeMap::new();
			map.insert(
				Value::from("flags"),
				Value::from(
					res.flags
						.into_iter()
						.map(Value::from)
						.collect::<Vec<Value>>(),
				),
			);
			map.insert(Value::from("glob_option"), Value::Bool(res.glob_option));
			map.insert(Value::from("next_index"), Value::from(res.next_index));
			Ok(Value::from(map))
		}),
	);

	let _ = engine.add_extension(
		"omp.unwrap_launcher".to_owned(),
		3,
		Box::new(|params: Vec<Value>| {
			let argv = value_to_string_vec(params.first());
			let glob_indices = value_to_u32_set(params.get(1));
			let specs: HashMap<String, LauncherScanSpec> = params
				.get(2)
				.and_then(|v| v.to_json_str().ok())
				.and_then(|s| serde_json::from_str(&s).ok())
				.unwrap_or_default();
			let res = unwrap_launcher_generic(&argv, &glob_indices, &specs);
			let mut map = BTreeMap::new();
			map.insert(Value::from("rejected"), Value::Bool(res.is_none()));
			map.insert(Value::from("offset"), Value::from(res.unwrap_or(0)));
			Ok(Value::from(map))
		}),
	);

	let _ = engine.add_extension(
		"omp.subcommand_index".to_owned(),
		5,
		Box::new(|params: Vec<Value>| {
			let argv = value_to_string_vec(params.first());
			let start_index = params
				.get(1)
				.and_then(|v| v.as_u64().ok())
				.and_then(|n| usize::try_from(n).ok())
				.unwrap_or(1);
			let zero_flags = value_to_string_set(params.get(2));
			let value_flags = value_to_string_set(params.get(3));
			let glob_indices = value_to_u32_set(params.get(4));
			match subcommand_index_generic(
				&argv,
				start_index,
				&zero_flags,
				&value_flags,
				&glob_indices,
			) {
				Some(idx) => Ok(Value::from(idx)),
				None => Ok(Value::Null),
			}
		}),
	);

	let _ = engine.add_extension(
		"omp.parse_bash".to_owned(),
		2,
		Box::new(|params: Vec<Value>| {
			let command = params
				.first()
				.and_then(|v| v.as_string().ok())
				.map_or("", |s| s.as_ref());
			let shell = params
				.get(1)
				.and_then(|v| v.as_string().ok())
				.map_or("", |s| s.as_ref());
			Ok(parse_bash_cached(command, shell))
		}),
	);

	let _ = engine.add_extension(
		"omp.bash_interception_candidates".to_owned(),
		3,
		Box::new(|params: Vec<Value>| {
			let command = params
				.first()
				.and_then(|v| v.as_string().ok())
				.map_or("", |s| s.as_ref());
			let shell = params
				.get(1)
				.and_then(|v| v.as_string().ok())
				.map_or("", |s| s.as_ref());
			let tool_commands = value_to_string_vec(params.get(2));
			let candidates = bash_interception_candidates(
				command,
				(!shell.is_empty()).then_some(shell),
				&tool_commands,
			);
			Ok(Value::from(
				candidates
					.into_iter()
					.map(Value::from)
					.collect::<Vec<Value>>(),
			))
		}),
	);

	let _ = engine.add_extension(
		"omp.is_tool_command_line".to_owned(),
		2,
		Box::new(|params: Vec<Value>| {
			let command = params
				.first()
				.and_then(|v| v.as_string().ok())
				.map_or("", |s| s.as_ref());
			let tool_commands = value_to_string_vec(params.get(1));
			let tool_set: HashSet<&str> = tool_commands.iter().map(String::as_str).collect();
			Ok(Value::Bool(is_tool_command_line(command, &tool_set)))
		}),
	);
}

fn parse_bash_cached(command: &str, shell: &str) -> Value {
	let key = (command.to_owned(), shell.to_owned());
	{
		let mut cache = PARSE_BASH_CACHE.lock();
		if let Some(hit) = cache.get(&key) {
			return hit.clone();
		}
	}
	let parsed = parse_bash(command, (!shell.is_empty()).then_some(shell));
	let value = serde_json::to_string(&parsed)
		.ok()
		.and_then(|s| Value::from_json_str(&s).ok())
		.unwrap_or(Value::Null);
	PARSE_BASH_CACHE.lock().put(key, value.clone());
	value
}

/// Anchored linear-time `*`-only glob matcher (matches
/// `bashApprovalPatternMatches`).
#[must_use]
pub fn glob_star_matches(pattern: &str, text: &str) -> bool {
	let mut parts = pattern.split('*');
	let Some(head) = parts.next() else {
		return text == pattern;
	};
	let Some(tail) = parts.next_back() else {
		return text == head;
	};
	if text.len() < head.len() + tail.len() || !text.starts_with(head) || !text.ends_with(tail) {
		return false;
	}
	let end = text.len() - tail.len();
	let mut pos = head.len();
	for part in parts {
		if part.is_empty() {
			continue;
		}
		let Some(rel) = text[pos..end].find(part) else {
			return false;
		};
		pos += rel + part.len();
	}
	true
}

/// Compile a PCRE-compatible regex via `fancy-regex` using a bounded process
/// cache.
#[must_use]
pub fn compile_pcre(pattern: &str, flags: &str) -> Option<Arc<fancy_regex::Regex>> {
	let key = (pattern.to_owned(), flags.to_owned());
	{
		let mut cache = PCRE_CACHE.lock();
		if let Some(entry) = cache.get(&key) {
			return entry.clone();
		}
	}
	let mut inline_flags = String::new();
	for ch in flags.chars() {
		if matches!(ch, 'i' | 'm' | 's') && !inline_flags.contains(ch) {
			inline_flags.push(ch);
		}
	}
	let full_pattern = if inline_flags.is_empty() {
		pattern.to_owned()
	} else {
		format!("(?{inline_flags}){pattern}")
	};
	let compiled = fancy_regex::Regex::new(&full_pattern).ok().map(Arc::new);
	PCRE_CACHE.lock().put(key, compiled.clone());
	compiled
}

/// Match `text` against a PCRE pattern with optional JS-style flags (`i`, `m`,
/// `s`). Fails safely to `false` on invalid syntax or backtrack limit.
#[must_use]
pub fn pcre_match(pattern: &str, flags: &str, text: &str) -> bool {
	let Some(re) = compile_pcre(pattern, flags) else {
		return false;
	};
	re.is_match(text).unwrap_or(false)
}
