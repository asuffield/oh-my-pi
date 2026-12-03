//! Custom `omp.*` Rego builtins registered on every `regorus::Engine`.

use std::{
	collections::{BTreeMap, HashMap, HashSet},
	num::NonZeroUsize,
	sync::{Arc, LazyLock},
};

use lru::LruCache;
use parking_lot::Mutex;
use regorus::{Engine, Value};
use serde::Deserialize;

use crate::{
	bash_facts::{
		bash_interception_candidates, command_basename, is_shell_env_assignment,
		is_tool_command_line, parse_bash,
	},
	paths::path_within,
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

// ---------------------------------------------------------------------------
// Policy-free POSIX/GNU getopt & launcher scanning primitives for Rego
// (`omp.parse_argv` and `omp.unwrap_launcher`).
// All command names, flag lists, and launcher tables live in Rego.
// ---------------------------------------------------------------------------

const fn default_true() -> bool {
	true
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ArgvParseOpts {
	value_opts:             Vec<String>,
	stop_at_positional:     bool,
	#[serde(default = "default_true")]
	skip_glob_positional:   bool,
	allow_plus_options:     bool,
	allow_standalone_dash:  bool,
	stop_after_dash_dash:   bool,
	stop_on_unknown_option: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct LauncherScanSpec {
	value_opts:            Vec<String>,
	reject_long:           Vec<String>,
	reject_short:          String,
	skip_assignments:      bool,
	skip_positionals:      usize,
	allow_standalone_dash: bool,
}

struct ArgvParseResult {
	flags:       Vec<String>,
	glob_option: bool,
	next_index:  usize,
}

fn value_to_string_vec(val: Option<&Value>) -> Vec<String> {
	let Some(Value::Array(arr)) = val else {
		return Vec::new();
	};
	arr.iter()
		.filter_map(|v| v.as_string().ok().map(|s| s.as_ref().to_owned()))
		.collect()
}

fn value_to_u32_set(val: Option<&Value>) -> HashSet<u32> {
	let Some(Value::Array(arr)) = val else {
		return HashSet::new();
	};
	arr.iter()
		.filter_map(|v| v.as_u64().ok().and_then(|n| u32::try_from(n).ok()))
		.collect()
}

const fn can_glob_expand_to_option(arg: &str) -> bool {
	matches!(arg.as_bytes().first(), Some(b'-' | b'*' | b'?' | b'['))
}

fn matches_long_flag(arg: &str, flags: &[String], allow_prefix: bool) -> bool {
	if flags.is_empty() {
		return false;
	}
	let name = arg.split_once('=').map_or(arg, |(head, _)| head);
	for flag in flags {
		if name == flag {
			return true;
		}
		if allow_prefix && name.starts_with("--") && name.len() >= 3 && flag.starts_with(name) {
			return true;
		}
	}
	false
}

fn parse_argv_generic(
	argv: &[String],
	start_index: usize,
	opts: &ArgvParseOpts,
	glob_indices: &HashSet<u32>,
) -> ArgvParseResult {
	let mut flags = Vec::new();
	let mut i = start_index;
	while i < argv.len() {
		let arg = &argv[i];
		if arg == "--" {
			let next = if opts.stop_after_dash_dash {
				i + 1
			} else {
				argv.len()
			};
			return ArgvParseResult { flags, glob_option: false, next_index: next };
		}
		let is_glob = glob_indices.contains(&(i as u32));
		if is_glob && can_glob_expand_to_option(arg) {
			return ArgvParseResult { flags, glob_option: true, next_index: i };
		}
		if arg == "-" && opts.allow_standalone_dash {
			i += 1;
			continue;
		}
		let is_opt = arg.starts_with('-') || (opts.allow_plus_options && arg.starts_with('+'));
		if opts.stop_at_positional && (!is_opt || arg == "-" || arg == "+") {
			if is_glob && opts.skip_glob_positional {
				i += 1;
				continue;
			}
			return ArgvParseResult { flags, glob_option: false, next_index: i };
		}
		if !is_opt || arg == "-" || arg == "+" {
			i += 1;
			continue;
		}
		let head = arg.split_once('=').map_or(arg.as_str(), |(h, _)| h);
		if opts.value_opts.iter().any(|o| o == arg) {
			flags.push(arg.clone());
			i += 2;
			continue;
		}
		if arg.contains('=') && opts.value_opts.iter().any(|o| o == head) {
			flags.push(head.to_owned());
			i += 1;
			continue;
		}
		if opts.stop_on_unknown_option {
			return ArgvParseResult { flags, glob_option: false, next_index: i };
		}
		if arg.starts_with("--") {
			flags.push(head.to_owned());
			i += 1;
			continue;
		}
		if head.len() > 2 {
			flags.push(head.to_owned());
		}
		let prefix = arg.as_bytes()[0];
		let mut iter = arg.char_indices().skip(1).peekable();
		let mut consume_next = false;
		while let Some((_, ch)) = iter.next() {
			let mut buf = [0u8; 5];
			buf[0] = prefix;
			let ch_len = ch.encode_utf8(&mut buf[1..]).len();
			if let Ok(pair_str) = std::str::from_utf8(&buf[..=ch_len]) {
				flags.push(pair_str.to_owned());
				if opts.value_opts.iter().any(|o| o == pair_str) {
					consume_next = iter.peek().is_none();
					break;
				}
			}
		}
		i += if consume_next { 2 } else { 1 };
	}
	ArgvParseResult { flags, glob_option: false, next_index: argv.len() }
}

fn unwrap_launcher_generic(
	argv: &[String],
	glob_indices: &HashSet<u32>,
	specs: &HashMap<String, LauncherScanSpec>,
) -> Option<usize> {
	let mut offset = 0usize;
	for _ in 0..8 {
		if offset >= argv.len() {
			return Some(offset);
		}
		if glob_indices.contains(&(offset as u32)) {
			return None;
		}
		let name = command_basename(&argv[offset]).to_ascii_lowercase();
		let Some(spec) = specs.get(&name) else {
			return Some(offset);
		};
		let opts = ArgvParseOpts {
			value_opts:             spec.value_opts.clone(),
			stop_at_positional:     true,
			skip_glob_positional:   false,
			allow_plus_options:     false,
			allow_standalone_dash:  spec.allow_standalone_dash,
			stop_after_dash_dash:   true,
			stop_on_unknown_option: false,
		};
		let parsed = parse_argv_generic(argv, offset + 1, &opts, glob_indices);
		if parsed.glob_option {
			return None;
		}
		for flag in &parsed.flags {
			if matches_long_flag(flag, &spec.reject_long, true) {
				return None;
			}
			if let Some(short) = flag.strip_prefix('-')
				&& !short.starts_with('-')
				&& short.len() == 1
				&& short
					.chars()
					.next()
					.is_some_and(|ch| spec.reject_short.contains(ch))
			{
				return None;
			}
		}
		let mut i = parsed.next_index;
		if spec.skip_assignments {
			while i < argv.len() && (is_shell_env_assignment(&argv[i]) || argv[i].contains('=')) {
				if argv[i].starts_with('=') {
					break;
				}
				i += 1;
			}
		}
		if spec.skip_positionals > 0 {
			if i + spec.skip_positionals > argv.len() {
				return None;
			}
			i += spec.skip_positionals;
		}
		offset = i;
	}
	if offset < argv.len() {
		let name = command_basename(&argv[offset]).to_ascii_lowercase();
		if specs.contains_key(&name) {
			return None;
		}
	}
	Some(offset)
}
