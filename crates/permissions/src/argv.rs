//! Policy-free POSIX/GNU getopt & launcher scanning primitives for Rego
//! (`omp.parse_argv` and `omp.unwrap_launcher`).
//!
//! All command names, flag lists, and launcher tables live in Rego
//! (`policies/bash_reinterpretable.rego`).

use std::collections::{HashMap, HashSet};

use regorus::Value;
use serde::Deserialize;

use crate::shell::{command_basename, is_shell_env_assignment};

const fn default_true() -> bool {
	true
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct ArgvParseOpts {
	pub(crate) value_opts:             Vec<String>,
	pub(crate) stop_at_positional:     bool,
	#[serde(default = "default_true")]
	pub(crate) skip_glob_positional:   bool,
	pub(crate) allow_plus_options:     bool,
	pub(crate) allow_standalone_dash:  bool,
	pub(crate) stop_after_dash_dash:   bool,
	pub(crate) stop_on_unknown_option: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(crate) struct LauncherScanSpec {
	pub(crate) value_opts:            Vec<String>,
	pub(crate) reject_long:           Vec<String>,
	pub(crate) reject_short:          String,
	pub(crate) skip_assignments:      bool,
	pub(crate) skip_positionals:      usize,
	pub(crate) allow_standalone_dash: bool,
}

pub(crate) struct ArgvParseResult {
	pub(crate) flags:       Vec<String>,
	pub(crate) glob_option: bool,
	pub(crate) next_index:  usize,
}

pub(crate) fn value_to_string_vec(val: Option<&Value>) -> Vec<String> {
	let Some(Value::Array(arr)) = val else {
		return Vec::new();
	};
	arr.iter()
		.filter_map(|v| v.as_string().ok().map(|s| s.as_ref().to_owned()))
		.collect()
}

pub(crate) fn value_to_u32_set(val: Option<&Value>) -> HashSet<u32> {
	let Some(Value::Array(arr)) = val else {
		return HashSet::new();
	};
	arr.iter()
		.filter_map(|v| v.as_u64().ok().and_then(|n| u32::try_from(n).ok()))
		.collect()
}

pub(crate) fn value_to_string_set(val: Option<&Value>) -> HashSet<String> {
	match val {
		Some(Value::Set(set)) => set
			.iter()
			.filter_map(|v| v.as_string().ok().map(|s| s.as_ref().to_owned()))
			.collect(),
		Some(Value::Array(arr)) => arr
			.iter()
			.filter_map(|v| v.as_string().ok().map(|s| s.as_ref().to_owned()))
			.collect(),
		_ => HashSet::new(),
	}
}

/// Strict fail-closed subcommand scanner: skips only allowlisted leading
/// `zero_flags` and `value_flags` (including `--flag=val`) starting at
/// `start_index`, rejecting any unknown global flag or glob-option token.
pub(crate) fn subcommand_index_generic(
	argv: &[String],
	start_index: usize,
	zero_flags: &HashSet<String>,
	value_flags: &HashSet<String>,
	glob_indices: &HashSet<u32>,
) -> Option<usize> {
	let mut i = start_index;
	while i < argv.len() {
		let arg = &argv[i];
		let is_glob = glob_indices.contains(&(i as u32));
		if !arg.starts_with('-') || arg == "-" {
			if is_glob && can_glob_expand_to_option(arg) {
				return None;
			}
			return Some(i);
		}
		if is_glob {
			return None;
		}
		if zero_flags.contains(arg) {
			i += 1;
			continue;
		}
		if value_flags.contains(arg) {
			if i + 1 >= argv.len() {
				return None;
			}
			i += 2;
			continue;
		}
		if let Some((head, _)) = arg.split_once('=')
			&& value_flags.contains(head)
		{
			i += 1;
			continue;
		}
		return None;
	}
	None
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

pub(crate) fn parse_argv_generic(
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

pub(crate) fn unwrap_launcher_generic(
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
