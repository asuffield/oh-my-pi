//! In-process bash AST and structural fact extraction built directly on
//! `omp_shell::approval::analyze_approval`.
//!
//! Policy rules (`bash.patterns`, `CRITICAL_BASH_PATTERNS`, stateful command
//! lists, launcher/interpreter reinterpretation tables, compound `&&`
//! evaluation, and segment statuses) live in `policies/bash_patterns.rego` and
//! `policies/bash_reinterpretable.rego`.

use std::collections::HashSet;

use omp_shell::{
	ApprovalAndClause, ApprovalDialect, ApprovalSimpleCommand, analyze_approval,
	bash::syntax::{CommandKind, Features, parse_all, repair_heredoc_continuations},
};
use serde::Serialize;
/// Maps a configured shell executable path to the native `omp-shell` dialect,
/// or `None` for non-POSIX shells (`cmd.exe`, `pwsh`).
#[must_use]
pub fn bash_approval_dialect(shell: Option<&str>) -> Option<ApprovalDialect> {
	let shell = shell?;
	let base = command_basename(shell).to_ascii_lowercase();
	match base.as_str() {
		"zsh" => Some(ApprovalDialect::Zsh),
		"sh" | "bash" | "dash" | "ash" | "ksh" => Some(ApprovalDialect::Bash),
		_ => None,
	}
}

pub(crate) fn command_basename(executable: &str) -> &str {
	let idx = executable.rfind(['/', '\\']).map_or(0, |pos| pos + 1);
	let base = &executable[idx..];
	if base.len() >= 4 && base.as_bytes()[base.len() - 4..].eq_ignore_ascii_case(b".exe") {
		&base[..base.len() - 4]
	} else {
		base
	}
}

/// Whether `word` begins with a POSIX shell variable assignment prefix (`NAME=`
/// or `NAME+=`).
#[must_use]
pub fn is_shell_env_assignment(word: &str) -> bool {
	let Some((lhs, _)) = word.split_once('=') else {
		return false;
	};
	let lhs = lhs.strip_suffix('+').unwrap_or(lhs);
	let name = match lhs.split_once('[') {
		Some((n, rest)) if rest.ends_with(']') => n,
		Some(_) => return false,
		None => lhs,
	};
	let bytes = name.as_bytes();
	!bytes.is_empty()
		&& (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
		&& bytes[1..]
			.iter()
			.all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Conservative shell lexer mirroring `tools/shell-tokenize.ts`.
#[derive(Debug, Clone)]
enum ShellToken<'a> {
	Word { raw: &'a str, value: String },
	Separator { raw: &'a str },
}

fn lex_shell_command<'a>(command: &'a str) -> Vec<ShellToken<'a>> {
	let mut tokens: Vec<ShellToken<'a>> = Vec::new();
	let bytes = command.as_bytes();
	let mut value = String::new();
	let mut word_start: Option<usize> = None;
	let mut sep_start: Option<usize> = None;
	let mut in_single = false;
	let mut in_double = false;
	let mut i = 0usize;

	let start_word = |idx: usize,
	                  word_start: &mut Option<usize>,
	                  sep_start: &mut Option<usize>,
	                  tokens: &mut Vec<ShellToken<'a>>| {
		if word_start.is_some() {
			return;
		}
		if let Some(s) = sep_start.take() {
			tokens.push(ShellToken::Separator { raw: &command[s..idx] });
		}
		*word_start = Some(idx);
	};

	let end_word = |idx: usize,
	                word_start: &mut Option<usize>,
	                value: &mut String,
	                tokens: &mut Vec<ShellToken<'a>>| {
		let Some(w) = word_start.take() else {
			return;
		};
		tokens.push(ShellToken::Word { raw: &command[w..idx], value: std::mem::take(value) });
	};

	while i < bytes.len() {
		let ch = command[i..].chars().next().unwrap();
		let ch_len = ch.len_utf8();
		if in_single {
			if ch == '\'' {
				in_single = false;
			} else {
				value.push(ch);
			}
			i += ch_len;
			continue;
		}
		if in_double {
			if ch == '\\' && i + 1 < bytes.len() {
				let next = command[i + 1..].chars().next().unwrap();
				if matches!(next, '"' | '\\' | '$' | '`') {
					value.push(next);
					i += 1 + next.len_utf8();
					continue;
				}
			}
			if ch == '"' {
				in_double = false;
			} else {
				value.push(ch);
			}
			i += ch_len;
			continue;
		}
		if matches!(ch, ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')') {
			end_word(i, &mut word_start, &mut value, &mut tokens);
			if sep_start.is_none() {
				sep_start = Some(i);
			}
			i += ch_len;
			continue;
		}
		start_word(i, &mut word_start, &mut sep_start, &mut tokens);
		if ch == '\'' {
			in_single = true;
			i += 1;
		} else if ch == '"' {
			in_double = true;
			i += 1;
		} else if ch == '\\' && i + 1 < bytes.len() {
			let next = command[i + 1..].chars().next().unwrap();
			value.push(next);
			i += 1 + next.len_utf8();
		} else {
			value.push(ch);
			i += ch_len;
		}
	}
	end_word(bytes.len(), &mut word_start, &mut value, &mut tokens);
	if let Some(s) = sep_start {
		tokens.push(ShellToken::Separator { raw: &command[s..] });
	}
	tokens
}

fn tokenize_shell_segments(command: &str) -> Vec<Vec<String>> {
	let mut segments = Vec::new();
	let mut current = Vec::new();
	for token in lex_shell_command(command) {
		match token {
			ShellToken::Word { value, .. } => {
				if !value.is_empty() {
					current.push(value);
				}
			},
			ShellToken::Separator { raw } => {
				if raw
					.bytes()
					.any(|b| matches!(b, b'\n' | b';' | b'&' | b'|' | b'(' | b')'))
					&& !current.is_empty()
				{
					segments.push(std::mem::take(&mut current));
				}
			},
		}
	}
	if !current.is_empty() {
		segments.push(current);
	}
	segments
}

/// Port of `isToolCommandLine` from `tools/bash.ts`.
#[must_use]
pub fn is_tool_command_line<S: std::hash::BuildHasher>(
	command: &str,
	tool_commands: &HashSet<&str, S>,
) -> bool {
	if tool_commands.is_empty() {
		return false;
	}
	let mut command_start = true;
	let mut commands = 0usize;
	for token in lex_shell_command(command) {
		match token {
			ShellToken::Separator { raw } => {
				let mut op = [0u8; 3];
				let mut len = 0usize;
				for &b in raw.as_bytes() {
					if matches!(b, b' ' | b'\t' | b'\n') {
						continue;
					}
					if len == op.len() {
						return false;
					}
					op[len] = b;
					len += 1;
				}
				if !matches!(&op[..len], b"" | b";" | b"&&" | b"||" | b"|" | b"|&") {
					return false;
				}
				if raw.bytes().any(|b| matches!(b, b'\n' | b';' | b'&' | b'|')) {
					command_start = true;
				}
			},
			ShellToken::Word { raw, value } => {
				if raw
					.bytes()
					.any(|b| matches!(b, b'<' | b'>' | b'`' | b'$' | b'\r'))
					|| raw.starts_with('#')
				{
					return false;
				}
				if command_start {
					if !tool_commands.contains(value.as_str()) {
						return false;
					}
					commands += 1;
					command_start = false;
				}
			},
		}
	}
	commands > 0
}

/// Port of `extractLeadingCdTarget` from `tools/shell-tokenize.ts` (returns the
/// remainder).
#[must_use]
pub fn strip_leading_cd(command: &str) -> Option<&str> {
	let rest_after_cd = command.strip_prefix("cd")?;
	let after_ws = rest_after_cd.trim_start_matches([' ', '\t']);
	if after_ws.len() == rest_after_cd.len() {
		return None;
	}
	let base_offset = command.len() - after_ws.len();
	let bytes = command.as_bytes();
	let has_unquoted_tilde = bytes.get(base_offset) == Some(&b'~');
	let mut path = String::new();
	let mut in_single = false;
	let mut in_double = false;
	let mut i = base_offset;

	while i < bytes.len() {
		let ch = command[i..].chars().next().unwrap();
		let ch_len = ch.len_utf8();
		if in_single {
			if ch == '\'' {
				in_single = false;
			} else {
				path.push(ch);
			}
			i += ch_len;
			continue;
		}
		if in_double {
			if ch == '\\' && i + 1 < bytes.len() {
				let next = command[i + 1..].chars().next().unwrap();
				if matches!(next, '\n' | '\r') {
					return None;
				}
				if matches!(next, '"' | '\\' | '$' | '`') {
					path.push(next);
					i += 1 + next.len_utf8();
					continue;
				}
			}
			if ch == '"' {
				in_double = false;
			} else if matches!(ch, '$' | '`') {
				return None;
			} else {
				path.push(ch);
			}
			i += ch_len;
			continue;
		}
		if ch == '\'' {
			in_single = true;
			i += 1;
			continue;
		}
		if ch == '"' {
			in_double = true;
			i += 1;
			continue;
		}
		if ch == '\\' && i + 1 < bytes.len() {
			let next = command[i + 1..].chars().next().unwrap();
			if matches!(next, '\n' | '\r') {
				return None;
			}
			path.push(next);
			i += 1 + next.len_utf8();
			continue;
		}
		if matches!(ch, '$' | '`' | '(' | ')' | '*' | '?' | '[' | ']' | '{' | '}') {
			return None;
		}
		if matches!(ch, ' ' | '\t' | '\n' | '\r' | '&' | '|' | ';' | '<' | '>') {
			break;
		}
		path.push(ch);
		i += ch_len;
	}

	if in_single || in_double || path.is_empty() {
		return None;
	}
	if path == "-" {
		return None;
	}
	if (path.starts_with('+') || path.starts_with('-'))
		&& path.len() > 1
		&& path[1..].bytes().all(|b| b.is_ascii_digit())
	{
		return None;
	}
	if has_unquoted_tilde && path != "~" && !path.starts_with("~/") {
		return None;
	}
	while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
		i += 1;
	}
	if i + 1 < bytes.len() && bytes[i] == b'&' && bytes[i + 1] == b'&' {
		i += 2;
	} else if i < bytes.len() && bytes[i] == b';' && !matches!(bytes.get(i + 1), Some(b';' | b'&')) {
		i += 1;
	} else {
		return None;
	}
	while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
		i += 1;
	}
	Some(&command[i..])
}

const fn skip_shell_word(command: &str, start: usize) -> Option<usize> {
	let bytes = command.as_bytes();
	let mut in_single = false;
	let mut in_double = false;
	let mut i = start;
	while i < bytes.len() {
		let b = bytes[i];
		if in_single {
			if b == b'\'' {
				in_single = false;
			}
			i += 1;
			continue;
		}
		if in_double {
			if b == b'\\' {
				if i + 1 >= bytes.len() {
					return None;
				}
				i += 2;
				continue;
			}
			if b == b'"' {
				in_double = false;
			}
			i += 1;
			continue;
		}
		if b == b'\'' {
			in_single = true;
			i += 1;
		} else if b == b'"' {
			in_double = true;
			i += 1;
		} else if b == b'\\' {
			if i + 1 >= bytes.len() {
				return None;
			}
			i += 2;
		} else if matches!(b, b' ' | b'\t') {
			return Some(i);
		} else {
			i += 1;
		}
	}
	if in_single || in_double {
		None
	} else {
		Some(bytes.len())
	}
}

fn split_leading_env_assignments(command: &str) -> (Vec<&str>, &str) {
	let trimmed = command.trim_start();
	let mut pos = 0usize;
	let mut assign_names = Vec::new();
	while pos < trimmed.len() {
		while pos < trimmed.len() && trimmed.as_bytes()[pos].is_ascii_whitespace() {
			pos += 1;
		}
		let Some(word_end) = skip_shell_word(trimmed, pos) else {
			break;
		};
		let word = &trimmed[pos..word_end];
		if !is_shell_env_assignment(word) {
			break;
		}
		let eq = word.find('=').unwrap_or(word.len());
		let name = word[..eq].trim_end_matches('+');
		assign_names.push(name);
		pos = word_end;
	}
	(assign_names, trimmed[pos..].trim())
}

fn without_leading_env_assignments(command: &str) -> Option<&str> {
	let (assigns, rest) = split_leading_env_assignments(command);
	if assigns.is_empty() || rest.is_empty() || is_shell_env_assignment(rest) {
		None
	} else {
		Some(rest)
	}
}

fn first_shell_word(command: &str) -> Option<String> {
	for tok in lex_shell_command(command) {
		if let ShellToken::Word { value, .. } = tok {
			return Some(value);
		}
	}
	None
}

struct TopLevelSegment<'a> {
	text:        &'a str,
	piped_stdin: bool,
}

/// Parse features matching `omp-shell`'s approval dialects (non-POSIX shells
/// parse as bash).
fn interception_parse_features(dialect: Option<ApprovalDialect>) -> Features {
	match dialect {
		Some(ApprovalDialect::Zsh) => {
			Features::ZSH
				| Features::ZSH_SHORT_LOOPS
				| Features::ZSH_SHORT_REPEAT
				| Features::ZSH_MULTI_FUNC_DEF
				| Features::ZSH_INTERACTIVE_COMMENTS
		},
		_ => Features::NONE,
	}
}

/// Top-level simple-command pipeline stages from the `omp-shell` AST. Compound
/// stages (subshells, groups, loops) and expansion bodies are never descended
/// into, so unsupported syntax in one command leaves its siblings intact.
/// Unparseable input yields no segments.
fn top_level_simple_segments(command: &str, features: Features) -> Vec<TopLevelSegment<'_>> {
	let Ok(program) = parse_all(command.as_bytes(), features) else {
		return Vec::new();
	};
	let mut segments = Vec::new();
	for complete in &program.commands {
		for item in complete.list().items() {
			for pipeline in item.and_or().pipelines() {
				for (idx, stage) in pipeline.stages().into_iter().enumerate() {
					if !matches!(stage.kind(), CommandKind::Simple(_)) {
						continue;
					}
					let span = stage.span();
					let Some(text) = command.get(span.lo as usize..span.hi as usize) else {
						continue;
					};
					let text = text.trim();
					if !text.is_empty() {
						segments.push(TopLevelSegment { text, piped_stdin: idx > 0 });
					}
				}
			}
		}
	}
	segments
}

fn interception_candidates_for_one(
	command: &str,
	tool_set: &HashSet<&str>,
	features: Features,
) -> Vec<String> {
	let mut out = Vec::new();
	if !first_shell_word(command).is_some_and(|tok| tool_set.contains(tok.as_str())) {
		out.push(command.trim().to_owned());
	}
	for seg in top_level_simple_segments(command, features) {
		if seg.piped_stdin
			|| first_shell_word(seg.text).is_some_and(|tok| tool_set.contains(tok.as_str()))
		{
			continue;
		}
		out.push(seg.text.to_owned());
		if let Some(stripped) = without_leading_env_assignments(seg.text) {
			out.push(stripped.to_owned());
		}
	}
	out
}

fn fallback_restriction_segments(command: &str) -> Vec<String> {
	let mut out = Vec::new();
	for words in tokenize_shell_segments(command) {
		if words.is_empty() {
			continue;
		}
		out.push(words.join(" "));
		let mut first_cmd = 0usize;
		while first_cmd < words.len() && is_shell_env_assignment(&words[first_cmd]) {
			first_cmd += 1;
		}
		if first_cmd > 0 && first_cmd < words.len() {
			out.push(words[first_cmd..].join(" "));
		}
	}
	out
}

/// Extract leading `NAME=VALUE` assignments for non-POSIX shells (`analysis ==
/// None`) so Rego can apply uniform env-var allowlisting without shell-lexing
/// in Rego.
#[derive(Debug, Clone, Serialize)]
pub struct RegoNonPosixSimple {
	pub assign_names:         Vec<String>,
	pub without_assigns_text: String,
}

fn extract_non_posix_simple(command: &str) -> Option<RegoNonPosixSimple> {
	let (assign_names, rest) = split_leading_env_assignments(command);
	if assign_names.is_empty() || rest.is_empty() {
		return None;
	}
	Some(RegoNonPosixSimple {
		assign_names:         assign_names.into_iter().map(str::to_owned).collect(),
		without_assigns_text: rest.to_owned(),
	})
}

/// Serializable simple command view exposed to Rego at
/// `input.subject.analysis.single`.
#[derive(Debug, Clone, Serialize)]
pub struct RegoSimpleCommand {
	pub text:                 String,
	pub without_assigns_text: String,
	pub assign_names:         Vec<String>,
	pub argv:                 Vec<String>,
	pub glob_word_indices:    Vec<u32>,
	pub expansion_free:       bool,
	pub strictly_literal:     bool,
}

impl From<&ApprovalSimpleCommand> for RegoSimpleCommand {
	fn from(s: &ApprovalSimpleCommand) -> Self {
		Self {
			text:                 s.text.clone(),
			without_assigns_text: s.without_assigns_text.clone(),
			assign_names:         s.assign_names.clone(),
			argv:                 s.argv.clone(),
			glob_word_indices:    s.glob_word_indices.clone(),
			expansion_free:       s.expansion_free,
			strictly_literal:     s.strictly_literal,
		}
	}
}

/// Serializable `&&` clause view exposed to Rego at
/// `input.subject.analysis.and_chain`.
#[derive(Debug, Clone, Serialize)]
pub struct RegoAndClause {
	pub text: String,
	pub simple: Option<RegoSimpleCommand>,
	pub syntactically_stateful: bool,
	pub restriction_segments: Vec<String>,
	pub fallback_restriction_segments: Vec<String>,
	pub stage_commands: Vec<Vec<String>>,
}

impl RegoAndClause {
	fn from_clause(c: &ApprovalAndClause, restriction_incomplete: bool) -> Self {
		let fallback_restriction_segments = if restriction_incomplete {
			fallback_restriction_segments(&c.text)
		} else {
			Vec::new()
		};
		Self {
			text: c.text.clone(),
			simple: c.simple.as_ref().map(RegoSimpleCommand::from),
			syntactically_stateful: c.syntactically_stateful,
			restriction_segments: c.restriction_segments.clone(),
			fallback_restriction_segments,
			stage_commands: c.stage_commands.clone(),
		}
	}
}

/// Serializable result returned by the `omp.parse_bash(command, shell)`
/// Rego builtin.
#[derive(Debug, Clone, Serialize)]
pub struct ParsedBash {
	pub valid: bool,
	pub has_control_chars: bool,
	pub has_comment: bool,
	pub single: Option<RegoSimpleCommand>,
	pub and_chain: Option<Vec<RegoAndClause>>,
	pub restriction_segments: Vec<String>,
	pub restriction_incomplete: bool,
	pub extra_restriction_segments: Vec<String>,
	pub fallback_restriction_segments: Vec<String>,
	pub non_posix: bool,
	pub non_posix_argv: Vec<String>,
	pub non_posix_simple: Option<RegoNonPosixSimple>,
}

/// Parse a bash/shell command line into structural AST and tokenization facts
/// for `omp.parse_bash(command, shell)`.
#[must_use]
pub fn parse_bash(raw_command: &str, shell: Option<&str>) -> ParsedBash {
	let dialect = bash_approval_dialect(shell.filter(|s| !s.is_empty()));
	let analysis = dialect.map(|d| analyze_approval(raw_command, d));
	let extra_restriction_segments = dialect
		.and_then(|d| {
			let repaired = repair_heredoc_continuations(raw_command.as_bytes())?;
			let repaired_str = String::from_utf8(repaired).ok()?;
			Some(analyze_approval(&repaired_str, d).restriction_segments)
		})
		.unwrap_or_default();
	let fallback_restriction_segments = match &analysis {
		Some(a) if a.valid && !a.restriction_incomplete => Vec::new(),
		_ => fallback_restriction_segments(raw_command),
	};
	if let Some(a) = analysis {
		ParsedBash {
			valid: a.valid,
			has_control_chars: a.has_control_chars,
			has_comment: a.has_comment,
			single: a.single.as_ref().map(RegoSimpleCommand::from),
			and_chain: a.and_chain.as_ref().map(|v| {
				v.iter()
					.map(|c| RegoAndClause::from_clause(c, a.restriction_incomplete))
					.collect()
			}),
			restriction_segments: a.restriction_segments,
			restriction_incomplete: a.restriction_incomplete,
			extra_restriction_segments,
			fallback_restriction_segments,
			non_posix: false,
			non_posix_argv: Vec::new(),
			non_posix_simple: None,
		}
	} else {
		let non_posix_argv = tokenize_shell_segments(raw_command)
			.into_iter()
			.next()
			.unwrap_or_default();
		let non_posix_simple = extract_non_posix_simple(raw_command);
		ParsedBash {
			valid: false,
			has_control_chars: false,
			has_comment: false,
			single: None,
			and_chain: None,
			restriction_segments: Vec::new(),
			restriction_incomplete: false,
			extra_restriction_segments,
			fallback_restriction_segments,
			non_posix: true,
			non_posix_argv,
			non_posix_simple,
		}
	}
}

/// Extract `bashInterceptor` candidate strings for `raw_command` (empty when
/// the command line is led by a session tool command).
#[must_use]
pub fn bash_interception_candidates(
	raw_command: &str,
	shell: Option<&str>,
	tool_commands: &[String],
) -> Vec<String> {
	let tool_set: HashSet<&str> = tool_commands.iter().map(String::as_str).collect();
	if is_tool_command_line(raw_command, &tool_set) {
		return Vec::new();
	}
	let cwd_command = strip_leading_cd(raw_command).unwrap_or(raw_command);
	let dialect = bash_approval_dialect(shell.filter(|s| !s.is_empty()));
	let features = interception_parse_features(dialect);
	let mut out = Vec::new();
	let commands_to_check: Vec<&str> = if raw_command == cwd_command {
		vec![raw_command]
	} else {
		vec![raw_command, cwd_command]
	};
	for cmd in commands_to_check {
		out.extend(interception_candidates_for_one(cmd, &tool_set, features));
	}
	out
}
