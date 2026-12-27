//! Lossless `.env` parser and LF-normalized `.env.example` generator (`FEAT-03`).
//!
//! Unlike standard `dotenv` loaders that discard comments, blank lines, and key
//! ordering, this parser preserves full structural fidelity across Unix LF
//! (`\n`) and Windows CRLF (`\r\n`) inputs while never retaining plaintext
//! secret values in the AST or in error messages (`INV-SEC-08`).

use std::collections::{BTreeSet, HashSet};
use std::ops::Range;

use similar::{capture_diff_slices, Algorithm, DiffOp};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors returned when parsing a `.env` or `.env.example` document.
///
/// Security (`INV-SEC-08`): Variants intentionally store only 1-based line
/// numbers and structural indicators (never raw lines, keys, or secret values)
/// so neither `Display` nor `Debug` can leak secrets.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvParseError {
    /// A non-blank, non-comment line lacked an `=` separator.
    #[error("line {line}: expected `KEY=VALUE` assignment (missing `=`)")]
    MissingEquals { line: usize },

    /// An assignment had nothing before `=`.
    #[error("line {line}: missing variable name before `=`")]
    EmptyKey { line: usize },

    /// The variable name did not match `[A-Za-z_][A-Za-z0-9_]*`.
    #[error("line {line}: invalid variable name (must match [A-Za-z_][A-Za-z0-9_]*)")]
    InvalidKey { line: usize },

    /// A single- or double-quoted value reached end-of-file without a closing quote.
    #[error("line {line}: unclosed `{quote}` quote")]
    UnclosedQuote { line: usize, quote: char },

    /// Non-comment text appeared after a closing quote on the same line.
    #[error("line {line}: unexpected characters after closing quote")]
    UnexpectedTrailingContent { line: usize },

    /// A value opened a backtick quote without closing it on the same line.
    /// Loaders disagree on where such a value ends, so any reading could leak it.
    #[error("line {line}: value opens a backtick quote that does not close on the same line (use single or double quotes instead)")]
    UnclosedBacktick { line: usize },

    /// `local_keys` is set and the file contains U+2028 or U+2029, which some
    /// loaders treat as a line break and others do not.
    #[error("line {line}: contains an invisible line separator (U+2028 or U+2029), which can hide a `local_keys` value; remove it")]
    UnicodeLineSeparator { line: usize },

    /// The comment after a shared value names a `local_keys` variable.
    #[error("line {line}: the comment after the value names a `local_keys` variable; remove it, or move it to its own line, which is never shared")]
    LocalKeyInInlineComment { line: usize },
}

/// A single structural item in a parsed `.env` or `.env.example` file.
///
/// Security (`INV-SEC-08`): `EnvItem::Entry` intentionally omits the plaintext
/// secret value so `Debug` output and downstream diff/example code never handle
/// secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvItem {
    /// An empty or whitespace-only line.
    BlankLine,
    /// A full-line comment (without line terminator).
    Comment(String),
    /// A `KEY=VALUE` assignment (with value stripped for security).
    Entry {
        /// Horizontal whitespace before `export` or `key`.
        leading_ws: String,
        /// Whether the assignment carried an `export` prefix.
        has_export: bool,
        /// Validated variable name (`[A-Za-z_][A-Za-z0-9_]*`).
        key: String,
        /// Optional trailing inline `# comment` (including its leading whitespace).
        inline_comment: Option<String>,
    },
}

/// Lossless structural representation of a `.env` or `.env.example` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedEnv {
    items: Vec<EnvItem>,
    trailing_newline: bool,
    suspicious_comments: Vec<SuspiciousComment>,
}

/// Location of a comment that looks like it holds a credential.
/// Never stores the comment text (`INV-SEC-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SuspiciousComment {
    line: usize,
    kind: CommentKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommentKind {
    Prose,
    SectionHeader,
    /// After a value on the same line.
    Inline,
}

impl ParsedEnv {
    /// Returns the parsed structural items in source order.
    #[must_use]
    pub fn items(&self) -> &[EnvItem] {
        &self.items
    }

    /// Returns `true` if the source input ended with a line terminator.
    #[must_use]
    pub fn has_trailing_newline(&self) -> bool {
        self.trailing_newline
    }

    /// Returns ordered, deduplicated variable names (preserving first occurrence).
    #[must_use]
    pub fn keys(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut keys = Vec::new();
        for item in &self.items {
            if let EnvItem::Entry { key, .. } = item {
                if seen.insert(key.as_str()) {
                    keys.push(key.clone());
                }
            }
        }
        keys
    }

    /// Returns sorted 1-based physical line numbers of kept full-line comments
    /// that match high-confidence credential/secret patterns.
    #[must_use]
    pub fn scan_suspicious_comment_lines(&self) -> Vec<usize> {
        self.scan_suspicious_comment_lines_with_mode(false, false)
    }

    /// Like [`Self::scan_suspicious_comment_lines`], limited to the comments that
    /// [`Self::to_example_string_with_mode`] keeps for the same arguments.
    #[must_use]
    pub fn scan_suspicious_comment_lines_with_mode(
        &self,
        keep_inline_comments: bool,
        strip_prose_comments: bool,
    ) -> Vec<usize> {
        self.suspicious_comments
            .iter()
            .filter(|comment| match comment.kind {
                CommentKind::Prose => !strip_prose_comments,
                CommentKind::SectionHeader => true,
                CommentKind::Inline => keep_inline_comments,
            })
            .map(|comment| comment.line)
            .collect()
    }

    /// Renders a value-stripped, LF-normalized (`.env.example`) string with
    /// inline comments omitted by default (`FEAT-12`).
    ///
    /// Preserves full-line comments (with commented-out `KEY=VAL` assignments
    /// scrubbed), blank lines, leading whitespace, `export ` prefixes, key
    /// order, and trailing newline consistency. Guaranteed to contain zero `\r`
    /// characters and zero secret values.
    #[must_use]
    pub fn to_example_string(&self) -> String {
        self.to_example_string_with_options(false)
    }

    /// Renders a value-stripped, LF-normalized (`.env.example`) string,
    /// optionally preserving trailing inline `# comments` on variable
    /// assignments when `keep_inline_comments` is `true`.
    #[must_use]
    pub fn to_example_string_with_options(&self, keep_inline_comments: bool) -> String {
        self.to_example_string_with_mode(keep_inline_comments, false)
    }

    /// Renders `.env.example` like [`Self::to_example_string_with_options`]. When
    /// `strip_prose_comments` is `true`, full-line comments are dropped unless
    /// they are section headers starting with `# ---` or `## ` (`FEAT-17`).
    #[must_use]
    pub fn to_example_string_with_mode(
        &self,
        keep_inline_comments: bool,
        strip_prose_comments: bool,
    ) -> String {
        let mut out = String::new();
        let kept = self.items.iter().filter(|item| match item {
            EnvItem::Comment(text) => !strip_prose_comments || is_section_header(text),
            _ => true,
        });
        let mut is_empty = true;
        for item in kept {
            if !is_empty {
                out.push('\n');
            }
            is_empty = false;
            match item {
                EnvItem::BlankLine => {}
                EnvItem::Comment(text) => out.push_str(text),
                EnvItem::Entry {
                    leading_ws,
                    has_export,
                    key,
                    inline_comment,
                } => {
                    out.push_str(leading_ws);
                    if *has_export {
                        out.push_str("export ");
                    }
                    out.push_str(key);
                    out.push('=');
                    if keep_inline_comments {
                        if let Some(comment) = inline_comment {
                            out.push_str(comment);
                        }
                    }
                }
            }
        }
        if self.trailing_newline && !is_empty {
            out.push('\n');
        }
        out
    }
}

/// Parses a `.env` or `.env.example` document losslessly, accepting LF, CRLF and lone CR.
pub fn parse_env(input: &str) -> Result<ParsedEnv, EnvParseError> {
    let normalized = normalize_input(input);
    let lexed = lex(&normalized)?;
    Ok(ParsedEnv {
        items: lexed.items.into_iter().map(|(item, _)| item).collect(),
        trailing_newline: normalized.ends_with('\n'),
        suspicious_comments: lexed.suspicious_comments,
    })
}

/// Like [`parse_env`], without the prose comments that name one of
/// `local_keys`, because they may hold its value (`FEAT-17`). Scrubbed
/// commented-out assignments stay.
pub fn parse_env_for_example(
    input: &str,
    local_keys: &BTreeSet<&str>,
) -> Result<ParsedEnv, EnvParseError> {
    let normalized = normalize_input(input);
    let Lexed {
        mut items,
        mut suspicious_comments,
    } = lex(&normalized)?;
    items.retain(|(item, range)| {
        let EnvItem::Comment(text) = item else {
            return true;
        };
        // Only scrubbed text still reads as an assignment.
        let is_scrubbed =
            parse_commented_assignment(text.trim_start_matches([' ', '\t'])).is_some();
        let keep = is_scrubbed || !names_any(text, local_keys);
        if !keep {
            let line = line_at(&normalized, range.start);
            suspicious_comments.retain(|comment| comment.line != line);
        }
        keep
    });
    Ok(ParsedEnv {
        items: items.into_iter().map(|(item, _)| item).collect(),
        trailing_newline: normalized.ends_with('\n'),
        suspicious_comments,
    })
}

/// 1-based line number of byte offset `pos`.
fn line_at(normalized: &str, pos: usize) -> usize {
    1 + normalized[..pos].matches('\n').count()
}

/// Whether `text` contains one of `keys` as a whole variable name.
fn names_any(text: &str, keys: &BTreeSet<&str>) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| keys.contains(word))
}

/// Refuses U+2028 and U+2029 anywhere in the document.
fn reject_unicode_line_separators(normalized: &str) -> Result<(), EnvParseError> {
    match normalized.find(['\u{2028}', '\u{2029}']) {
        Some(pos) => Err(EnvParseError::UnicodeLineSeparator {
            line: line_at(normalized, pos),
        }),
        None => Ok(()),
    }
}

/// Strips an optional UTF-8 BOM and converts CRLF and lone CR to LF. Common
/// `.env` loaders end a line at a lone CR, so an assignment after one must be
/// seen here too. The output is allocated once up front so no partial copy of
/// the secrets escapes zeroization.
fn normalize_input(input: &str) -> Zeroizing<String> {
    let without_bom = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut out = Zeroizing::new(String::with_capacity(without_bom.len()));
    for (idx, part) in without_bom.split('\r').enumerate() {
        if idx > 0 {
            out.push('\n');
            out.push_str(part.strip_prefix('\n').unwrap_or(part));
        } else {
            out.push_str(part);
        }
    }
    out
}

/// Value-free items, each with the byte range of its raw source line(s)
/// (excluding the final line terminator).
struct Lexed {
    items: Vec<(EnvItem, Range<usize>)>,
    suspicious_comments: Vec<SuspiciousComment>,
}

/// Tokenizes BOM-free, LF-only text from [`normalize_input`].
fn lex(normalized: &str) -> Result<Lexed, EnvParseError> {
    let bytes = normalized.as_bytes();

    let mut items = Vec::new();
    let mut suspicious_comments = Vec::new();
    let mut pos = 0usize;
    let mut line = 1usize;

    while pos < bytes.len() {
        let start_line = line;
        let line_end = find_line_end(bytes, pos);
        let line_str = &normalized[pos..line_end];

        if line_str.trim().is_empty() {
            items.push((EnvItem::BlankLine, pos..line_end));
            pos = advance_past_line(bytes, line_end, &mut line);
            continue;
        }

        let ws_end = count_horizontal_ws(line_str.as_bytes());
        let leading_ws = line_str[..ws_end].to_string();
        let rest = &line_str[ws_end..];

        if rest.starts_with('#') {
            if let Some(scrubbed) = scrub_commented_assignment(&leading_ws, rest) {
                // A commented-out multiline value continues on the next lines.
                let item_end = commented_value_end(normalized, line_end, rest);
                line += normalized[line_end..item_end].matches('\n').count();
                items.push((EnvItem::Comment(scrubbed), pos..item_end));
                pos = advance_past_line(bytes, item_end, &mut line);
                continue;
            } else {
                if contains_suspicious_credential(rest) {
                    suspicious_comments.push(SuspiciousComment {
                        line: start_line,
                        kind: if is_section_header(rest) {
                            CommentKind::SectionHeader
                        } else {
                            CommentKind::Prose
                        },
                    });
                }
                let comment = EnvItem::Comment(format!("{leading_ws}{rest}"));
                items.push((comment, pos..line_end));
            }
            pos = advance_past_line(bytes, line_end, &mut line);
            continue;
        }

        let (has_export, export_len) = strip_export_prefix(rest);
        let after_export = &rest[export_len..];
        let Some(eq_rel) = after_export.find('=') else {
            return Err(EnvParseError::MissingEquals { line: start_line });
        };

        let raw_key = after_export[..eq_rel].trim_end_matches([' ', '\t']);
        if raw_key.is_empty() {
            return Err(EnvParseError::EmptyKey { line: start_line });
        }
        if !is_valid_key(raw_key) {
            return Err(EnvParseError::InvalidKey { line: start_line });
        }

        // Compute byte offset immediately after `=` in `normalized`.
        let val_start = pos + ws_end + export_len + eq_rel + 1;

        let leading_val_ws = count_horizontal_ws(&bytes[val_start..line_end]);
        let first_val_pos = val_start + leading_val_ws;

        let (inline_comment, item_end) = match bytes.get(first_val_pos).copied() {
            Some(b'"') => {
                let close_after =
                    scan_double_quoted(bytes, first_val_pos + 1, start_line, &mut line)?;
                let close_line_end = find_line_end(bytes, close_after);
                let comment =
                    parse_trailing_after_quote(&normalized[close_after..close_line_end], line)?;
                (comment, close_line_end)
            }
            Some(b'\'') => {
                let close_after =
                    scan_single_quoted(bytes, first_val_pos + 1, start_line, &mut line)?;
                let close_line_end = find_line_end(bytes, close_after);
                let comment =
                    parse_trailing_after_quote(&normalized[close_after..close_line_end], line)?;
                (comment, close_line_end)
            }
            Some(b'`') => {
                let after_open = &normalized[first_val_pos + 1..line_end];
                let close = find_closing_quote(after_open, '`')
                    .ok_or(EnvParseError::UnclosedBacktick { line: start_line })?;
                let comment = extract_unquoted_inline_comment(&after_open[close + 1..]);
                (comment, line_end)
            }
            _ => {
                let comment = extract_unquoted_inline_comment(&normalized[val_start..line_end]);
                (comment, line_end)
            }
        };
        if inline_comment
            .as_deref()
            .is_some_and(contains_suspicious_credential)
        {
            // `line` is the last line of a multiline value here.
            suspicious_comments.push(SuspiciousComment {
                line,
                kind: CommentKind::Inline,
            });
        }

        let entry = EnvItem::Entry {
            leading_ws,
            has_export,
            key: raw_key.to_string(),
            inline_comment,
        };
        items.push((entry, pos..item_end));
        pos = advance_past_line(bytes, item_end, &mut line);
    }

    Ok(Lexed {
        items,
        suspicious_comments,
    })
}

/// One logical item with its raw source text, values included. Deliberately has
/// no `Debug` implementation so it cannot be logged (`INV-SEC-08`).
struct Segment<'a> {
    raw: &'a str,
    /// Variable name of an active or commented-out assignment.
    key: Option<String>,
    /// `true` for an active `KEY=VALUE` assignment.
    is_entry: bool,
    /// Comment after the value of an active assignment.
    inline_comment: Option<String>,
    /// 1-based number of the last source line.
    last_line: usize,
}

impl Segment<'_> {
    /// Whether this assigns a local key, or is a comment that names one: a
    /// comment such as `# old: KEY=value` may hold the developer's own value.
    fn is_local(&self, local_keys: &BTreeSet<&str>) -> bool {
        if self.is_entry {
            self.assigns(local_keys)
        } else {
            names_any(self.raw, local_keys)
        }
    }

    /// Whether this is an active or commented-out assignment of one of `keys`.
    fn assigns(&self, keys: &BTreeSet<&str>) -> bool {
        self.key.as_deref().is_some_and(|key| keys.contains(key))
    }

    /// Whether the comment after the value names one of `keys`.
    fn inline_comment_names(&self, keys: &BTreeSet<&str>) -> bool {
        self.inline_comment
            .as_deref()
            .is_some_and(|comment| names_any(comment, keys))
    }

    /// Identity used to align two documents: assignments match by name, so a
    /// changed value does not count as a moved line.
    fn identity(&self) -> (bool, &str) {
        match &self.key {
            Some(key) if self.is_entry => (true, key),
            _ => (false, self.raw),
        }
    }
}

/// Splits [`normalize_input`] text into raw segments, keeping each multiline
/// quoted assignment in one piece.
fn split_segments(normalized: &str) -> Result<Vec<Segment<'_>>, EnvParseError> {
    let segments = lex(normalized)?
        .items
        .into_iter()
        .map(|(item, range)| {
            let last_line = line_at(normalized, range.end);
            let raw = &normalized[range];
            let (key, is_entry, inline_comment) = match item {
                EnvItem::Entry {
                    key,
                    inline_comment,
                    ..
                } => (Some(key), true, inline_comment),
                EnvItem::Comment(_) => {
                    let parsed = parse_commented_assignment(raw.trim_start_matches([' ', '\t']));
                    (parsed.map(|c| c.key.to_string()), false, None)
                }
                EnvItem::BlankLine => (None, false, None),
            };
            Segment {
                raw,
                key,
                is_entry,
                inline_comment,
                last_line,
            }
        })
        .collect();
    Ok(segments)
}

/// Joins raw segments, ending every one with LF. Sized exactly before copying so
/// the buffer never reallocates and leaves secrets behind.
fn render_segments(segments: &[&str]) -> Zeroizing<String> {
    let capacity = segments.iter().map(|raw| raw.len() + 1).sum();
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    for raw in segments {
        out.push_str(raw);
        out.push('\n');
    }
    out
}

/// Returns `input` in the form produced by [`merge_decrypted_with_local_keys`]
/// (no BOM, LF only, terminated last line) so both can be compared.
pub fn canonicalize(input: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len() + 1));
    out.push_str(&normalize_input(input));
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Shared content returned by [`strip_local_keys_for_encryption`]. Holds
/// secrets, so it deliberately has no `Debug` implementation (`INV-SEC-08`).
pub struct SharedContent {
    pub text: Zeroizing<String>,
    /// 1-based lines of left-out comments that name a local key but are not a
    /// plain commented-out assignment of it.
    pub omitted_comment_lines: Vec<usize>,
}

/// Removes every assignment of a `local_keys` variable, including multiline
/// quoted values, commented-out assignments and comments that name one, so
/// per-developer values never reach `.env.enc` (`FEAT-17`). Everything else is
/// kept, LF-normalized. Content that could still hide a local value is an error.
pub fn strip_local_keys_for_encryption(
    input: &str,
    local_keys: &BTreeSet<&str>,
) -> Result<SharedContent, EnvParseError> {
    let normalized = normalize_input(input);
    reject_unicode_line_separators(&normalized)?;
    let mut shared = Vec::new();
    let mut omitted_comment_lines = Vec::new();
    for segment in &split_segments(&normalized)? {
        if segment.is_local(local_keys) {
            if !segment.assigns(local_keys) {
                let extra_lines = segment.raw.matches('\n').count();
                omitted_comment_lines.push(segment.last_line - extra_lines);
            }
        } else if segment.inline_comment_names(local_keys) {
            return Err(EnvParseError::LocalKeyInInlineComment {
                line: segment.last_line,
            });
        } else {
            shared.push(segment.raw);
        }
    }
    Ok(SharedContent {
        text: render_segments(&shared),
        omitted_comment_lines,
    })
}

/// Returns the `keys` assigned in `input` or named in one of its comments.
pub fn mentioned_keys<'k>(input: &str, keys: &[&'k str]) -> Result<Vec<&'k str>, EnvParseError> {
    let normalized = normalize_input(input);
    reject_unicode_line_separators(&normalized)?;
    let segments = split_segments(&normalized)?;
    Ok(keys
        .iter()
        .filter(|key| {
            let key = BTreeSet::from([**key]);
            segments
                .iter()
                .any(|segment| segment.is_local(&key) || segment.inline_comment_names(&key))
        })
        .copied()
        .collect())
}

/// Error from [`merge_decrypted_with_local_keys`], naming the input that failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MergeError {
    /// The decrypted shared content is not a valid `.env` document.
    #[error("decrypted content is not a valid `.env` document: {0}")]
    Decrypted(#[source] EnvParseError),
    /// The developer's existing plaintext file is not a valid `.env` document.
    #[error("existing local file is not a valid `.env` document: {0}")]
    ExistingLocal(#[source] EnvParseError),
}

/// Combines decrypted shared content with the developer's own `local_keys`
/// assignments from `existing_local` (`FEAT-17`).
///
/// Local assignments stay where the developer had them relative to the shared
/// lines, because `${VAR}` references depend on order. Keys with no local
/// assignment are appended as `KEY=` and returned as the second element. Any
/// `local_keys` value inside `decrypted` (locked before the key became local) is
/// ignored.
pub fn merge_decrypted_with_local_keys(
    decrypted: &str,
    existing_local: Option<&str>,
    local_keys: &[String],
) -> Result<(Zeroizing<String>, Vec<String>), MergeError> {
    let local_set: BTreeSet<&str> = local_keys.iter().map(String::as_str).collect();
    let decrypted = normalize_input(decrypted);
    let existing = normalize_input(existing_local.unwrap_or_default());

    let mut shared = split_segments(&decrypted).map_err(MergeError::Decrypted)?;
    shared.retain(|segment| !segment.is_local(&local_set));
    let existing_segments = split_segments(&existing).map_err(MergeError::ExistingLocal)?;

    // Each local segment, with the number of shared lines that precede it.
    let mut old_shared = Vec::new();
    let mut local = Vec::new();
    for segment in &existing_segments {
        if segment.is_local(&local_set) {
            local.push((old_shared.len(), segment));
        } else {
            old_shared.push(segment.identity());
        }
    }
    let new_shared: Vec<_> = shared.iter().map(Segment::identity).collect();
    let ops = capture_diff_slices(Algorithm::Myers, &old_shared, &new_shared);

    let mut merged: Vec<&str> = Vec::with_capacity(shared.len() + local.len());
    let mut copied = 0usize;
    for (old_pos, segment) in &local {
        let new_pos = map_position(&ops, *old_pos);
        while copied < new_pos {
            merged.extend(shared.get(copied).map(|shared| shared.raw));
            copied += 1;
        }
        merged.push(segment.raw);
    }
    merged.extend(shared.iter().skip(copied).map(|segment| segment.raw));

    let defined: BTreeSet<&str> = local
        .iter()
        .filter(|(_, segment)| segment.is_entry)
        .filter_map(|(_, segment)| segment.key.as_deref())
        .collect();
    let missing: Vec<String> = local_keys
        .iter()
        .filter(|key| !defined.contains(key.as_str()))
        .cloned()
        .collect();
    let placeholders: Vec<String> = missing.iter().map(|key| format!("{key}=")).collect();
    merged.extend(placeholders.iter().map(String::as_str));

    Ok((render_segments(&merged), missing))
}

/// Maps "after the first `old_pos` old lines" to the matching count of new lines.
fn map_position(ops: &[DiffOp], old_pos: usize) -> usize {
    let Some(last_before) = old_pos.checked_sub(1) else {
        return 0;
    };
    ops.iter()
        .find(|op| op.old_range().contains(&last_before))
        .map_or(0, |op| match op {
            DiffOp::Equal {
                old_index,
                new_index,
                ..
            } => new_index + (last_before - old_index) + 1,
            _ => op.new_range().end,
        })
}

/// Extracts ordered, deduplicated variable names from a `.env` or `.env.example` document.
pub fn extract_keys(input: &str) -> Result<Vec<String>, EnvParseError> {
    Ok(parse_env(input)?.keys())
}

/// Extract `(key, Zeroizing<value>)` pairs from a `.env` document for Method 1 scanning.
///
/// Accepts UTF-8 BOM, LF, CRLF, and lone CR; handles `export ` prefixes, single-quoted
/// (`'...'`), double-quoted (`"..."` with `\"`, `\\`, `\n`, `\r`, `\t` unescaping),
/// single-line backtick-quoted (`` `...` ``), and unquoted values (stripping trailing
/// horizontal-whitespace + `# comment` and trimming horizontal whitespace).
/// Rejects malformed syntax via `EnvParseError` (which never stores values, `INV-SEC-08`).
pub(crate) fn extract_key_values(
    input: &str,
) -> Result<Vec<(String, Zeroizing<String>)>, EnvParseError> {
    let normalized = normalize_input(input);
    let bytes = normalized.as_bytes();

    let mut entries = Vec::new();
    let mut pos = 0usize;
    let mut line = 1usize;

    while pos < bytes.len() {
        let start_line = line;
        let line_end = find_line_end(bytes, pos);
        let line_str = &normalized[pos..line_end];

        if line_str.trim().is_empty() {
            pos = advance_past_line(bytes, line_end, &mut line);
            continue;
        }

        let ws_end = count_horizontal_ws(line_str.as_bytes());
        let rest = &line_str[ws_end..];

        if rest.starts_with('#') {
            if parse_commented_assignment(rest).is_some() {
                let item_end = commented_value_end(&normalized, line_end, rest);
                line += normalized[line_end..item_end].matches('\n').count();
                pos = advance_past_line(bytes, item_end, &mut line);
            } else {
                pos = advance_past_line(bytes, line_end, &mut line);
            }
            continue;
        }

        let (_, export_len) = strip_export_prefix(rest);
        let after_export = &rest[export_len..];
        let Some(eq_rel) = after_export.find('=') else {
            return Err(EnvParseError::MissingEquals { line: start_line });
        };

        let raw_key = after_export[..eq_rel].trim_end_matches([' ', '\t']);
        if raw_key.is_empty() {
            return Err(EnvParseError::EmptyKey { line: start_line });
        }
        if !is_valid_key(raw_key) {
            return Err(EnvParseError::InvalidKey { line: start_line });
        }

        let val_start = pos + ws_end + export_len + eq_rel + 1;
        let leading_val_ws = count_horizontal_ws(&bytes[val_start..line_end]);
        let first_val_pos = val_start + leading_val_ws;

        let (value, item_end) = match bytes.get(first_val_pos).copied() {
            Some(b'"') => {
                let (val, close_after) = extract_double_quoted_value(
                    &normalized,
                    first_val_pos + 1,
                    start_line,
                    &mut line,
                )?;
                let close_line_end = find_line_end(bytes, close_after);
                parse_trailing_after_quote(&normalized[close_after..close_line_end], line)?;
                (val, close_line_end)
            }
            Some(b'\'') => {
                let close_after =
                    scan_single_quoted(bytes, first_val_pos + 1, start_line, &mut line)?;
                let close_line_end = find_line_end(bytes, close_after);
                parse_trailing_after_quote(&normalized[close_after..close_line_end], line)?;
                let val =
                    Zeroizing::new(normalized[first_val_pos + 1..close_after - 1].to_string());
                (val, close_line_end)
            }
            Some(b'`') => {
                let after_open = &normalized[first_val_pos + 1..line_end];
                let close = find_closing_quote(after_open, '`')
                    .ok_or(EnvParseError::UnclosedBacktick { line: start_line })?;
                let val = Zeroizing::new(after_open[..close].to_string());
                (val, line_end)
            }
            _ => {
                let raw_val = &normalized[val_start..line_end];
                let before_comment = match find_unquoted_inline_comment(raw_val) {
                    Some(end) => &raw_val[..end],
                    None => raw_val,
                };
                let val = Zeroizing::new(before_comment.trim_matches([' ', '\t']).to_string());
                (val, line_end)
            }
        };

        entries.push((raw_key.to_string(), value));
        pos = advance_past_line(bytes, item_end, &mut line);
    }

    Ok(entries)
}

fn extract_double_quoted_value(
    normalized: &str,
    content_start: usize,
    start_line: usize,
    line: &mut usize,
) -> Result<(Zeroizing<String>, usize), EnvParseError> {
    let bytes = normalized.as_bytes();
    let mut out = Zeroizing::new(String::new());
    let mut pos = content_start;

    while pos < bytes.len() {
        match bytes[pos] {
            b'\\' => {
                pos += 1;
                let Some(&escaped) = bytes.get(pos) else {
                    return Err(EnvParseError::UnclosedQuote {
                        line: start_line,
                        quote: '"',
                    });
                };
                match escaped {
                    b'"' => {
                        out.push('"');
                        pos += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        pos += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        pos += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        pos += 1;
                    }
                    b't' => {
                        out.push('\t');
                        pos += 1;
                    }
                    b'\n' => {
                        *line += 1;
                        out.push('\n');
                        pos += 1;
                    }
                    _ => {
                        out.push('\\');
                        let Some(ch) = normalized[pos..].chars().next() else {
                            break;
                        };
                        out.push(ch);
                        pos += ch.len_utf8();
                    }
                }
            }
            b'"' => return Ok((out, pos + 1)),
            b'\n' => {
                *line += 1;
                out.push('\n');
                pos += 1;
            }
            _ => {
                let Some(ch) = normalized[pos..].chars().next() else {
                    break;
                };
                out.push(ch);
                pos += ch.len_utf8();
            }
        }
    }

    Err(EnvParseError::UnclosedQuote {
        line: start_line,
        quote: '"',
    })
}

/// Generates a value-stripped, LF-normalized `.env.example` document from `.env` content
/// with inline comments omitted by default.
pub fn generate_example(input: &str) -> Result<String, EnvParseError> {
    Ok(parse_env(input)?.to_example_string())
}

/// Generates a value-stripped, LF-normalized `.env.example` document from `.env` content,
/// optionally retaining inline `# comments` on variable assignments.
pub fn generate_example_with_options(
    input: &str,
    keep_inline_comments: bool,
) -> Result<String, EnvParseError> {
    Ok(parse_env(input)?.to_example_string_with_options(keep_inline_comments))
}

fn find_line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn advance_past_line(bytes: &[u8], line_end: usize, line: &mut usize) -> usize {
    if bytes.get(line_end) == Some(&b'\n') {
        *line += 1;
        line_end + 1
    } else {
        line_end
    }
}

fn count_horizontal_ws(bytes: &[u8]) -> usize {
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b' ' || b == b'\t' {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn strip_export_prefix(rest: &str) -> (bool, usize) {
    if let Some(after_kw) = rest.strip_prefix("export") {
        let ws = count_horizontal_ws(after_kw.as_bytes());
        if ws > 0 {
            return (true, "export".len() + ws);
        }
    }
    (false, 0)
}

/// Whether `key` is a variable name matching `[A-Za-z_][A-Za-z0-9_]*`.
pub(crate) fn is_valid_key(key: &str) -> bool {
    let mut chars = key.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn scan_double_quoted(
    bytes: &[u8],
    mut pos: usize,
    start_line: usize,
    line: &mut usize,
) -> Result<usize, EnvParseError> {
    while let Some(&b) = bytes.get(pos) {
        match b {
            b'\\' => {
                pos += 1;
                if let Some(&escaped) = bytes.get(pos) {
                    if escaped == b'\n' {
                        *line += 1;
                    }
                    pos += 1;
                }
            }
            b'"' => return Ok(pos + 1),
            b'\n' => {
                *line += 1;
                pos += 1;
            }
            _ => {
                pos += 1;
            }
        }
    }
    Err(EnvParseError::UnclosedQuote {
        line: start_line,
        quote: '"',
    })
}

fn scan_single_quoted(
    bytes: &[u8],
    mut pos: usize,
    start_line: usize,
    line: &mut usize,
) -> Result<usize, EnvParseError> {
    while let Some(&b) = bytes.get(pos) {
        match b {
            b'\'' => return Ok(pos + 1),
            b'\n' => {
                *line += 1;
                pos += 1;
            }
            _ => {
                pos += 1;
            }
        }
    }
    Err(EnvParseError::UnclosedQuote {
        line: start_line,
        quote: '\'',
    })
}

fn parse_trailing_after_quote(tail: &str, line: usize) -> Result<Option<String>, EnvParseError> {
    let ws = count_horizontal_ws(tail.as_bytes());
    let after_ws = &tail[ws..];
    if after_ws.is_empty() {
        Ok(None)
    } else if after_ws.starts_with('#') {
        if ws > 0 {
            Ok(Some(tail.to_string()))
        } else {
            Ok(Some(format!(" {after_ws}")))
        }
    } else {
        Err(EnvParseError::UnexpectedTrailingContent { line })
    }
}

fn find_unquoted_inline_comment(raw_val: &str) -> Option<usize> {
    let bytes = raw_val.as_bytes();
    let mut ws_run_start: Option<usize> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if b == b' ' || b == b'\t' {
            if ws_run_start.is_none() {
                ws_run_start = Some(idx);
            }
        } else if b == b'#' {
            if let Some(start) = ws_run_start {
                return Some(start);
            }
        } else {
            ws_run_start = None;
        }
    }

    None
}

fn extract_unquoted_inline_comment(raw_val: &str) -> Option<String> {
    find_unquoted_inline_comment(raw_val).map(|start| raw_val[start..].to_string())
}

const SUSPICIOUS_COMMENT_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "sk-proj-",
    "sk-svcacct-",
    "sk-ant-",
    "whsec_",
    "ghp_",
    "github_pat_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "glpat-",
    "npm_",
    "pypi-",
    "hf_",
    "dop_v1_",
    "AKIA",
    "ASIA",
    "AIza",
    "SG.",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xapp-",
    "-----BEGIN ",
];

/// Minimum length of a JWT header after its `eyJ` prefix.
const MIN_JWT_HEADER_TAIL: usize = 10;

/// Whether a full-line comment is a section header kept by strict example mode.
fn is_section_header(comment: &str) -> bool {
    let trimmed = comment.trim();
    trimmed.starts_with("# ---") || trimmed.starts_with("## ")
}

/// A commented-out assignment such as `# export KEY=value`.
struct CommentedAssignment<'a> {
    /// The `#` characters and whitespace before the assignment.
    hash_and_ws: &'a str,
    has_export: bool,
    key: &'a str,
    /// Text after `=` on the same line.
    value: &'a str,
}

/// Recognizes a commented-out assignment in a comment that starts with `#`.
fn parse_commented_assignment(comment_rest: &str) -> Option<CommentedAssignment<'_>> {
    if !comment_rest.starts_with('#') {
        return None;
    }
    // Lines commented out twice (`# # KEY=value`) count as well.
    let candidate = comment_rest.trim_start_matches(|c: char| c == '#' || c.is_whitespace());

    let (has_export, export_len) = strip_export_prefix(candidate);
    let after_export = &candidate[export_len..];
    let eq_rel = after_export.find('=')?;
    let key = after_export[..eq_rel].trim_end_matches([' ', '\t']);
    is_valid_key(key).then_some(CommentedAssignment {
        hash_and_ws: &comment_rest[..comment_rest.len() - candidate.len()],
        has_export,
        key,
        value: &after_export[eq_rel + 1..],
    })
}

/// End of a commented-out assignment whose first line ends at `line_end`.
///
/// When its value opens a quote that a following comment line closes, the end
/// of that line; otherwise `line_end`. Blank lines may be part of the value. A
/// following assignment that opens the same quote starts a new value, so the
/// open one ends before it.
fn commented_value_end(normalized: &str, line_end: usize, first_line: &str) -> usize {
    let Some((quote, after_open)) = commented_open_quote(first_line) else {
        return line_end;
    };
    if find_closing_quote(after_open, quote).is_some() {
        return line_end;
    }
    let mut pos = line_end;
    let mut last_comment_end = line_end;
    for raw in normalized[line_end..].split('\n').skip(1) {
        pos += 1 + raw.len();
        let text = raw.trim_start();
        if text.is_empty() {
            continue;
        }
        if !text.starts_with('#') {
            break;
        }
        if commented_open_quote(text).is_some_and(|(next_quote, _)| next_quote == quote) {
            return last_comment_end;
        }
        if find_closing_quote(raw, quote).is_some() {
            return pos;
        }
        last_comment_end = pos;
    }
    line_end
}

/// The quote that starts the value of a commented-out assignment, and the rest
/// of the line after it.
fn commented_open_quote(comment: &str) -> Option<(char, &str)> {
    let value = parse_commented_assignment(comment)?.value.trim_start();
    let quote = value
        .chars()
        .next()
        .filter(|c| matches!(c, '"' | '\'' | '`'))?;
    Some((quote, &value[1..]))
}

/// Position of the first `quote` in `text`, ignoring backslash escapes in
/// double and backtick quotes.
fn find_closing_quote(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && quote != '\'' {
            escaped = true;
        } else if c == quote {
            return Some(idx);
        }
    }
    None
}

/// Scrubs commented-out `KEY=VALUE` / `export KEY=VALUE` assignments immediately
/// during parsing so secret values are never stored in `ParsedEnv`.
fn scrub_commented_assignment(leading_ws: &str, comment_rest: &str) -> Option<String> {
    let CommentedAssignment {
        hash_and_ws,
        has_export,
        key,
        ..
    } = parse_commented_assignment(comment_rest)?;
    let export_prefix = if has_export { "export " } else { "" };
    Some(format!("{leading_ws}{hash_and_ws}{export_prefix}{key}="))
}

/// Returns `true` if a comment contains a known secret prefix, a
/// JWT, or a URI with an embedded password.
fn contains_suspicious_credential(comment: &str) -> bool {
    SUSPICIOUS_COMMENT_PREFIXES
        .iter()
        .any(|prefix| token_tails(comment, prefix).any(|tail| starts_like_token(prefix, tail)))
        || contains_jwt(comment)
        || contains_uri_password(comment)
}

/// Text following each `prefix` that starts the comment or comes right after a
/// non-ASCII-alphanumeric byte.
fn token_tails<'a>(comment: &'a str, prefix: &'a str) -> impl Iterator<Item = &'a str> {
    comment.match_indices(prefix).filter_map(move |(idx, _)| {
        let before = comment[..idx].bytes().next_back();
        let at_boundary = !before.is_some_and(|b| b.is_ascii_alphanumeric());
        at_boundary.then(|| &comment[idx + prefix.len()..])
    })
}

/// Token characters must follow the prefix, so prose like `ASIA region` is fine.
fn starts_like_token(prefix: &str, tail: &str) -> bool {
    prefix.ends_with(' ') || tail.bytes().next().is_some_and(is_base64url_byte)
}

fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Detects `eyJ<header>.eyJ...`, the fixed shape of a JSON Web Token.
fn contains_jwt(comment: &str) -> bool {
    token_tails(comment, "eyJ").any(|tail| {
        let header = tail.bytes().take_while(|&b| is_base64url_byte(b)).count();
        header >= MIN_JWT_HEADER_TAIL && tail[header..].starts_with(".eyJ")
    })
}

/// Detects `scheme://user:password@host`, including an empty user name as in
/// `redis://:password@host`.
fn contains_uri_password(comment: &str) -> bool {
    comment.match_indices("://").any(|(idx, separator)| {
        let rest = &comment[idx + separator.len()..];
        let authority = rest
            .split(|c: char| c == '/' || c.is_whitespace())
            .next()
            .unwrap_or_default();
        authority
            .rsplit_once('@')
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
            .is_some_and(|(_, password)| !password.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // TC-03-01: Structural preservation — comments, blank lines, `export`,
    // `=` inside values (connection URLs), and empty values.
    #[test]
    fn tc_03_01_structural_preservation() {
        let input = "\
# Database settings
DATABASE_URL=postgres://user:super_secret_pw@db.internal:5432/app?sslmode=require&options=1

# App settings
export API_KEY=sk_live_secret_999
  # Indented comment
  INDENTED_VAR=val=with=equals
EMPTY=
export EMPTY_EXPORT=
";

        let parsed = parse_env(input).expect("valid .env");
        assert_eq!(
            parsed.keys(),
            vec![
                "DATABASE_URL",
                "API_KEY",
                "INDENTED_VAR",
                "EMPTY",
                "EMPTY_EXPORT",
            ]
        );

        let expected_example = "\
# Database settings
DATABASE_URL=

# App settings
export API_KEY=
  # Indented comment
  INDENTED_VAR=
EMPTY=
export EMPTY_EXPORT=
";
        let actual_example = parsed.to_example_string();
        assert_eq!(actual_example, expected_example);
        assert!(!actual_example.contains("super_secret_pw"));
        assert!(!actual_example.contains("sk_live_secret_999"));
        assert!(!actual_example.contains("with=equals"));
        assert_eq!(generate_example(input).expect("generate"), expected_example);
        // Idempotent when run a second time on `.env.example`
        assert_eq!(
            generate_example(&actual_example).expect("idempotent"),
            expected_example
        );
    }

    // TC-03-02: Quoted & multiline values + inline comments.
    #[test]
    fn tc_03_02_quoted_multiline_and_inline_comments() {
        let input = "\
# Multiline PEM & quoted secrets
SINGLE_MULTI='line1
SECRET_SINGLE_LINE_2
line3'
DOUBLE_MULTI=\"line1
line2 \\\"escaped_secret\\\"
\\\\backslash_secret\" # pem comment
PORT=8080 # HTTP port
COLOR=#ff0000
PASS_WITH_HASH=abc#not_a_comment # real comment
QUOTED_HASH=\"secret # inside quotes\" # outside comment
TIGHT_COMMENT=\"secret\"#tight
AFTER_MULTILINE=still_parsed_cleanly
";

        let parsed = parse_env(input).expect("valid multiline .env");
        assert_eq!(
            parsed.keys(),
            vec![
                "SINGLE_MULTI",
                "DOUBLE_MULTI",
                "PORT",
                "COLOR",
                "PASS_WITH_HASH",
                "QUOTED_HASH",
                "TIGHT_COMMENT",
                "AFTER_MULTILINE",
            ]
        );

        let example = parsed.to_example_string();
        let expected = "\
# Multiline PEM & quoted secrets
SINGLE_MULTI=
DOUBLE_MULTI=
PORT=
COLOR=
PASS_WITH_HASH=
QUOTED_HASH=
TIGHT_COMMENT=
AFTER_MULTILINE=
";
        assert_eq!(example, expected);
        let example_with_comments = parsed.to_example_string_with_options(true);
        let expected_with_comments = "\
# Multiline PEM & quoted secrets
SINGLE_MULTI=
DOUBLE_MULTI= # pem comment
PORT= # HTTP port
COLOR=
PASS_WITH_HASH= # real comment
QUOTED_HASH= # outside comment
TIGHT_COMMENT= #tight
AFTER_MULTILINE=
";
        assert_eq!(example_with_comments, expected_with_comments);
        for secret in [
            "SECRET_SINGLE_LINE_2",
            "escaped_secret",
            "backslash_secret",
            "8080",
            "#ff0000",
            "abc#not_a_comment",
            "secret # inside quotes",
            "still_parsed_cleanly",
        ] {
            assert!(
                !example.contains(secret),
                "example leaked secret substring: {secret}"
            );
            assert!(
                !example_with_comments.contains(secret),
                "example_with_comments leaked secret substring: {secret}"
            );
        }
        // Idempotency checks
        assert_eq!(generate_example(&example).expect("idempotent"), expected);
        assert_eq!(
            generate_example_with_options(&example_with_comments, true)
                .expect("idempotent with inline comments"),
            expected_with_comments
        );
    }

    // TC-03-03: Windows CRLF vs Unix LF parity + zero `\r` + zero secret substrings.
    #[test]
    fn tc_03_03_crlf_vs_lf_parity_and_secret_stripping() {
        let lf_input = "\
# Header comment
DATABASE_URL=postgres://admin:TOP_SECRET_CRLF_PW@host/db?x=1

export JWT_SECRET=\"line1
TOP_SECRET_LINE2\" # jwt note
SINGLE_KEY='a
TOP_SECRET_SINGLE'
PORT=3000 # app port
";
        let crlf_input = lf_input.replace('\n', "\r\n");

        let lf_parsed = parse_env(lf_input).expect("lf parse");
        let crlf_parsed = parse_env(&crlf_input).expect("crlf parse");
        assert_eq!(lf_parsed, crlf_parsed);

        let lf_keys = extract_keys(lf_input).expect("lf keys");
        let crlf_keys = extract_keys(&crlf_input).expect("crlf keys");
        assert_eq!(lf_keys, crlf_keys);
        assert_eq!(
            lf_keys,
            vec!["DATABASE_URL", "JWT_SECRET", "SINGLE_KEY", "PORT"]
        );

        let lf_example = generate_example(lf_input).expect("lf example");
        let crlf_example = generate_example(&crlf_input).expect("crlf example");
        assert_eq!(lf_example, crlf_example);
        assert!(!crlf_example.contains('\r'), "output must use LF only");
        assert!(!crlf_example.contains("TOP_SECRET_CRLF_PW"));
        assert!(!crlf_example.contains("TOP_SECRET_LINE2"));
        assert!(!crlf_example.contains("TOP_SECRET_SINGLE"));
        assert!(!crlf_example.contains("3000"));
    }

    // TC-03-03 / #64: a lone `\r` is a line break, as in common dotenv loaders.
    #[test]
    fn tc_03_03_bare_cr_is_a_line_break() {
        let lf = "# c\nA=1\n\nB=\"x\ny\" # n\nC=3\n";
        let cr = lf.replace('\n', "\r");
        assert_eq!(parse_env(&cr), parse_env(lf));
        assert_eq!(*canonicalize(&cr), *canonicalize(lf));
        assert_eq!(*canonicalize("A=1\r\r\nB=2"), "A=1\n\nB=2\n");

        let err = parse_env("A=1\rhunter2\n").expect_err("second line has no `=`");
        assert_eq!(err, EnvParseError::MissingEquals { line: 2 });
        assert!(!err.to_string().contains("hunter2"));
    }

    // TC-03-04: Secret-safe syntax error reporting (`INV-SEC-08`).
    #[test]
    fn tc_03_04_secret_safe_error_reporting() {
        let secret = "SUPER_SECRET_TOKEN_12345";

        let unclosed_double = format!("OK=1\nAPI_KEY=\"{secret}\nstill_open");
        let err = parse_env(&unclosed_double).expect_err("must fail on unclosed double quote");
        assert_eq!(
            err,
            EnvParseError::UnclosedQuote {
                line: 2,
                quote: '"'
            }
        );
        let disp = err.to_string();
        let dbg = format!("{err:?}");
        assert!(disp.contains("line 2"), "missing line number: {disp}");
        assert!(!disp.contains(secret), "Display leaked secret: {disp}");
        assert!(!dbg.contains(secret), "Debug leaked secret: {dbg}");

        let unclosed_single = format!("A=1\nB=2\nPEM='{secret}");
        let err = parse_env(&unclosed_single).expect_err("must fail on unclosed single quote");
        assert_eq!(
            err,
            EnvParseError::UnclosedQuote {
                line: 3,
                quote: '\''
            }
        );
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));

        let missing_eq = format!("A=1\n{secret}");
        let err = parse_env(&missing_eq).expect_err("must fail on missing `=`");
        assert_eq!(err, EnvParseError::MissingEquals { line: 2 });
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));

        let empty_key = format!("={secret}");
        let err = parse_env(&empty_key).expect_err("must fail on empty key");
        assert_eq!(err, EnvParseError::EmptyKey { line: 1 });
        assert!(!err.to_string().contains(secret));

        let invalid_key = format!("123BAD={secret}");
        let err = parse_env(&invalid_key).expect_err("must fail on invalid key");
        assert_eq!(err, EnvParseError::InvalidKey { line: 1 });
        assert!(!err.to_string().contains(secret));

        let trailing = format!("KEY=\"ok\" {secret}");
        let err = parse_env(&trailing).expect_err("must fail on trailing junk");
        assert_eq!(err, EnvParseError::UnexpectedTrailingContent { line: 1 });
        assert!(!err.to_string().contains(secret));
        assert!(!format!("{err:?}").contains(secret));
    }

    #[test]
    fn duplicate_keys_deduplicated_preserving_first_occurrence() {
        let input = "A=1\nB=2\nA=3\nC=4\nB=5\n";
        assert_eq!(extract_keys(input).expect("keys"), vec!["A", "B", "C"]);
    }

    #[test]
    fn empty_and_whitespace_only_inputs() {
        assert_eq!(generate_example("").expect("empty"), "");
        assert_eq!(extract_keys("").expect("empty keys"), Vec::<String>::new());

        assert_eq!(generate_example("\n").expect("single lf"), "\n");
        assert_eq!(generate_example("\r\n").expect("single crlf"), "\n");
        assert_eq!(generate_example("   \n\t\n").expect("ws lines"), "\n\n");
    }

    #[test]
    fn preserves_no_trailing_newline_and_handles_utf8_bom() {
        let input = "\u{FEFF}export FOO=secret_bar\nBAZ=qux";
        let example = generate_example(input).expect("bom parse");
        assert_eq!(example, "export FOO=\nBAZ=");
        assert!(!parse_env(input).expect("parsed").has_trailing_newline());
    }

    #[test]
    fn export_prefix_edge_cases() {
        let input = "export=1\nexported=2\nexport   SPACED_KEY=secret\nexport\tTAB_KEY=secret\n";
        let parsed = parse_env(input).expect("export edge cases");
        assert_eq!(
            parsed.keys(),
            vec!["export", "exported", "SPACED_KEY", "TAB_KEY"]
        );
        assert_eq!(
            parsed.to_example_string(),
            "export=\nexported=\nexport SPACED_KEY=\nexport TAB_KEY=\n"
        );
    }

    #[test]
    fn debug_output_of_parsed_env_never_contains_secret_values() {
        let secret = "ULTRA_SECRET_VALUE_987654321";
        let input = format!("SECRET_KEY={secret}\nQUOTED=\"{secret}\"\n");
        let parsed = parse_env(&input).expect("parsed");
        let dbg = format!("{parsed:?}");
        assert!(
            !dbg.contains(secret),
            "ParsedEnv Debug leaked secret: {dbg}"
        );
    }

    #[test]
    fn escaped_backslash_before_closing_quote_and_single_quote_literal_backslash() {
        let input = "DOUBLE=\"ends_with_bs\\\\\"\nSINGLE='literal_bs\\'\nNEXT=after\n";
        let parsed = parse_env(input).expect("valid escapes");
        assert_eq!(parsed.keys(), vec!["DOUBLE", "SINGLE", "NEXT"]);
        assert_eq!(parsed.to_example_string(), "DOUBLE=\nSINGLE=\nNEXT=\n");
    }

    #[test]
    fn multiline_pem_and_accurate_line_numbers_after_multiline() {
        let input = "\
PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj
-----END PRIVATE KEY-----\"
OK_KEY=val
BROKEN_LINE_WITHOUT_EQUALS
";
        let err = parse_env(input).expect_err("must fail on line 5");
        assert_eq!(err, EnvParseError::MissingEquals { line: 5 });
        assert!(!err.to_string().contains("MIIEvQIBADAN"));
    }

    #[test]
    fn spaces_around_equals_and_unicode_comments() {
        let input = "# Configuración — 日本語 🔐\nKEY_ONE = \"quoted_secret\" # nota\nKEY_TWO = unquoted_secret\n";
        let parsed = parse_env(input).expect("unicode and spaces");
        assert_eq!(parsed.keys(), vec!["KEY_ONE", "KEY_TWO"]);
        assert_eq!(
            parsed.to_example_string(),
            "# Configuración — 日本語 🔐\nKEY_ONE=\nKEY_TWO=\n"
        );
        assert_eq!(
            parsed.to_example_string_with_options(true),
            "# Configuración — 日本語 🔐\nKEY_ONE= # nota\nKEY_TWO=\n"
        );
    }

    // TC-12-01: Scrub commented-out KEY=VAL lines in parse_env & strip inline comments by default.
    #[test]
    fn tc_12_01_commented_assignments_scrubbed_and_inline_opt_in() {
        let input = "\
# OLD_STRIPE=sk_live_OLDSECRET
  # export DB_PW=hunter2 # note
#OLD_KEY='a'
## LEGACY_TOKEN = secret_value
# Example: FOO=bar
# Docs: https://example.com/?a=1
ACTIVE_KEY=live_val # inline note
";
        let parsed = parse_env(input).expect("valid .env");
        assert_eq!(parsed.keys(), vec!["ACTIVE_KEY"]);

        let dbg = format!("{parsed:?}");
        for secret in [
            "sk_live_OLDSECRET",
            "hunter2",
            "secret_value",
            "live_val",
            "inline note",
        ] {
            assert!(
                !parsed.to_example_string().contains(secret),
                "default example leaked `{secret}`"
            );
        }
        for secret in ["sk_live_OLDSECRET", "hunter2", "secret_value", "live_val"] {
            assert!(!dbg.contains(secret), "ParsedEnv Debug leaked `{secret}`");
        }

        let expected_default = "\
# OLD_STRIPE=
  # export DB_PW=
#OLD_KEY=
## LEGACY_TOKEN=
# Example: FOO=bar
# Docs: https://example.com/?a=1
ACTIVE_KEY=
";
        assert_eq!(parsed.to_example_string(), expected_default);

        let expected_keep_inline = "\
# OLD_STRIPE=
  # export DB_PW=
#OLD_KEY=
## LEGACY_TOKEN=
# Example: FOO=bar
# Docs: https://example.com/?a=1
ACTIVE_KEY= # inline note
";
        assert_eq!(
            parsed.to_example_string_with_options(true),
            expected_keep_inline
        );
        assert_eq!(
            generate_example_with_options(input, true).expect("generate with inline"),
            expected_keep_inline
        );
        // Scrubbed comments do not trigger suspicious-comment warnings.
        assert!(parsed.scan_suspicious_comment_lines().is_empty());
    }

    // TC-12-02: Suspicious kept-comment scanner detects secret prefixes & tracks post-multiline lines.
    #[test]
    fn tc_12_02_scan_suspicious_comment_lines_prefixes_and_multiline_offsets() {
        let input = "\
# Normal heading comment
PRIVATE_KEY=\"line1
line2
line3\"
# token sk_live_12345
#sk_test_999
# rk_live_abc
# ghp_tokenvalue
# github_pat_123
# gho_abc
# glpat-xyz
# AWS AKIAIOSFODNN7EXAMPLE
# slack xoxb-123 and xoxp-456
# -----BEGIN RSA PRIVATE KEY-----
# safewordnotsk_live_123 and fooAKIAbar
# SCRUBBED=sk_live_must_not_trigger
";
        let parsed = parse_env(input).expect("parse suspicious comments");
        // Line 1: normal
        // Lines 2-4: multiline PRIVATE_KEY
        // Lines 5..14: suspicious kept comments
        // Line 15: alphanumeric prefix immediately before pattern -> not matched
        // Line 16: commented assignment -> scrubbed, not kept
        assert_eq!(
            parsed.scan_suspicious_comment_lines(),
            vec![5, 6, 7, 8, 9, 10, 11, 12, 13, 14]
        );
    }

    const LOCAL_ENV: &str = "\
# Shared
API_KEY=shared_1
# Database
export DB_PASSWORD='mine'
# DB_PASSWORD=older_mine
MULTI_LOCAL=\"line1
API_KEY=inside_quotes
line3\" # note
URL=postgres://${DB_PASSWORD}

LAST=1
";

    fn local_keys() -> Vec<String> {
        vec!["DB_PASSWORD".to_string(), "MULTI_LOCAL".to_string()]
    }

    fn strip(input: &str) -> String {
        let keys = local_keys();
        let set = keys.iter().map(String::as_str).collect();
        strip_local_keys_for_encryption(input, &set)
            .expect("strip")
            .text
            .to_string()
    }

    fn merge(decrypted: &str, existing: Option<&str>) -> (String, Vec<String>) {
        let (merged, missing) =
            merge_decrypted_with_local_keys(decrypted, existing, &local_keys()).expect("merge");
        (merged.to_string(), missing)
    }

    // TC-17-01: local values, multiline and commented-out ones included, are removed.
    #[test]
    fn tc_17_01_strip_local_keys_keeps_shared_lines_intact() {
        let expected = "\
# Shared
API_KEY=shared_1
# Database
URL=postgres://${DB_PASSWORD}

LAST=1
";
        assert_eq!(strip(LOCAL_ENV), expected);
        assert_eq!(strip(&LOCAL_ENV.replace('\n', "\r\n")), expected);
        assert_eq!(strip("\u{FEFF}DB_PASSWORD=x\nA=1"), "A=1\n");
        assert_eq!(strip("DB_PASSWORD=x"), "");
        assert_eq!(
            strip("DB_PASSWORD_2=x\ndb_password=y"),
            "DB_PASSWORD_2=x\ndb_password=y\n"
        );
    }

    // TC-17-01: lock followed by unlock reproduces the developer's own file.
    #[test]
    fn tc_17_01_merge_round_trips_and_keeps_local_positions() {
        for input in [
            LOCAL_ENV,
            "DB_PASSWORD=x\nMULTI_LOCAL=\nA=1\n",
            "A=1\nDB_PASSWORD=x\nMULTI_LOCAL=\n",
            "DB_PASSWORD=x\nMULTI_LOCAL=y",
            "\r\nA=1\r\n\r\nDB_PASSWORD=x\r\nMULTI_LOCAL='a\r\nb'",
        ] {
            let (merged, _) = merge(&strip(input), Some(input));
            let lf = input.replace("\r\n", "\n");
            assert_eq!(merged.trim_end(), lf.trim_end());
        }
        let (merged, missing) = merge(&strip(LOCAL_ENV), Some(LOCAL_ENV));
        assert_eq!(merged, *canonicalize(LOCAL_ENV));
        assert!(missing.is_empty());

        // Changed shared values, added and removed lines: `DB_PASSWORD` must still
        // come before `URL`, which refers to it.
        let updated = "# Shared\nNEW=1\nAPI_KEY=shared_2\n# Database\nURL=u2\n";
        let (merged, _) = merge(updated, Some(LOCAL_ENV));
        assert_eq!(
            merged,
            "# Shared\nNEW=1\nAPI_KEY=shared_2\n# Database\nexport DB_PASSWORD='mine'\n\
             # DB_PASSWORD=older_mine\nMULTI_LOCAL=\"line1\nAPI_KEY=inside_quotes\nline3\" # note\nURL=u2\n"
        );
    }

    // TC-17-01 / #64: a lone `\r` ends a line, so it cannot hide a local key.
    #[test]
    fn tc_17_01_bare_cr_cannot_hide_local_keys() {
        for input in [
            "A=1\rDB_PASSWORD=mine\rB=2\n",
            "A=1\r\r\nDB_PASSWORD=mine\nB=2\n",
            "# note\rDB_PASSWORD=mine\nB=2\n",
            "A='1'\rDB_PASSWORD='mine'\rB=2",
            "A=1\r# DB_PASSWORD='mine\r# mine'\rB=2\r",
        ] {
            let stripped = strip(input);
            assert!(!stripped.contains("mine"), "{input:?} -> {stripped:?}");
            assert!(stripped.ends_with("B=2\n") && !stripped.contains('\r'));
            assert_eq!(
                mentioned_keys(input, &["DB_PASSWORD"]).expect("keys"),
                vec!["DB_PASSWORD"]
            );
        }

        let (merged, _) = merge("A=1\rDB_PASSWORD=theirs\n", Some("DB_PASSWORD=mine\r"));
        assert_eq!(merged, "DB_PASSWORD=mine\nA=1\nMULTI_LOCAL=\n");
    }

    #[test]
    fn tc_17_01_merge_reports_missing_and_ignores_incoming_local_values() {
        let incoming = "A=1\nDB_PASSWORD=theirs\n# MULTI_LOCAL=theirs\n";
        let (merged, missing) = merge(incoming, None);
        assert_eq!(merged, "A=1\nDB_PASSWORD=\nMULTI_LOCAL=\n");
        assert_eq!(missing, local_keys());

        // A commented-out assignment is kept but does not count as set.
        let (merged, missing) = merge(incoming, Some("DB_PASSWORD=mine\n#MULTI_LOCAL=old\n"));
        assert!(merged.contains("DB_PASSWORD=mine\n#MULTI_LOCAL=old\n"));
        assert!(merged.ends_with("MULTI_LOCAL=\n") && !merged.contains("theirs"));
        assert_eq!(missing, vec!["MULTI_LOCAL"]);
    }

    #[test]
    fn tc_17_01_split_and_merge_errors_never_leak_values() {
        let bad = "A=1\nDB_PASSWORD='hunter2";
        let set = BTreeSet::from(["DB_PASSWORD"]);
        let strip_err = strip_local_keys_for_encryption(bad, &set)
            .err()
            .expect("unclosed");
        let local_err = merge_decrypted_with_local_keys("A=1", Some(bad), &local_keys())
            .expect_err("bad local file");
        let enc_err =
            merge_decrypted_with_local_keys(bad, None, &local_keys()).expect_err("bad payload");
        assert!(matches!(local_err, MergeError::ExistingLocal(_)));
        assert!(matches!(enc_err, MergeError::Decrypted(_)));
        let text =
            format!("{strip_err} {strip_err:?} {local_err} {local_err:?} {enc_err} {enc_err:?}");
        assert!(text.contains("line 2") && !text.contains("hunter2"));
    }

    // TC-17-02: every new token format is flagged, ordinary prose is not.
    #[test]
    fn tc_17_02_expanded_prefixes_jwt_and_uri_detection() {
        for prefix in SUSPICIOUS_COMMENT_PREFIXES {
            assert!(
                contains_suspicious_credential(&format!("# token {prefix}abc")),
                "{prefix}"
            );
        }
        for comment in [
            "# JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
            "# postgres://u:p@h/db",
            "# see redis://:p@cache:6379",
            "# https://example.com then mysql://root:a@b@host",
        ] {
            assert!(contains_suspicious_credential(comment), "{comment}");
        }
        for comment in [
            "# ASIA region and SG. office",
            "# eyJhbGciOiJIUzI1NiJ9 alone",
            "# xeyJhbGciOiJIUzI1NiJ9.eyJzdWIi",
            "# https://example.com:8080/a@b?x=1:2",
            "# ssh://git@github.com/x and postgres://user:@host",
            "# mail a:b@c",
        ] {
            assert!(!contains_suspicious_credential(comment), "{comment}");
        }
    }

    // TC-17-02: strict mode keeps only section headers, and warns only about them.
    #[test]
    fn tc_17_02_strict_example_drops_prose_comments() {
        let input = "\
# prod db password is hunter2
# --- Database ---
DB=1 # inline
  ## Section sk-proj-abc
# token sk-proj-abc
# OLD=secret
#plain

B=2
# trailing hunter2
";
        let parsed = parse_env(input).expect("parse");
        assert_eq!(
            parsed.to_example_string_with_mode(false, true),
            "# --- Database ---\nDB=\n  ## Section sk-proj-abc\n\nB=\n"
        );
        assert_eq!(
            parsed.to_example_string_with_mode(false, false),
            parsed.to_example_string()
        );
        assert_eq!(parsed.scan_suspicious_comment_lines(), vec![4, 5]);
        assert_eq!(
            parsed.scan_suspicious_comment_lines_with_mode(false, true),
            vec![4]
        );
        let only_prose = parse_env("# hunter2\n").expect("parse");
        assert_eq!(only_prose.to_example_string_with_mode(false, true), "");
    }

    // TC-17-01: commented-out multiline values and double comments are caught.
    #[test]
    fn tc_17_01_commented_multiline_and_double_comments_are_scrubbed() {
        let input = "\
# DB_PASSWORD=\"-----BEGIN KEY-----
# hunter2 \\\" body
# -----END KEY-----\" # old
# kept prose
# # MULTI_LOCAL=hunter2
#\u{a0}DB_PASSWORD=hunter2
# OTHER='first
# hunter2'
# token sk-proj-abc
A=1
";
        let example = generate_example(input).expect("example");
        assert_eq!(
            example,
            "# DB_PASSWORD=\n# kept prose\n# # MULTI_LOCAL=\n#\u{a0}DB_PASSWORD=\n# OTHER=\n# token sk-proj-abc\nA=\n"
        );
        let parsed = parse_env(input).expect("parse");
        assert_eq!(parsed.scan_suspicious_comment_lines(), vec![9]);
        assert_eq!(
            strip(input),
            "# kept prose\n# OTHER='first\n# hunter2'\n# token sk-proj-abc\nA=1\n"
        );
        let with_locals = format!("{input}DB_PASSWORD=1\nMULTI_LOCAL=2\n");
        assert_eq!(
            merge(&strip(&with_locals), Some(&with_locals)).0,
            with_locals
        );

        // A quote that never closes must not swallow unrelated comments.
        let open = "# A=\"x\n# prose\nB=1\n";
        assert_eq!(generate_example(open).expect("ok"), "# A=\n# prose\nB=\n");
    }

    // TC-17-01 / #94: comments that name a local key never leave the machine,
    // but stay in the developer's own file.
    #[test]
    fn tc_17_01_comments_naming_local_keys_are_not_shared() {
        for comment in [
            "# old: DB_PASSWORD=mine",
            "# DB_PASSWORD: mine",
            "# DB_PASSWORD is mine",
            "# OTHER=x DB_PASSWORD=mine",
            "## DB_PASSWORD mine",
            // Commented-out values with blank lines or a stray open quote.
            "# DB_PASSWORD='a\n\n# mine'",
            "# DB_PASSWORD=`a\n# mine`",
            "# A='x\n# DB_PASSWORD='mine'",
            "# A='x\n# DB_PASSWORD='b\n# mine'",
            "# DB_PASSWORD='a\n# mine\n# B='x'",
        ] {
            let input = format!("S=1\n{comment}\nT=2\nDB_PASSWORD=\nMULTI_LOCAL=\n");
            let shared = strip(&input);
            assert!(!shared.contains("mine"), "{comment:?} -> {shared:?}");
            assert!(shared.starts_with("S=1\n") && shared.ends_with("T=2\n"));
            let set = BTreeSet::from(["DB_PASSWORD"]);
            for strict in [false, true] {
                let example = parse_env_for_example(&input, &set)
                    .expect("parse")
                    .to_example_string_with_mode(true, strict);
                assert!(!example.contains("mine"), "{comment:?} -> {example:?}");
            }
            assert_eq!(merge(&shared, Some(&input)).0, input);
            assert_eq!(
                mentioned_keys(&input.replace("\nDB_PASSWORD=\n", "\n"), &["DB_PASSWORD"]),
                Ok(vec!["DB_PASSWORD"])
            );
        }

        // Other names and ordinary comments are untouched.
        let other = "# MY_DB_PASSWORD and DB_PASSWORD_2\nA=1 # db_password\n";
        assert_eq!(strip(other), other);

        // Left-out comments are reported by line, plain old values are not.
        let input = "# DB_PASSWORD=x\nM='a\nb'\n# DB_PASSWORD sk-proj-abc\n# sk-proj-abc\n";
        let set = BTreeSet::from(["DB_PASSWORD"]);
        let shared = strip_local_keys_for_encryption(input, &set).expect("strip");
        assert_eq!(shared.omitted_comment_lines, vec![4]);
        let parsed = parse_env_for_example(input, &set).expect("parse");
        assert_eq!(parsed.scan_suspicious_comment_lines(), vec![5]);
        assert_eq!(
            parsed.to_example_string(),
            "# DB_PASSWORD=\nM=\n# sk-proj-abc\n"
        );
    }

    // TC-17-01 / #94: content that could hide a local value is refused.
    #[test]
    fn tc_17_01_ambiguous_content_is_refused_without_leaking() {
        let set = BTreeSet::from(["DB_PASSWORD"]);
        for (input, expected) in [
            (
                "S=1\n# note\u{2028}DB_PASSWORD=mine\n",
                EnvParseError::UnicodeLineSeparator { line: 2 },
            ),
            (
                "S=1 # note\u{2029}DB_PASSWORD=mine\n",
                EnvParseError::UnicodeLineSeparator { line: 1 },
            ),
            (
                "S='a\nb' # DB_PASSWORD=mine\n",
                EnvParseError::LocalKeyInInlineComment { line: 2 },
            ),
            (
                "S=1\nDB_PASSWORD=`x\nmine=2`\n",
                EnvParseError::UnclosedBacktick { line: 2 },
            ),
        ] {
            let err = strip_local_keys_for_encryption(input, &set)
                .err()
                .expect("refused");
            assert_eq!(err, expected);
            assert!(!format!("{err} {err:?}").contains("mine"));
        }
        // Without `local_keys`, only the backtick matters.
        assert!(parse_env("# a\u{2028}b\nA=1\n").is_ok());
        assert!(generate_example("A=`x\nmine=2`\n").is_err());
    }

    // TC-03-02 / #94: a backtick value is quoted, so ` #` inside is no comment.
    #[test]
    fn tc_03_02_backtick_values_on_one_line() {
        let input = "A=`x # y` # note\nB=`it\\` # z`\nC=a`b\nD=``\n";
        assert_eq!(
            generate_example_with_options(input, true).expect("parse"),
            "A= # note\nB=\nC=\nD=\n"
        );
    }

    // TC-17-02 / #94: inline comments are scanned when they are kept.
    #[test]
    fn tc_17_02_kept_inline_comments_are_scanned() {
        let parsed = parse_env("A=sk_live_x\nB='a\nb' # sk_live_x\n# sk_live_y\n").expect("parse");
        assert_eq!(
            parsed.scan_suspicious_comment_lines_with_mode(true, false),
            vec![3, 4]
        );
        assert_eq!(parsed.scan_suspicious_comment_lines(), vec![4]);
    }

    #[test]
    fn extract_key_values_handles_quotes_escapes_bom_crlf_cr_and_errors() {
        let input = "\u{FEFF}# comment\r\n\
            export API_KEY = \"sk_live_\\\"abc\\\"\\\\n\\n\\r\\t\" # inline\r\n\
            SINGLE='raw\\n\\tline1\r\nline2'\r\
            BACKTICK=`bt # not comment` # note\n\
            UNQUOTED =  value#hash   # real comment\n\
            EMPTY=\n";

        let pairs = extract_key_values(input).expect("extract");
        let as_strings: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            as_strings,
            vec![
                ("API_KEY", "sk_live_\"abc\"\\n\n\r\t"),
                ("SINGLE", "raw\\n\\tline1\nline2"),
                ("BACKTICK", "bt # not comment"),
                ("UNQUOTED", "value#hash"),
                ("EMPTY", ""),
            ]
        );

        let err = extract_key_values("SECRET=\"unclosed_val_xyz\n").expect_err("unclosed");
        assert_eq!(
            err,
            EnvParseError::UnclosedQuote {
                line: 1,
                quote: '"'
            }
        );
        assert!(!err.to_string().contains("unclosed_val_xyz"));
        assert!(!format!("{err:?}").contains("unclosed_val_xyz"));
    }
}
