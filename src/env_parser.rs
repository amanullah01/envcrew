//! Lossless `.env` parser and LF-normalized `.env.example` generator (`FEAT-03`).
//!
//! Unlike standard `dotenv` loaders that discard comments, blank lines, and key
//! ordering, this parser preserves full structural fidelity across Unix LF
//! (`\n`) and Windows CRLF (`\r\n`) inputs while never retaining plaintext
//! secret values in the AST or in error messages (`INV-SEC-08`).

use std::collections::HashSet;
use thiserror::Error;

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
    suspicious_comment_lines: Vec<usize>,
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
        self.suspicious_comment_lines.clone()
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
        let mut out = String::new();
        for (idx, item) in self.items.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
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
        if self.trailing_newline && !self.items.is_empty() {
            out.push('\n');
        }
        out
    }
}

/// Parses a `.env` or `.env.example` document losslessly, accepting LF and CRLF.
pub fn parse_env(input: &str) -> Result<ParsedEnv, EnvParseError> {
    let without_bom = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let normalized = without_bom.replace("\r\n", "\n");
    let trailing_newline = normalized.ends_with('\n');
    let bytes = normalized.as_bytes();

    let mut items = Vec::new();
    let mut suspicious_comment_lines = Vec::new();
    let mut pos = 0usize;
    let mut line = 1usize;

    while pos < bytes.len() {
        let start_line = line;
        let line_end = find_line_end(bytes, pos);
        let line_str = &normalized[pos..line_end];

        if line_str.trim().is_empty() {
            items.push(EnvItem::BlankLine);
            pos = advance_past_line(bytes, line_end, &mut line);
            continue;
        }

        let ws_end = count_horizontal_ws(line_str.as_bytes());
        let leading_ws = sanitize_no_cr(&line_str[..ws_end]);
        let rest = &line_str[ws_end..];

        if rest.starts_with('#') {
            let clean_rest = sanitize_no_cr(rest);
            if let Some(scrubbed) = scrub_commented_assignment(&leading_ws, &clean_rest) {
                items.push(EnvItem::Comment(scrubbed));
            } else {
                if contains_suspicious_prefix(&clean_rest) {
                    suspicious_comment_lines.push(start_line);
                }
                items.push(EnvItem::Comment(format!("{leading_ws}{clean_rest}")));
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

        let inline_comment = match bytes.get(first_val_pos).copied() {
            Some(b'"') => {
                let close_after =
                    scan_double_quoted(bytes, first_val_pos + 1, start_line, &mut line)?;
                let close_line_end = find_line_end(bytes, close_after);
                let comment =
                    parse_trailing_after_quote(&normalized[close_after..close_line_end], line)?;
                pos = advance_past_line(bytes, close_line_end, &mut line);
                comment
            }
            Some(b'\'') => {
                let close_after =
                    scan_single_quoted(bytes, first_val_pos + 1, start_line, &mut line)?;
                let close_line_end = find_line_end(bytes, close_after);
                let comment =
                    parse_trailing_after_quote(&normalized[close_after..close_line_end], line)?;
                pos = advance_past_line(bytes, close_line_end, &mut line);
                comment
            }
            _ => {
                let comment = extract_unquoted_inline_comment(&normalized[val_start..line_end]);
                pos = advance_past_line(bytes, line_end, &mut line);
                comment
            }
        };

        items.push(EnvItem::Entry {
            leading_ws,
            has_export,
            key: raw_key.to_string(),
            inline_comment,
        });
    }

    Ok(ParsedEnv {
        items,
        trailing_newline,
        suspicious_comment_lines,
    })
}

/// Extracts ordered, deduplicated variable names from a `.env` or `.env.example` document.
pub fn extract_keys(input: &str) -> Result<Vec<String>, EnvParseError> {
    Ok(parse_env(input)?.keys())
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

fn is_valid_key(key: &str) -> bool {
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
    let clean_tail = sanitize_no_cr(tail);
    let ws = count_horizontal_ws(clean_tail.as_bytes());
    let after_ws = &clean_tail[ws..];
    if after_ws.is_empty() {
        Ok(None)
    } else if after_ws.starts_with('#') {
        if ws > 0 {
            Ok(Some(clean_tail))
        } else {
            Ok(Some(format!(" {after_ws}")))
        }
    } else {
        Err(EnvParseError::UnexpectedTrailingContent { line })
    }
}

fn extract_unquoted_inline_comment(raw_val: &str) -> Option<String> {
    let bytes = raw_val.as_bytes();
    let mut ws_run_start: Option<usize> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if b == b' ' || b == b'\t' {
            if ws_run_start.is_none() {
                ws_run_start = Some(idx);
            }
        } else if b == b'#' {
            if let Some(start) = ws_run_start {
                return Some(sanitize_no_cr(&raw_val[start..]));
            }
        } else {
            ws_run_start = None;
        }
    }

    None
}

fn sanitize_no_cr(s: &str) -> String {
    if s.contains('\r') {
        s.replace('\r', "")
    } else {
        s.to_string()
    }
}

const SUSPICIOUS_COMMENT_PREFIXES: &[&str] = &[
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "ghp_",
    "github_pat_",
    "gho_",
    "glpat-",
    "AKIA",
    "xoxb-",
    "xoxp-",
    "-----BEGIN ",
];

/// Scrubs commented-out `KEY=VALUE` / `export KEY=VALUE` assignments immediately
/// during parsing so secret values are never stored in `ParsedEnv`.
fn scrub_commented_assignment(leading_ws: &str, comment_rest: &str) -> Option<String> {
    let hashes = comment_rest.bytes().take_while(|&b| b == b'#').count();
    if hashes == 0 {
        return None;
    }
    let after_hashes = &comment_rest[hashes..];
    let inner_ws_len = count_horizontal_ws(after_hashes.as_bytes());
    let hash_and_ws = &comment_rest[..hashes + inner_ws_len];
    let candidate = &after_hashes[inner_ws_len..];

    let (has_export, export_len) = strip_export_prefix(candidate);
    let after_export = &candidate[export_len..];
    let eq_rel = after_export.find('=')?;
    let raw_key = after_export[..eq_rel].trim_end_matches([' ', '\t']);
    if !is_valid_key(raw_key) {
        return None;
    }

    let export_prefix = if has_export { "export " } else { "" };
    Some(format!(
        "{leading_ws}{hash_and_ws}{export_prefix}{raw_key}="
    ))
}

/// Returns `true` if a kept full-line comment contains any high-confidence secret
/// prefix at the start of the comment text or preceded by a non-ASCII-alphanumeric byte.
fn contains_suspicious_prefix(comment_rest: &str) -> bool {
    let bytes = comment_rest.as_bytes();
    for prefix in SUSPICIOUS_COMMENT_PREFIXES {
        let p_bytes = prefix.as_bytes();
        if bytes.len() < p_bytes.len() {
            continue;
        }
        for idx in 0..=bytes.len() - p_bytes.len() {
            let boundary_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            if boundary_ok && bytes[idx..].starts_with(p_bytes) {
                return true;
            }
        }
    }
    false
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
}
