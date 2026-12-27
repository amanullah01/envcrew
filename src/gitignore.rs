//! `gitignore(5)` matching that gives the same results as Git.
//!
//! Glob libraries differ from Git in details such as `{a,b}`, case folding and
//! invalid ranges. Any difference could hide a rule that lets Git track a
//! plaintext `.env` file, so `tests/gitignore_parity.rs` compares this module
//! with `git check-ignore`.
//!
//! A pattern is split into tokens, and each token advances the set of text
//! positions reached so far. There is no backtracking, so an ignore file pushed
//! to the repository cannot hang `lock`.
//!
//! Paths are `/`-separated, relative to the repository root, and name files.

/// The ways in which the matching differs between Git setups. Teammates can have
/// any of them, so a secret counts as ignored only if it is under [`Self::ALL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitBehavior {
    /// `core.ignorecase`, usually on for macOS and Windows.
    pub ignores_case: bool,
    /// Some Git versions compare the text before the first wildcard separately
    /// and treat the rest as a new pattern, so `foo**/bar` matches `foo/a/bar`.
    pub splits_prefix: bool,
}

impl GitBehavior {
    pub const ALL: [Self; 4] = [
        Self::new(false, false),
        Self::new(false, true),
        Self::new(true, false),
        Self::new(true, true),
    ];

    const fn new(ignores_case: bool, splits_prefix: bool) -> Self {
        Self {
            ignores_case,
            splits_prefix,
        }
    }
}

/// One parsed line of an ignore file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The line without trailing spaces, for messages.
    text: String,
    /// The pattern without `!`, a leading `/` or a trailing `/`.
    pattern: Vec<u8>,
    negated: bool,
    directories_only: bool,
    /// The pattern has no `/`, so it applies to the name at any depth.
    name_only: bool,
}

impl Rule {
    fn parse(line: &[u8]) -> Option<Self> {
        // Git reads lines as C strings.
        let line = line.split(|&b| b == 0).next().unwrap_or_default();
        if line.is_empty() || line[0] == b'#' {
            return None;
        }
        let line = trim_trailing_spaces(line);
        let (negated, mut pattern) = match line.strip_prefix(b"!") {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        let directories_only = pattern.ends_with(b"/");
        if directories_only {
            pattern = &pattern[..pattern.len() - 1];
        }
        let name_only = !pattern.contains(&b'/');
        pattern = pattern.strip_prefix(b"/").unwrap_or(pattern);
        Some(Self {
            text: String::from_utf8_lossy(line).into_owned(),
            pattern: pattern.to_vec(),
            negated,
            directories_only,
            name_only,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_negated(&self) -> bool {
        self.negated
    }

    /// Whether the rule matches `path`, given relative to its ignore file.
    fn matches(&self, path: &str, is_dir: bool, git: GitBehavior) -> bool {
        if self.directories_only && !is_dir {
            return false;
        }
        if self.name_only {
            let name = path.rsplit('/').next().unwrap_or(path);
            return wildmatch(&self.pattern, name.as_bytes(), false, git.ignores_case);
        }
        let path = path.as_bytes();
        if !git.splits_prefix {
            return wildmatch(&self.pattern, path, true, git.ignores_case);
        }
        let literal = literal_len(&self.pattern);
        let Some(head) = path.get(..literal) else {
            return false;
        };
        let same = if git.ignores_case {
            head.eq_ignore_ascii_case(&self.pattern[..literal])
        } else {
            head == &self.pattern[..literal]
        };
        same && wildmatch(
            &self.pattern[literal..],
            &path[literal..],
            true,
            git.ignores_case,
        )
    }

    /// Paths, relative to the ignore file, that this rule is likely to match:
    /// wildcards are filled in, and the name is also tried as each of `names`.
    /// Rules too long to be a real path are skipped, as this is only advisory.
    pub fn sample_paths(&self, names: &[&str]) -> Vec<String> {
        if self.pattern.len() > 512 {
            return Vec::new();
        }
        let pattern = String::from_utf8_lossy(&self.pattern).into_owned();
        let filled: Vec<String> = pattern
            .split('/')
            .filter(|part| *part != "**")
            .map(|part| part.replace('\\', "").replace(['*', '?'], "x"))
            .collect();
        let parent = match filled.split_last() {
            Some((_, dirs)) if !dirs.is_empty() => format!("{}/", dirs.join("/")),
            _ => String::new(),
        };
        std::iter::once(filled.join("/"))
            .chain(names.iter().map(|name| format!("{parent}{name}")))
            .chain(
                names
                    .iter()
                    .map(|name| format!("{}/{name}", filled.join("/"))),
            )
            .filter(|path| {
                GitBehavior::ALL
                    .iter()
                    .any(|git| self.matches(path, false, *git))
            })
            .collect()
    }
}

/// The rules of one ignore file.
#[derive(Debug, Clone)]
pub struct RuleSet {
    /// Folder of the file, relative to the repository root; empty for the root.
    base: String,
    rules: Vec<Rule>,
}

impl RuleSet {
    pub fn parse(base: &str, contents: &[u8]) -> Self {
        let contents = contents.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(contents);
        let rules = contents
            .split(|&b| b == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .filter_map(Rule::parse)
            .collect();
        Self {
            base: base.to_string(),
            rules,
        }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    fn last_match(&self, path: &str, is_dir: bool, git: GitBehavior) -> Option<&Rule> {
        let relative = if self.base.is_empty() {
            path
        } else {
            path.strip_prefix(self.base.as_str())?.strip_prefix('/')?
        };
        self.rules
            .iter()
            .rev()
            .find(|rule| rule.matches(relative, is_dir, git))
    }
}

/// What Git does with an untracked file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<'a> {
    Ignored,
    /// A `!` rule of the ignore file in folder `base` includes the file.
    Included {
        base: &'a str,
        rule: &'a Rule,
    },
    NoMatch,
}

/// Evaluate the file `path` against `sets`, ordered from lowest to highest
/// precedence.
pub fn evaluate<'a>(sets: &[&'a RuleSet], path: &str, git: GitBehavior) -> Verdict<'a> {
    let last_match = |path: &str, is_dir: bool| {
        sets.iter().rev().find_map(|set| {
            set.last_match(path, is_dir, git)
                .map(|rule| (set.base.as_str(), rule))
        })
    };
    // Nothing inside an ignored folder can be included again.
    for (at, _) in path.match_indices('/') {
        if last_match(&path[..at], true).is_some_and(|(_, rule)| !rule.negated) {
            return Verdict::Ignored;
        }
    }
    match last_match(path, false) {
        Some((base, rule)) if rule.negated => Verdict::Included { base, rule },
        Some(_) => Verdict::Ignored,
        None => Verdict::NoMatch,
    }
}

/// Whether directory `dir_path` (slash-separated, relative to the root of the
/// lowest-precedence `RuleSet`, with no trailing `/`) is ignored under `git`
/// (`is_dir = true`).
pub fn is_dir_ignored(sets: &[&RuleSet], dir_path: &str, git: GitBehavior) -> bool {
    let dir_path = dir_path.trim_end_matches('/');
    if dir_path.is_empty() {
        return false;
    }
    let last_match = |path: &str| {
        sets.iter()
            .rev()
            .find_map(|set| set.last_match(path, true, git))
    };
    for (at, _) in dir_path.match_indices('/') {
        if last_match(&dir_path[..at]).is_some_and(|rule| !rule.negated) {
            return true;
        }
    }
    last_match(dir_path).is_some_and(|rule| !rule.negated)
}

/// Drop trailing spaces, except one that a backslash escapes.
fn trim_trailing_spaces(line: &[u8]) -> &[u8] {
    let mut end = 0;
    let mut at = 0;
    while at < line.len() {
        match line[at] {
            b' ' => at += 1,
            b'\\' => {
                // A final backslash keeps the whole line.
                at = (at + 2).min(line.len());
                end = at;
            }
            _ => {
                at += 1;
                end = at;
            }
        }
    }
    &line[..end]
}

fn literal_len(pattern: &[u8]) -> usize {
    pattern
        .iter()
        .position(|b| matches!(b, b'*' | b'?' | b'[' | b'\\'))
        .unwrap_or(pattern.len())
}

/// One step of a pattern.
enum Token {
    /// This byte, after folding the text if case is ignored.
    Byte(u8),
    /// `?`
    AnyByte,
    /// `[...]`
    Class { negated: bool, members: Vec<Member> },
    /// `*`: any text within one folder or file name.
    AnyName,
    /// `**`: any text.
    AnyText,
    /// `**/`: any number of folders, including none.
    AnyFolders,
    /// A malformed rest of the pattern, which matches nothing.
    Never,
}

/// Part of a `[...]` class.
enum Member {
    Byte(u8),
    Range(u8, u8),
    Named(fn(&u8) -> bool),
}

/// Whether the whole `text` matches `pattern`. In `path_mode`, only `**` between
/// slashes matches a `/`.
fn wildmatch(pattern: &[u8], text: &[u8], path_mode: bool, fold_case: bool) -> bool {
    let fold = |byte: u8| {
        if fold_case {
            byte.to_ascii_lowercase()
        } else {
            byte
        }
    };
    // `reached[at]`: the tokens so far can match exactly `text[..at]`.
    let mut reached = vec![false; text.len() + 1];
    reached[0] = true;
    let mut at = 0;
    let mut after_folders = false;
    while at < pattern.len() {
        let (token, next) = next_token(pattern, at, path_mode, fold_case);
        at = next;
        // `**/**/` means the same as `**/`. Every other token uses up text or is
        // followed by one that does, so this bounds the steps by the text length.
        let is_folders = matches!(token, Token::AnyFolders);
        if is_folders && after_folders {
            continue;
        }
        after_folders = is_folders;
        let mut after = vec![false; text.len() + 1];
        // A wildcard that started earlier can extend to the current position.
        let mut open = false;
        for position in 0..=text.len() {
            let previous = position.checked_sub(1).map(|before| text[before]);
            let one_byte = |accepts: &dyn Fn(u8) -> bool| {
                previous.is_some_and(|byte| reached[position - 1] && accepts(fold(byte)))
            };
            after[position] = match &token {
                Token::Byte(expected) => one_byte(&|byte| byte == *expected),
                Token::AnyByte => one_byte(&|byte| !path_mode || byte != b'/'),
                Token::Class { negated, members } => one_byte(&|byte| {
                    (!path_mode || byte != b'/')
                        && members.iter().any(|member| member.has(byte, fold_case)) != *negated
                }),
                Token::AnyName => {
                    open = reached[position] || (open && previous != Some(b'/'));
                    open
                }
                Token::AnyText => {
                    open |= reached[position];
                    open
                }
                Token::AnyFolders => {
                    let after_folder = open && previous == Some(b'/');
                    open |= reached[position];
                    reached[position] || after_folder
                }
                Token::Never => false,
            };
        }
        if !after.contains(&true) {
            return false;
        }
        reached = after;
    }
    reached[text.len()]
}

/// The token at `at` and the position after it.
fn next_token(pattern: &[u8], at: usize, path_mode: bool, fold_case: bool) -> (Token, usize) {
    match pattern[at] {
        b'*' => {
            let stars = pattern[at..].iter().take_while(|&&b| b == b'*').count();
            let end = at + stars;
            if !path_mode {
                return (Token::AnyText, end);
            }
            let rest = &pattern[end..];
            let starts_part = at == 0 || pattern[at - 1] == b'/';
            if stars == 1 || !starts_part {
                (Token::AnyName, end)
            } else if rest.starts_with(b"/") {
                (Token::AnyFolders, end + 1)
            } else if rest.is_empty() || rest.starts_with(b"\\/") {
                (Token::AnyText, end)
            } else {
                (Token::AnyName, end)
            }
        }
        b'?' => (Token::AnyByte, at + 1),
        b'[' => match parse_class(pattern, at + 1) {
            Some((negated, members, end)) => (Token::Class { negated, members }, end),
            None => (Token::Never, pattern.len()),
        },
        // An escaped byte is compared as written, even if case is ignored.
        b'\\' => match pattern.get(at + 1) {
            Some(&byte) => (Token::Byte(byte), at + 2),
            None => (Token::Never, pattern.len()),
        },
        byte if fold_case => (Token::Byte(byte.to_ascii_lowercase()), at + 1),
        byte => (Token::Byte(byte), at + 1),
    }
}

/// Parse the class whose `[` is just before `at`. Returns whether it is negated,
/// its members and the position after `]`, or `None` if it is malformed.
fn parse_class(pattern: &[u8], mut at: usize) -> Option<(bool, Vec<Member>, usize)> {
    let negated = matches!(pattern.get(at)?, b'!' | b'^');
    if negated {
        at += 1;
    }
    let mut members = Vec::new();
    // A `-` makes a range only after a single byte.
    let mut range_start = None;
    let first = at;
    // The next `]`, kept between members so that a long class is scanned once.
    let mut close = 0;
    loop {
        let byte = *pattern.get(at)?;
        if byte == b']' && at > first {
            return Some((negated, members, at + 1));
        }
        if let (b'-', Some(low), Some(next)) = (byte, range_start, pattern.get(at + 1)) {
            if *next != b']' {
                let (high, end) = class_byte(pattern, at + 1)?;
                members.push(Member::Range(low, high));
                range_start = None;
                at = end;
                continue;
            }
        }
        if pattern[at..].starts_with(b"[:") {
            let start = at + 2;
            if close < start {
                close = start + pattern[start..].iter().position(|&b| b == b']')?;
            }
            if let Some(name) = pattern[start..close].strip_suffix(b":") {
                members.push(Member::Named(named_class(name)?));
                range_start = None;
                at += name.len() + 4;
                continue;
            }
        }
        let (byte, end) = class_byte(pattern, at)?;
        members.push(Member::Byte(byte));
        range_start = Some(byte);
        at = end;
    }
}

/// The possibly escaped byte at `at` and the position after it.
fn class_byte(pattern: &[u8], at: usize) -> Option<(u8, usize)> {
    match *pattern.get(at)? {
        b'\\' => Some((*pattern.get(at + 1)?, at + 2)),
        byte => Some((byte, at + 1)),
    }
}

fn named_class(name: &[u8]) -> Option<fn(&u8) -> bool> {
    Some(match name {
        b"alnum" => u8::is_ascii_alphanumeric,
        b"alpha" => u8::is_ascii_alphabetic,
        b"blank" => |byte| matches!(byte, b' ' | b'\t'),
        b"cntrl" => u8::is_ascii_control,
        b"digit" => u8::is_ascii_digit,
        b"graph" => u8::is_ascii_graphic,
        b"lower" => u8::is_ascii_lowercase,
        b"print" => |byte| matches!(byte, b' '..=b'~'),
        b"punct" => u8::is_ascii_punctuation,
        b"space" => |byte| matches!(byte, b' ' | b'\t'..=b'\r'),
        b"upper" => u8::is_ascii_uppercase,
        b"xdigit" => u8::is_ascii_hexdigit,
        _ => return None,
    })
}

impl Member {
    /// `byte` is already lowercase if `fold_case` is set. Single bytes are still
    /// compared as written, so `[E]` does not match `e`; ranges and names do.
    fn has(&self, byte: u8, fold_case: bool) -> bool {
        let either_case = |accepts: &dyn Fn(u8) -> bool| {
            accepts(byte) || (fold_case && accepts(byte.to_ascii_uppercase()))
        };
        match self {
            Self::Byte(expected) => byte == *expected,
            Self::Range(low, high) => either_case(&|byte| (*low..=*high).contains(&byte)),
            Self::Named(accepts) => either_case(&|byte| accepts(&byte)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Parity with Git is covered by `tests/gitignore_parity.rs`.
    #[test]
    fn hostile_patterns_finish_quickly() {
        let path = format!("{}/.env", ["aaaaaaaaaaaaaaaaaaaaaaaa"; 8].join("/"));
        for pattern in [
            format!("{}b", "*a".repeat(60)),
            format!("{}b", "**/".repeat(60)),
            format!("{}b", "**/a*".repeat(60)),
            format!("{}b", "a**/*".repeat(60)),
            format!("{}b", "*/**/".repeat(60)),
            format!("{}b", "**/*a".repeat(60)),
            format!("{}b", "**/".repeat(20_000)),
            format!("{}b", "*a".repeat(20_000)),
            format!("{}b", "[a".repeat(20_000)),
            "*".repeat(40_000),
            format!("{}b", "**/***/".repeat(10_000)),
            "[[:".repeat(10_000),
            format!("[{}]", "[:a".repeat(100_000)),
            format!("*[{}]", "[:a".repeat(100_000)),
        ] {
            let rules = RuleSet::parse("", format!("{pattern}\n/{pattern}\n").as_bytes());
            let started = std::time::Instant::now();
            for git in GitBehavior::ALL {
                evaluate(&[&rules], &path, git);
            }
            assert!(started.elapsed().as_secs() < 5, "{}", &pattern[..9]);
        }
    }

    #[test]
    fn is_dir_ignored_handles_trailing_slashes_negations_and_nested_rules() {
        let root = RuleSet::parse("", b"build/\nvendor/*\n!vendor/keep/\n*.log\n");
        let sub = RuleSet::parse("vendor", b"temp/\n");
        let git = GitBehavior {
            ignores_case: false,
            splits_prefix: false,
        };

        assert!(!is_dir_ignored(&[&root], "", git));
        assert!(is_dir_ignored(&[&root], "build", git));
        assert!(is_dir_ignored(&[&root], "build/", git));
        assert!(is_dir_ignored(&[&root], "build/sub", git));
        assert!(is_dir_ignored(&[&root], "vendor/other", git));
        assert!(!is_dir_ignored(&[&root], "vendor/keep", git));
        assert!(is_dir_ignored(&[&root, &sub], "vendor/temp", git));
        assert!(is_dir_ignored(&[&root], "logs/app.log", git));
        assert!(!is_dir_ignored(&[&root], "src", git));
    }
}
