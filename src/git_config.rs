//! Read-only lookup of `core.hooksPath` in Git configuration files.
//!
//! When it is set, Git never runs `.git/hooks/pre-commit`, so `envcrew init
//! --hook` must not report that the hook protects the repository. The files are
//! parsed in-process (`INV-SEC-04`).
//!
//! Covers the system file at `/etc/gitconfig` (or `GIT_CONFIG_SYSTEM`), the
//! global files, the repository and the worktree, with `include.path`. Files
//! from `includeIf` are read without checking the condition, so their settings
//! are only possible ones. Settings passed through the environment or `git -c`
//! are not seen. Format: <https://git-scm.com/docs/git-config#_syntax>.

use std::fs;
use std::path::{Path, PathBuf};

/// Git itself stops at this include depth.
const MAX_INCLUDE_DEPTH: usize = 10;
/// Files read in total. An included file can come from the repository, and must
/// not be able to exhaust time by including itself many times.
const MAX_FILES: usize = 200;

/// One `core.hooksPath` setting that Git may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HooksPath {
    pub value: String,
    /// Configuration file that contains the setting.
    pub source: PathBuf,
}

/// The `core.hooksPath` settings Git may use in a repository: the last one that
/// always applies, and any later one that depends on a condition.
pub fn hooks_paths(git_dir: &Path, common_dir: &Path, home: Option<&Path>) -> Vec<HooksPath> {
    let mut lookup = Lookup {
        home,
        found: Vec::new(),
        worktree_config: false,
        files_read: 0,
    };
    for path in user_config_files(home) {
        lookup.read_file(&path, false, 0);
    }
    lookup.read_file(&common_dir.join("config"), false, 0);
    if lookup.worktree_config {
        lookup.read_file(&git_dir.join("config.worktree"), false, 0);
    }
    lookup.found
}

/// Expand a leading `~/` as Git does for path settings.
pub fn expand_home(value: &str, home: Option<&Path>) -> PathBuf {
    match (value.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest),
        _ => PathBuf::from(value),
    }
}

/// System and global files, from lowest to highest precedence.
fn user_config_files(home: Option<&Path>) -> Vec<PathBuf> {
    let var = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty());
    let mut files = Vec::new();
    if var("GIT_CONFIG_NOSYSTEM").is_none() {
        files.push(var("GIT_CONFIG_SYSTEM").map_or("/etc/gitconfig".into(), PathBuf::from));
    }
    if let Some(global) = var("GIT_CONFIG_GLOBAL") {
        files.push(global.into());
        return files;
    }
    let xdg = var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home.map(|home| home.join(".config")));
    files.extend(xdg.map(|dir| dir.join("git").join("config")));
    files.extend(home.map(|home| home.join(".gitconfig")));
    files
}

struct Lookup<'a> {
    home: Option<&'a Path>,
    found: Vec<HooksPath>,
    worktree_config: bool,
    files_read: usize,
}

impl Lookup<'_> {
    /// Read `path` and its includes. Missing and unreadable files are skipped.
    fn read_file(&mut self, path: &Path, is_conditional: bool, depth: usize) {
        // Only regular files: opening a FIFO would block.
        if depth > MAX_INCLUDE_DEPTH || !fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
            return;
        }
        self.files_read += 1;
        if self.files_read > MAX_FILES {
            return;
        }
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        for entry in parse(&String::from_utf8_lossy(&bytes)) {
            match (entry.section.as_str(), entry.name.as_str()) {
                ("core", "hookspath") if !entry.has_subsection => {
                    if !is_conditional {
                        self.found.clear();
                    }
                    self.found.push(HooksPath {
                        value: entry.value,
                        source: path.to_path_buf(),
                    });
                }
                ("extensions", "worktreeconfig") => {
                    self.worktree_config = !matches!(
                        entry.value.to_ascii_lowercase().as_str(),
                        "false" | "no" | "off" | "0" | ""
                    );
                }
                ("include" | "includeif", "path") => {
                    let included = expand_home(&entry.value, self.home);
                    let included = path.parent().unwrap_or(Path::new("")).join(included);
                    let is_conditional = is_conditional || entry.section == "includeif";
                    self.read_file(&included, is_conditional, depth + 1);
                }
                _ => {}
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Entry {
    /// Lowercase, as section and variable names ignore case.
    section: String,
    has_subsection: bool,
    name: String,
    /// `true` for a variable without `=`.
    value: String,
}

/// Variables of a configuration file in order. Git refuses a malformed file, so
/// unexpected characters are simply skipped here.
fn parse(text: &str) -> Vec<Entry> {
    let text = text.trim_start_matches('\u{FEFF}').replace("\r\n", "\n");
    let mut chars = text.chars().peekable();
    let mut entries = Vec::new();
    let mut section = String::new();
    let mut has_subsection = false;

    while let Some(c) = chars.next() {
        match c {
            '#' | ';' => while chars.next_if(|&c| c != '\n').is_some() {},
            '[' => {
                section.clear();
                has_subsection = false;
                let mut in_quotes = false;
                while let Some(c) = chars.next_if(|&c| c != '\n') {
                    match c {
                        '"' => {
                            in_quotes = !in_quotes;
                            has_subsection = true;
                        }
                        '\\' if in_quotes => {
                            chars.next();
                        }
                        ']' if !in_quotes => break,
                        _ if has_subsection || c.is_whitespace() => {}
                        _ => section.push(c.to_ascii_lowercase()),
                    }
                }
            }
            _ if c.is_ascii_alphabetic() => {
                let mut name = String::from(c.to_ascii_lowercase());
                while let Some(c) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '-') {
                    name.push(c.to_ascii_lowercase());
                }
                while chars.next_if(|c| matches!(c, ' ' | '\t')).is_some() {}
                let value = match chars.next_if_eq(&'=') {
                    Some(_) => parse_value(&mut chars),
                    None => "true".to_string(),
                };
                entries.push(Entry {
                    section: section.clone(),
                    has_subsection,
                    name,
                    value,
                });
            }
            _ => {}
        }
    }
    entries
}

/// The value after `=`, up to the end of the line.
fn parse_value(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> String {
    let mut value = String::new();
    // Length without trailing whitespace outside quotes.
    let mut kept = 0;
    let mut in_quotes = false;
    while let Some(c) = chars.next_if(|&c| c != '\n') {
        match c {
            '"' => in_quotes = !in_quotes,
            '\\' => match chars.next() {
                Some('\n') | None => continue,
                Some('n') => value.push('\n'),
                Some('t') => value.push('\t'),
                Some('b') => value.push('\u{8}'),
                Some(other) => value.push(other),
            },
            '#' | ';' if !in_quotes => {
                while chars.next_if(|&c| c != '\n').is_some() {}
                break;
            }
            _ if c.is_whitespace() && !in_quotes => {
                if !value.is_empty() {
                    value.push(c);
                }
                continue;
            }
            _ => value.push(c),
        }
        kept = value.len();
    }
    value.truncate(kept);
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn hooks_values(text: &str) -> Vec<String> {
        parse(text)
            .into_iter()
            .filter(|entry| entry.section == "core" && entry.name == "hookspath")
            .map(|entry| entry.value)
            .collect()
    }

    #[test]
    fn values_are_read_like_in_git() {
        for (text, expected) in [
            ("[core]\n\thooksPath = .husky/_\n", ".husky/_"),
            ("\u{FEFF}[CORE] HooksPath=a b  # note\r\n", "a b"),
            ("[core]\nhookspath = \"a # b \" ; note", "a # b "),
            ("[core]\nhookspath = a\\\nb\\\\c\\\"", "ab\\c\""),
            ("[core]\nbare = false\nhookspath =\n", ""),
            ("[a \"x]\\\"\"]\nk = [core]\n[core]\nhookspath = y", "y"),
        ] {
            assert_eq!(hooks_values(text), vec![expected], "{text:?}");
        }
        for text in [
            "# [core]\n#hookspath = x\n",
            "[other]\nhookspath = x\n",
            "[core]\nk = \"[core]\\nhookspath = x\"\n",
        ] {
            assert!(hooks_values(text).is_empty(), "{text:?}");
        }
    }

    #[test]
    fn includes_conditions_and_worktree_files_are_followed() {
        let dir = TempDir::new().expect("dir");
        let write = |name: &str, text: &str| fs::write(dir.path().join(name), text).expect("write");
        let values = || -> Vec<String> {
            let mut lookup = Lookup {
                home: Some(dir.path()),
                found: Vec::new(),
                worktree_config: false,
                files_read: 0,
            };
            lookup.read_file(&dir.path().join("config"), false, 0);
            lookup.found.into_iter().map(|found| found.value).collect()
        };

        write("one", "[core]\nhooksPath = one\n[include]\npath = config\n");
        write("config", "[include]\npath = one\n");
        assert_eq!(values(), vec!["one"], "an include cycle ends");
        write("config", &"[include]\npath = config\n".repeat(100));
        assert!(values().is_empty(), "many cycles end quickly");
        write("one", "[core]\nhooksPath = one\n");
        write(
            "config",
            "[core]\nhooksPath = zero\n[include]\npath = ~/one\n",
        );
        assert_eq!(values(), vec!["one"]);
        write(
            "config",
            "[core]\nhooksPath = zero\n[includeIf \"gitdir:/x/\"]\npath = one\n",
        );
        write("one", "[core]\nhooksPath = one\n");
        assert_eq!(values(), vec!["zero", "one"]);
        write(
            "config",
            "[includeIf \"gitdir:/x/\"]\npath = one\n[core]\nhooksPath = zero\n",
        );
        assert_eq!(values(), vec!["zero"]);
    }
}
