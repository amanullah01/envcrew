//! Compares `envcrew::gitignore` with the installed Git (`TC-14-02`).
//!
//! `ENVCREW_PARITY_CASES=20000 cargo test --test gitignore_parity` runs more cases.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use envcrew::gitignore::{evaluate, GitBehavior, RuleSet, Verdict};
use tempfile::TempDir;

const PATHS: [&str; 16] = [
    ".env",
    ".ENV",
    ".env.prod",
    ".env.Local",
    ".env.enc",
    ".env.example",
    ".env.envcrew-tmp",
    "{env}",
    "env]",
    "apps/.env",
    "apps/.env.prod",
    "apps/api/.env",
    "apps/api/.env.prod.enc",
    "apps/api/v1/.env.test",
    "Apps/API/.env",
    "a-b/x y/.env",
];

/// Paths that Git ignores in `repo`.
fn git_ignored(repo: &Path, fold_case: bool) -> BTreeSet<String> {
    let mut child = Command::new("git")
        .args(["-c", &format!("core.ignorecase={fold_case}")])
        .args(["-c", "core.excludesFile="])
        .args(["check-ignore", "--no-index", "-z", "--stdin"])
        .current_dir(repo)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("XDG_CONFIG_HOME", repo.join("no-config"))
        .env("HOME", repo.join("no-config"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("git on PATH");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(PATHS.join("\0").as_bytes())
        .expect("write paths");
    let output = child.wait_with_output().expect("git check-ignore");
    assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .split_terminator('\0')
        .map(str::to_string)
        .collect()
}

struct Repo {
    dir: TempDir,
    splits_prefix: bool,
}

impl Repo {
    fn new() -> Self {
        let dir = TempDir::new().expect("tempdir");
        let status = Command::new("git")
            .args(["init", "-q"])
            .current_dir(dir.path())
            .status()
            .expect("git init");
        assert!(status.success());
        fs::create_dir_all(dir.path().join("apps/api/v1")).expect("mkdir");
        fs::create_dir_all(dir.path().join(".git/info")).expect("mkdir");
        fs::write(dir.path().join(".gitignore"), "apps**/.env\n").expect("write");
        let splits_prefix = git_ignored(dir.path(), false).contains("apps/api/.env");
        Self { dir, splits_prefix }
    }

    fn compare(&self, exclude: &[u8], root: &[u8], nested: &[u8]) {
        let path = self.dir.path();
        fs::write(path.join(".git/info/exclude"), exclude).expect("write");
        fs::write(path.join(".gitignore"), root).expect("write");
        fs::write(path.join("apps/.gitignore"), nested).expect("write");
        let sets = [
            RuleSet::parse("", exclude),
            RuleSet::parse("", root),
            RuleSet::parse("apps", nested),
        ];
        let sets: Vec<&RuleSet> = sets.iter().collect();
        for fold_case in [false, true] {
            let behavior = GitBehavior {
                ignores_case: fold_case,
                splits_prefix: self.splits_prefix,
            };
            let git = git_ignored(path, fold_case);
            for name in PATHS {
                // With case folding, whether `Apps/.gitignore` is the nested file
                // depends on the filesystem.
                if name.starts_with("Apps") && !nested.is_empty() {
                    continue;
                }
                assert_eq!(
                    evaluate(&sets, name, behavior) == Verdict::Ignored,
                    git.contains(name),
                    "{name} (core.ignorecase={fold_case})\nexclude: {:?}\nroot: {:?}\nnested: {:?}",
                    String::from_utf8_lossy(exclude),
                    String::from_utf8_lossy(root),
                    String::from_utf8_lossy(nested),
                );
            }
        }
    }
}

#[test]
fn tc_14_02_known_differences_match_git() {
    let repo = Repo::new();
    for rules in [
        "!.env\n.{env}\n",
        "!.ENV\n",
        "!.ENV\n.[E]nv\n",
        "!.env\n.en[z-a]\n",
        "!.env\n.env[\n",
        "!.en[[:alpha:]]\n",
        "!.en[[:bogus:]]\n",
        "!.en[[:UPPER:]v]\n",
        "!.en[[:upper:]]\n",
        "!.en[^a-c]\n",
        "!.en[]v]\n",
        "!.en[\\v]\n",
        "!.en\\v\n",
        "!.env\\\n",
        "!.env \n",
        "!.env\\ \n",
        "!.env\t\n",
        " !.env\n",
        "!.env\r\n",
        "!.env\r\r\n",
        "# c\r!.env\n",
        "!.env\r",
        "!.env\0junk\n",
        "\\!.env\n",
        "!.env/\n",
        "!/.env\n",
        "!/**/.env\n",
        "!**/apps/**\n",
        "!apps/**/.env\n",
        "!apps**/.env\n",
        "!apps/*/.env\n",
        "apps/\n!apps/.env\n",
        "apps/*\n!apps/api/\n",
        "!*\n",
        "!\n/\n!/\n//\n",
        "\u{feff}!.env\n",
    ] {
        for prefix in ["", ".env\n.env.*\n!.env.*.enc\n"] {
            let root = format!("{prefix}{rules}");
            repo.compare(b"", root.as_bytes(), b"");
            repo.compare(b"", prefix.as_bytes(), rules.as_bytes());
            repo.compare(rules.as_bytes(), b"*.example\n", prefix.as_bytes());
        }
    }
}

/// Small deterministic generator, so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }

    fn rules(&mut self) -> String {
        const PIECES: [&str; 62] = [
            ".env",
            ".env",
            ".env",
            ".ENV",
            ".env.",
            ".env.*",
            "env",
            "prod",
            ".enc",
            ".example",
            "apps",
            "apps/",
            "api/",
            "/",
            "/",
            "/",
            "**",
            "**/",
            "/**",
            "*",
            "*",
            "?",
            ".",
            "e",
            "n",
            "v",
            "E",
            "{",
            "}",
            ",",
            "{env}",
            "{a,b}",
            "[",
            "]",
            "[.]",
            "[e]",
            "[E]",
            "[a-z]",
            "[A-Z]",
            "[!a]",
            "[^e]",
            "[]e]",
            "[z-a]",
            "[a-",
            "-",
            "[[:alpha:]]",
            "[[:upper:]]",
            "[[:lower:]",
            "[[:x:]]",
            "[\\e]",
            "[e-\\v]",
            "\\",
            "\\.",
            "\\*",
            " ",
            "\\ ",
            "\t",
            "\r",
            "#",
            "!",
            "x",
            "a-b/x y",
        ];
        let mut out = String::new();
        for _ in 0..=self.below(5) {
            if self.below(2) == 0 {
                out.push('!');
            }
            for _ in 0..=self.below(5) {
                out.push_str(PIECES[self.below(PIECES.len())]);
            }
            out.push_str(["\n", "\n", "\n", "\r\n", " \n", ""][self.below(6)]);
        }
        out
    }
}

#[test]
fn tc_14_02_random_rules_match_git() {
    let cases = std::env::var("ENVCREW_PARITY_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(300);
    let repo = Repo::new();
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    for case in 0..cases {
        let base = [".env\n.env.*\n", "", "*\n"][random.below(3)];
        let root = format!("{base}{}", random.rules());
        let nested = if case % 3 == 0 {
            random.rules()
        } else {
            String::new()
        };
        let exclude = if case % 5 == 0 {
            random.rules()
        } else {
            String::new()
        };
        repo.compare(exclude.as_bytes(), root.as_bytes(), nested.as_bytes());
    }
}
