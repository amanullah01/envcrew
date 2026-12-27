//! Black-box CLI acceptance and regression tests for `envcrew scan` (`TC-19-04`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

struct ScanSandbox {
    dir: TempDir,
    home: TempDir,
}

impl ScanSandbox {
    fn new() -> Self {
        Self {
            dir: TempDir::new().expect("repo tempdir"),
            home: TempDir::new().expect("home tempdir"),
        }
    }

    fn git_init() -> Self {
        let sandbox = Self::new();
        sandbox.git_ok(&["init", "-q"]);
        sandbox
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, rel: &str, contents: impl AsRef<[u8]>) {
        let path = self.root().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir parent");
        }
        fs::write(path, contents).expect("write file");
    }

    fn git_ok(&self, args: &[&str]) {
        let out = StdCommand::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(self.root())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.path().join(".gitconfig"))
            .output()
            .expect("git must be on PATH");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn scan(&self, args: &[&str]) -> assert_cmd::assert::Assert {
        let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
        cmd.current_dir(self.root())
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join(".config"))
            .env("ENVCREW_CONFIG_DIR", self.home.path().join("cfg"))
            .env_remove("NO_COLOR")
            .arg("scan")
            .args(args)
            .assert()
    }
}

fn synthetic_stripe_key() -> String {
    format!("{}_{}", "sk_live", "cli9876543210abc")
}

fn synthetic_aws_key() -> String {
    format!("{}{}", "AKIA", "IOSFODNN7CLI1234")
}

fn write_dev_prod_config(sandbox: &ScanSandbox) {
    sandbox.write(
        ".envcrew.toml",
        r#"version = 1

[recipients]
alice = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.dev]
file = ".env"
encrypted = ".env.enc"
example = ".env.example"
recipients = ["alice"]

[env.prod]
file = ".env.prod"
encrypted = ".env.prod.enc"
example = ".env.prod.example"
recipients = ["alice"]
"#,
    );
}

#[test]
fn tc_19_04_git_repo_scan_all_methods_exits_zero_read_only_no_leaks() {
    let sandbox = ScanSandbox::git_init();
    write_dev_prod_config(&sandbox);

    let dev_secret = "dev_canary_secret_445566";
    let prod_secret = "prod_canary_secret_778899";
    let stripe_fmt = synthetic_stripe_key();
    let aws_fmt = synthetic_aws_key();

    sandbox.write(".env", format!("PAYMENT_SECRET={dev_secret}\n"));
    sandbox.write(".env.prod", format!("PROD_WEBHOOK_KEY={prod_secret}\n"));
    sandbox.write(".env.example", "PAYMENT_SECRET=\nKNOWN_EX_TOKEN=\n");
    sandbox.write(".env.prod.example", "PROD_WEBHOOK_KEY=\n");

    sandbox.write(
        "src/pay.js",
        format!(
            "const a = \"{dev_secret}\";\n\
             const b = \"{prod_secret}\";\n\
             KNOWN_EX_TOKEN = \"literal_from_example_123\";\n\
             const mailApiKey = \"suspicious_literal_99\";\n\
             const note = \"{aws_fmt}\";\n\
             const stripe = \"{stripe_fmt}\";\n"
        ),
    );
    sandbox.git_ok(&[
        "add",
        ".envcrew.toml",
        ".env.example",
        ".env.prod.example",
        "src/pay.js",
    ]);

    let config_before = fs::read(sandbox.root().join(".envcrew.toml")).expect("read config");

    let assert = sandbox.scan(&[]).success();
    let out = assert.get_output();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(stderr.is_empty(), "expected empty stderr, got: {stderr}");
    assert!(
        stdout.contains("warning: possible hardcoded secrets (6); values are not shown"),
        "{stdout}"
    );
    assert!(
        stdout.contains("src/pay.js:1")
            && stdout.contains("PAYMENT_SECRET")
            && stdout.contains("(known value)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("src/pay.js:2")
            && stdout.contains("PROD_WEBHOOK_KEY")
            && stdout.contains("value of `prod`"),
        "{stdout}"
    );
    assert!(
        stdout.contains("src/pay.js:3")
            && stdout.contains("KNOWN_EX_TOKEN")
            && stdout.contains("(known name)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("src/pay.js:4")
            && stdout.contains("mailApiKey")
            && stdout.contains("(possible)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("src/pay.js:5")
            && stdout.contains("AWS access key")
            && stdout.contains("(possible)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("src/pay.js:6")
            && stdout.contains("Stripe key")
            && stdout.contains("(possible)"),
        "{stdout}"
    );

    // INV-SEC-08: no secret values, prefixes, suffixes, lengths, or hashes.
    let combined = format!("{stdout}{stderr}");
    for leaked in [
        dev_secret,
        prod_secret,
        "literal_from_example_123",
        "suspicious_literal_99",
        &stripe_fmt,
        &aws_fmt,
        "sk_live",
        "AKIA",
        "cli9876",
        "CLI1234",
    ] {
        assert!(
            !combined.contains(leaked),
            "output leaked `{leaked}`:\n{combined}"
        );
    }

    // Read-only guarantee (`INV-SEC-05`): config untouched and no trust store created.
    assert_eq!(
        fs::read(sandbox.root().join(".envcrew.toml")).expect("re-read config"),
        config_before
    );
    assert!(
        !sandbox.home.path().join("cfg").exists(),
        "envcrew scan must not create trust store files"
    );
}

#[test]
fn tc_19_04_env_flag_limits_loaded_values_and_names() {
    let sandbox = ScanSandbox::git_init();
    write_dev_prod_config(&sandbox);

    let dev_secret = "dev_only_secret_val_111";
    let prod_secret = "prod_only_secret_val_222";
    sandbox.write(".env", format!("DEV_TOKEN={dev_secret}\n"));
    sandbox.write(".env.prod", format!("PROD_TOKEN={prod_secret}\n"));
    sandbox.write(".env.example", "DEV_TOKEN=\nDEV_NAME_ONLY=\n");
    sandbox.write(".env.prod.example", "PROD_TOKEN=\nPROD_NAME_ONLY=\n");
    sandbox.write(
        "app.py",
        format!(
            "a = \"{dev_secret}\"\n\
             b = \"{prod_secret}\"\n\
             DEV_NAME_ONLY = \"dev_name_literal_333\"\n\
             PROD_NAME_ONLY = \"prod_name_literal_444\"\n"
        ),
    );
    sandbox.git_ok(&[
        "add",
        "app.py",
        ".envcrew.toml",
        ".env.example",
        ".env.prod.example",
    ]);

    let assert = sandbox.scan(&["--env", "prod", "--ci"]).success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    // Line 1 has `a = "<dev_secret>"` — with `--env prod`, `dev` values are NOT loaded,
    // and `a` is not a suspicious name, so line 1 produces no finding.
    assert!(!stdout.contains("app.py:1"), "{stdout}");
    assert!(!stdout.contains("DEV_TOKEN"), "{stdout}");
    assert!(!stdout.contains("value of `dev`"), "{stdout}");
    // Line 3 has `DEV_NAME_ONLY` — with `--env prod`, `.env.example` for `dev` is NOT loaded
    // (`DEV_NAME_ONLY` only falls back to SuspiciousName because of `_TOKEN`? No, `_NAME_ONLY` is not suspicious).
    assert!(!stdout.contains("DEV_NAME_ONLY"), "{stdout}");
    // `prod` value and `prod` name ARE reported.
    assert!(
        stdout.contains("app.py:2 PROD_TOKEN (known value) value of `prod`"),
        "{stdout}"
    );
    assert!(
        stdout.contains("app.py:4 PROD_NAME_ONLY (known name) name from `.env.prod.example`"),
        "{stdout}"
    );
    assert!(!stdout.contains(dev_secret) && !stdout.contains(prod_secret));
}

#[test]
fn tc_19_04_staged_scans_index_excludes_untracked_and_skip_worktree_and_fails_outside_git() {
    // 1. Inside Git: staged vs untracked vs skip-worktree.
    let sandbox = ScanSandbox::git_init();
    let aws_fmt = synthetic_aws_key();

    sandbox.write("staged.js", format!("const k = \"{aws_fmt}\";\n"));
    sandbox.write(
        "skip_me.js",
        "const stripeKey = \"skip_worktree_secret_99\";\n",
    );
    sandbox.write(
        "untracked.js",
        "const apiSecret = \"untracked_secret_val_88\";\n",
    );

    sandbox.git_ok(&["add", "staged.js", "skip_me.js"]);
    sandbox.git_ok(&["update-index", "--skip-worktree", "skip_me.js"]);

    let assert = sandbox.scan(&["--staged", "--ci"]).success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    assert!(stdout.contains("staged.js:1"), "{stdout}");
    assert!(
        !stdout.contains("skip_me.js"),
        "skip-worktree entry must be excluded: {stdout}"
    );
    assert!(
        !stdout.contains("untracked.js"),
        "untracked file must be excluded: {stdout}"
    );
    assert!(!stdout.contains(&aws_fmt));

    // 2. Outside Git: `--staged` must exit 1 (`NotAGitRepository`).
    let non_git = ScanSandbox::new();
    non_git.write("app.js", "const apiKey = \"should_not_scan_staged\";\n");
    non_git
        .scan(&["--staged"])
        .code(1)
        .stderr(predicate::str::contains("not in a Git repository"));
}

#[test]
fn tc_19_04_ci_mode_plain_one_line_per_finding_no_ansi_exits_zero() {
    let sandbox = ScanSandbox::git_init();
    let stripe_fmt = synthetic_stripe_key();
    sandbox.write(
        "a.js",
        format!("const apiKey = \"ci_secret_alpha_1\";\nconst x = \"{stripe_fmt}\";\n"),
    );
    sandbox.git_ok(&["add", "a.js"]);

    let assert = sandbox.scan(&["--ci"]).success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    assert!(
        !stdout.contains('\x1b'),
        "CI output must contain zero ANSI escapes: {stdout:?}"
    );
    assert!(
        !stdout.contains('\t'),
        "CI output must not contain tabs: {stdout:?}"
    );
    let finding_lines: Vec<&str> = stdout
        .lines()
        .filter(|line| line.starts_with("a.js:"))
        .collect();
    assert_eq!(
        finding_lines.len(),
        2,
        "expected one line per finding:\n{stdout}"
    );
    assert_eq!(finding_lines[0], "a.js:1 apiKey (possible) suspicious name");
    assert_eq!(
        finding_lines[1],
        "a.js:2 Stripe key (possible) known format"
    );
}

#[test]
fn tc_19_04_allow_comment_and_envcrewscanignore_suppress_findings() {
    let sandbox = ScanSandbox::git_init();
    write_dev_prod_config(&sandbox);
    let secret = "known_secret_allow_12345";
    let aws_fmt = synthetic_aws_key();
    sandbox.write(".env", format!("API_KEY={secret}\n"));
    sandbox.write(".env.example", "NAMED_KEY=\n");
    sandbox.write(
        ".envcrewscanignore",
        "# Ignore test fixtures\ntests/fixtures/\n*.fixture.js\n",
    );
    sandbox.write(
        "src/app.js",
        format!(
            "const a = \"{secret}\"; // envcrew:allow\n\
             const NAMED_KEY = \"allow_known_name_1\"; // envcrew:allow\n\
             const secretToken = \"allow_suspicious_1\"; // envcrew:allow\n\
             const aws = \"{aws_fmt}\"; // envcrew:allow\n\
             const kept = \"{secret}\";\n"
        ),
    );
    sandbox.write(
        "tests/fixtures/sample.js",
        format!("const x = \"{secret}\";\n"),
    );
    sandbox.write("ignored.fixture.js", format!("const y = \"{secret}\";\n"));
    sandbox.git_ok(&[
        "add",
        ".envcrew.toml",
        ".env.example",
        ".envcrewscanignore",
        "src/app.js",
        "tests/fixtures/sample.js",
        "ignored.fixture.js",
    ]);

    let assert = sandbox.scan(&["--ci"]).success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    assert!(
        stdout.contains("warning: possible hardcoded secrets (1);"),
        "{stdout}"
    );
    assert!(stdout.contains("src/app.js:5"), "{stdout}");
    for suppressed in [
        "src/app.js:1",
        "src/app.js:2",
        "src/app.js:3",
        "src/app.js:4",
        "tests/fixtures",
        "ignored.fixture.js",
    ] {
        assert!(
            !stdout.contains(suppressed),
            "expected `{suppressed}` to be suppressed:\n{stdout}"
        );
    }
    assert!(!stdout.contains(secret) && !stdout.contains(&aws_fmt));

    // Clean when remaining finding is also allowlisted.
    sandbox.write(
        "src/app.js",
        format!("const kept = \"{secret}\"; // envcrew:allow\n"),
    );
    sandbox
        .scan(&["--ci"])
        .success()
        .stdout(predicate::str::contains("ok: no hardcoded secrets found"));
}

#[test]
fn tc_19_04_non_git_walk_respects_gitignore_and_scanignore() {
    let sandbox = ScanSandbox::new();
    let stripe_fmt = synthetic_stripe_key();
    let aws_fmt = synthetic_aws_key();

    sandbox.write(".gitignore", "ignored_dir/\n*.gen.js\n");
    sandbox.write(".envcrewscanignore", "vendor/\n");
    sandbox.write(
        "ignored_dir/secret.js",
        format!("const x = \"{stripe_fmt}\";\n"),
    );
    sandbox.write("build.gen.js", format!("const x = \"{stripe_fmt}\";\n"));
    sandbox.write("vendor/lib.js", format!("const x = \"{stripe_fmt}\";\n"));
    sandbox.write("src/live.js", format!("const x = \"{aws_fmt}\";\n"));

    let assert = sandbox.scan(&["--ci"]).success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);

    assert!(
        stdout.contains("warning: possible hardcoded secrets (1);"),
        "{stdout}"
    );
    assert!(
        stdout.contains("src/live.js:1 AWS access key (possible) known format"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("ignored_dir")
            && !stdout.contains("build.gen.js")
            && !stdout.contains("vendor/")
    );
}

#[test]
fn tc_19_04_configless_runs_methods_3a_3b_and_errors_exit_1() {
    // 1. Configless repo without `.envcrew.toml` or `.env*` runs Methods 3a & 3b cleanly.
    let sandbox = ScanSandbox::new();
    let aws_fmt = synthetic_aws_key();
    sandbox.write(
        "main.rs",
        format!("let stripe_key = \"hardcoded_rust_val_12\";\nlet aws = \"{aws_fmt}\";\n"),
    );
    sandbox.scan(&["--ci"]).success().stdout(
        predicate::str::contains("main.rs:1 stripe_key (possible) suspicious name")
            .and(predicate::str::contains(
                "main.rs:2 AWS access key (possible) known format",
            ))
            .and(predicate::str::contains("hardcoded_rust_val_12").not())
            .and(predicate::str::contains(&aws_fmt).not()),
    );

    // 2. Corrupt `.git/index` -> exit 1 (never falls back silently).
    let corrupt = ScanSandbox::git_init();
    corrupt.write(".git/index", b"CORRUPT_INDEX_BYTES");
    corrupt
        .scan(&[])
        .code(1)
        .stderr(predicate::str::contains("failed to read Git index"));

    // 3. Unknown `--env` when `.envcrew.toml` exists -> exit 1, no secret leakage.
    let bad_env = ScanSandbox::git_init();
    write_dev_prod_config(&bad_env);
    bad_env.write(".env", "SECRET=must_not_leak_on_bad_env\n");
    bad_env
        .scan(&["--env", "staging"])
        .code(1)
        .stdout(predicate::str::contains("must_not_leak_on_bad_env").not())
        .stderr(
            predicate::str::contains("error:")
                .and(predicate::str::contains("must_not_leak_on_bad_env").not()),
        );

    // 4. Invalid `--env` name without `.envcrew.toml` -> exit 1.
    let invalid_name = ScanSandbox::new();
    invalid_name
        .scan(&["--env", "../evil"])
        .code(1)
        .stderr(predicate::str::contains("error:"));
}

#[cfg(unix)]
#[test]
fn tc_19_04_unix_hostile_filename_control_chars_escaped_and_symlink_ignore_refused() {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::symlink;

    let sandbox = ScanSandbox::git_init();
    let hostile_rel = PathBuf::from(std::ffi::OsString::from_vec(
        b"bad\x1b[31m\tfile.js".to_vec(),
    ));
    let full = sandbox.root().join(&hostile_rel);
    fs::write(&full, "const apiKey = \"hostile_file_secret_99\";\n").expect("write hostile file");
    sandbox.git_ok(&["add", hostile_rel.to_str().expect("valid utf8")]);

    let assert = sandbox.scan(&[]).success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(
        !stdout.contains('\x1b') && !stdout.contains('\t'),
        "control characters in filename must be escaped:\n{stdout:?}"
    );
    assert!(stdout.contains("apiKey"), "{stdout}");
    assert!(!stdout.contains("hostile_file_secret_99"), "{stdout}");

    // Symlinked `.envcrewscanignore` is refused with exit 1.
    let outside = TempDir::new().expect("outside");
    let target = outside.path().join("ignore");
    fs::write(&target, "*.js\n").expect("write target");
    symlink(&target, sandbox.root().join(".envcrewscanignore")).expect("symlink scanignore");

    sandbox
        .scan(&[])
        .code(1)
        .stderr(predicate::str::contains("symlink"));
}
