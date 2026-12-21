//! `envcrew init --hook` in real Git repositories: every case goes through
//! `git commit` (`TC-05-03`, `TC-12-03`, issue #95).

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::PathBuf;
use std::process::{Command as StdCommand, Output};

use assert_cmd::Command;
use envcrew::git::HOOK_CHAIN_LINE;
use predicates::prelude::*;
use tempfile::TempDir;

struct Repo {
    top: TempDir,
    home: TempDir,
}

impl Repo {
    fn new() -> Self {
        let repo = Self {
            top: TempDir::new().expect("top"),
            home: TempDir::new().expect("home"),
        };
        fs::create_dir(repo.path("main")).expect("mkdir");
        repo.git_ok("main", &["init", "-q"]);
        repo
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.top.path().join(relative)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }

    fn git(&self, dir: &str, args: &[&str]) -> Output {
        StdCommand::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(self.path(dir))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.path().join(".gitconfig"))
            .output()
            .expect("git on PATH")
    }

    fn git_ok(&self, dir: &str, args: &[&str]) {
        let output = self.git(dir, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
    }

    fn init_hook(&self, dir: &str) -> assert_cmd::assert::Assert {
        let key = age::x25519::Identity::generate().to_public().to_string();
        Command::cargo_bin("envcrew")
            .expect("binary")
            .current_dir(self.path(dir))
            .env("NO_COLOR", "1")
            .env("HOME", self.home.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.home.path().join(".gitconfig"))
            .env("ENVCREW_CONFIG_DIR", self.home.path().join("cfg"))
            .args(["init", "--hook", "--key", &key, "--name", "me", "--yes"])
            .assert()
    }

    /// Force-adds `file` in `dir` and expects the hook to stop the commit.
    fn assert_blocked(&self, dir: &str, file: &str) {
        self.git_ok(dir, &["add", "-f", "--", file]);
        let output = self.git(dir, &["commit", "-q", "-m", "x"]);
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        assert!(!output.status.success(), "{file:?} was committed");
        assert!(stderr.contains("refusing to commit"), "{file:?}: {stderr}");
        assert!(!stderr.contains(['\u{1b}', '\t']), "{stderr:?}");
        self.git_ok(dir, &["reset", "-q"]);
    }

    fn assert_committed(&self, dir: &str, file: &str) {
        self.git_ok(dir, &["add", "-f", "--", file]);
        self.git_ok(dir, &["commit", "-q", "-m", "x"]);
    }
}

#[cfg(unix)]
#[test]
fn tc_12_03_names_that_git_quotes_are_checked() {
    let repo = Repo::new();
    repo.init_hook("main").success();
    repo.assert_committed("main", ".gitignore");
    for folder in ["a\"b", "a\\b", "a\tb", "a\nb", "a\u{1b}[2Jb", "é \" x"] {
        for (file, text) in [(".env", "S=1\n"), (".env.example", "S=secret\n")] {
            let file = format!("{folder}/{file}");
            repo.write(&format!("main/{file}"), text);
            repo.assert_blocked("main", &file);
        }
    }
    // Safe files in such folders still work, and so do unrelated odd names.
    repo.write("main/a\"b/.env.example", "S=\n");
    repo.assert_committed("main", "a\"b/.env.example");
    repo.write("main/a\nb/notes.txt", "x\n");
    repo.assert_committed("main", "a\nb/notes.txt");
}

#[cfg(unix)]
#[test]
fn tc_12_03_symlink_replaced_by_plaintext_is_blocked() {
    let repo = Repo::new();
    std::os::unix::fs::symlink("elsewhere", repo.path("main/.env.local")).expect("symlink");
    repo.assert_committed("main", ".env.local");
    repo.init_hook("main").success();
    fs::remove_file(repo.path("main/.env.local")).expect("rm");
    repo.write("main/.env.local", "S=1\n");
    repo.assert_blocked("main", ".env.local");
}

#[test]
fn tc_17_03_lone_cr_does_not_hide_an_example_value() {
    let repo = Repo::new();
    repo.git_ok("main", &["config", "core.autocrlf", "false"]);
    repo.init_hook("main").success();
    repo.write("main/.env.example", "# note\rKEY=secret\n");
    repo.assert_blocked("main", ".env.example");
    repo.write("main/.env.example", "# note\r\nKEY=\r\n\r\nB= # x\r\n");
    repo.assert_committed("main", ".env.example");
}

#[test]
fn tc_05_03_hook_in_a_subfolder_and_a_worktree() {
    let repo = Repo::new();
    repo.write("main/services/app/README", "x\n");
    repo.assert_committed("main", "services/app/README");
    repo.git_ok("main", &["worktree", "add", "-q", "../tree"]);

    // The worktree shares the hook of the main repository.
    repo.init_hook("tree")
        .success()
        .stdout(predicate::str::contains("hook: installed at"));
    let hook = repo.path("main/.git/hooks/pre-commit");
    assert!(hook.is_file());
    for dir in ["tree", "main"] {
        repo.write(&format!("{dir}/.env"), "S=1\n");
        repo.assert_blocked(dir, ".env");
    }

    fs::remove_file(&hook).expect("rm hook");
    repo.init_hook("main/services/app").success();
    repo.write("main/services/app/.env", "S=1\n");
    repo.assert_blocked("main/services/app", ".env");
}

#[test]
fn tc_05_03_nothing_is_written_when_the_hook_cannot_be_installed() {
    let repo = Repo::new();
    repo.write("main/.git/hooks/pre-commit", "#!/usr/bin/env python3\n");
    fs::create_dir(repo.path("plain")).expect("mkdir");
    for (dir, reason) in [("main", "shebang"), ("plain", "is not in a Git repository")] {
        repo.init_hook(dir)
            .code(1)
            .stderr(predicate::str::contains(reason));
        assert!(!repo.path(dir).join(".envcrew.toml").exists());
        assert!(!repo.path(dir).join(".gitignore").exists());
    }
}

#[test]
fn tc_05_03_core_hooks_path_is_reported_until_chained() {
    let repo = Repo::new();
    let warning = "does not protect this repository yet";
    repo.git_ok("main", &["config", "core.hooksPath", ".husky/_"]);
    for _ in 0..2 {
        repo.init_hook("main")
            .success()
            .stderr(
                predicate::str::contains(warning).and(predicate::str::contains(HOOK_CHAIN_LINE)),
            )
            .stdout(predicate::str::contains("Git does not run it"));
    }

    // Husky's generated hook runs the one next to its folder.
    let shim = "#!/bin/sh\nsh -e \"$(dirname \"$0\")/../pre-commit\"\n";
    repo.write("main/.husky/_/pre-commit", shim);
    repo.write(
        "main/.husky/pre-commit",
        &format!("{HOOK_CHAIN_LINE}\necho ran\n"),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = repo.path("main/.husky/_/pre-commit");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    repo.init_hook("main")
        .success()
        .stderr(predicate::str::contains(warning).not())
        .stdout(predicate::str::contains("hook: already up to date"));
    repo.write("main/.env", "S=1\n");
    repo.assert_blocked("main", ".env");
    repo.assert_committed("main", ".husky/pre-commit");

    // The default folder written out is fine; a global setting is noticed.
    let own = repo.path("main/.git/hooks");
    repo.git_ok(
        "main",
        &["config", "core.hooksPath", own.to_str().expect("utf-8")],
    );
    repo.init_hook("main")
        .success()
        .stderr(predicate::str::contains(warning).not());
    repo.git_ok("main", &["config", "--unset", "core.hooksPath"]);
    repo.git_ok(
        "main",
        &["config", "--global", "core.hooksPath", "/elsewhere"],
    );
    repo.init_hook("main").success().stderr(
        predicate::str::contains(warning)
            .and(predicate::str::contains("/elsewhere"))
            .and(predicate::str::contains(".gitconfig")),
    );
}

/// Under a permissive umask, `init --hook` still gives nobody else write access
/// to `.gitignore` or the hook, so another user cannot rewrite them (issue #104
/// security review).
#[cfg(unix)]
#[test]
fn files_keep_owner_only_write_access_under_a_permissive_umask() {
    use std::os::unix::fs::PermissionsExt;
    let repo = Repo::new();
    let key = age::x25519::Identity::generate().to_public().to_string();
    let binary = assert_cmd::cargo::cargo_bin("envcrew");
    // `exec` keeps `umask 000` for envcrew only, not for this test process.
    let output = StdCommand::new("sh")
        .args(["-c", "umask 000 && exec \"$@\"", "sh"])
        .arg(&binary)
        .args(["init", "--hook", "--key", &key, "--name", "me", "--yes"])
        .current_dir(repo.path("main"))
        .env("NO_COLOR", "1")
        .env("HOME", repo.home.path())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", repo.home.path().join(".gitconfig"))
        .env("ENVCREW_CONFIG_DIR", repo.home.path().join("cfg"))
        .output()
        .expect("run envcrew through sh");
    assert!(output.status.success(), "{output:?}");

    let mode = |relative: &str| {
        fs::metadata(repo.path(relative))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("main/.gitignore"), 0o644);
    assert_eq!(mode("main/.git/hooks/pre-commit"), 0o755);
}
