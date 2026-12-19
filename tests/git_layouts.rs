//! `.gitignore` protection when the project is not the top of its repository:
//! subfolders, worktrees, submodules and nested repositories (`TC-14-02`).
//! Every expectation is checked with Git itself.

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use envcrew::config::EnvcrewConfig;
use envcrew::git::verify_gitignore_protects_file;
use predicates::prelude::*;
use tempfile::TempDir;

const PROTECT: &str = ".env\n.env.*\n!.env.*.enc\n!.env.enc\n!.env.example\n";

struct Layout {
    top: TempDir,
    home: TempDir,
}

impl Layout {
    fn new() -> Self {
        Self {
            top: TempDir::new().expect("top"),
            home: TempDir::new().expect("home"),
        }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.top.path().join(relative)
    }

    fn write(&self, relative: &str, text: &str) {
        let path = self.path(relative);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }

    fn git(&self, dir: &str, args: &[&str]) -> std::process::Output {
        StdCommand::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args(["-c", "protocol.file.allow=always"])
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(self.path(dir))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path())
            .output()
            .expect("git on PATH")
    }

    fn git_ok(&self, dir: &str, args: &[&str]) {
        let output = self.git(dir, args);
        assert!(output.status.success(), "{args:?}: {output:?}");
    }

    /// Whether `git add -A` in `dir` would add `name`.
    fn git_adds(&self, dir: &str, name: &str) -> bool {
        let output = self.git(dir, &["add", "-A", "-n", "--", "."]);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stdout).contains(&format!("{name}'"))
    }

    /// A project in `dir` whose plaintext file is `file`.
    fn project(&self, dir: &str, file: &str) {
        fs::create_dir_all(self.path(dir)).expect("mkdir");
        let key = age::x25519::Identity::generate().to_public().to_string();
        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "me", &key).expect("recipient");
        let profile = cfg.env.get_mut("dev").expect("dev");
        profile.file = file.into();
        profile.encrypted = format!("{file}.enc").into();
        profile.example = None;
        cfg.save_to_dir(&self.path(dir)).expect("save");
        self.write(&format!("{dir}/{file}"), "TOKEN=1\n");
        self.envcrew(dir, &["trust", "-y"]).assert().success();
    }

    fn envcrew(&self, dir: &str, args: &[&str]) -> Command {
        let mut cmd = Command::cargo_bin("envcrew").expect("binary");
        cmd.current_dir(self.path(dir))
            .env("NO_COLOR", "1")
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("ENVCREW_CONFIG_DIR", self.home.path().join("cfg"))
            .args(args);
        cmd
    }
}

#[test]
fn project_in_a_subfolder_is_protected() {
    let l = Layout::new();
    l.git_ok("", &["init", "-q"]);
    l.project("services/app", ".env");

    assert!(l.git_adds("", "app/.env"));
    for command in ["lock", "unlock"] {
        l.envcrew("services/app", &[command])
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains("missing `.gitignore`")
                    .and(predicate::str::contains("run `envcrew init`")),
            );
    }
    assert!(!l.path("services/app/.env.enc").exists());

    // The advice works.
    l.envcrew("services/app", &["init", "-y"])
        .assert()
        .success();
    assert!(!l.git_adds("", "app/.env"));
    l.envcrew("services/app", &["lock"]).assert().success();
    assert!(l.git_adds("", "app/.env.enc"));
}

#[test]
fn rules_of_parent_folders_count() {
    let l = Layout::new();
    l.git_ok("", &["init", "-q"]);
    l.project("services/app", ".env");
    for (top, services, protected) in [
        (PROTECT, "", true),
        ("/services/app/.env*\n!.env.enc\n", "", true),
        ("services/\n", "", true),
        // These look protective, but apply to another folder.
        ("/.env\n/.env.*\n", "", false),
        ("/app/.env*\n", "", false),
        ("", "/app/.env*\n", true),
        (PROTECT, "!.env\n", false),
        (PROTECT, "!app/.env.prod\n", false),
    ] {
        l.write(".gitignore", top);
        l.write("services/.gitignore", services);
        let adds = [".env", ".env.prod"].iter().any(|name| {
            let path = format!("services/app/{name}");
            let args = ["check-ignore", "-q", "--no-index", path.as_str()];
            !l.git("", &args).status.success()
        });
        assert_eq!(adds, !protected, "{top:?} {services:?}");
        let verdict = verify_gitignore_protects_file(&l.path("services/app"), Path::new(".env"));
        assert_eq!(
            verdict.is_ok(),
            protected,
            "{top:?} {services:?}: {verdict:?}"
        );
    }

    // `envcrew init` repairs a rule from a parent folder.
    l.envcrew("services/app", &["lock"]).assert().code(1);
    l.envcrew("services/app", &["init", "-y"])
        .assert()
        .success();
    l.envcrew("services/app", &["lock"]).assert().success();
    assert!(!l.git_adds("", "app/.env"));
}

#[test]
fn nested_repository_uses_its_own_rules() {
    let l = Layout::new();
    l.git_ok("", &["init", "-q"]);
    l.write(".gitignore", PROTECT);
    l.project(".", "apps/.env");
    l.envcrew("", &["lock"]).assert().success();

    l.git_ok("apps", &["init", "-q"]);
    assert!(l.git_adds("apps", ".env"));
    l.envcrew("", &["lock"]).assert().code(1).stderr(
        predicate::str::contains("separate Git repository `apps`")
            .and(predicate::str::contains("`apps/.gitignore`"))
            .and(predicate::str::contains("envcrew init").not()),
    );

    l.write("apps/.gitignore", &format!("{PROTECT}!.env\n"));
    l.envcrew("", &["lock"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "rule `!.env` in `apps/.gitignore`",
        ));

    l.write("apps/.gitignore", PROTECT);
    assert!(!l.git_adds("apps", ".env"));
    l.envcrew("", &["lock"]).assert().success();
}

#[test]
fn worktrees_and_submodules_are_repositories() {
    let l = Layout::new();
    fs::create_dir(l.path("main")).expect("mkdir");
    l.git_ok("main", &["init", "-q"]);
    l.write("main/app/README", "x\n");
    l.git_ok("main", &["add", "-A"]);
    l.git_ok("main", &["commit", "-qm", "x"]);

    l.git_ok("main", &["worktree", "add", "-q", "../tree"]);
    assert!(l.path("tree/.git").is_file());

    fs::create_dir(l.path("outer")).expect("mkdir");
    l.git_ok("outer", &["init", "-q"]);
    l.write("outer/.gitignore", PROTECT);
    l.git_ok("outer", &["submodule", "--quiet", "add", "../main", "sub"]);
    assert!(l.path("outer/sub/.git").is_file());

    for dir in ["tree/app", "outer/sub/app"] {
        l.project(dir, ".env");
        assert!(l.git_adds(dir, ".env"), "{dir}");
        l.envcrew(dir, &["lock"]).assert().code(1);
        l.envcrew(dir, &["init", "-y"]).assert().success();
        assert!(!l.git_adds(dir, ".env"), "{dir}");
        l.envcrew(dir, &["lock"]).assert().success();
    }
}

#[test]
fn folders_outside_git_need_no_gitignore() {
    let l = Layout::new();
    l.project("app", ".env");
    l.envcrew("app", &["lock"]).assert().success();

    // Git does not treat a `.git` folder without a `HEAD` as a repository.
    fs::create_dir(l.path(".git")).expect("mkdir");
    assert!(!l.git("app", &["status"]).status.success());
    l.envcrew("app", &["lock"]).assert().success();
}

#[cfg(unix)]
#[test]
fn project_reached_through_a_symlink_uses_the_real_parents() {
    let l = Layout::new();
    fs::create_dir(l.path("repo")).expect("mkdir");
    l.git_ok("repo", &["init", "-q"]);
    l.project("repo/app", ".env");
    std::os::unix::fs::symlink(l.path("repo/app"), l.path("link")).expect("symlink");
    assert!(l.git_adds("link", ".env"));
    l.envcrew("link", &["lock"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("missing `.gitignore`"));
}

/// With random rules at three levels, whatever `envcrew` accepts must be ignored
/// by Git, with and without `core.ignorecase`.
#[test]
fn accepted_rules_always_protect_a_subfolder() {
    const RULES: [&str; 20] = [
        ".env",
        ".env",
        ".env*",
        ".env.*",
        "/.env",
        "/.env*",
        "!.env",
        "!.ENV",
        "!.env.*",
        "!/.env.prod",
        "!.env.prod",
        "app/",
        "!app/",
        "/app/*",
        "services/app/.env*",
        "!app/.env",
        "!**/.env.local",
        "**/app/.env*",
        "*",
        "!*",
    ];
    let l = Layout::new();
    l.git_ok("", &["init", "-q"]);
    l.write("services/app/.env", "TOKEN=1\n");
    let mut seed = 0x2545_F491_4F6C_DD1D_u64;
    let mut pick = |bound: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % bound as u64) as usize
    };
    let mut accepted = 0;
    for _ in 0..250 {
        let mut files = Vec::new();
        for dir in ["", "services/", "services/app/"] {
            let rules: Vec<&str> = (0..pick(5)).map(|_| RULES[pick(RULES.len())]).collect();
            let text = rules.join("\n") + "\n";
            l.write(&format!("{dir}.gitignore"), &text);
            files.push(text);
        }
        let project = l.path("services/app");
        if verify_gitignore_protects_file(&project, Path::new(".env")).is_err() {
            continue;
        }
        accepted += 1;
        for name in [".env", ".env.local", ".env.prod", ".env.envcrew-tmp"] {
            for case in ["core.ignorecase=false", "core.ignorecase=true"] {
                let path = format!("services/app/{name}");
                let args = ["-c", case, "check-ignore", "-q", "--no-index", &path];
                assert!(
                    l.git("", &args).status.success(),
                    "{name} {case}: {files:?}"
                );
            }
        }
    }
    assert!(accepted > 20, "only {accepted} rule sets were accepted");
}
