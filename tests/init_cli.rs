//! Black-box CLI & cross-platform integration tests for `envcrew init` (`TC-05-03`).

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;

use assert_cmd::Command;
use envcrew::config::EnvcrewConfig;
use envcrew::git::REQUIRED_GITIGNORE_PATTERNS;
use predicates::prelude::*;
use tempfile::TempDir;

fn envcrew() -> Command {
    let mut cmd = Command::cargo_bin("envcrew").expect("binary built");
    // Keep `init` from seeding the developer's real trust store.
    cmd.env(
        "ENVCREW_CONFIG_DIR",
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("init-cli-config"),
    );
    cmd
}

fn generate_ephemeral_ssh_ed25519(dir: &Path, filename: &str) -> String {
    let priv_path = dir.join(filename);
    let output = StdCommand::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "alice@test", "-f"])
        .arg(&priv_path)
        .output()
        .expect("ssh-keygen must be available on PATH");
    assert!(
        output.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    fs::read_to_string(dir.join(format!("{filename}.pub")))
        .expect("read generated .pub")
        .trim()
        .to_string()
}

fn generate_ephemeral_age_pubkey() -> String {
    age::x25519::Identity::generate().to_public().to_string()
}

fn init_temp_git_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join(".git")).expect("create .git");
    dir
}

fn assert_gitignore_complete_and_lf(repo_root: &Path) {
    let content = fs::read_to_string(repo_root.join(".gitignore")).expect("read .gitignore");
    assert!(!content.contains('\r'), ".gitignore must be LF-only");
    for pattern in REQUIRED_GITIGNORE_PATTERNS {
        assert!(
            content.lines().any(|line| line.trim() == pattern),
            ".gitignore missing required pattern `{pattern}`"
        );
    }
}

fn assert_hook_installed_and_lf(repo_root: &Path) -> String {
    let hook_path = repo_root.join(".git").join("hooks").join("pre-commit");
    let bytes = fs::read(&hook_path).expect("read pre-commit hook");
    assert!(!bytes.contains(&b'\r'), "pre-commit hook must be LF-only");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&hook_path)
            .expect("hook meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755, "pre-commit hook must be executable (0o755)");
    }

    String::from_utf8(bytes).expect("hook must be valid UTF-8")
}

#[cfg(unix)]
#[test]
fn tc_05_03_unix_init_hook_uses_home_ssh_key_and_is_idempotent() {
    let repo = init_temp_git_repo();
    let fake_home = TempDir::new().expect("fake home");
    let ssh_dir = fake_home.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let pub_key = generate_ephemeral_ssh_ed25519(&ssh_dir, "id_ed25519");

    envcrew()
        .current_dir(repo.path())
        .env("HOME", fake_home.path())
        .env("USER", "alice")
        .args(["init", "--hook"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "initialized `envcrew` for environment `dev`",
        ));

    let config = EnvcrewConfig::load_from_dir(repo.path()).expect("load .envcrew.toml");
    assert_eq!(
        config.recipients.get("alice").map(String::as_str),
        Some(pub_key.as_str())
    );
    assert_eq!(
        config.profile("dev").expect("dev profile").recipients,
        vec!["alice"]
    );

    assert_gitignore_complete_and_lf(repo.path());
    let hook_before = assert_hook_installed_and_lf(repo.path());
    let toml_before = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("toml");

    // Re-running `envcrew init --hook` (even with a different --key) preserves existing recipients.
    let other_age = generate_ephemeral_age_pubkey();
    envcrew()
        .current_dir(repo.path())
        .env("HOME", fake_home.path())
        .args(["init", "--hook", "--key", &other_age, "--name", "bob"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "already initialized for environment `dev`",
        ))
        .stderr(predicate::str::contains(
            "preserving existing recipients unchanged",
        ));

    let toml_after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("toml after");
    assert_eq!(toml_after, toml_before);
    assert_eq!(
        fs::read_to_string(repo.path().join(".git/hooks/pre-commit")).expect("hook after"),
        hook_before
    );
}

#[test]
fn tc_05_03_cross_platform_run_in_with_home_discovers_ssh_key() {
    let repo = init_temp_git_repo();
    let home = TempDir::new().expect("home");
    let ssh_dir = home.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("create .ssh");
    let pub_key = generate_ephemeral_ssh_ed25519(&ssh_dir, "id_ed25519");

    envcrew::commands::init::run_in_with_home(
        repo.path(),
        Some(home.path()),
        "dev".to_string(),
        true,
        Some("alice".to_string()),
        None,
        false,
    )
    .expect("run_in_with_home succeeds");

    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load .envcrew.toml");
    assert_eq!(
        cfg.recipients.get("alice").map(String::as_str),
        Some(pub_key.as_str())
    );
    assert_eq!(cfg.profile("dev").expect("dev").recipients, vec!["alice"]);

    assert_gitignore_complete_and_lf(repo.path());
    assert_hook_installed_and_lf(repo.path());

    // Idempotent second invocation does not overwrite recipients.
    let other_age = generate_ephemeral_age_pubkey();
    envcrew::commands::init::run_in_with_home(
        repo.path(),
        Some(home.path()),
        "dev".to_string(),
        true,
        Some("bob".to_string()),
        Some(other_age),
        true,
    )
    .expect("idempotent re-run");
    assert_eq!(
        EnvcrewConfig::load_from_dir(repo.path()).expect("reload"),
        cfg
    );

    // When no local SSH key exists and `--yes` is passed without `--key`, fails cleanly.
    let empty_repo = init_temp_git_repo();
    let empty_home = TempDir::new().expect("empty home");
    let err = envcrew::commands::init::run_in_with_home(
        empty_repo.path(),
        Some(empty_home.path()),
        "dev".to_string(),
        false,
        Some("alice".to_string()),
        None,
        true,
    )
    .expect_err("--yes without local key or --key must fail");
    assert!(err.to_string().contains("--key"));
    assert!(!EnvcrewConfig::path_in(empty_repo.path()).exists());
}

#[test]
fn tc_05_03_cli_init_with_pub_file_and_inline_age_key() {
    // 1. --key <temp_pub_path> --name alice --yes --hook
    let repo = init_temp_git_repo();
    let key_dir = TempDir::new().expect("key dir");
    let pub_key = generate_ephemeral_ssh_ed25519(key_dir.path(), "alice_ed25519");
    let pub_path = key_dir.path().join("alice_ed25519.pub");

    envcrew()
        .current_dir(repo.path())
        .args([
            "init",
            "--hook",
            "--key",
            pub_path.to_str().expect("utf8 path"),
            "--name",
            "alice",
            "--yes",
        ])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("initialized `envcrew` for environment `dev`")
                .and(predicate::str::contains("alice (ssh, SHA256:")),
        );

    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load config");
    assert_eq!(
        cfg.recipients.get("alice").map(String::as_str),
        Some(pub_key.as_str())
    );
    assert_eq!(cfg.profile("dev").expect("dev").recipients, vec!["alice"]);
    assert_gitignore_complete_and_lf(repo.path());
    assert_hook_installed_and_lf(repo.path());

    // 2. Inline age1... key for `--env prod` in the same repo
    let prod_age = generate_ephemeral_age_pubkey();
    envcrew()
        .current_dir(repo.path())
        .args([
            "init", "--env", "prod", "--key", &prod_age, "--name", "prod-ci", "--yes",
        ])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("initialized `envcrew` for environment `prod`")
                .and(predicate::str::contains("prod-ci (age, SHA256:")),
        );

    let cfg_prod = EnvcrewConfig::load_from_dir(repo.path()).expect("reload config");
    assert_eq!(
        cfg_prod.recipients.get("prod-ci").map(String::as_str),
        Some(prod_age.as_str())
    );
    assert_eq!(
        cfg_prod.profile("prod").expect("prod").recipients,
        vec!["prod-ci"]
    );
    // dev recipients remain untouched
    assert_eq!(
        cfg_prod.profile("dev").expect("dev").recipients,
        vec!["alice"]
    );
}

#[cfg(unix)]
#[test]
fn tc_05_03_cli_init_prompts_stdin_when_no_local_key() {
    let repo = init_temp_git_repo();
    let empty_home = TempDir::new().expect("empty home");
    let age_pub = generate_ephemeral_age_pubkey();

    envcrew()
        .current_dir(repo.path())
        .env("HOME", empty_home.path())
        .args(["init", "--name", "stdin-user"])
        .write_stdin(format!("{age_pub}\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("stdin-user (age, SHA256:"));

    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load config");
    assert_eq!(
        cfg.recipients.get("stdin-user").map(String::as_str),
        Some(age_pub.as_str())
    );
}

#[test]
fn tc_05_03_cli_init_rejects_github_handle_and_disallowed_key_types() {
    let repo = init_temp_git_repo();

    // INV-SEC-03: @github_user rejected in offline init
    envcrew()
        .current_dir(repo.path())
        .args(["init", "--key", "@alice", "--name", "alice", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("INV-SEC-03"));
    assert!(!EnvcrewConfig::path_in(repo.path()).exists());

    // INV-SEC-02: age1plugin* and ecdsa-* / sk-* keys rejected
    let disallowed_keys = [
        "age1plugin1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSQTj",
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t",
    ];
    for bad_key in disallowed_keys {
        envcrew()
            .current_dir(repo.path())
            .args(["init", "--key", bad_key, "--name", "bad", "--yes"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("error:"));
        assert!(
            !EnvcrewConfig::path_in(repo.path()).exists(),
            "rejected key `{bad_key}` must not create .envcrew.toml"
        );
    }
}

#[cfg(unix)]
#[test]
fn tc_05_03_unix_cli_init_refuses_symlinked_gitignore_and_config() {
    let age_pub = generate_ephemeral_age_pubkey();

    // Symlinked .gitignore
    let repo_gi = init_temp_git_repo();
    let outside_gi = repo_gi.path().join("outside_gi");
    fs::write(&outside_gi, "custom\n").expect("write outside");
    std::os::unix::fs::symlink(&outside_gi, repo_gi.path().join(".gitignore"))
        .expect("symlink .gitignore");

    envcrew()
        .current_dir(repo_gi.path())
        .args(["init", "--key", &age_pub, "--name", "alice", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("unsafe repository target"));
    assert!(!EnvcrewConfig::path_in(repo_gi.path()).exists());
    assert_eq!(
        fs::read_to_string(&outside_gi).expect("outside"),
        "custom\n"
    );

    // Symlinked .envcrew.toml
    let repo_cfg = init_temp_git_repo();
    let outside_cfg = repo_cfg.path().join("outside_cfg.toml");
    fs::write(&outside_cfg, "version = 1\n").expect("write outside cfg");
    std::os::unix::fs::symlink(&outside_cfg, EnvcrewConfig::path_in(repo_cfg.path()))
        .expect("symlink .envcrew.toml");

    envcrew()
        .current_dir(repo_cfg.path())
        .args(["init", "--key", &age_pub, "--name", "alice", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("unsafe repository target"));
    assert_eq!(
        fs::read_to_string(&outside_cfg).expect("outside cfg"),
        "version = 1\n"
    );
}

#[cfg(unix)]
#[test]
fn tc_05_03_installed_pre_commit_hook_blocks_plaintext_env_and_allows_enc_example() {
    let repo = TempDir::new().expect("tempdir");
    let git_init = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["init"])
        .output()
        .expect("git init");
    assert!(
        git_init.status.success(),
        "git init failed: {}",
        String::from_utf8_lossy(&git_init.stderr)
    );

    let age_pub = generate_ephemeral_age_pubkey();
    envcrew()
        .current_dir(repo.path())
        .args([
            "init", "--hook", "--key", &age_pub, "--name", "alice", "--yes",
        ])
        .assert()
        .success();

    let hook_path = repo.path().join(".git/hooks/pre-commit");

    // Stage plaintext `.env` (force-add past .gitignore to test the hook guardrail) -> blocked
    fs::write(repo.path().join(".env"), "SECRET=123\n").expect("write .env");
    let add_env = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["add", "-f", ".env"])
        .output()
        .expect("git add .env");
    assert!(add_env.status.success());

    let hook_env = StdCommand::new(&hook_path)
        .current_dir(repo.path())
        .output()
        .expect("run pre-commit hook");
    assert!(
        !hook_env.status.success(),
        "pre-commit hook must block staged .env"
    );
    assert!(
        String::from_utf8_lossy(&hook_env.stderr).contains("refusing to commit plaintext secret"),
        "unexpected hook stderr: {}",
        String::from_utf8_lossy(&hook_env.stderr)
    );

    // Unstage `.env`, stage `.env.prod` -> blocked
    let reset = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["reset", "HEAD", "--", ".env"])
        .output()
        .expect("git reset .env");
    assert!(reset.status.success());

    fs::write(repo.path().join(".env.prod"), "PROD_SECRET=456\n").expect("write .env.prod");
    let add_prod = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["add", "-f", ".env.prod"])
        .output()
        .expect("git add .env.prod");
    assert!(add_prod.status.success());

    let hook_prod = StdCommand::new(&hook_path)
        .current_dir(repo.path())
        .output()
        .expect("run pre-commit hook");
    assert!(
        !hook_prod.status.success(),
        "pre-commit hook must block staged .env.prod"
    );

    // Unstage `.env.prod`, stage `.env.enc` and `.env.example` -> allowed
    let reset_prod = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["reset", "HEAD", "--", ".env.prod"])
        .output()
        .expect("git reset .env.prod");
    assert!(reset_prod.status.success());

    fs::write(
        repo.path().join(".env.enc"),
        "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3Yx\n-----END AGE ENCRYPTED FILE-----\n",
    )
    .expect("write .env.enc");
    fs::write(repo.path().join(".env.example"), "SECRET=\n").expect("write .env.example");
    let add_safe = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["add", ".env.enc", ".env.example"])
        .output()
        .expect("git add safe files");
    assert!(add_safe.status.success());

    let hook_safe = StdCommand::new(&hook_path)
        .current_dir(repo.path())
        .output()
        .expect("run pre-commit hook");
    assert!(
        hook_safe.status.success(),
        "pre-commit hook must allow .env.enc and .env.example, stderr: {}",
        String::from_utf8_lossy(&hook_safe.stderr)
    );
}

#[cfg(unix)]
#[test]
fn challenger_real_git_commit_hook_matrix_and_existing_hook_chaining() {
    let repo = TempDir::new().expect("tempdir");
    let git_init = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["init"])
        .output()
        .expect("git init");
    assert!(git_init.status.success());

    for (k, v) in [("user.email", "test@example.com"), ("user.name", "Tester")] {
        let cfg = StdCommand::new("git")
            .current_dir(repo.path())
            .args(["config", k, v])
            .output()
            .expect("git config");
        assert!(cfg.status.success());
    }

    // Pre-existing POSIX hook that exits 0 must NOT bypass envcrew secret check.
    let hooks_dir = repo.path().join(".git/hooks");
    fs::create_dir_all(&hooks_dir).expect("hooks dir");
    let hook_path = hooks_dir.join("pre-commit");
    fs::write(&hook_path, "#!/bin/sh\nexit 0\n").expect("write existing hook");

    let age_pub = generate_ephemeral_age_pubkey();
    envcrew()
        .current_dir(repo.path())
        .args([
            "init", "--hook", "--key", &age_pub, "--name", "alice", "--yes",
        ])
        .assert()
        .success();

    // Verify all plaintext .env variants (including subdirs and spaces) are blocked by `git commit`.
    fs::create_dir_all(repo.path().join("sub")).expect("mkdir sub");
    fs::create_dir_all(repo.path().join("my dir")).expect("mkdir my dir");
    let blocked_paths = [".env", ".env.local", ".env.prod", "sub/.env", "my dir/.env"];
    for rel in blocked_paths {
        let full = repo.path().join(rel);
        fs::write(&full, "SECRET=plaintext\n").expect("write blocked file");
        let add = StdCommand::new("git")
            .current_dir(repo.path())
            .args(["add", "-f", rel])
            .output()
            .expect("git add");
        assert!(add.status.success(), "git add failed for {rel}");

        let commit = StdCommand::new("git")
            .current_dir(repo.path())
            .args(["commit", "-m", "blocked"])
            .output()
            .expect("git commit");
        assert!(
            !commit.status.success(),
            "git commit must fail when `{rel}` is staged, even with trailing `exit 0` in user hook"
        );
        assert!(
            String::from_utf8_lossy(&commit.stderr).contains("refusing to commit plaintext secret"),
            "missing hook error for `{rel}`: {}",
            String::from_utf8_lossy(&commit.stderr)
        );

        let reset = StdCommand::new("git")
            .current_dir(repo.path())
            .args(["reset", "-q", "HEAD", "--", rel])
            .output()
            .expect("git reset");
        assert!(reset.status.success());
    }

    // Allowed encrypted and example variants (including .env.prod.* and sub/*) succeed.
    let allowed_paths = [
        ".env.enc",
        ".env.prod.enc",
        ".env.example",
        ".env.prod.example",
        "sub/.env.enc",
        "sub/.env.example",
    ];
    let valid_armored_stub =
        "-----BEGIN AGE ENCRYPTED FILE-----\nYWdlLWVuY3J5cHRpb24ub3JnL3Yx\n-----END AGE ENCRYPTED FILE-----\n";
    for rel in allowed_paths {
        let content = if rel.ends_with(".enc") {
            valid_armored_stub
        } else {
            "SAFE=\n"
        };
        fs::write(repo.path().join(rel), content).expect("write allowed file");
    }
    let mut add_args = vec!["add"];
    add_args.extend(allowed_paths);
    let add_safe = StdCommand::new("git")
        .current_dir(repo.path())
        .args(&add_args)
        .output()
        .expect("git add allowed");
    assert!(add_safe.status.success());

    let commit_safe = StdCommand::new("git")
        .current_dir(repo.path())
        .args(["commit", "-m", "allow encrypted and example files"])
        .output()
        .expect("git commit allowed");
    assert!(
        commit_safe.status.success(),
        "git commit must allow *.enc and *.example files, stderr: {}",
        String::from_utf8_lossy(&commit_safe.stderr)
    );
}

#[test]
fn challenger_init_rejects_python_hook_without_clobbering() {
    let repo = init_temp_git_repo();
    let hooks_dir = repo.path().join(".git/hooks");
    fs::create_dir_all(&hooks_dir).expect("hooks dir");
    let hook_path = hooks_dir.join("pre-commit");
    let py_hook = "#!/usr/bin/env python3\nprint('custom python hook')\n";
    fs::write(&hook_path, py_hook).expect("write python hook");

    let age_pub = generate_ephemeral_age_pubkey();
    envcrew()
        .current_dir(repo.path())
        .args([
            "init", "--hook", "--key", &age_pub, "--name", "alice", "--yes",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("recognized POSIX sh/bash shebang"));

    assert_eq!(
        fs::read_to_string(&hook_path).expect("read python hook"),
        py_hook,
        "unsupported python hook must remain unmodified"
    );
}

#[test]
fn challenger_gitignore_crlf_complete_and_partial_idempotency() {
    // Complete CRLF .gitignore must remain untouched byte-for-byte.
    let complete_repo = init_temp_git_repo();
    let complete_crlf =
        "dist/\r\n.env\r\n.env.*\r\n!.env.example\r\n!.env.*.example\r\n!.env.enc\r\n!.env.*.enc\r\n!.env.enc.sig\r\n!.env.*.enc.sig\r\n";
    fs::write(complete_repo.path().join(".gitignore"), complete_crlf).expect("write crlf");

    let age_pub = generate_ephemeral_age_pubkey();
    envcrew()
        .current_dir(complete_repo.path())
        .args(["init", "--key", &age_pub, "--name", "alice", "--yes"])
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(complete_repo.path().join(".gitignore")).expect("read"),
        complete_crlf
    );

    // Partial CRLF .gitignore preserves custom entries, completes missing patterns, normalizes to LF.
    let partial_repo = init_temp_git_repo();
    fs::write(
        partial_repo.path().join(".gitignore"),
        "target/\r\n.env\r\n",
    )
    .expect("write partial crlf");

    envcrew()
        .current_dir(partial_repo.path())
        .args(["init", "--key", &age_pub, "--name", "alice", "--yes"])
        .assert()
        .success();

    let updated = fs::read_to_string(partial_repo.path().join(".gitignore")).expect("read updated");
    assert!(updated.contains("target/\n"));
    assert_gitignore_complete_and_lf(partial_repo.path());
    assert_eq!(updated.matches("\n.env\n").count(), 1);
}

#[cfg(unix)]
#[test]
fn challenger_unix_rejects_symlinked_git_hook_and_dangling_gitignore() {
    let age_pub = generate_ephemeral_age_pubkey();

    // Symlinked .git directory
    let repo_git = TempDir::new().expect("tempdir");
    let real_git = TempDir::new().expect("real git");
    std::os::unix::fs::symlink(real_git.path(), repo_git.path().join(".git"))
        .expect("symlink .git");
    envcrew()
        .current_dir(repo_git.path())
        .args([
            "init", "--hook", "--key", &age_pub, "--name", "alice", "--yes",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));

    // Symlinked .git/hooks/pre-commit
    let repo_hook = init_temp_git_repo();
    let hooks_dir = repo_hook.path().join(".git/hooks");
    fs::create_dir_all(&hooks_dir).expect("hooks");
    let outside_hook = repo_hook.path().join("outside_hook.sh");
    fs::write(&outside_hook, "#!/bin/sh\necho untouched\n").expect("write outside");
    std::os::unix::fs::symlink(&outside_hook, hooks_dir.join("pre-commit")).expect("symlink hook");
    envcrew()
        .current_dir(repo_hook.path())
        .args([
            "init", "--hook", "--key", &age_pub, "--name", "alice", "--yes",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));
    assert_eq!(
        fs::read_to_string(&outside_hook).expect("outside"),
        "#!/bin/sh\necho untouched\n"
    );

    // Dangling symlinked .gitignore
    let repo_dangling = init_temp_git_repo();
    std::os::unix::fs::symlink(
        repo_dangling.path().join("does_not_exist"),
        repo_dangling.path().join(".gitignore"),
    )
    .expect("dangling symlink");
    envcrew()
        .current_dir(repo_dangling.path())
        .args(["init", "--key", &age_pub, "--name", "alice", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("unsafe repository target"));
    assert!(!EnvcrewConfig::path_in(repo_dangling.path()).exists());
}

#[test]
fn challenger_init_prod_refuses_to_overwrite_existing_default_alias() {
    let repo = init_temp_git_repo();
    let key1 = generate_ephemeral_age_pubkey();
    let key2 = generate_ephemeral_age_pubkey();

    envcrew()
        .current_dir(repo.path())
        .args(["init", "--key", &key1, "--yes"])
        .assert()
        .success();

    let toml_before = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("toml before");

    // Initializing `prod` with a different key and no `--name` resolves the same default alias
    // and must fail rather than silently overwriting the pinned key in `[recipients]`.
    envcrew()
        .current_dir(repo.path())
        .args(["init", "--env", "prod", "--key", &key2, "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--name"));

    let toml_after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("toml after");
    assert_eq!(toml_after, toml_before);
}

#[test]
fn challenger_init_missing_pub_file_and_spaced_pub_filename() {
    let repo = init_temp_git_repo();

    // Missing file path reports file-not-found, NOT InvalidRecipientFormat.
    envcrew()
        .current_dir(repo.path())
        .args(["init", "--key", "missing.pub", "--name", "alice", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("failed to read public key file"));
    assert!(!EnvcrewConfig::path_in(repo.path()).exists());

    // Existing `.pub` file whose filename contains spaces loads cleanly.
    let key_dir = TempDir::new().expect("key dir");
    let pub_key = generate_ephemeral_age_pubkey();
    let spaced_path = key_dir.path().join("my team key.pub");
    fs::write(&spaced_path, format!("# comment\r\n{pub_key}\r\n")).expect("write spaced pub");

    envcrew()
        .current_dir(repo.path())
        .args([
            "init",
            "--key",
            spaced_path.to_str().expect("utf8 path"),
            "--name",
            "team",
            "--yes",
        ])
        .assert()
        .success();

    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load config");
    assert_eq!(
        cfg.recipients.get("team").map(String::as_str),
        Some(pub_key.as_str())
    );
}

#[test]
fn tc_15_03_init_ssh_rsa_emits_non_fatal_warning() {
    let repo = init_temp_git_repo();
    let key_dir = TempDir::new().expect("key dir");
    let priv_path = key_dir.path().join("id_rsa");
    let out = StdCommand::new("ssh-keygen")
        .args([
            "-q", "-t", "rsa", "-b", "2048", "-N", "", "-C", "rsa@test", "-f",
        ])
        .arg(&priv_path)
        .output()
        .expect("ssh-keygen");
    assert!(
        out.status.success(),
        "ssh-keygen rsa failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rsa_pub_path = key_dir.path().join("id_rsa.pub");
    let rsa_pub = fs::read_to_string(&rsa_pub_path)
        .expect("read id_rsa.pub")
        .trim()
        .to_string();

    envcrew()
        .current_dir(repo.path())
        .env("NO_COLOR", "1")
        .args([
            "init",
            "--key",
            rsa_pub_path.to_str().expect("utf8 path"),
            "--name",
            "rsa-user",
            "--yes",
        ])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("ssh-rsa")
                .and(predicate::str::contains("RUSTSEC-2023-0071"))
                .and(predicate::str::contains("ssh-ed25519"))
                .and(predicate::str::contains("age1..."))
                .and(predicate::str::contains("v1.0")),
        );

    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load config");
    assert_eq!(
        cfg.recipients.get("rsa-user").map(String::as_str),
        Some(rsa_pub.as_str())
    );
}

#[cfg(unix)]
fn isolated_init_cmd(home: &Path, cfg_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("envcrew").expect("binary built");
    cmd.env("NO_COLOR", "1")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("ENVCREW_CONFIG_DIR", cfg_dir);
    cmd
}

#[test]
#[cfg(unix)]
fn tc_105_init_prod_ed25519_prompts_for_signing_and_respects_answer() {
    for env in ["prod", "production"] {
        for (stdin, expect_sign) in [("y\n", true), ("n\n", false), ("", false)] {
            let repo = init_temp_git_repo();
            let home = TempDir::new().expect("home");
            let ssh_dir = home.path().join(".ssh");
            fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");
            let _pub_key = generate_ephemeral_ssh_ed25519(&ssh_dir, "id_ed25519");
            let cfg_dir = home.path().join("cfg");

            let assert = isolated_init_cmd(home.path(), &cfg_dir)
                .current_dir(repo.path())
                .args(["init", "--env", env, "--name", "alice"])
                .write_stdin(stdin)
                .assert()
                .success()
                .stdout(predicate::str::contains(format!(
                    "Enable ciphertext signing (`sign = true`) for production environment `{env}`? [y/N]:"
                )));

            if expect_sign {
                assert.stdout(predicate::str::contains("signing:   enabled"));
            }

            let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load config");
            assert_eq!(
                cfg.profile(env).expect("profile").sign,
                expect_sign,
                "env={env}, stdin={stdin:?}"
            );
            let raw_toml =
                fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read raw toml");
            assert_eq!(
                raw_toml.contains("sign = true"),
                expect_sign,
                "raw toml mismatch for env={env}, stdin={stdin:?}"
            );
            if !expect_sign {
                assert!(
                    !raw_toml.contains("sign ="),
                    "sign should be omitted when false: {raw_toml}"
                );
            }
        }
    }
}

#[test]
#[cfg(unix)]
fn tc_105_init_yes_and_non_prod_or_non_ed25519_never_prompt_or_enable_sign() {
    // 1. `--env prod --yes` with `ssh-ed25519` does NOT prompt or set `sign = true`.
    let repo_yes = init_temp_git_repo();
    let home_yes = TempDir::new().expect("home");
    let ssh_dir = home_yes.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");
    let _ed_pub = generate_ephemeral_ssh_ed25519(&ssh_dir, "id_ed25519");
    isolated_init_cmd(home_yes.path(), &home_yes.path().join("cfg"))
        .current_dir(repo_yes.path())
        .args(["init", "--env", "prod", "--name", "alice", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Enable ciphertext signing").not());
    let cfg_yes = EnvcrewConfig::load_from_dir(repo_yes.path()).expect("load");
    assert!(!cfg_yes.profile("prod").expect("prod").sign);

    // 2. `--env dev` with `ssh-ed25519` (no `--yes`) does NOT prompt or set `sign = true`.
    let repo_dev = init_temp_git_repo();
    isolated_init_cmd(home_yes.path(), &home_yes.path().join("cfg-dev"))
        .current_dir(repo_dev.path())
        .args(["init", "--env", "dev", "--name", "alice"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Enable ciphertext signing").not());
    let cfg_dev = EnvcrewConfig::load_from_dir(repo_dev.path()).expect("load");
    assert!(!cfg_dev.profile("dev").expect("dev").sign);

    // 3. `--env prod --key <age1...>` (no `--yes`) does NOT prompt or set `sign = true`.
    let repo_age = init_temp_git_repo();
    let home_empty = TempDir::new().expect("empty home");
    let age_pub = generate_ephemeral_age_pubkey();
    isolated_init_cmd(home_empty.path(), &home_empty.path().join("cfg-age"))
        .current_dir(repo_age.path())
        .args(["init", "--env", "prod", "--key", &age_pub, "--name", "ci"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Enable ciphertext signing").not());
    let cfg_age = EnvcrewConfig::load_from_dir(repo_age.path()).expect("load");
    assert!(!cfg_age.profile("prod").expect("prod").sign);

    // 4. `--env prod --key <id_rsa.pub>` (no `--yes`) does NOT prompt or set `sign = true`.
    let repo_rsa = init_temp_git_repo();
    let priv_rsa = home_empty.path().join("id_rsa");
    let out = StdCommand::new("ssh-keygen")
        .args([
            "-q", "-t", "rsa", "-b", "2048", "-N", "", "-C", "rsa@test", "-f",
        ])
        .arg(&priv_rsa)
        .output()
        .expect("ssh-keygen");
    assert!(out.status.success());
    let rsa_pub_path = home_empty.path().join("id_rsa.pub");
    isolated_init_cmd(home_empty.path(), &home_empty.path().join("cfg-rsa"))
        .current_dir(repo_rsa.path())
        .args([
            "init",
            "--env",
            "prod",
            "--key",
            rsa_pub_path.to_str().expect("utf8 path"),
            "--name",
            "rsa-user",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Enable ciphertext signing").not())
        .stderr(predicate::str::contains("ssh-rsa"));
    let cfg_rsa = EnvcrewConfig::load_from_dir(repo_rsa.path()).expect("load");
    assert!(!cfg_rsa.profile("prod").expect("prod").sign);
}
