//! End-to-end black-box CLI lifecycle tests for the `v0.1` MVP (`FEAT-09` /
//! `TASK-09-01`): `TC-09-01` (full team lifecycle), `TC-09-02` (access
//! revocation), `TC-09-03` (pre-commit hook enforcement), plus a
//! multi-environment (`--env prod`) isolation scenario.
//!
//! Every scenario runs 100% offline inside isolated `TempDir` sandboxes with
//! freshly generated ephemeral keys:
//! * **Alice** — `ssh-ed25519` key generated with `ssh-keygen` (repo owner, `init`).
//! * **Bob**   — native `age1...` x25519 key (teammate, `add`).
//! * **Carol** — `ssh-rsa` key generated with `ssh-keygen` (second teammate, `add` via `.pub`).
//!
//! `HOME` / `USERPROFILE` point at an empty temp dir and `ENVCREW_IDENTITY` is
//! removed so no developer machine key or config can leak into the tests.

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use age::secrecy::ExposeSecret;
use assert_cmd::Command;
use envcrew::config::EnvcrewConfig;
use envcrew::crypto;
use predicates::prelude::*;
use tempfile::TempDir;

/// CRLF `.env` with comments, blank lines, `export`, quotes, inline comments and an empty value.
const RAW_ENV_CRLF: &[u8] = b"# Payments service secrets\r\n\
\r\n\
export DATABASE_URL=postgres://admin:db_pw_e2e_7781@db.internal:5432/app\r\n\
STRIPE_KEY=\"sk_live_e2e_secret_value\" # rotate quarterly\r\n\
JWT_SECRET='single quoted jwt secret'\r\n\
EMPTY_VAR=\r\n";

const EXPECTED_EXAMPLE: &str = "# Payments service secrets\n\
\n\
export DATABASE_URL=\n\
STRIPE_KEY=\n\
JWT_SECRET=\n\
EMPTY_VAR=\n";

const SECRET_VALUES: &[&str] = &[
    "db_pw_e2e_7781",
    "sk_live_e2e_secret_value",
    "single quoted jwt secret",
];

/// Ephemeral team of three recipients and an isolated empty home directory.
struct Team {
    _keys: TempDir,
    home: TempDir,
    alice_priv: PathBuf,
    alice_pub_path: PathBuf,
    alice_pub: String,
    bob_identity: age::x25519::Identity,
    bob_priv: PathBuf,
    bob_pub: String,
    carol_priv: PathBuf,
    carol_pub_path: PathBuf,
}

impl Team {
    fn generate() -> Self {
        let keys = TempDir::new().expect("keys tempdir");
        let home = TempDir::new().expect("isolated home tempdir");

        let (alice_priv, alice_pub_path, alice_pub) =
            generate_ssh_key(keys.path(), "alice_ed25519", "ed25519", None);
        let (carol_priv, carol_pub_path, _carol_pub) =
            generate_ssh_key(keys.path(), "carol_rsa", "rsa", Some("2048"));

        let bob_identity = age::x25519::Identity::generate();
        let bob_pub = bob_identity.to_public().to_string();
        let bob_priv = keys.path().join("bob_age_key.txt");
        fs::write(
            &bob_priv,
            format!(
                "# bob ephemeral age key\n{}\n",
                bob_identity.to_string().expose_secret()
            ),
        )
        .expect("write bob age key");

        Self {
            _keys: keys,
            home,
            alice_priv,
            alice_pub_path,
            alice_pub,
            bob_identity,
            bob_priv,
            bob_pub,
            carol_priv,
            carol_pub_path,
        }
    }

    /// `envcrew` binary rooted at `repo` with an isolated, empty home directory.
    fn envcrew(&self, repo: &Path) -> Command {
        let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
        cmd.current_dir(repo)
            .env_remove(crypto::ENVCREW_IDENTITY_VAR)
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("XDG_CONFIG_HOME", self.home.path().join(".config"))
            // `XDG_CONFIG_HOME` is ignored on Windows; this isolates every OS.
            .env("ENVCREW_CONFIG_DIR", self.home.path().join(".config"))
            .env("NO_COLOR", "1");
        cmd
    }
}

fn generate_ssh_key(
    dir: &Path,
    name: &str,
    key_type: &str,
    bits: Option<&str>,
) -> (PathBuf, PathBuf, String) {
    let priv_path = dir.join(name);
    let mut cmd = StdCommand::new("ssh-keygen");
    cmd.args([
        "-q",
        "-t",
        key_type,
        "-N",
        "",
        "-C",
        &format!("{name}@e2e"),
        "-f",
    ]);
    cmd.arg(&priv_path);
    if let Some(b) = bits {
        cmd.args(["-b", b]);
    }
    let output = cmd.output().expect("ssh-keygen must be available on PATH");
    assert!(
        output.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let pub_path = dir.join(format!("{name}.pub"));
    let pub_key = fs::read_to_string(&pub_path)
        .expect("read generated .pub")
        .trim()
        .to_string();
    (priv_path, pub_path, pub_key)
}

fn path_arg(path: &Path) -> &str {
    path.to_str().expect("temp paths are valid UTF-8")
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

fn assert_no_plaintext(label: &str, text: &str) {
    for secret in SECRET_VALUES {
        assert!(
            !text.contains(secret),
            "{label} leaked plaintext secret value `{secret}`"
        );
    }
}

/// `init --hook` (Alice) -> `add` (Bob, inline `age1`) -> write CRLF `.env` -> `lock`.
fn bootstrap_locked_repo(team: &Team) -> TempDir {
    let repo = TempDir::new().expect("repo tempdir");
    fs::create_dir_all(repo.path().join(".git")).expect("create .git");

    team.envcrew(repo.path())
        .args([
            "init",
            "--hook",
            "--key",
            path_arg(&team.alice_pub_path),
            "--name",
            "alice",
            "--yes",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("alice").and(predicate::str::contains("pre-commit hook")));

    team.envcrew(repo.path())
        .args(["add", &team.bob_pub, "--name", "bob", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Pinned recipient `bob`"));

    fs::write(repo.path().join(".env"), RAW_ENV_CRLF).expect("write CRLF .env");

    let lock = team
        .envcrew(repo.path())
        .arg("lock")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Locked `dev`")
                .and(predicate::str::contains("2 recipients"))
                .and(predicate::str::contains("Synced example")),
        );
    let out = lock.get_output();
    assert_no_plaintext("lock stdout", &String::from_utf8_lossy(&out.stdout));
    assert_no_plaintext("lock stderr", &String::from_utf8_lossy(&out.stderr));

    repo
}

#[test]
fn tc_09_01_full_team_lifecycle_init_add_lock_unlock_check() {
    let team = Team::generate();
    let repo = bootstrap_locked_repo(&team);
    let root = repo.path();

    // `init` guardrails: `.gitignore` patterns, LF hook, and pinned Alice + Bob keys.
    let gitignore = fs::read_to_string(root.join(".gitignore")).expect("read .gitignore");
    assert!(gitignore.lines().any(|l| l.trim() == ".env"));
    let hook = fs::read(root.join(".git/hooks/pre-commit")).expect("read hook");
    assert!(!hook.contains(&b'\r'), "pre-commit hook must be LF-only");
    #[cfg(unix)]
    assert_eq!(file_mode(&root.join(".git/hooks/pre-commit")), 0o755);

    let cfg = EnvcrewConfig::load_from_dir(root).expect("load .envcrew.toml");
    let pinned: Vec<String> = cfg
        .resolve_env_recipient_keys("dev")
        .expect("dev recipients")
        .into_iter()
        .map(|(_, key)| key)
        .collect();
    assert_eq!(pinned.len(), 2);
    assert!(pinned.contains(&team.alice_pub));
    assert!(pinned.contains(&team.bob_pub));

    // `.env.enc` is LF ASCII-armored age ciphertext without plaintext.
    let enc_before = fs::read(root.join(".env.enc")).expect("read .env.enc");
    let enc_text = std::str::from_utf8(&enc_before).expect(".env.enc is ASCII");
    assert!(!enc_before.contains(&b'\r'), ".env.enc must be LF-only");
    assert!(enc_text.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
    assert!(enc_text.ends_with("-----END AGE ENCRYPTED FILE-----\n"));
    assert_no_plaintext(".env.enc", enc_text);

    // `.env.example` keeps structure, strips values, and is LF-normalized.
    let example = fs::read_to_string(root.join(".env.example")).expect("read .env.example");
    assert_eq!(example, EXPECTED_EXAMPLE);

    // Simulate Bob cloning the repo: no plaintext `.env` on disk.
    fs::remove_file(root.join(".env")).expect("delete .env");

    team.envcrew(root)
        .args(["unlock", "--identity", path_arg(&team.bob_priv)])
        .assert()
        .success()
        .stdout(predicate::str::contains("Unlocked `dev`"));

    let restored = fs::read(root.join(".env")).expect("read restored .env");
    assert_eq!(restored, RAW_ENV_CRLF, "Bob must restore bit-exact .env");
    #[cfg(unix)]
    assert_eq!(
        file_mode(&root.join(".env")),
        0o600,
        "unlocked .env must be 0600"
    );

    // Alice (ssh-ed25519) can decrypt the same ciphertext; identical file -> no prompt.
    team.envcrew(root)
        .args(["unlock", "-i", path_arg(&team.alice_priv)])
        .assert()
        .success()
        .stdout(predicate::str::contains("already up to date"));

    // Drift check is clean in CI mode.
    team.envcrew(root)
        .args(["check", "--ci"])
        .assert()
        .success()
        .stdout(predicate::str::contains("0 missing, 0 extra"));

    // unlock never rewrites ciphertext.
    assert_eq!(
        fs::read(root.join(".env.enc")).expect("re-read .env.enc"),
        enc_before
    );
}

#[test]
fn tc_09_01_drift_detected_in_ci_without_leaking_values() {
    let team = Team::generate();
    let repo = bootstrap_locked_repo(&team);
    let root = repo.path();

    // Developer adds a new key locally but forgets to `lock` (stale `.env.example`).
    let mut env = fs::read(root.join(".env")).expect("read .env");
    env.extend_from_slice(b"NEW_FEATURE_FLAG=ultra_secret_flag_value\r\n");
    fs::write(root.join(".env"), &env).expect("append key");

    let assert = team
        .envcrew(root)
        .args(["check", "--ci"])
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("drift detected")
                .and(predicate::str::contains("NEW_FEATURE_FLAG"))
                .and(predicate::str::contains("1 extra")),
        )
        .stderr(predicate::str::contains("key drift"));
    let out = assert.get_output();
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!combined.contains("ultra_secret_flag_value"));
    assert_no_plaintext("check output", &combined);

    // Re-locking syncs `.env.example`, which clears the drift.
    team.envcrew(root).arg("lock").assert().success();
    team.envcrew(root)
        .args(["check", "--ci"])
        .assert()
        .success();
    let example = fs::read_to_string(root.join(".env.example")).expect("read example");
    assert!(example.ends_with("NEW_FEATURE_FLAG=\n"));
}

#[test]
fn tc_09_01_newer_config_version_asks_to_upgrade_and_changes_nothing() {
    let team = Team::generate();
    let repo = bootstrap_locked_repo(&team);
    let root = repo.path();
    let config_path = EnvcrewConfig::path_in(root);
    let config = fs::read_to_string(&config_path).expect("read config");
    assert!(config.starts_with("version = 1\n"), "{config}");
    // A future schema with a setting this build does not know.
    fs::write(
        &config_path,
        config.replacen(
            "version = 1\n",
            "version = 2\nfuture_setting = \"0123\"\n",
            1,
        ),
    )
    .expect("write newer config");

    let before: Vec<(&str, Vec<u8>)> = [".env", ".env.enc"]
        .into_iter()
        .map(|name| (name, fs::read(root.join(name)).expect("read before")))
        .collect();
    for args in [&["unlock", "--force"][..], &["lock"], &["check", "--ci"]] {
        team.envcrew(root).args(args).assert().code(1).stderr(
            predicate::str::contains("version 2 needs a newer envcrew")
                .and(predicate::str::contains(envcrew::UPGRADE_GUIDE_URL)),
        );
    }
    for (name, bytes) in before {
        assert_eq!(
            fs::read(root.join(name)).expect("read after"),
            bytes,
            "{name}"
        );
    }
}

#[test]
fn tc_09_02_access_revocation_lifecycle() {
    let team = Team::generate();
    let repo = bootstrap_locked_repo(&team);
    let root = repo.path();

    // Carol (ssh-rsa via `.pub` path) joins, everyone is re-encrypted.
    team.envcrew(root)
        .args([
            "add",
            path_arg(&team.carol_pub_path),
            "--name",
            "carol",
            "--yes",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Pinned recipient `carol`"));
    team.envcrew(root)
        .arg("lock")
        .assert()
        .success()
        .stdout(predicate::str::contains("3 recipients"));
    let historical_enc = fs::read(root.join(".env.enc")).expect("read historical .env.enc");

    // Revoke Bob: mandatory rotation warning on stderr, naming what to change.
    let removed = team
        .envcrew(root)
        .args(["remove", "bob"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed recipient `bob`"))
        .stderr(
            predicate::str::contains("SECURITY WARNING")
                .and(predicate::str::contains("envcrew lock"))
                .and(predicate::str::contains("Rotate"))
                .and(predicate::str::contains(
                    "`dev` (from `.env`): DATABASE_URL, STRIPE_KEY, JWT_SECRET, EMPTY_VAR",
                )),
        );
    assert_no_plaintext(
        "remove output",
        &String::from_utf8_lossy(&removed.get_output().stderr),
    );
    let cfg_text = fs::read_to_string(EnvcrewConfig::path_in(root)).expect("read config");
    assert!(
        !cfg_text.contains(&team.bob_pub),
        "Bob's key must be unpinned"
    );

    // Alice rotates the secret and re-locks for the remaining recipients only.
    let rotated = String::from_utf8(RAW_ENV_CRLF.to_vec())
        .expect("utf8")
        .replace("sk_live_e2e_secret_value", "sk_live_rotated_after_bob");
    fs::write(root.join(".env"), rotated.as_bytes()).expect("write rotated .env");
    team.envcrew(root)
        .arg("lock")
        .assert()
        .success()
        .stdout(predicate::str::contains("2 recipients"));
    fs::remove_file(root.join(".env")).expect("delete .env");

    // Bob can no longer decrypt; no plaintext file is created.
    team.envcrew(root)
        .args(["unlock", "-i", path_arg(&team.bob_priv)])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no matching identity"));
    assert!(
        !root.join(".env").exists(),
        "failed unlock must not write .env"
    );

    // Alice and Carol still decrypt the rotated secret.
    team.envcrew(root)
        .args(["unlock", "-i", path_arg(&team.alice_priv)])
        .assert()
        .success();
    assert_eq!(
        fs::read(root.join(".env")).expect("alice .env"),
        rotated.as_bytes()
    );
    fs::remove_file(root.join(".env")).expect("delete .env");

    team.envcrew(root)
        .args(["unlock", "-i", path_arg(&team.carol_priv)])
        .assert()
        .success();
    let carol_env = fs::read_to_string(root.join(".env")).expect("carol .env");
    assert!(carol_env.contains("sk_live_rotated_after_bob"));
    #[cfg(unix)]
    assert_eq!(file_mode(&root.join(".env")), 0o600);

    // Why rotation matters: Bob can still open the *historical* ciphertext
    // (as Git history would retain it), which only holds the pre-rotation secret.
    let old_plain = crypto::decrypt_bytes(&historical_enc, &team.bob_identity)
        .expect("historical ciphertext still decrypts for Bob");
    let old_plain = std::str::from_utf8(old_plain.as_slice()).expect("utf8");
    assert!(old_plain.contains("sk_live_e2e_secret_value"));
    assert!(!old_plain.contains("sk_live_rotated_after_bob"));
}

#[test]
fn tc_09_01_multi_environment_prod_is_isolated_from_dev() {
    let team = Team::generate();
    let repo = bootstrap_locked_repo(&team);
    let root = repo.path();
    let dev_enc = fs::read(root.join(".env.enc")).expect("read dev .env.enc");
    let dev_example = fs::read(root.join(".env.example")).expect("read dev example");

    // Only Alice gets prod access.
    team.envcrew(root)
        .args([
            "add",
            path_arg(&team.alice_pub_path),
            "--env",
            "prod",
            "--name",
            "alice",
            "--yes",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("envcrew lock --env=prod"));

    let prod_env = b"PROD_DB_PASSWORD=prod_only_secret_9911\nREPLICAS=3\n";
    fs::write(root.join(".env.prod"), prod_env).expect("write .env.prod");

    team.envcrew(root)
        .args(["lock", "--env", "prod"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Locked `prod`").and(predicate::str::contains("1 recipient")),
        );

    let prod_enc = fs::read_to_string(root.join(".env.prod.enc")).expect("read .env.prod.enc");
    assert!(prod_enc.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
    assert!(!prod_enc.contains("prod_only_secret_9911"));

    // Locking prod never touches dev artifacts.
    assert_eq!(fs::read(root.join(".env.enc")).expect("dev enc"), dev_enc);
    assert_eq!(
        fs::read(root.join(".env.example")).expect("dev example"),
        dev_example
    );

    fs::remove_file(root.join(".env.prod")).expect("delete .env.prod");

    // Bob (dev-only recipient) cannot decrypt prod.
    team.envcrew(root)
        .args(["unlock", "--env", "prod", "-i", path_arg(&team.bob_priv)])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no matching identity"));
    assert!(!root.join(".env.prod").exists());

    // Alice decrypts prod bit-exactly with 0600.
    team.envcrew(root)
        .args(["unlock", "--env", "prod", "-i", path_arg(&team.alice_priv)])
        .assert()
        .success()
        .stdout(predicate::str::contains("Unlocked `prod`"));
    assert_eq!(
        fs::read(root.join(".env.prod")).expect("read .env.prod"),
        prod_env
    );
    #[cfg(unix)]
    assert_eq!(file_mode(&root.join(".env.prod")), 0o600);

    // Bob still decrypts dev.
    fs::remove_file(root.join(".env")).expect("delete dev .env");
    team.envcrew(root)
        .args(["unlock", "-i", path_arg(&team.bob_priv)])
        .assert()
        .success();
    assert_eq!(fs::read(root.join(".env")).expect("dev .env"), RAW_ENV_CRLF);
}

#[cfg(unix)]
fn git(repo: &Path, args: &[&str]) {
    let out = StdCommand::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .expect("git must be available on PATH");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
fn run_hook(repo: &Path) -> std::process::Output {
    StdCommand::new(repo.join(".git/hooks/pre-commit"))
        .current_dir(repo)
        .output()
        .expect("execute pre-commit hook")
}

#[cfg(unix)]
#[test]
fn tc_09_03_pre_commit_hook_blocks_plaintext_and_allows_encrypted_artifacts() {
    let team = Team::generate();
    let repo = TempDir::new().expect("repo tempdir");
    let root = repo.path();
    git(root, &["init", "-q"]);

    team.envcrew(root)
        .args([
            "init",
            "--hook",
            "--key",
            path_arg(&team.alice_pub_path),
            "--name",
            "alice",
            "--yes",
        ])
        .assert()
        .success();

    fs::write(root.join(".env"), RAW_ENV_CRLF).expect("write .env");
    team.envcrew(root).arg("lock").assert().success();

    // `.gitignore` keeps plaintext out of a normal `git add`.
    let ignored = StdCommand::new("git")
        .current_dir(root)
        .args(["check-ignore", "-q", ".env"])
        .status()
        .expect("git check-ignore");
    assert!(ignored.success(), ".env must be ignored by .gitignore");

    // Force-staged plaintext `.env` -> hook exits non-zero.
    git(root, &["add", "-f", ".env"]);
    let blocked = run_hook(root);
    assert_eq!(blocked.status.code(), Some(1), "hook must exit 1");
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("refusing to commit plaintext secret"),
        "unexpected hook stderr: {stderr}"
    );
    assert_no_plaintext("hook stderr", &stderr);

    // Unstage `.env`; stage `.env.enc` + `.env.example` + `.envcrew.toml` -> allowed.
    git(root, &["reset", "-q", "HEAD", "--", ".env"]);
    git(
        root,
        &[
            "add",
            ".env.enc",
            ".env.example",
            ".envcrew.toml",
            ".gitignore",
        ],
    );
    let allowed = run_hook(root);
    assert!(
        allowed.status.success(),
        "hook must allow encrypted artifacts, stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
}

#[cfg(unix)]
#[test]
fn tc_12_03_pre_commit_hook_blocks_bypass_vectors_and_allows_armored_enc() {
    let team = Team::generate();
    let repo = TempDir::new().expect("repo tempdir");
    let root = repo.path();
    git(root, &["init", "-q"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Tester"]);

    team.envcrew(root)
        .args([
            "init",
            "--hook",
            "--key",
            path_arg(&team.alice_pub_path),
            "--name",
            "alice",
            "--yes",
        ])
        .assert()
        .success();

    // Baseline commit so `git mv` and staged renames operate against HEAD.
    fs::write(root.join("plain.txt"), "API_KEY=renamed_secret_value\n").expect("write plain.txt");
    git(root, &["add", "plain.txt", ".gitignore", ".envcrew.toml"]);
    git(root, &["commit", "-q", "-m", "initial commit"]);

    // 1. Non-ASCII path `servicé/.env` -> blocked (exit 1).
    fs::create_dir_all(root.join("servicé")).expect("mkdir servicé");
    fs::write(root.join("servicé/.env"), "SECRET=non_ascii_secret\n")
        .expect("write non-ascii .env");
    git(root, &["add", "-f", "servicé/.env"]);
    let non_ascii = run_hook(root);
    assert_eq!(non_ascii.status.code(), Some(1), "must block servicé/.env");
    assert!(
        String::from_utf8_lossy(&non_ascii.stderr).contains("refusing to commit plaintext secret"),
        "unexpected stderr for servicé/.env: {}",
        String::from_utf8_lossy(&non_ascii.stderr)
    );
    git(root, &["reset", "-q", "HEAD", "--", "servicé/.env"]);

    // 2. Uppercase `.ENV` -> blocked (exit 1).
    fs::write(root.join(".ENV"), "SECRET=uppercase_secret\n").expect("write .ENV");
    git(root, &["add", "-f", ".ENV"]);
    let uppercase = run_hook(root);
    assert_eq!(uppercase.status.code(), Some(1), "must block .ENV");
    assert!(
        String::from_utf8_lossy(&uppercase.stderr).contains("refusing to commit plaintext secret"),
        "unexpected stderr for .ENV: {}",
        String::from_utf8_lossy(&uppercase.stderr)
    );
    git(root, &["reset", "-q", "HEAD", "--", ".ENV"]);
    fs::remove_file(root.join(".ENV")).expect("remove .ENV");

    // 3. Staged rename `git mv plain.txt .env` -> blocked (exit 1).
    git(root, &["mv", "-f", "plain.txt", ".env"]);
    let renamed = run_hook(root);
    assert_eq!(
        renamed.status.code(),
        Some(1),
        "must block staged rename to .env"
    );
    assert!(
        String::from_utf8_lossy(&renamed.stderr).contains("refusing to commit plaintext secret"),
        "unexpected stderr for rename: {}",
        String::from_utf8_lossy(&renamed.stderr)
    );
    git(root, &["reset", "-q", "--hard", "HEAD"]);

    // 4a. Plaintext fake `.env.enc` -> blocked (exit 1).
    fs::write(root.join(".env.enc"), "API_KEY=fake_plaintext_enc\n").expect("write fake .env.enc");
    git(root, &["add", ".env.enc"]);
    let fake_plain = run_hook(root);
    assert_eq!(
        fake_plain.status.code(),
        Some(1),
        "must block plaintext .env.enc"
    );
    assert!(
        String::from_utf8_lossy(&fake_plain.stderr).contains("missing age armor header"),
        "unexpected stderr for plaintext .env.enc: {}",
        String::from_utf8_lossy(&fake_plain.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&fake_plain.stderr).contains("fake_plaintext_enc"),
        "hook stderr must not leak fake .env.enc contents"
    );
    git(root, &["reset", "-q", "HEAD", "--", ".env.enc"]);

    // 4b. Binary-NUL fake `.env.enc` -> blocked (exit 1).
    fs::write(
        root.join(".env.enc"),
        b"\x00\x01\x02\x03BINARY_NUL_PAYLOAD\n",
    )
    .expect("write binary fake .env.enc");
    git(root, &["add", ".env.enc"]);
    let fake_bin = run_hook(root);
    assert_eq!(
        fake_bin.status.code(),
        Some(1),
        "must block binary-NUL .env.enc"
    );
    assert!(
        String::from_utf8_lossy(&fake_bin.stderr).contains("missing age armor header"),
        "unexpected stderr for binary .env.enc: {}",
        String::from_utf8_lossy(&fake_bin.stderr)
    );
    git(root, &["reset", "-q", "HEAD", "--", ".env.enc"]);

    // 5. Real `envcrew lock` armored `.env.enc` + `.env.example` -> allowed (exit 0).
    fs::write(root.join(".env"), RAW_ENV_CRLF).expect("write .env");
    team.envcrew(root).arg("lock").assert().success();
    git(root, &["add", ".env.enc", ".env.example"]);
    let allowed_real = run_hook(root);
    assert!(
        allowed_real.status.success(),
        "hook must allow valid age-armored .env.enc + .env.example, stderr: {}",
        String::from_utf8_lossy(&allowed_real.stderr)
    );
}

#[cfg(unix)]
#[test]
fn tc_17_03_hook_requires_full_age_armor_and_value_free_examples() {
    let team = Team::generate();
    let repo = TempDir::new().expect("repo tempdir");
    let root = repo.path();
    git(root, &["init", "-q"]);
    team.envcrew(root)
        .args(["init", "--hook", "--name", "alice", "--yes", "--key"])
        .arg(&team.alice_pub_path)
        .assert()
        .success();

    let hook_accepts = |name: &str, content: &[u8]| {
        fs::write(root.join(name), content).expect("write staged file");
        git(root, &["add", name]);
        let out = run_hook(root);
        git(root, &["rm", "-q", "--cached", name]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("hunter2"), "hook leaked a value: {stderr}");
        assert_eq!(
            stderr.contains(name),
            !out.status.success(),
            "blocked files are named: {stderr}"
        );
        out.status.success()
    };

    // Real artifacts, including a payload long enough for many armor lines.
    let long_env = format!("{}KEY=hunter2 # note\n", "# filler line\n".repeat(400));
    fs::write(root.join(".env"), long_env).expect("write .env");
    team.envcrew(root)
        .args(["lock", "--keep-inline-comments"])
        .assert()
        .success();
    let enc = fs::read_to_string(root.join(".env.enc")).expect("read .env.enc");
    let example = fs::read_to_string(root.join(".env.example")).expect("read example");
    assert!(enc.lines().count() > 10 && example.contains("KEY= # note"));
    assert!(hook_accepts(".env.enc", enc.as_bytes()));
    assert!(hook_accepts(".env.example", example.as_bytes()));
    assert!(hook_accepts(
        ".env.enc",
        enc.replace('\n', "\r\n").as_bytes()
    ));
    assert!(hook_accepts(".env.enc", format!("{enc}\n").as_bytes()));

    let begin = "-----BEGIN AGE ENCRYPTED FILE-----";
    let end = "-----END AGE ENCRYPTED FILE-----";
    let truncated = enc.replace(end, "");
    for bad in [
        String::new(),
        format!("{begin}\nDB_PASS=hunter2\n"),
        format!("{begin}\nDB_PASS=hunter2\n{end}\n"),
        format!("{begin}\nhunter2\n{end}\n"),
        format!("{begin}\n{end}\n"),
        format!("{enc}DB_PASS=hunter2\n"),
        enc.replace(end, &format!("DB_PASS=hunter2\n{end}")),
        format!("DB_PASS=hunter2\n{enc}"),
        truncated,
    ] {
        assert!(!hook_accepts(".env.enc", bad.as_bytes()), "accepted: {bad}");
    }

    for good in [
        "",
        "KEY=\n",
        "KEY=   \r\n",
        "  export KEY = # note\n",
        "KEY=\"\"\nOTHER='' # empty\n",
        "# Example: A=b\n# https://example.com/?a=1\n\nKEY=",
        "\u{FEFF}KEY=\n",
    ] {
        assert!(
            hook_accepts(".env.example", good.as_bytes()),
            "rejected: {good}"
        );
    }
    for bad in [
        "DB_PASS=hunter2\n",
        "OK=\n  export DB_PASS = hunter2",
        "DB_PASS=\"hunter2\"\r\n",
        "DB_PASS='hunter2'\n",
        "DB_PASS=\"\"hunter2\n",
        "DB_PASS=#hunter2\n",
        "MY-KEY=hunter2\n",
        "db.password=hunter2\n",
        "hunter2\n",
        "\u{FEFF}DB_PASS=hunter2\n",
    ] {
        assert!(
            !hook_accepts(".env.example", bad.as_bytes()),
            "accepted: {bad}"
        );
        assert!(!hook_accepts(".env.prod.example", bad.as_bytes()));
    }
    // `:1:x` would be read as a merge stage without an explicit stage number.
    fs::create_dir(root.join("1:x")).expect("mkdir");
    assert!(!hook_accepts("1:x/.env.example", b"DB_PASS=hunter2\n"));
    // UTF-16, as written by `>` in Windows PowerShell.
    let utf16: Vec<u8> = "DB_PASS=hunter2\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(!hook_accepts(".env.example", &utf16));
}
