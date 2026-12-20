//! Black-box CLI acceptance tests for `envcrew trust` (`FEAT-15` / `TC-15-03`, `TC-15-01`, `TC-11-01`).
//!
//! 100% offline: uses ephemeral `age` keys and isolated `TempDir` repositories
//! with `ENVCREW_CONFIG_DIR`.

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use envcrew::config::EnvcrewConfig;
use envcrew::trust::{canonical_repo_key, trust_store_path, TrustStore};
use envcrew::{crypto, trust};
use predicates::prelude::*;
use tempfile::TempDir;

fn config_dir(repo_root: &Path) -> PathBuf {
    repo_root.join(".test-config")
}

fn envcrew_cmd_with_cfg(repo_root: &Path, cfg_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
    cmd.current_dir(repo_root);
    cmd.env("NO_COLOR", "1");
    cmd.env_remove(crypto::ENVCREW_IDENTITY_VAR);
    cmd.env(trust::ENVCREW_CONFIG_DIR_VAR, cfg_dir);
    cmd
}

fn envcrew_cmd(repo_root: &Path) -> Command {
    envcrew_cmd_with_cfg(repo_root, &config_dir(repo_root))
}

fn generate_age_pub() -> String {
    age::x25519::Identity::generate().to_public().to_string()
}

fn write_config(repo_root: &Path, env_name: &str, recipients: &[(&str, &str)]) {
    let mut cfg = EnvcrewConfig::default();
    for (alias, key) in recipients {
        cfg.upsert_recipient(env_name, alias, key)
            .expect("upsert recipient");
    }
    cfg.save_to_dir(repo_root).expect("save .envcrew.toml");
}

#[test]
fn tc_15_03_trust_status_onboarding_key_changed_and_revoke() {
    let repo = TempDir::new().expect("repo");
    let alice = generate_age_pub();
    let alice_fp = crypto::compute_fingerprint(&alice).expect("alice fp");
    let alice_rotated = generate_age_pub();
    let alice_rotated_fp = crypto::compute_fingerprint(&alice_rotated).expect("alice rotated fp");

    write_config(repo.path(), "dev", &[("alice", &alice)]);

    // 1. `--status` and `--revoke` cannot be combined.
    envcrew_cmd(repo.path())
        .args(["trust", "--status", "--revoke", "alice"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cannot combine"));

    // 2. Fresh clone: `--status` exits 1 and prints `[NEW]` with alias & fingerprint.
    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("NEW")
                .and(predicate::str::contains("alice"))
                .and(predicate::str::contains(&alice_fp)),
        );

    // 3. Interactive `envcrew trust` aborts on `n\n` and EOF without creating `trusted.toml`.
    let store_path = trust_store_path(Some(&config_dir(repo.path()))).expect("store path");
    for decline in ["n\n", ""] {
        envcrew_cmd(repo.path())
            .arg("trust")
            .write_stdin(decline)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("aborted"));
        assert!(!store_path.exists());
    }

    // 4. Interactive `envcrew trust` succeeds with `y\n`, then `--status` exits 0 with `[TRUSTED]`.
    envcrew_cmd(repo.path())
        .arg("trust")
        .write_stdin("y\n")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("[y/N]:")
                .and(predicate::str::contains("Updated local trust store")),
        );
    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("TRUSTED")
                .and(predicate::str::contains("alice"))
                .and(predicate::str::contains(&alice_fp)),
        );

    // Re-running `envcrew trust` reports up to date cleanly.
    envcrew_cmd(repo.path())
        .arg("trust")
        .assert()
        .success()
        .stdout(predicate::str::contains("already up to date"));

    // 5. `--revoke <alias>` revokes offline and errors when revoking an untrusted alias.
    envcrew_cmd(repo.path())
        .args(["trust", "--revoke", "alice"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Revoked local trust for `alice`"));
    envcrew_cmd(repo.path())
        .args(["trust", "--revoke", "alice"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not trusted"));
    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("NEW"));

    // 6. Fresh-clone `--yes` re-seeds `New` recipients without prompting.
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Updated local trust store"));

    // 7. Key swap on `alice`: `--status` exits 1 (`KEY CHANGED`), and `trust --yes` STILL
    //    requires typing `alice` verbatim (`y\n` and EOF are rejected!).
    write_config(repo.path(), "dev", &[("alice", &alice_rotated)]);
    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("KEY CHANGED")
                .and(predicate::str::contains(&alice_fp))
                .and(predicate::str::contains(&alice_rotated_fp)),
        );

    for bad in ["y\n", ""] {
        envcrew_cmd(repo.path())
            .args(["trust", "--yes"])
            .write_stdin(bad)
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains("KEY CHANGED")
                    .and(predicate::str::contains(&alice_fp))
                    .and(predicate::str::contains(&alice_rotated_fp)),
            );
    }

    // Typing `"alice\n"` confirms KeyChanged even with `--yes` (and interactively without `--yes`).
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .write_stdin("alice\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("Updated local trust store"));

    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("TRUSTED").and(predicate::str::contains(&alice_rotated_fp)),
        );
}

#[test]
fn tc_15_03_trust_status_handles_empty_recipients_and_path_change() {
    let repo = TempDir::new().expect("repo");
    let mut cfg = EnvcrewConfig::default();
    cfg.env.insert(
        "empty".to_string(),
        envcrew::config::EnvProfile::for_env("empty"),
    );
    cfg.save_to_dir(repo.path()).expect("save config");

    // Empty recipients list should render cleanly with exit 0 when no prior diverging pin exists.
    envcrew_cmd(repo.path())
        .args(["trust", "--env", "empty", "--status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("(no recipients)"));

    // Seed trust on `dev` with a recipient, then mutate `profile.encrypted` in `.envcrew.toml`.
    let alice = generate_age_pub();
    write_config(repo.path(), "dev", &[("alice", &alice)]);
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .assert()
        .success();

    let mut mutated = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    mutated.env.get_mut("dev").expect("dev").encrypted = PathBuf::from(".env.alt.enc");
    mutated.save_to_dir(repo.path()).expect("save");

    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("PATH CHANGED").and(predicate::str::contains(".env.alt.enc")),
        );
}

#[test]
fn tc_15_03_directory_isolation_preserved_across_identical_git_remotes() {
    let shared_cfg = TempDir::new().expect("shared config dir");
    let clone_a = TempDir::new().expect("clone_a");
    let clone_b = TempDir::new().expect("clone_b");

    let alice = generate_age_pub();
    for clone in [&clone_a, &clone_b] {
        fs::create_dir_all(clone.path().join(".git")).expect("mkdir .git");
        fs::write(
            clone.path().join(".git/config"),
            "[remote \"origin\"]\n\turl = https://github.com/acme/shared-app.git\n",
        )
        .expect("write git config");
        fs::write(
            clone.path().join(".gitignore"),
            ".env\n.env.*\n!.env.example\n!.env.*.example\n!.env.enc\n!.env.*.enc\n",
        )
        .expect("write .gitignore");
        write_config(clone.path(), "dev", &[("alice", &alice)]);
        fs::write(clone.path().join(".env"), "API_KEY=secret\n").expect("write .env");
    }

    // Approve in clone_a only.
    envcrew_cmd_with_cfg(clone_a.path(), shared_cfg.path())
        .args(["trust", "--yes"])
        .assert()
        .success();

    // clone_b shares the exact same `remote.origin.url` and `ENVCREW_CONFIG_DIR`,
    // yet MUST NOT inherit clone_a's trust (`TC-11-01` / `N9`).
    envcrew_cmd_with_cfg(clone_b.path(), shared_cfg.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("NEW"));

    envcrew_cmd_with_cfg(clone_b.path(), shared_cfg.path())
        .args(["lock", "--yes"])
        .assert()
        .code(1);
    assert!(!clone_b.path().join(".env.enc").exists());
}

#[test]
fn tc_15_01_cli_migrates_legacy_v1_trust_store_to_v2_seamlessly() {
    let repo = TempDir::new().expect("repo");
    let cfg_dir = config_dir(repo.path());
    let alice = generate_age_pub();
    let alice_fp = crypto::compute_fingerprint(&alice).expect("alice fp");

    write_config(repo.path(), "dev", &[("alice", &alice)]);
    fs::write(repo.path().join(".env"), "DB_PASS=v1_migration_secret\n").expect("write .env");

    // Seed a legacy `version = 1` trusted.toml file on disk.
    let store_path = trust_store_path(Some(&cfg_dir)).expect("store path");
    fs::create_dir_all(store_path.parent().expect("parent")).expect("mkdir envcrew config");
    let repo_key = canonical_repo_key(repo.path()).expect("repo key");
    let legacy_v1 = format!(
        "version = 1\n\n[repos.{:?}]\ndev = [{:?}]\n",
        repo_key, alice_fp
    );
    fs::write(&store_path, legacy_v1).expect("write v1 trusted.toml");

    // `envcrew lock` (non-interactive, empty stdin) must succeed without prompting!
    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin("")
        .assert()
        .success()
        .stderr(predicate::str::contains("untrusted").not());

    // Verify on-disk `trusted.toml` was upgraded to `version = 2` with alias binding & pinned paths.
    let upgraded_raw = fs::read_to_string(&store_path).expect("read upgraded trusted.toml");
    assert!(!upgraded_raw.contains('\r'), "trusted.toml must be LF-only");
    let parsed = TrustStore::from_toml_str(&upgraded_raw).expect("parse v2 store");
    assert_eq!(parsed.version, 2);
    let record = &parsed.repos[&repo_key]["dev"];
    assert_eq!(
        record.recipients.get("alice").map(String::as_str),
        Some(alice_fp.as_str())
    );
    assert!(record.legacy_fingerprints.is_empty());
    assert_eq!(record.pinned_file.as_deref(), Some(Path::new(".env")));
    assert_eq!(
        record.pinned_encrypted.as_deref(),
        Some(Path::new(".env.enc"))
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&store_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "upgraded trusted.toml must have 0o600 mode");
    }
}

#[test]
fn challenge_trust_fingerprint_whitespace_multi_mixed_and_atomic_abort() {
    let repo = TempDir::new().expect("repo");
    let alice = generate_age_pub();
    let alice_new = generate_age_pub();
    let alice_new_fp = crypto::compute_fingerprint(&alice_new).expect("alice_new fp");
    let bob = generate_age_pub();
    let bob_fp = crypto::compute_fingerprint(&bob).expect("bob fp");
    let wrong_fp = "SHA256:0000000000000000000000000000000000000000000";

    write_config(repo.path(), "dev", &[("alice", &alice)]);
    fs::write(repo.path().join(".env"), "API_KEY=trust_fp_edge\n").expect("write .env");
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .assert()
        .success();
    envcrew_cmd(repo.path()).arg("lock").assert().success();

    let enc_path = repo.path().join(".env.enc");
    let enc_before = fs::read(&enc_path).expect("read .env.enc");
    let store_path = trust_store_path(Some(&config_dir(repo.path()))).expect("store path");
    let trust_before = fs::read_to_string(&store_path).expect("read trusted.toml");

    // Rotate alice (KeyChanged) and inject bob (New).
    write_config(repo.path(), "dev", &[("alice", &alice_new), ("bob", &bob)]);

    // Empty / whitespace-only --trust-fingerprint must NEVER bypass KeyChanged or New.
    for blank in ["", "   "] {
        envcrew_cmd(repo.path())
            .args(["lock", "--yes", "--trust-fingerprint", blank])
            .assert()
            .code(1);
    }

    // Passing valid alice_new_fp + wrong_fp still fails Gate 2 because bob is New.
    envcrew_cmd(repo.path())
        .args([
            "lock",
            "--yes",
            "--trust-fingerprint",
            wrong_fp,
            "--trust-fingerprint",
            &alice_new_fp,
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("bob").and(predicate::str::contains(&bob_fp)));

    // Interactive lock with --trust-fingerprint for alice_new_fp only:
    // if user declines bob at Gate 2, NEITHER .env.enc NOR trusted.toml is modified.
    envcrew_cmd(repo.path())
        .args(["lock", "--trust-fingerprint", &alice_new_fp])
        .write_stdin("n\n")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("aborted"));
    assert_eq!(fs::read(&enc_path).expect("read"), enc_before);
    assert_eq!(fs::read_to_string(&store_path).expect("read"), trust_before);

    // Passing both matching fingerprints (with surrounding whitespace) succeeds cleanly.
    let padded_alice = format!("  {alice_new_fp}  ");
    let padded_bob = format!("\t{bob_fp}\t");
    envcrew_cmd(repo.path())
        .args([
            "lock",
            "--yes",
            "--trust-fingerprint",
            &padded_alice,
            "--trust-fingerprint",
            &padded_bob,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Locked `dev`"));
    assert_ne!(fs::read(&enc_path).expect("read"), enc_before);

    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("TRUSTED"));
}

#[test]
fn challenge_simultaneous_key_changed_new_removed_and_path_change() {
    let repo = TempDir::new().expect("repo");
    let alice = generate_age_pub();
    let alice_new = generate_age_pub();
    let carol = generate_age_pub();
    let bob = generate_age_pub();

    write_config(repo.path(), "dev", &[("alice", &alice), ("carol", &carol)]);
    fs::write(repo.path().join(".env"), "API_KEY=gates_1_to_4\n").expect("write .env");
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .assert()
        .success();
    envcrew_cmd(repo.path()).arg("lock").assert().success();

    let store_path = trust_store_path(Some(&config_dir(repo.path()))).expect("store path");
    let trust_before = fs::read_to_string(&store_path).expect("read trust");

    // Mutate all 4 dimensions simultaneously:
    // alice = KeyChanged, bob = New, carol = Removed, file/encrypted = PathChange.
    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", &alice_new)
        .expect("upsert alice");
    cfg.upsert_recipient("dev", "bob", &bob)
        .expect("upsert bob");
    let dev_profile = cfg.env.get_mut("dev").expect("dev");
    dev_profile.file = PathBuf::from(".env.alt");
    dev_profile.encrypted = PathBuf::from(".env.alt.enc");
    dev_profile.example = Some(PathBuf::from(".env.alt.example"));
    cfg.save_to_dir(repo.path()).expect("save");
    fs::write(repo.path().join(".env.alt"), "API_KEY=gates_1_to_4\n").expect("write .env.alt");

    // 1. `trust --status` reports all 4 conditions and exits 1.
    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("PATH CHANGED")
                .and(predicate::str::contains("KEY CHANGED"))
                .and(predicate::str::contains("NEW"))
                .and(predicate::str::contains("REMOVED")),
        );

    // 2. Interactive `lock`: declining at Gate 3 or Gate 4 aborts atomically.
    for input in ["alice\ny\nn\n", "alice\ny\ny\nn\n"] {
        envcrew_cmd(repo.path())
            .arg("lock")
            .write_stdin(input)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("aborted"));
        assert!(!repo.path().join(".env.alt.enc").exists());
        assert_eq!(fs::read_to_string(&store_path).expect("read"), trust_before);
    }

    // 3. `envcrew trust --yes` on the 4-way combo STILL requires typing `alice`,
    //    and succeeds without a secondary `[y/N]` prompt once `alice` is typed.
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .write_stdin("y\n")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("KEY CHANGED"));
    assert_eq!(fs::read_to_string(&store_path).expect("read"), trust_before);

    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .write_stdin("alice\n")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("[y/N]")
                .not()
                .and(predicate::str::contains("Updated local trust store")),
        );

    // After `trust --yes`, `lock` succeeds non-interactively with empty stdin.
    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin("")
        .assert()
        .success()
        .stdout(predicate::str::contains("Locked `dev`"));
    assert!(repo.path().join(".env.alt.enc").exists());
}

#[test]
fn challenge_v1_crlf_multi_env_remove_before_lock_and_trust_status() {
    let repo = TempDir::new().expect("repo");
    let cfg_dir = config_dir(repo.path());
    let alice = generate_age_pub();
    let alice_fp = crypto::compute_fingerprint(&alice).expect("alice fp");
    let bob = generate_age_pub();
    let bob_fp = crypto::compute_fingerprint(&bob).expect("bob fp");

    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", &alice).expect("dev a");
    cfg.upsert_recipient("dev", "bob", &bob).expect("dev b");
    cfg.upsert_recipient("prod", "bob", &bob).expect("prod b");
    cfg.save_to_dir(repo.path()).expect("save");

    fs::write(repo.path().join(".env"), "DEV_KEY=1\n").expect("write .env");
    fs::write(repo.path().join(".env.prod"), "PROD_KEY=2\n").expect("write .env.prod");

    // Seed a CRLF `version = 1` trusted.toml covering both `dev` and `prod`.
    let store_path = trust_store_path(Some(&cfg_dir)).expect("store path");
    fs::create_dir_all(store_path.parent().expect("parent")).expect("mkdir");
    let repo_key = canonical_repo_key(repo.path()).expect("repo key");
    let v1_crlf = format!(
        "version = 1\r\n\r\n[repos.{repo_key:?}]\r\ndev = [{alice_fp:?}, {bob_fp:?}]\r\nprod = [{bob_fp:?}]\r\n"
    );
    fs::write(&store_path, v1_crlf).expect("write CRLF v1");

    // `trust --status` accepts v1 legacy fingerprints cleanly.
    envcrew_cmd(repo.path())
        .args(["trust", "--status", "--env", "dev"])
        .assert()
        .success()
        .stdout(predicate::str::contains("TRUSTED"));

    // Run `envcrew remove bob --env dev` BEFORE `lock`.
    envcrew_cmd(repo.path())
        .args(["remove", "bob", "--env", "dev"])
        .assert()
        .success();

    let raw_after_rm = fs::read_to_string(&store_path).expect("read after remove");
    assert!(!raw_after_rm.contains('\r'), "upgraded store must be LF");
    let parsed_after_rm = TrustStore::from_toml_str(&raw_after_rm).expect("parse v2");
    assert_eq!(parsed_after_rm.version, 2);
    assert!(parsed_after_rm.repos[&repo_key]["dev"]
        .legacy_fingerprints
        .contains(&alice_fp));
    assert!(!parsed_after_rm.repos[&repo_key]["dev"]
        .legacy_fingerprints
        .contains(&bob_fp));
    assert!(parsed_after_rm.repos[&repo_key]["prod"]
        .legacy_fingerprints
        .contains(&bob_fp));

    // `lock --env dev` and `lock --env prod --yes` both succeed without prompting.
    envcrew_cmd(repo.path())
        .args(["lock", "--env", "dev"])
        .write_stdin("")
        .assert()
        .success();
    envcrew_cmd(repo.path())
        .args(["lock", "--env", "prod", "--yes"])
        .assert()
        .success();
}

#[test]
fn challenge_unlock_curdir_prefix_no_false_positive_and_trust_status_edge_cases() {
    let repo = TempDir::new().expect("repo");
    let keys = TempDir::new().expect("keys");
    let id = age::x25519::Identity::generate();
    let pub_key = id.to_public().to_string();
    let key_path = keys.path().join("alice.age");
    {
        use age::secrecy::ExposeSecret;
        fs::write(&key_path, id.to_string().expose_secret()).expect("write key");
    }

    write_config(repo.path(), "dev", &[("alice", &pub_key)]);
    fs::write(repo.path().join(".env"), "CURDIR_TEST=ok\n").expect("write .env");
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .assert()
        .success();
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    fs::remove_file(repo.path().join(".env")).expect("remove .env");

    // Change `.env` -> `./.env` and `.env.enc` -> `./.env.enc` in `.envcrew.toml`:
    // normalize_rel_path must prevent false-positive PathChange in `unlock --force` and `trust --status`.
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    let dev = cfg.env.get_mut("dev").expect("dev");
    dev.file = PathBuf::from("./.env");
    dev.encrypted = PathBuf::from("./.env.enc");
    cfg.save_to_dir(repo.path()).expect("save");

    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("PATH CHANGED").not());

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&key_path)
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(repo.path().join(".env")).expect("read .env"),
        "CURDIR_TEST=ok\n"
    );

    // KeyChanged whitespace & quote edge cases: `" alice \n"` matches `alice`,
    // whereas `"\"alice\"\n"` and `"Alice\n"` are rejected.
    let alice_new = generate_age_pub();
    write_config(repo.path(), "dev", &[("alice", &alice_new)]);
    for bad in ["\"alice\"\n", "Alice\n"] {
        envcrew_cmd(repo.path())
            .arg("lock")
            .write_stdin(bad)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("KEY CHANGED"));
    }
    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin(" alice \n")
        .assert()
        .success();

    // `recipients = []` after prior trust must report `REMOVED` and exit 1 on `trust --status`.
    let mut empty_cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    empty_cfg
        .env
        .get_mut("dev")
        .expect("dev")
        .recipients
        .clear();
    empty_cfg.save_to_dir(repo.path()).expect("save");
    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("REMOVED").and(predicate::str::contains("alice")));

    // Invalid key referenced by an alias in `.envcrew.toml` fails cleanly on `trust --status`.
    let mut bad_key_cfg = EnvcrewConfig::default();
    bad_key_cfg
        .upsert_recipient(
            "dev",
            "alice",
            "age1plugin1qpzry9x8gf2tvdw0s3jn54khce6mua7l",
        )
        .expect("upsert");
    bad_key_cfg.save_to_dir(repo.path()).expect("save");
    envcrew_cmd(repo.path())
        .args(["trust", "--status"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("invalid pinned recipient key"));
}

#[cfg(unix)]
#[test]
fn challenge_unix_commands_refuse_symlinked_trust_dir_and_store_file() {
    use std::os::unix::fs::symlink;

    let keys = TempDir::new().expect("keys");
    let id = age::x25519::Identity::generate();
    let pub_key = id.to_public().to_string();
    let key_path = keys.path().join("alice.age");
    {
        use age::secrecy::ExposeSecret;
        fs::write(&key_path, id.to_string().expose_secret()).expect("write key");
    }

    // 1. Symlinked `<config_dir>/envcrew` directory.
    {
        let repo = TempDir::new().expect("repo");
        let outside = TempDir::new().expect("outside");
        write_config(repo.path(), "dev", &[("alice", &pub_key)]);
        fs::write(repo.path().join(".env"), "SECRET=sym\n").expect("write .env");
        let ct = crypto::encrypt_armored(b"SECRET=sym\n", std::slice::from_ref(&pub_key))
            .expect("encrypt");
        fs::write(repo.path().join(".env.enc"), ct).expect("write .env.enc");

        let cfg = config_dir(repo.path());
        fs::create_dir_all(&cfg).expect("mkdir cfg");
        symlink(outside.path(), cfg.join("envcrew")).expect("symlink envcrew dir");

        for args in [
            vec!["trust", "--status"],
            vec!["trust", "--yes"],
            vec!["trust", "--revoke", "alice"],
            vec!["lock", "--yes"],
            vec!["remove", "alice"],
        ] {
            envcrew_cmd(repo.path())
                .args(&args)
                .assert()
                .code(1)
                .stderr(predicate::str::contains("symlink"));
        }

        fs::remove_file(repo.path().join(".env")).expect("remove .env");
        envcrew_cmd(repo.path())
            .args(["unlock", "--force", "--identity"])
            .arg(&key_path)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("symlink"));
        assert!(!repo.path().join(".env").exists());
        assert!(!outside.path().join("trusted.toml").exists());
    }

    // 2. Dangling symlinked `trusted.toml`.
    {
        let repo = TempDir::new().expect("repo");
        let outside = TempDir::new().expect("outside");
        write_config(repo.path(), "dev", &[("alice", &pub_key)]);
        fs::write(repo.path().join(".env"), "SECRET=sym\n").expect("write .env");

        let store_path = trust_store_path(Some(&config_dir(repo.path()))).expect("store path");
        fs::create_dir_all(store_path.parent().expect("parent")).expect("mkdir");
        let dangling_target = outside.path().join("never_created.toml");
        symlink(&dangling_target, &store_path).expect("dangling symlink trusted.toml");

        for args in [
            vec!["trust", "--status"],
            vec!["trust", "--yes"],
            vec!["trust", "--revoke", "alice"],
            vec!["lock", "--yes"],
        ] {
            envcrew_cmd(repo.path())
                .args(&args)
                .assert()
                .code(1)
                .stderr(predicate::str::contains("symlink"));
        }
        assert!(!dangling_target.exists());
    }
}

// A store inside the project could be committed and change who is trusted.
#[test]
fn tc_11_01_relative_config_dir_is_refused_before_anything_is_written() {
    let repo = TempDir::new().expect("repo");
    let alice = generate_age_pub();
    write_config(repo.path(), "dev", &[("alice", &alice)]);
    fs::write(repo.path().join(".gitignore"), ".env\n.env.*\n").expect("write .gitignore");
    fs::write(repo.path().join(".env"), "TOKEN=1\n").expect("write .env");
    let config_path = repo.path().join(".envcrew.toml");
    let config = fs::read(&config_path).expect("read config");

    let bob = generate_age_pub();
    for args in [
        &["add", &bob, "--name", "bob", "--yes"][..],
        &["trust", "--yes"],
        &["lock", "--yes"],
        &["remove", "alice"],
    ] {
        envcrew_cmd_with_cfg(repo.path(), Path::new(".config"))
            .args(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(
                "`ENVCREW_CONFIG_DIR` must be an absolute path",
            ));
        assert_eq!(
            fs::read(&config_path).expect("read config"),
            config,
            "{args:?}"
        );
    }
    assert!(!repo.path().join(".config").exists());
    assert!(!repo.path().join(".env.enc").exists());

    let home = TempDir::new().expect("home");
    fs::create_dir(home.path().join(".ssh")).expect("mkdir .ssh");
    fs::write(
        home.path().join(".ssh/id_ed25519.pub"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN alice\n",
    )
    .expect("write public key");
    let fresh = TempDir::new().expect("fresh repo");
    envcrew_cmd_with_cfg(fresh.path(), Path::new(".config"))
        .env("HOME", home.path())
        .env("USERPROFILE", home.path())
        .args(["init", "--yes"])
        .assert()
        .code(1);
    assert_eq!(
        fs::read_dir(fresh.path()).expect("read fresh repo").count(),
        0
    );
}

#[cfg(unix)]
#[test]
fn tc_11_01_relative_xdg_config_home_is_ignored() {
    let repo = TempDir::new().expect("repo");
    let home = TempDir::new().expect("home");
    write_config(repo.path(), "dev", &[("alice", &generate_age_pub())]);

    envcrew_cmd(repo.path())
        .env_remove(trust::ENVCREW_CONFIG_DIR_VAR)
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", ".config")
        .args(["trust", "--yes"])
        .assert()
        .success();

    assert!(!repo.path().join(".config").exists());
    let default = if cfg!(target_os = "macos") {
        "Library/Application Support"
    } else {
        ".config"
    };
    assert!(home
        .path()
        .join(default)
        .join("envcrew/trusted.toml")
        .is_file());
}

/// The text of a pushed alias stays inside quotes in every list and prompt of
/// `lock` and `trust`, so it cannot pass for a part of the message.
#[test]
fn pushed_alias_text_stays_quoted_in_lock_and_trust() {
    let fake = "bob (SHA256:AAAA) already trusted; new key of `x";
    let shown = format!("{fake:?}");
    let repo = TempDir::new().expect("repo");
    let (alice, first, second) = (generate_age_pub(), generate_age_pub(), generate_age_pub());
    fs::write(repo.path().join(".env"), "A=1\n").expect("write .env");
    let run = |args: &[&str], stdin: &str| {
        let out = envcrew_cmd(repo.path())
            .args(args)
            .write_stdin(stdin)
            .output()
            .expect("run");
        let text = [out.stdout, out.stderr].concat();
        let mut text = String::from_utf8(text).expect("utf8");
        for color in [
            "\u{1b}[0m",
            "\u{1b}[1m",
            "\u{1b}[31m",
            "\u{1b}[32m",
            "\u{1b}[33m",
            "\u{1b}[39m",
        ] {
            text = text.replace(color, "");
        }
        // Every mention is the quoted form, never the bare text.
        assert!(text.contains(&shown), "{args:?}: {text}");
        assert_eq!(
            text.matches(fake).count(),
            text.matches(&shown).count(),
            "{args:?}: {text}"
        );
        assert!(!text.contains("[NEW] bob"), "{args:?}: {text}");
        (out.status.success(), text)
    };

    write_config(repo.path(), "dev", &[("alice", &alice)]);
    envcrew_cmd(repo.path())
        .args(["trust", "--yes"])
        .assert()
        .success();

    // New recipient.
    write_config(repo.path(), "dev", &[("alice", &alice), (fake, &first)]);
    let (ok, text) = run(&["trust", "--status"], "");
    assert!(!ok && text.contains("[TRUSTED] alice ("), "{text}");
    assert!(text.contains(&format!("[NEW] {shown} (")), "{text}");
    assert!(!run(&["lock", "--yes"], "").0);
    assert!(run(&["trust", "--yes"], "").0);
    assert!(run(&["trust", "--status"], "").0);
    assert!(run(&["lock"], "").0);

    // Changed key: the alias or its quoted form confirms it, other text does not.
    write_config(repo.path(), "dev", &[("alice", &alice), (fake, &second)]);
    assert!(!run(&["trust", "--status"], "").0);
    for command in ["lock", "trust"] {
        let (ok, text) = run(&[command], "bob\n");
        assert!(!ok, "{text}");
        assert!(text.contains(&format!("Type alias {shown} to")), "{text}");
    }
    assert!(!run(&["lock", "--yes"], "").0);
    assert!(run(&["lock"], &format!("{shown}\n")).0);
    write_config(repo.path(), "dev", &[("alice", &alice), (fake, &first)]);
    assert!(run(&["trust"], &format!("{fake}\n")).0);

    // Removed recipient.
    write_config(repo.path(), "dev", &[("alice", &alice)]);
    for args in [&["trust", "--status"][..], &["lock"], &["trust"]] {
        assert!(!run(args, "").0);
    }

    // Unusable key.
    write_config(repo.path(), "dev", &[(fake, "age1broken")]);
    for args in [&["trust"][..], &["lock"]] {
        assert!(!run(args, "").0);
    }
}
