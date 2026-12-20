//! Black-box CLI & library acceptance tests for `envcrew lock` and `envcrew unlock`
//! (`FEAT-07`: `TC-07-01`, `TC-07-02`, `TC-07-03`).

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use age::secrecy::ExposeSecret;
use assert_cmd::Command;
use envcrew::commands::unlock::run_in_with_home;
use envcrew::config::{EnvProfile, EnvcrewConfig};
use envcrew::{crypto, trust};
use predicates::prelude::*;
use tempfile::TempDir;

fn envcrew_cmd(repo_root: &Path) -> Command {
    let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
    cmd.current_dir(repo_root);
    cmd.env_remove(crypto::ENVCREW_IDENTITY_VAR);
    cmd.env(trust::ENVCREW_CONFIG_DIR_VAR, config_dir(repo_root));
    cmd
}

/// Per-test trust-store directory, so tests never touch the real user config.
fn config_dir(repo_root: &Path) -> PathBuf {
    repo_root.join(".test-config")
}

/// Mark every recipient in `cfg` as locally approved, as `init` / `add` would.
fn trust_all(repo_root: &Path, cfg: &EnvcrewConfig) {
    for env_name in cfg.env.keys() {
        let fingerprints: Vec<String> = cfg
            .resolve_env_recipient_keys(env_name)
            .expect("recipient keys")
            .iter()
            .map(|(_, key)| crypto::compute_fingerprint(key).expect("fingerprint"))
            .collect();
        trust::record_trusted_recipients(
            repo_root,
            env_name,
            &fingerprints,
            Some(&config_dir(repo_root)),
        )
        .expect("seed trust");
    }
}

fn generate_ssh_key(
    dir: &Path,
    name: &str,
    key_type: &str,
    bits: Option<&str>,
) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let mut cmd = StdCommand::new("ssh-keygen");
    cmd.args(["-q", "-t", key_type, "-N", "", "-C", name, "-f"]);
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
    (priv_path, pub_key)
}

fn write_age_key(dir: &Path, name: &str, id: &age::x25519::Identity) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("{}\n", id.to_string().expose_secret())).expect("write age key");
    path
}

fn save_config(repo_root: &Path, env_name: &str, recipients: &[(&str, &str)]) {
    let mut cfg = EnvcrewConfig::default();
    for (alias, pub_key) in recipients {
        cfg.upsert_recipient(env_name, alias, pub_key)
            .expect("upsert recipient");
    }
    cfg.save_to_dir(repo_root).expect("save .envcrew.toml");
    trust_all(repo_root, &cfg);
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

#[cfg(unix)]
fn set_mode_0644(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
}

#[test]
fn tc_07_01_lock_crlf_env_writes_lf_enc_and_example_offline() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let (_ssh_priv, ssh_pub) = generate_ssh_key(keys.path(), "id_ed25519", "ed25519", None);

    save_config(
        repo.path(),
        "dev",
        &[("alice", &age_pub), ("bob", &ssh_pub)],
    );

    let raw_crlf = b"# Database & API configuration\r\n\r\nexport DATABASE_URL=postgres://admin:super_secret_pw@db.internal:5432/app?sslmode=require\r\nAPI_KEY=\"sk_live_very_secret_value\" # production token\r\nEMPTY_VAR=\r\n";
    fs::write(repo.path().join(".env"), raw_crlf).expect("write CRLF .env");

    envcrew_cmd(repo.path())
        .arg("lock")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Locked `dev`")
                .and(predicate::str::contains("2 recipients"))
                .and(predicate::str::contains("Synced example")),
        );

    let enc_bytes = fs::read(repo.path().join(".env.enc")).expect("read .env.enc");
    let enc_str = std::str::from_utf8(&enc_bytes).expect(".env.enc is ASCII/UTF-8");
    assert!(!enc_bytes.contains(&b'\r'), ".env.enc must be LF-only");
    assert!(enc_str.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
    assert!(enc_str.ends_with("-----END AGE ENCRYPTED FILE-----\n"));

    let example = fs::read_to_string(repo.path().join(".env.example")).expect("read .env.example");
    assert!(!example.contains('\r'), ".env.example must be LF-only");
    assert!(!example.contains("super_secret_pw"));
    assert!(!example.contains("sk_live_very_secret_value"));
    assert_eq!(
        example,
        "# Database & API configuration\n\nexport DATABASE_URL=\nAPI_KEY=\nEMPTY_VAR=\n"
    );

    let decrypted = crypto::decrypt_bytes(&enc_bytes, &age_id).expect("decrypt with age key");
    assert_eq!(decrypted.as_slice(), raw_crlf);
}

#[test]
fn tc_07_01_lock_fails_when_zero_recipients_configured() {
    let repo = TempDir::new().expect("repo tempdir");
    let mut cfg = EnvcrewConfig::default();
    cfg.env
        .insert("dev".to_string(), EnvProfile::for_env("dev"));
    cfg.save_to_dir(repo.path()).expect("save .envcrew.toml");
    fs::write(repo.path().join(".env"), "SECRET=keep_offline\n").expect("write .env");

    envcrew_cmd(repo.path())
        .arg("lock")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no recipients"));

    assert!(!repo.path().join(".env.enc").exists());
    assert!(!repo.path().join(".env.example").exists());
}

#[cfg(unix)]
#[test]
fn tc_07_01_lock_refuses_symlinked_env_enc_and_example() {
    use std::os::unix::fs::symlink;

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();

    // 1. Symlinked .env
    {
        let repo = TempDir::new().expect("repo");
        let outside = TempDir::new().expect("outside");
        save_config(repo.path(), "dev", &[("alice", &age_pub)]);
        let outside_env = outside.path().join("outside.env");
        fs::write(&outside_env, "SECRET=val\n").expect("write outside");
        symlink(&outside_env, repo.path().join(".env")).expect("symlink .env");

        envcrew_cmd(repo.path())
            .arg("lock")
            .assert()
            .code(1)
            .stderr(predicate::str::contains("symlink"));
        assert!(!repo.path().join(".env.enc").exists());
    }

    // 2. Symlinked .env.enc
    {
        let repo = TempDir::new().expect("repo");
        let outside = TempDir::new().expect("outside");
        save_config(repo.path(), "dev", &[("alice", &age_pub)]);
        fs::write(repo.path().join(".env"), "SECRET=val\n").expect("write .env");
        let outside_enc = outside.path().join("outside.enc");
        fs::write(&outside_enc, "untouched").expect("write outside");
        symlink(&outside_enc, repo.path().join(".env.enc")).expect("symlink .env.enc");

        envcrew_cmd(repo.path())
            .arg("lock")
            .assert()
            .code(1)
            .stderr(predicate::str::contains("symlink"));
        assert_eq!(fs::read_to_string(&outside_enc).expect("read"), "untouched");
    }

    // 3. Symlinked .env.example
    {
        let repo = TempDir::new().expect("repo");
        let outside = TempDir::new().expect("outside");
        save_config(repo.path(), "dev", &[("alice", &age_pub)]);
        fs::write(repo.path().join(".env"), "SECRET=val\n").expect("write .env");
        let outside_ex = outside.path().join("outside.example");
        fs::write(&outside_ex, "untouched").expect("write outside");
        symlink(&outside_ex, repo.path().join(".env.example")).expect("symlink .env.example");

        envcrew_cmd(repo.path())
            .arg("lock")
            .assert()
            .code(1)
            .stderr(predicate::str::contains("symlink"));
        assert_eq!(fs::read_to_string(&outside_ex).expect("read"), "untouched");
    }
}

#[test]
fn tc_07_02_unlock_identity_flag_envcrew_identity_and_unauthorized_key() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let age_key_path = write_age_key(keys.path(), "alice.age", &age_id);

    let (ssh_priv, ssh_pub) = generate_ssh_key(keys.path(), "bob_ed25519", "ed25519", None);
    let wrong_id = age::x25519::Identity::generate();
    let wrong_key_path = write_age_key(keys.path(), "wrong.age", &wrong_id);

    save_config(
        repo.path(),
        "dev",
        &[("alice", &age_pub), ("bob", &ssh_pub)],
    );

    let raw_env = b"# Team secrets\r\nAPI_TOKEN=super_secret_token_xyz\r\n";
    fs::write(repo.path().join(".env"), raw_env).expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    fs::remove_file(repo.path().join(".env")).expect("remove .env");

    // Step 1: --identity <age_key_file>
    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&age_key_path)
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // Step 1: --identity <ssh_ed25519_key_file>
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&ssh_priv)
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // Step 2a: ENVCREW_IDENTITY=<inline AGE-SECRET-KEY-1...>
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    envcrew_cmd(repo.path())
        .env(
            crypto::ENVCREW_IDENTITY_VAR,
            age_id.to_string().expose_secret(),
        )
        .arg("unlock")
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // Step 2b: ENVCREW_IDENTITY=<file path>
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    envcrew_cmd(repo.path())
        .env(crypto::ENVCREW_IDENTITY_VAR, &ssh_priv)
        .arg("unlock")
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // Explicit --identity "" and explicit missing --identity path MUST both fail
    // at Step 1 without falling back to ENVCREW_IDENTITY.
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    envcrew_cmd(repo.path())
        .env(
            crypto::ENVCREW_IDENTITY_VAR,
            age_id.to_string().expose_secret(),
        )
        .args(["unlock", "--identity", ""])
        .assert()
        .code(1);
    assert!(!repo.path().join(".env").exists());

    let missing_key_path = keys.path().join("does-not-exist.key");
    envcrew_cmd(repo.path())
        .env(
            crypto::ENVCREW_IDENTITY_VAR,
            age_id.to_string().expose_secret(),
        )
        .args(["unlock", "--identity"])
        .arg(&missing_key_path)
        .assert()
        .code(1);
    assert!(!repo.path().join(".env").exists());

    // Unauthorized key exits 1 without modifying or deleting existing .env
    let preserved = b"LOCAL_CUSTOM=keep_intact\n";
    fs::write(repo.path().join(".env"), preserved).expect("write preserved");
    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&wrong_key_path)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("error:")
                .and(predicate::str::contains("super_secret_token_xyz").not())
                .and(predicate::str::contains("AGE-SECRET-KEY-").not()),
        );
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), preserved);
}

#[cfg(unix)]
#[test]
fn tc_07_02_unlock_via_home_ssh_and_empty_env_fallback_unix() {
    let repo = TempDir::new().expect("repo tempdir");
    let fake_home = TempDir::new().expect("fake home");
    let fake_cfg = TempDir::new().expect("fake config");

    let ssh_dir = fake_home.path().join(".ssh");
    fs::create_dir_all(&ssh_dir).expect("mkdir .ssh");
    let (_ssh_priv, ssh_pub) = generate_ssh_key(&ssh_dir, "id_ed25519", "ed25519", None);

    save_config(repo.path(), "dev", &[("alice", &ssh_pub)]);

    let raw_env = b"SECRET_KEY=home_ssh_secret\n";
    fs::write(repo.path().join(".env"), raw_env).expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    fs::remove_file(repo.path().join(".env")).expect("remove .env");

    // Step 3: HOME/.ssh/id_ed25519 via binary spawn
    envcrew_cmd(repo.path())
        .env("HOME", fake_home.path())
        .env("XDG_CONFIG_HOME", fake_cfg.path())
        .arg("unlock")
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);
    assert_eq!(file_mode(&repo.path().join(".env")), 0o600);

    // Empty ENVCREW_IDENTITY="" (with --identity omitted) falls through to Step 3
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    envcrew_cmd(repo.path())
        .env("HOME", fake_home.path())
        .env("XDG_CONFIG_HOME", fake_cfg.path())
        .env(crypto::ENVCREW_IDENTITY_VAR, "")
        .arg("unlock")
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // Explicit --identity "" and explicit missing --identity path do NOT fall back to HOME/.ssh/id_ed25519
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    envcrew_cmd(repo.path())
        .env("HOME", fake_home.path())
        .env("XDG_CONFIG_HOME", fake_cfg.path())
        .args(["unlock", "--identity", ""])
        .assert()
        .code(1);
    assert!(!repo.path().join(".env").exists());

    let missing_key_path = fake_home.path().join("missing_identity.key");
    envcrew_cmd(repo.path())
        .env("HOME", fake_home.path())
        .env("XDG_CONFIG_HOME", fake_cfg.path())
        .args(["unlock", "--identity"])
        .arg(&missing_key_path)
        .assert()
        .code(1);
    assert!(!repo.path().join(".env").exists());
}

#[test]
fn tc_07_02_run_in_with_home_discovers_ssh_and_config_identities() {
    let repo = TempDir::new().expect("repo tempdir");
    let home_ed = TempDir::new().expect("home_ed");
    let home_rsa = TempDir::new().expect("home_rsa");
    let cfg_age = TempDir::new().expect("cfg_age");

    fs::create_dir_all(home_ed.path().join(".ssh")).expect("mkdir");
    fs::create_dir_all(home_rsa.path().join(".ssh")).expect("mkdir");
    fs::create_dir_all(cfg_age.path().join("envcrew")).expect("mkdir");

    let (_ed_priv, ed_pub) =
        generate_ssh_key(&home_ed.path().join(".ssh"), "id_ed25519", "ed25519", None);
    let (_rsa_priv, rsa_pub) =
        generate_ssh_key(&home_rsa.path().join(".ssh"), "id_rsa", "rsa", Some("2048"));
    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    write_age_key(&cfg_age.path().join("envcrew"), "key.txt", &age_id);

    save_config(
        repo.path(),
        "dev",
        &[("ed", &ed_pub), ("rsa", &rsa_pub), ("age", &age_pub)],
    );

    let raw_env = b"MULTI_KEY=discovered_cleanly\n";
    fs::write(repo.path().join(".env"), raw_env).expect("write .env");
    envcrew::commands::lock::run_in_with_options(
        repo.path(),
        Some(&config_dir(repo.path())),
        "dev",
        false,
    )
    .expect("lock");

    // Step 3: <home>/.ssh/id_ed25519
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    run_in_with_home(repo.path(), Some(home_ed.path()), None, "dev", None, false)
        .expect("unlock via id_ed25519");
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // Step 4: <home>/.ssh/id_rsa
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    run_in_with_home(repo.path(), Some(home_rsa.path()), None, "dev", None, false)
        .expect("unlock via id_rsa");
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // Step 5: <config>/envcrew/key.txt
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    run_in_with_home(repo.path(), None, Some(cfg_age.path()), "dev", None, false)
        .expect("unlock via config/envcrew/key.txt");
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);
}

#[test]
fn tc_07_03_overwrite_protection_force_and_up_to_date() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let key_path = write_age_key(keys.path(), "alice.age", &age_id);

    save_config(repo.path(), "dev", &[("alice", &age_pub)]);

    let raw_env = b"API_KEY=canonical_secret\n";
    let modified_env = b"API_KEY=local_unsaved_edit\n";
    fs::write(repo.path().join(".env"), raw_env).expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();

    // Modify local .env
    fs::write(repo.path().join(".env"), modified_env).expect("write modified .env");

    // 1. Declined prompt ('n') -> aborts (exit 1) and preserves modified .env
    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&key_path)
        .write_stdin("n\n")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("aborted"));
    assert_eq!(
        fs::read(repo.path().join(".env")).expect("read"),
        modified_env
    );

    // 2. Non-TTY EOF (empty stdin) -> aborts (exit 1) and preserves modified .env
    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&key_path)
        .write_stdin("")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("aborted"));
    assert_eq!(
        fs::read(repo.path().join(".env")).expect("read"),
        modified_env
    );

    // 3. Accepted prompt ('y') -> overwrites
    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&key_path)
        .write_stdin("y\n")
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // 4. --force -> overwrites without prompting and enforces 0o600 on Unix
    fs::write(repo.path().join(".env"), modified_env).expect("write modified .env");
    #[cfg(unix)]
    set_mode_0644(&repo.path().join(".env"));

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&key_path)
        .write_stdin("")
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);
    #[cfg(unix)]
    assert_eq!(file_mode(&repo.path().join(".env")), 0o600);

    // 5. Up-to-date identical .env -> exits 0 without prompting & tightens 0o644 -> 0o600
    #[cfg(unix)]
    set_mode_0644(&repo.path().join(".env"));

    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&key_path)
        .write_stdin("")
        .assert()
        .success()
        .stdout(predicate::str::contains("already up to date"));
    #[cfg(unix)]
    assert_eq!(file_mode(&repo.path().join(".env")), 0o600);
}

#[test]
fn tc_07_03_multi_env_prod_round_trip() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");

    let alice_id = age::x25519::Identity::generate();
    let alice_pub = alice_id.to_public().to_string();
    let alice_key = write_age_key(keys.path(), "alice.age", &alice_id);

    let (bob_priv, bob_pub) = generate_ssh_key(keys.path(), "bob_ed25519", "ed25519", None);

    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", &alice_pub)
        .expect("upsert dev");
    cfg.upsert_recipient("prod", "bob", &bob_pub)
        .expect("upsert prod");
    cfg.save_to_dir(repo.path()).expect("save .envcrew.toml");
    trust_all(repo.path(), &cfg);

    let dev_env = b"APP_ENV=development\n";
    let prod_env = b"APP_ENV=production\r\nSTRIPE_KEY=sk_live_prod_only\r\n";
    fs::write(repo.path().join(".env"), dev_env).expect("write .env");
    fs::write(repo.path().join(".env.prod"), prod_env).expect("write .env.prod");

    envcrew_cmd(repo.path())
        .args(["lock", "--env", "prod"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Locked `prod`"));

    assert!(repo.path().join(".env.prod.enc").exists());
    assert!(!repo.path().join(".env.enc").exists());
    assert!(!repo.path().join(".env.prod.example").exists());

    let prod_enc = fs::read(repo.path().join(".env.prod.enc")).expect("read .env.prod.enc");
    assert!(!prod_enc.contains(&b'\r'));

    fs::remove_file(repo.path().join(".env.prod")).expect("remove .env.prod");

    // Alice (dev only) cannot unlock prod
    envcrew_cmd(repo.path())
        .args(["unlock", "--env", "prod", "--identity"])
        .arg(&alice_key)
        .assert()
        .code(1);
    assert!(!repo.path().join(".env.prod").exists());

    // Bob unlocks prod cleanly without touching dev .env
    envcrew_cmd(repo.path())
        .args(["unlock", "--env", "prod", "--identity"])
        .arg(&bob_priv)
        .assert()
        .success();

    assert_eq!(
        fs::read(repo.path().join(".env.prod")).expect("read"),
        prod_env
    );
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), dev_env);
    #[cfg(unix)]
    assert_eq!(file_mode(&repo.path().join(".env.prod")), 0o600);
}

#[test]
fn challenge_non_utf8_env_lock_with_example_some_vs_none() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let age_key = write_age_key(keys.path(), "alice.age", &age_id);

    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", &age_pub)
        .expect("upsert dev");
    cfg.upsert_recipient("prod", "alice", &age_pub)
        .expect("upsert prod");
    cfg.save_to_dir(repo.path()).expect("save .envcrew.toml");
    trust_all(repo.path(), &cfg);

    let non_utf8 = b"API_SECRET=NEVER_LEAK_NON_UTF8_SECRET_\xff\xfe\xfd\n";
    fs::write(repo.path().join(".env"), non_utf8).expect("write non-utf8 .env");
    fs::write(repo.path().join(".env.prod"), non_utf8).expect("write non-utf8 .env.prod");

    // Pre-existing .env.enc and .env.example must stay untouched on failure.
    fs::write(repo.path().join(".env.enc"), b"EXISTING_ENC").expect("write existing enc");
    fs::write(repo.path().join(".env.example"), b"EXISTING_EX\n").expect("write existing example");

    // 1. `dev` has `example = Some(".env.example")` -> must fail cleanly without leaking bytes
    envcrew_cmd(repo.path())
        .arg("lock")
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("UTF-8")
                .and(predicate::str::contains("NEVER_LEAK_NON_UTF8_SECRET").not()),
        );
    assert_eq!(
        fs::read(repo.path().join(".env.enc")).expect("read"),
        b"EXISTING_ENC"
    );
    assert_eq!(
        fs::read(repo.path().join(".env.example")).expect("read"),
        b"EXISTING_EX\n"
    );
    assert!(!repo.path().join(".env.enc.tmp").exists());
    assert!(!repo.path().join(".env.example.tmp").exists());

    // 2. `prod` has `example = None` -> must encrypt and round-trip exact non-UTF-8 bytes
    envcrew_cmd(repo.path())
        .args(["lock", "--env", "prod"])
        .assert()
        .success();
    assert!(repo.path().join(".env.prod.enc").exists());
    assert!(!repo.path().join(".env.prod.enc.tmp").exists());

    fs::remove_file(repo.path().join(".env.prod")).expect("remove .env.prod");
    envcrew_cmd(repo.path())
        .args(["unlock", "--env", "prod", "--identity"])
        .arg(&age_key)
        .assert()
        .success();
    assert_eq!(
        fs::read(repo.path().join(".env.prod")).expect("read"),
        non_utf8
    );
}

#[test]
fn challenge_multi_recipient_all_types_and_tampered_ciphertext() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let age_key = write_age_key(keys.path(), "age.key", &age_id);
    let (ed_priv, ed_pub) = generate_ssh_key(keys.path(), "id_ed25519", "ed25519", None);
    let (rsa_priv, rsa_pub) = generate_ssh_key(keys.path(), "id_rsa", "rsa", Some("2048"));

    save_config(
        repo.path(),
        "dev",
        &[
            ("age_user", &age_pub),
            ("ed_user", &ed_pub),
            ("rsa_user", &rsa_pub),
        ],
    );

    let canonical = b"DB_PASS=multi_recipient_secret_777\n";
    fs::write(repo.path().join(".env"), canonical).expect("write .env");

    envcrew_cmd(repo.path())
        .arg("lock")
        .assert()
        .success()
        .stdout(predicate::str::contains("3 recipients"));

    // Every recipient (age1, ssh-ed25519, ssh-rsa) can unlock cleanly via CLI
    for key_path in [&age_key, &ed_priv, &rsa_priv] {
        fs::remove_file(repo.path().join(".env")).expect("remove .env");
        envcrew_cmd(repo.path())
            .args(["unlock", "--identity"])
            .arg(key_path)
            .assert()
            .success();
        assert_eq!(fs::read(repo.path().join(".env")).expect("read"), canonical);
    }

    // Tampered / corrupt .env.enc must fail cleanly and never delete/corrupt local .env
    let local_env = b"LOCAL_UNSAVED=must_survive_tamper\n";
    fs::write(repo.path().join(".env"), local_env).expect("write local .env");

    let original_enc = fs::read_to_string(repo.path().join(".env.enc")).expect("read .env.enc");
    let mut lines: Vec<String> = original_enc.lines().map(str::to_string).collect();
    let last_body_idx = lines.len().saturating_sub(2);
    let corrupted_char = if lines[last_body_idx].starts_with('A') {
        'B'
    } else {
        'A'
    };
    lines[last_body_idx].replace_range(0..1, &corrupted_char.to_string());
    fs::write(
        repo.path().join(".env.enc"),
        format!("{}\n", lines.join("\n")),
    )
    .expect("write tampered .env.enc");

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&age_key)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("error:")
                .and(predicate::str::contains("multi_recipient_secret_777").not()),
        );
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), local_env);

    // Completely garbage .env.enc also preserves local .env
    fs::write(repo.path().join(".env.enc"), "not-an-age-file\n").expect("write garbage .env.enc");
    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&age_key)
        .assert()
        .code(1);
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), local_env);
}

#[cfg(unix)]
#[test]
fn challenge_unlock_refuses_symlinks_and_dangling_symlinks() {
    use std::os::unix::fs::symlink;

    let repo = TempDir::new().expect("repo tempdir");
    let outside = TempDir::new().expect("outside tempdir");
    let keys = TempDir::new().expect("keys tempdir");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let age_key = write_age_key(keys.path(), "alice.age", &age_id);

    save_config(repo.path(), "dev", &[("alice", &age_pub)]);
    fs::write(repo.path().join(".env"), b"KEY=val\n").expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    fs::remove_file(repo.path().join(".env")).expect("remove .env");

    // 1. Existing symlinked .env (even with --force)
    let outside_target = outside.path().join("victim.env");
    fs::write(&outside_target, b"VICTIM=keep\n").expect("write victim");
    symlink(&outside_target, repo.path().join(".env")).expect("symlink .env");

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&age_key)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));
    assert_eq!(fs::read(&outside_target).expect("read"), b"VICTIM=keep\n");

    // 2. Dangling symlinked .env
    fs::remove_file(repo.path().join(".env")).expect("remove symlink");
    let missing_outside = outside.path().join("does_not_exist.env");
    symlink(&missing_outside, repo.path().join(".env")).expect("dangling symlink .env");

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&age_key)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));
    assert!(!missing_outside.exists());
}

#[test]
fn challenge_envcrew_identity_invalid_paths_and_cli_override() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");
    let fake_home = TempDir::new().expect("fake home");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let age_key = write_age_key(keys.path(), "alice.age", &age_id);

    fs::create_dir_all(fake_home.path().join(".ssh")).expect("mkdir .ssh");
    let (_ed_priv, ed_pub) = generate_ssh_key(
        &fake_home.path().join(".ssh"),
        "id_ed25519",
        "ed25519",
        None,
    );

    save_config(repo.path(), "dev", &[("alice", &age_pub), ("ed", &ed_pub)]);
    let raw_env = b"TOKEN=identity_precedence_secret\n";
    fs::write(repo.path().join(".env"), raw_env).expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    fs::remove_file(repo.path().join(".env")).expect("remove .env");

    // 1. ENVCREW_IDENTITY set to invalid file path must fail without falling back to HOME/.ssh
    let missing_env_key = keys.path().join("missing_from_env.key");
    let err = run_in_with_home(
        repo.path(),
        Some(fake_home.path()),
        None,
        "dev",
        None,
        false,
    );
    assert!(
        err.is_ok(),
        "sanity check: HOME/.ssh/id_ed25519 works without ENVCREW_IDENTITY"
    );
    fs::remove_file(repo.path().join(".env")).expect("remove .env");

    let mut cmd = envcrew_cmd(repo.path());
    cmd.env(crypto::ENVCREW_IDENTITY_VAR, &missing_env_key)
        .arg("unlock");
    #[cfg(unix)]
    cmd.env("HOME", fake_home.path());
    cmd.assert()
        .code(1)
        .stderr(predicate::str::contains("error:"));
    assert!(!repo.path().join(".env").exists());

    // 2. ENVCREW_IDENTITY set to malformed inline AGE-SECRET-KEY-1... fails without leaking value
    let bogus_inline = "AGE-SECRET-KEY-1INVALIDSECRETKEYSHOULDNOTLEAK";
    envcrew_cmd(repo.path())
        .env(crypto::ENVCREW_IDENTITY_VAR, bogus_inline)
        .arg("unlock")
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("error:").and(predicate::str::contains(bogus_inline).not()),
        );

    // 3. Explicit --identity <valid_key> overrides invalid/wrong ENVCREW_IDENTITY
    envcrew_cmd(repo.path())
        .env(crypto::ENVCREW_IDENTITY_VAR, &missing_env_key)
        .args(["unlock", "--identity"])
        .arg(&age_key)
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);

    // 4. ENVCREW_IDENTITY="" (empty) falls back cleanly to HOME/.ssh via run_in_with_home
    // (tested via CLI on Unix in tc_07_02_unlock_via_home_ssh_and_empty_env_fallback_unix)
    fs::remove_file(repo.path().join(".env")).expect("remove .env");
    envcrew_cmd(repo.path())
        .env(
            crypto::ENVCREW_IDENTITY_VAR,
            age_id.to_string().expose_secret(),
        )
        .arg("unlock")
        .assert()
        .success();
    assert_eq!(fs::read(repo.path().join(".env")).expect("read"), raw_env);
}

#[test]
fn challenge_lock_malformed_env_syntax_no_leak_and_tmp_cleanup() {
    let repo = TempDir::new().expect("repo tempdir");
    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    save_config(repo.path(), "dev", &[("alice", &age_pub)]);

    // Pre-existing .env.enc and .env.example must remain intact when syntax fails
    fs::write(repo.path().join(".env.enc"), b"OLD_ENC").expect("write old enc");
    fs::write(repo.path().join(".env.example"), b"OLD_EX=\n").expect("write old ex");

    let secret = "SUPER_SECRET_SHOULD_NEVER_LEAK_ON_PARSE_ERROR";
    for bad_env in [
        format!("API_KEY=\"{secret}\n"),
        format!("MISSING_EQUALS_{secret}\n"),
        format!("123BAD={secret}\n"),
        format!("={secret}\n"),
    ] {
        fs::write(repo.path().join(".env"), bad_env).expect("write bad .env");
        envcrew_cmd(repo.path())
            .arg("lock")
            .assert()
            .code(1)
            .stderr(predicate::str::contains("line 1").and(predicate::str::contains(secret).not()));

        assert_eq!(
            fs::read(repo.path().join(".env.enc")).expect("read"),
            b"OLD_ENC"
        );
        assert_eq!(
            fs::read(repo.path().join(".env.example")).expect("read"),
            b"OLD_EX=\n"
        );
        assert!(!repo.path().join(".env.enc.tmp").exists());
        assert!(!repo.path().join(".env.example.tmp").exists());
    }
}

#[test]
fn challenge_lock_rejects_tampered_config_disallowed_recipient() {
    let repo = TempDir::new().expect("repo tempdir");
    let bad_toml = "\
version = 1

[recipients]
evil = \"age1plugin1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw\"

[env.dev]
file = \".env\"
encrypted = \".env.enc\"
example = \".env.example\"
recipients = [\"evil\"]
";
    fs::write(repo.path().join(".envcrew.toml"), bad_toml).expect("write bad toml");
    fs::write(repo.path().join(".env"), b"KEY=val\n").expect("write .env");

    envcrew_cmd(repo.path())
        .arg("lock")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("error:"));
    assert!(!repo.path().join(".env.enc").exists());
    assert!(!repo.path().join(".env.enc.tmp").exists());
}

#[cfg(unix)]
#[test]
fn challenge_lock_refuses_symlinked_tmp_file() {
    use std::os::unix::fs::symlink;

    let repo = TempDir::new().expect("repo tempdir");
    let outside = TempDir::new().expect("outside tempdir");
    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    save_config(repo.path(), "dev", &[("alice", &age_pub)]);

    fs::write(repo.path().join(".env"), b"KEY=secret\n").expect("write .env");
    let victim = outside.path().join("victim_tmp");
    fs::write(&victim, b"UNTOUCHED").expect("write victim");
    symlink(&victim, repo.path().join(".env.enc.tmp")).expect("symlink .env.enc.tmp");

    envcrew_cmd(repo.path())
        .arg("lock")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));
    assert_eq!(fs::read(&victim).expect("read victim"), b"UNTOUCHED");
    assert!(!repo.path().join(".env.enc").exists());
}

#[test]
fn tc_11_02_init_add_seed_trust_and_lock_prints_fingerprints_without_prompting() {
    let repo = TempDir::new().expect("repo tempdir");
    let alice = age::x25519::Identity::generate().to_public().to_string();
    let bob = age::x25519::Identity::generate().to_public().to_string();

    envcrew_cmd(repo.path())
        .args(["init", "--key", &alice, "--name", "alice", "--yes"])
        .assert()
        .success();
    envcrew_cmd(repo.path())
        .args(["add", &bob, "--name", "bob", "--yes"])
        .assert()
        .success();
    fs::write(repo.path().join(".env"), "API_KEY=secret_value\n").expect("write .env");

    let alice_fp = crypto::compute_fingerprint(&alice).expect("alice fp");
    let bob_fp = crypto::compute_fingerprint(&bob).expect("bob fp");

    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin("")
        .assert()
        .success()
        .stdout(
            predicate::str::contains(format!("alice ({alice_fp})"))
                .and(predicate::str::contains(format!("bob ({bob_fp})")))
                .and(predicate::str::contains("[y/N]").not()),
        )
        .stderr(predicate::str::contains("untrusted").not());
}

#[test]
fn tc_12_01_lock_scrubs_commented_assignments_and_inline_comments_by_default() {
    let repo = TempDir::new().expect("repo tempdir");
    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    save_config(repo.path(), "dev", &[("alice", &age_pub)]);

    let raw_env = "\
# Service configuration\n\
# OLD_STRIPE=sk_live_OLDSECRET\n\
  # export DB_PW=hunter2 # legacy password\n\
# Docs: https://example.com/?a=1\n\
PORT=8080 # HTTP listen port\n\
API=abc # prev: sk_live_PREV\n";
    fs::write(repo.path().join(".env"), raw_env).expect("write .env");

    // 1. Default `envcrew lock` scrubs commented assignments AND strips inline comments.
    envcrew_cmd(repo.path()).arg("lock").assert().success();

    let default_example =
        fs::read_to_string(repo.path().join(".env.example")).expect("read .env.example");
    assert_eq!(
        default_example,
        "\
# Service configuration\n\
# OLD_STRIPE=\n\
  # export DB_PW=\n\
# Docs: https://example.com/?a=1\n\
PORT=\n\
API=\n"
    );
    for leaked in [
        "sk_live_OLDSECRET",
        "hunter2",
        "legacy password",
        "8080",
        "HTTP listen port",
        "abc",
        "sk_live_PREV",
    ] {
        assert!(
            !default_example.contains(leaked),
            "default .env.example leaked `{leaked}`"
        );
    }

    // 2. `--keep-inline-comments` retains assignment inline comments while STILL scrubbing
    //    commented-out assignments.
    envcrew_cmd(repo.path())
        .args(["lock", "--keep-inline-comments"])
        .assert()
        .success();

    let opt_in_example =
        fs::read_to_string(repo.path().join(".env.example")).expect("read opt-in .env.example");
    assert_eq!(
        opt_in_example,
        "\
# Service configuration\n\
# OLD_STRIPE=\n\
  # export DB_PW=\n\
# Docs: https://example.com/?a=1\n\
PORT= # HTTP listen port\n\
API= # prev: sk_live_PREV\n"
    );
    assert!(!opt_in_example.contains("sk_live_OLDSECRET"));
    assert!(!opt_in_example.contains("hunter2"));
    assert!(!opt_in_example.contains("8080"));
    assert!(!opt_in_example.contains("abc"));

    // Encrypted .env.enc still decrypts to exact original .env.
    let enc_bytes = fs::read(repo.path().join(".env.enc")).expect("read .env.enc");
    let decrypted = crypto::decrypt_bytes(&enc_bytes, &age_id).expect("decrypt");
    assert_eq!(decrypted.as_slice(), raw_env.as_bytes());
}

#[test]
fn tc_12_02_lock_warns_line_number_on_suspicious_comment_without_leaking_secret() {
    let repo = TempDir::new().expect("repo tempdir");
    let age_pub = age::x25519::Identity::generate().to_public().to_string();
    save_config(repo.path(), "dev", &[("alice", &age_pub)]);

    let raw_env = "\
APP_ENV=dev\n\
# token sk_live_123456789\n\
API_KEY=prod_secret_987\n";
    fs::write(repo.path().join(".env"), raw_env).expect("write .env");

    let assert = envcrew_cmd(repo.path())
        .arg("lock")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("warning:")
                .and(predicate::str::contains("2"))
                .and(predicate::str::contains("sk_live_123456789").not())
                .and(predicate::str::contains("sk_live_").not())
                .and(predicate::str::contains("prod_secret_987").not()),
        );
    let out = assert.get_output();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("sk_live_123456789"));
    assert!(!stdout.contains("sk_live_"));
    assert!(!stdout.contains("prod_secret_987"));
}

#[test]
fn tc_13_02_lock_and_unlock_leave_no_envcrew_tmp_and_enforce_0600() {
    let repo = TempDir::new().expect("repo tempdir");
    let keys = TempDir::new().expect("keys tempdir");
    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();
    let key_path = write_age_key(keys.path(), "alice.age", &age_id);
    save_config(repo.path(), "dev", &[("alice", &age_pub)]);

    fs::write(repo.path().join(".env"), "API_KEY=atomic_secret\n").expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    assert!(!repo.path().join(".env.enc.envcrew-tmp").exists());
    assert!(!repo.path().join(".env.example.envcrew-tmp").exists());

    // Loosen .env permissions & replace contents, then `unlock --force` replaces atomically with 0600.
    fs::write(repo.path().join(".env"), "API_KEY=stale\n").expect("write stale");
    #[cfg(unix)]
    set_mode_0644(&repo.path().join(".env"));

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&key_path)
        .assert()
        .success();

    assert_eq!(
        fs::read_to_string(repo.path().join(".env")).expect("read .env"),
        "API_KEY=atomic_secret\n"
    );
    assert!(!repo.path().join(".env.envcrew-tmp").exists());
    #[cfg(unix)]
    assert_eq!(file_mode(&repo.path().join(".env")), 0o600);
}

#[test]
fn tc_15_02_lock_yes_trust_fingerprint_and_key_changed_guards() {
    let repo = TempDir::new().expect("repo");
    let alice = age::x25519::Identity::generate().to_public().to_string();
    let alice_fp = crypto::compute_fingerprint(&alice).expect("alice fp");
    let alice_new = age::x25519::Identity::generate().to_public().to_string();
    let alice_new_fp = crypto::compute_fingerprint(&alice_new).expect("alice new fp");
    let bob = age::x25519::Identity::generate().to_public().to_string();
    let bob_fp = crypto::compute_fingerprint(&bob).expect("bob fp");
    let wrong_fp = "SHA256:0000000000000000000000000000000000000000000";

    envcrew_cmd(repo.path())
        .args(["init", "--key", &alice, "--name", "alice", "--yes"])
        .assert()
        .success();
    fs::write(repo.path().join(".env"), "API_KEY=guard_secret\n").expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    let enc_path = repo.path().join(".env.enc");

    // 1. Inject new recipient `bob` in `.envcrew.toml`.
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.upsert_recipient("dev", "bob", &bob)
        .expect("upsert bob");
    cfg.save_to_dir(repo.path()).expect("save");
    let before_new = fs::read(&enc_path).expect("read .env.enc");

    // `--yes` alone refuses `New`.
    envcrew_cmd(repo.path())
        .args(["lock", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("bob").and(predicate::str::contains(&bob_fp)));
    assert_eq!(fs::read(&enc_path).expect("read"), before_new);

    // Mismatched `--trust-fingerprint` refuses `New`.
    envcrew_cmd(repo.path())
        .args(["lock", "--yes", "--trust-fingerprint", wrong_fp])
        .assert()
        .code(1);
    assert_eq!(fs::read(&enc_path).expect("read"), before_new);

    // Matching `--trust-fingerprint` approves `New`.
    envcrew_cmd(repo.path())
        .args(["lock", "--yes", "--trust-fingerprint", &bob_fp])
        .assert()
        .success()
        .stdout(predicate::str::contains("Locked `dev`"));
    assert_ne!(fs::read(&enc_path).expect("read"), before_new);

    // 2. Key swap on `alice` (`KeyChanged`).
    let mut cfg_swap = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg_swap
        .upsert_recipient("dev", "alice", &alice_new)
        .expect("swap alice");
    cfg_swap.save_to_dir(repo.path()).expect("save");
    let before_swap = fs::read(&enc_path).expect("read .env.enc");

    // `--yes` refuses `KeyChanged` and prints `KEY CHANGED` (`was:` / `now:`).
    envcrew_cmd(repo.path())
        .args(["lock", "--yes"])
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("KEY CHANGED")
                .and(predicate::str::contains("was:"))
                .and(predicate::str::contains("now:"))
                .and(predicate::str::contains(&alice_fp))
                .and(predicate::str::contains(&alice_new_fp)),
        );
    assert_eq!(fs::read(&enc_path).expect("read"), before_swap);

    // Mismatched `--trust-fingerprint` refuses `KeyChanged`.
    envcrew_cmd(repo.path())
        .args(["lock", "--yes", "--trust-fingerprint", wrong_fp])
        .assert()
        .code(1);
    assert_eq!(fs::read(&enc_path).expect("read"), before_swap);

    // Interactive `"y\n"` and EOF must be rejected for `KeyChanged`.
    for rejected in ["y\n", ""] {
        envcrew_cmd(repo.path())
            .arg("lock")
            .write_stdin(rejected)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("KEY CHANGED"));
        assert_eq!(fs::read(&enc_path).expect("read"), before_swap);
    }

    // Typing `"alice\n"` confirms `KeyChanged`.
    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin("alice\n")
        .assert()
        .success()
        .stdout(predicate::str::contains("Locked `dev`"));
    assert_ne!(fs::read(&enc_path).expect("read"), before_swap);

    // Subsequent lock needs no prompt.
    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin("")
        .assert()
        .success()
        .stderr(predicate::str::contains("KEY CHANGED").not());

    // `--trust-fingerprint` also approves a `KeyChanged` non-interactively.
    let alice_third = age::x25519::Identity::generate().to_public().to_string();
    let alice_third_fp = crypto::compute_fingerprint(&alice_third).expect("fp3");
    let mut cfg_swap2 = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg_swap2
        .upsert_recipient("dev", "alice", &alice_third)
        .expect("swap2");
    cfg_swap2.save_to_dir(repo.path()).expect("save");

    envcrew_cmd(repo.path())
        .args(["lock", "--yes", "--trust-fingerprint", &alice_third_fp])
        .assert()
        .success()
        .stderr(predicate::str::contains("KEY CHANGED"));
}

#[test]
fn tc_15_02_lock_external_removed_recipient_lockout_guard() {
    let repo = TempDir::new().expect("repo");
    let alice = age::x25519::Identity::generate().to_public().to_string();
    let lead = age::x25519::Identity::generate().to_public().to_string();
    let lead_fp = crypto::compute_fingerprint(&lead).expect("lead fp");
    let bob = age::x25519::Identity::generate().to_public().to_string();
    let bob_fp = crypto::compute_fingerprint(&bob).expect("bob fp");

    envcrew_cmd(repo.path())
        .args(["init", "--key", &alice, "--name", "alice", "--yes"])
        .assert()
        .success();
    envcrew_cmd(repo.path())
        .args(["add", &lead, "--name", "lead", "--yes"])
        .assert()
        .success();
    envcrew_cmd(repo.path())
        .args(["add", &bob, "--name", "bob", "--yes"])
        .assert()
        .success();

    fs::write(repo.path().join(".env"), "API_KEY=lockout_guard\n").expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    let enc_path = repo.path().join(".env.enc");
    let before = fs::read(&enc_path).expect("read .env.enc");

    // Simulate external removal of `lead` from `.envcrew.toml` (without `envcrew remove`).
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.remove_recipient("lead", "dev", false)
        .expect("remove lead in config only");
    cfg.save_to_dir(repo.path()).expect("save");

    // `n\n` and EOF abort before re-encrypting.
    for decline in ["n\n", ""] {
        envcrew_cmd(repo.path())
            .arg("lock")
            .write_stdin(decline)
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains("lead")
                    .and(predicate::str::contains(&lead_fp))
                    .and(predicate::str::contains("self-lockout"))
                    .and(predicate::str::contains("aborted")),
            );
        assert_eq!(fs::read(&enc_path).expect("read"), before);
    }

    // Interactive `y\n` confirms removal and prunes `lead` from local trust.
    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin("y\n")
        .assert()
        .success()
        .stderr(predicate::str::contains("lead"));
    assert_ne!(fs::read(&enc_path).expect("read"), before);

    // Subsequent lock runs cleanly without repeating warning.
    envcrew_cmd(repo.path())
        .arg("lock")
        .write_stdin("")
        .assert()
        .success()
        .stderr(predicate::str::contains("lead").not());

    // Simulate external removal of `bob` and confirm `--yes` acknowledges `Removed`.
    let mut cfg2 = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg2.remove_recipient("bob", "dev", false)
        .expect("remove bob in config only");
    cfg2.save_to_dir(repo.path()).expect("save");

    envcrew_cmd(repo.path())
        .args(["lock", "--yes"])
        .assert()
        .success()
        .stderr(predicate::str::contains("bob").and(predicate::str::contains(&bob_fp)));
}

#[test]
fn tc_15_02_unlock_pinned_paths_guard_vs_stateless_ci() {
    let keys = TempDir::new().expect("keys");
    let alice_id = age::x25519::Identity::generate();
    let alice_pub = alice_id.to_public().to_string();
    let alice_key = write_age_key(keys.path(), "alice.age", &alice_id);

    // 1. Stateless CI: no prior `trusted.toml` record -> `unlock --force` & non-TTY `unlock`
    //    succeed with zero friction.
    let stateless_repo = TempDir::new().expect("stateless");
    let mut cfg_ci = EnvcrewConfig::default();
    cfg_ci
        .upsert_recipient("dev", "alice", &alice_pub)
        .expect("upsert");
    cfg_ci.save_to_dir(stateless_repo.path()).expect("save");
    let ct = crypto::encrypt_armored(
        b"CI_SECRET=stateless_ok\n",
        std::slice::from_ref(&alice_pub),
    )
    .expect("encrypt");
    fs::write(stateless_repo.path().join(".env.enc"), &ct).expect("write .env.enc");

    envcrew_cmd(stateless_repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&alice_key)
        .write_stdin("")
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(stateless_repo.path().join(".env")).expect("read .env"),
        "CI_SECRET=stateless_ok\n"
    );

    // 2. Local repo with pinned paths from `lock`: mutating `file` or `encrypted` in
    //    `.envcrew.toml` must block `unlock --force` and non-TTY EOF before touching files.
    let repo = TempDir::new().expect("repo");
    envcrew_cmd(repo.path())
        .args(["init", "--key", &alice_pub, "--name", "alice", "--yes"])
        .assert()
        .success();
    fs::write(repo.path().join(".env"), "APP_SECRET=pinned_paths_ok\n").expect("write .env");
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    fs::remove_file(repo.path().join(".env")).expect("remove .env");

    // Mutate `profile.file` to `.env.hijacked`.
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.env.get_mut("dev").expect("dev").file = PathBuf::from(".env.hijacked");
    cfg.save_to_dir(repo.path()).expect("save");

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&alice_key)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains(".env.hijacked")
                .and(predicate::str::contains("envcrew trust")),
        );
    assert!(!repo.path().join(".env.hijacked").exists());

    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&alice_key)
        .write_stdin("")
        .assert()
        .code(1)
        .stderr(predicate::str::contains(".env.hijacked"));
    assert!(!repo.path().join(".env.hijacked").exists());

    // Interactive `y\n` confirms changed path and writes `.env.hijacked`.
    envcrew_cmd(repo.path())
        .args(["unlock", "--identity"])
        .arg(&alice_key)
        .write_stdin("y\n")
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.hijacked")).expect("read hijacked"),
        "APP_SECRET=pinned_paths_ok\n"
    );

    // Mutate `profile.encrypted` to a non-existent `.env.evil.enc`:
    // pinned-path check must trigger BEFORE attempting to read `.env.evil.enc`.
    let mut cfg_enc = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg_enc.env.get_mut("dev").expect("dev").file = PathBuf::from(".env");
    cfg_enc.env.get_mut("dev").expect("dev").encrypted = PathBuf::from(".env.evil.enc");
    cfg_enc.save_to_dir(repo.path()).expect("save");

    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&alice_key)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains(".env.evil.enc")
                .and(predicate::str::contains("envcrew trust"))
                .and(predicate::str::contains("not found").not()),
        );
}

/// Repository with one recipient and `edit` applied to its `dev` profile.
struct DevRepo {
    root: TempDir,
    _keys: TempDir,
    id: age::x25519::Identity,
    key_path: PathBuf,
}

impl DevRepo {
    fn new(edit: impl FnOnce(&mut EnvProfile)) -> Self {
        let root = TempDir::new().expect("repo tempdir");
        let keys = TempDir::new().expect("keys tempdir");
        let id = age::x25519::Identity::generate();
        let key_path = write_age_key(keys.path(), "alice.age", &id);
        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "alice", &id.to_public().to_string())
            .expect("upsert recipient");
        edit(cfg.env.get_mut("dev").expect("dev profile"));
        cfg.save_to_dir(root.path()).expect("save .envcrew.toml");
        trust_all(root.path(), &cfg);
        Self {
            root,
            _keys: keys,
            id,
            key_path,
        }
    }

    fn with_local_keys() -> Self {
        Self::new(|profile| {
            profile.local_keys = vec!["DB_PASSWORD".into(), "MULTI_LOCAL".into()];
        })
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.root.path().join(name), text).expect("write file");
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.root.path().join(name)).expect("read file")
    }

    fn lock(&self, args: &[&str]) -> assert_cmd::assert::Assert {
        envcrew_cmd(self.root.path())
            .arg("lock")
            .args(args)
            .assert()
    }

    /// Runs without stdin, so any prompt aborts the command.
    fn unlock(&self, args: &[&str]) -> assert_cmd::assert::Assert {
        envcrew_cmd(self.root.path())
            .args(["unlock", "--identity"])
            .arg(&self.key_path)
            .args(args)
            .assert()
    }

    fn check(&self) -> assert_cmd::assert::Assert {
        envcrew_cmd(self.root.path())
            .args(["check", "--ci"])
            .assert()
    }

    fn decrypted(&self) -> String {
        let enc = fs::read(self.root.path().join(".env.enc")).expect("read .env.enc");
        let plain = crypto::decrypt_bytes(&enc, &self.id).expect("decrypt");
        String::from_utf8(plain.to_vec()).expect("utf-8")
    }

    /// Replaces `.env.enc` as a teammate's `git push` would.
    fn push_shared(&self, text: &str) {
        let recipient = self.id.to_public().to_string();
        let enc = crypto::encrypt_armored(text.as_bytes(), &[recipient]).expect("encrypt");
        self.write(".env.enc", &enc);
    }
}

const LOCAL_KEYS_ENV: &str = "\
# Database\n\
export DB_PASSWORD='alice_pw'\n\
# DB_PASSWORD=alice_old_pw\n\
MULTI_LOCAL=\"alice_l1\n\
API_KEY=alice_l2\" # alice_note\n\
API_KEY=shared_1\n\
URL=postgres://app:${DB_PASSWORD}@localhost\n";

#[test]
fn tc_17_01_local_keys_never_encrypted_and_survive_unlock() {
    let repo = DevRepo::with_local_keys();
    repo.write(".env", LOCAL_KEYS_ENV);

    let out = repo.lock(&[]).success().get_output().clone();
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        printed.contains("DB_PASSWORD, MULTI_LOCAL"),
        "excluded names are shown: {printed}"
    );
    assert!(!printed.contains("alice_"), "values leaked: {printed}");

    assert_eq!(
        repo.decrypted(),
        "# Database\nAPI_KEY=shared_1\nURL=postgres://app:${DB_PASSWORD}@localhost\n"
    );
    assert_eq!(
        repo.read(".env.example"),
        "# Database\nexport DB_PASSWORD=\n# DB_PASSWORD=\nMULTI_LOCAL=\nAPI_KEY=\nURL=\n"
    );
    repo.check().success();

    // Unchanged, and local-only edits: no prompt and no rewrite.
    let edited = LOCAL_KEYS_ENV.replace("alice_pw", "alice_new_pw");
    for text in [
        LOCAL_KEYS_ENV.to_string(),
        edited.replace('\n', "\r\n"),
        edited.trim_end().to_string(),
        edited,
    ] {
        repo.write(".env", &text);
        repo.unlock(&[])
            .success()
            .stdout(predicate::str::contains("already up to date"));
        assert_eq!(repo.read(".env"), text);
    }

    // A shared update still asks first, then keeps the local values in place.
    repo.push_shared(&repo.decrypted().replace("shared_1", "shared_2"));
    repo.unlock(&[])
        .failure()
        .stderr(predicate::str::contains("`local_keys` values are kept"));
    assert!(repo.read(".env").contains("shared_1"));
    repo.unlock(&["--force"]).success();
    assert_eq!(
        repo.read(".env"),
        LOCAL_KEYS_ENV
            .replace("alice_pw", "alice_new_pw")
            .replace("shared_1", "shared_2")
    );
    repo.check().success();
    #[cfg(unix)]
    assert_eq!(file_mode(&repo.root.path().join(".env")), 0o600);
}

/// Regression (#64): a lone `\r` hid the local assignment after it from the parser.
#[test]
fn tc_17_01_bare_cr_does_not_share_local_keys() {
    let repo = DevRepo::with_local_keys();
    repo.write(".env", "API_KEY=shared_1\rDB_PASSWORD=alice_pw\n");
    repo.lock(&[]).success();
    assert_eq!(repo.decrypted(), "API_KEY=shared_1\n");
    assert!(repo.read(".env.example").contains("DB_PASSWORD="));

    // A teammate's pushed file cannot replace the local value either.
    repo.push_shared("API_KEY=shared_2\rDB_PASSWORD=pushed_pw\n");
    repo.unlock(&["--force"]).success();
    let env = repo.read(".env");
    assert!(env.contains("API_KEY=shared_2\n") && env.contains("DB_PASSWORD=alice_pw\n"));
    assert!(!env.contains("pushed_pw"));
}

#[test]
fn tc_17_01_fresh_clone_gets_empty_local_keys_and_a_note() {
    let repo = DevRepo::with_local_keys();
    // The locker has not set MULTI_LOCAL, yet everyone's key sets must match.
    repo.write(".env", "API_KEY=shared\nDB_PASSWORD=alice_pw\n");
    repo.lock(&[])
        .success()
        .stderr(predicate::str::contains("MULTI_LOCAL"));
    assert_eq!(
        repo.read(".env.example"),
        "API_KEY=\nDB_PASSWORD=\nMULTI_LOCAL=\n"
    );

    fs::remove_file(repo.root.path().join(".env")).expect("remove .env");
    repo.unlock(&[])
        .success()
        .stderr(predicate::str::contains("DB_PASSWORD, MULTI_LOCAL"));
    assert_eq!(
        repo.read(".env"),
        "API_KEY=shared\nDB_PASSWORD=\nMULTI_LOCAL=\n"
    );
    repo.check().success();
    repo.unlock(&[])
        .success()
        .stdout(predicate::str::contains("already up to date"));

    // A key that is merely unset is added without an overwrite prompt.
    repo.write(".env", "API_KEY=shared\nDB_PASSWORD=bob_pw");
    repo.unlock(&[]).success();
    assert_eq!(
        repo.read(".env"),
        "API_KEY=shared\nDB_PASSWORD=bob_pw\nMULTI_LOCAL=\n"
    );
}

#[test]
fn tc_17_01_unreadable_local_file_is_never_overwritten_or_leaked() {
    let repo = DevRepo::with_local_keys();
    repo.write(".env", LOCAL_KEYS_ENV);
    repo.lock(&[]).success();
    let before = repo.read(".env.enc");

    let broken = "API_KEY=1\nDB_PASSWORD='alice_pw\n";
    repo.write(".env", broken);
    for out in [
        repo.unlock(&["--force"]).failure(),
        repo.lock(&[]).failure(),
    ] {
        let stderr = String::from_utf8_lossy(&out.get_output().stderr).to_string();
        assert!(stderr.contains("line 2"), "{stderr}");
        assert!(!stderr.contains("alice_pw"), "{stderr}");
    }
    assert_eq!(repo.read(".env"), broken);
    assert_eq!(repo.read(".env.enc"), before);

    fs::write(repo.root.path().join(".env"), b"DB_PASSWORD=\xff\xfe\n").expect("write binary");
    repo.unlock(&["--force"])
        .failure()
        .stderr(predicate::str::contains("not valid UTF-8"));
}

#[test]
fn tc_17_01_local_keys_on_prod_are_refused_before_any_write() {
    let repo = TempDir::new().expect("repo");
    let config = |env: &str| {
        let key = age::x25519::Identity::generate().to_public().to_string();
        let text = format!(
            "version = 1\n[recipients]\na = \"{key}\"\n[env.{env}]\nfile = \".env.x\"\nencrypted = \".env.x.enc\"\nrecipients = [\"a\"]\nlocal_keys = [\"DB_PASSWORD\"]\n"
        );
        fs::write(repo.path().join(".envcrew.toml"), &text).expect("write config");
        trust_all(
            repo.path(),
            &EnvcrewConfig::from_toml_str(&text).unwrap_or_default(),
        );
    };
    fs::write(repo.path().join(".env.x"), "DB_PASSWORD=pw\nA=1\n").expect("write env");

    config("prod");
    envcrew_cmd(repo.path())
        .args(["lock", "--env", "prod"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("production"));
    assert!(!repo.path().join(".env.x.enc").exists());

    // No `example` path is configured here, so stripping cannot rely on one.
    config("product-demo");
    envcrew_cmd(repo.path())
        .args(["lock", "--env", "product-demo"])
        .assert()
        .success();
    assert!(repo.path().join(".env.x.enc").exists());
}

#[test]
fn tc_17_02_comment_warnings_and_strict_example_modes() {
    let input = "\
# --- Service ---\n\
# OPENAI sk-proj-abc\n\
# JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln\n\
# postgres://u:p4ss@h/db\n\
# prod db password is hunter2\n\
## Keys\n\
API_KEY=value_1 # was hunter2\n";
    let secrets = ["sk-proj", "eyJ", "p4ss", "hunter2", "value_1"];

    let repo = DevRepo::new(|_| {});
    repo.write(".env", input);
    let out = repo.lock(&[]).success().get_output().clone();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("line(s) 2, 3, 4 "), "{stderr}");
    for secret in secrets {
        assert!(!stderr.contains(secret), "{stderr}");
    }
    assert!(repo.read(".env.example").contains("hunter2"));

    let strict = DevRepo::new(|profile| profile.strict_example = true);
    strict.write(".env", input);
    for (repo, args) in [
        (&repo, &["--strip-comments"][..]),
        (&strict, &[][..]),
        (&strict, &["--keep-inline-comments"][..]),
    ] {
        repo.lock(args)
            .success()
            .stderr(predicate::str::contains("credential pattern").not());
        assert_eq!(
            repo.read(".env.example"),
            "# --- Service ---\n## Keys\nAPI_KEY=\n"
        );
        assert_eq!(repo.decrypted(), input, "only the example file changes");
    }
}

// TC-17-01: a push that drops a key from `local_keys` must not make the next
// `lock` encrypt the developer's own value unnoticed.
#[test]
fn tc_17_01_removed_local_key_needs_confirmation_before_lock() {
    let repo = DevRepo::with_local_keys();
    let set_local_keys = |keys: &[&str]| {
        let mut cfg = EnvcrewConfig::load_from_dir(repo.root.path()).expect("load");
        cfg.env.get_mut("dev").expect("dev").local_keys =
            keys.iter().map(|key| key.to_string()).collect();
        cfg.save_to_dir(repo.root.path()).expect("save");
    };
    let trust = |args: &[&str]| {
        envcrew_cmd(repo.root.path())
            .arg("trust")
            .args(args)
            .assert()
    };

    // This developer only ever ran `unlock`; that is enough to remember the list.
    repo.push_shared("API_KEY=shared\n");
    let mine = "API_KEY=shared\n# DB_PASSWORD=bob_old_pw\nMULTI_LOCAL=bob_pw\n";
    repo.write(".env", mine);
    repo.unlock(&["--force"]).success();
    let before = repo.read(".env.enc");
    let env_before = repo.read(".env");

    set_local_keys(&[]);
    for (args, answer) in [(&[][..], ""), (&[][..], "n\n"), (&["--yes"][..], "y\n")] {
        let out = envcrew_cmd(repo.root.path())
            .arg("lock")
            .args(args)
            .write_stdin(answer)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("DB_PASSWORD, MULTI_LOCAL"));
        let out = out.get_output();
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains("bob_"));
        }
        assert_eq!(repo.read(".env.enc"), before);
        assert_eq!(repo.read(".env"), env_before);
    }
    trust(&["--status"])
        .code(1)
        .stdout(predicate::str::contains("LOCAL KEY REMOVED"));

    // Keeping one key and confirming the other shares only the confirmed one.
    set_local_keys(&["DB_PASSWORD"]);
    envcrew_cmd(repo.root.path())
        .arg("lock")
        .write_stdin("y\n")
        .assert()
        .success();
    assert_eq!(repo.decrypted(), "API_KEY=shared\nMULTI_LOCAL=bob_pw\n");
    repo.lock(&["--yes"]).success();

    // `envcrew trust` approves the removal for scripts.
    set_local_keys(&[]);
    repo.lock(&["--yes"]).failure();
    trust(&["--yes"]).success();
    trust(&["--status"]).success();
    repo.lock(&["--yes"]).success();
}

// A removed key with no local value exposes nothing, so `lock` does not ask,
// but still remembers it in case a value is added later.
#[test]
fn tc_17_01_removed_local_key_without_value_is_still_remembered() {
    let repo = DevRepo::with_local_keys();
    repo.write(".env", "API_KEY=1\n");
    repo.lock(&[]).success();
    let mut cfg = EnvcrewConfig::load_from_dir(repo.root.path()).expect("load");
    cfg.env.get_mut("dev").expect("dev").local_keys.clear();
    cfg.save_to_dir(repo.root.path()).expect("save");
    repo.lock(&["--yes"]).success();
    repo.write(".env", "API_KEY=1\nDB_PASSWORD=mine\n");
    repo.lock(&["--yes"])
        .failure()
        .stderr(predicate::str::contains("DB_PASSWORD"));
}

/// Regression (#94): every way a local value used to reach a committed file.
#[test]
fn tc_17_01_comments_and_odd_quotes_do_not_share_local_values() {
    let separators = "invisible line separator";
    for (text, refused_with) in [
        ("# note\u{2028}DB_PASSWORD=alice_pw\n", Some(separators)),
        ("A=1 # note\u{2029}DB_PASSWORD=alice_pw\n", Some(separators)),
        ("DB_PASSWORD=`x\nalice_pw=2`\n", Some("backtick")),
        ("A=1 # DB_PASSWORD=alice_pw\n", Some("names a `local_keys`")),
        ("# old: DB_PASSWORD=alice_pw\n", None),
        ("# DB_PASSWORD: alice_pw\n", None),
        ("# DB_PASSWORD='a\n\n# alice_pw'\n", None),
        ("# A='x\n# DB_PASSWORD='alice_pw'\n", None),
    ] {
        let repo = DevRepo::with_local_keys();
        let text = format!("API_KEY=shared\n{text}");
        repo.write(".env", &text);
        let result = repo.lock(&["--keep-inline-comments"]);
        let result = match refused_with {
            Some(reason) => result
                .failure()
                .stderr(predicate::str::contains(reason).and(predicate::str::contains("line 2"))),
            None => result.success(),
        };
        let out = result.get_output();
        for stream in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(stream).contains("alice_pw"));
        }
        if refused_with.is_some() {
            assert!(!repo.root.path().join(".env.enc").exists());
            assert!(!repo.root.path().join(".env.example").exists());
            continue;
        }
        assert!(!repo.decrypted().contains("alice_pw"), "{text:?}");
        assert!(!repo.read(".env.example").contains("alice_pw"), "{text:?}");
        // The comment stays in the developer's own file.
        repo.unlock(&[]).success();
        assert!(repo.read(".env").starts_with(&text), "{text:?}");
    }
}

// TC-17-02 / #94: kept inline comments get the credential warning too.
#[test]
fn tc_17_02_kept_inline_comment_warns_about_credentials() {
    let repo = DevRepo::new(|_| {});
    repo.write(".env", "A=1\nB=2 # sk_live_abc\n");
    repo.lock(&[])
        .success()
        .stderr(predicate::str::contains("credential pattern").not());
    repo.lock(&["--keep-inline-comments"]).success().stderr(
        predicate::str::contains("line(s) 2 ").and(predicate::str::contains("sk_live").not()),
    );
}

// TC-17-02 / #94: a push that turns `strict_example` off must not publish
// comments unnoticed.
#[test]
fn tc_17_02_removed_strict_example_needs_confirmation() {
    let repo = DevRepo::new(|profile| profile.strict_example = true);
    let set_strict = |strict: bool| {
        let mut cfg = EnvcrewConfig::load_from_dir(repo.root.path()).expect("load");
        cfg.env.get_mut("dev").expect("dev").strict_example = strict;
        cfg.save_to_dir(repo.root.path()).expect("save");
    };
    let run = |command: &str, args: &[&str], answer: &str| {
        envcrew_cmd(repo.root.path())
            .arg(command)
            .args(args)
            .write_stdin(answer.to_string())
            .assert()
    };

    // Having only run `unlock` is enough to remember the setting.
    repo.push_shared("A=1\n");
    repo.unlock(&[]).success();
    set_strict(false);

    // Nothing to publish: no question, but the setting stays remembered.
    run("lock", &["--yes"], "").success();
    repo.write(".env", "# db password is hunter2\nA=1\n");
    let example = repo.read(".env.example");
    for (args, answer) in [(&[][..], ""), (&[][..], "n\n"), (&["--yes"][..], "y\n")] {
        run("lock", args, answer).code(1).stderr(
            predicate::str::contains("strict_example")
                .and(predicate::str::contains("hunter2").not()),
        );
        assert_eq!(repo.read(".env.example"), example);
    }
    run("lock", &["--yes", "--strip-comments"], "").success();
    run("trust", &["--status"], "")
        .code(1)
        .stdout(predicate::str::contains("STRICT EXAMPLE REMOVED"));

    run("lock", &[], "y\n").success();
    assert!(repo.read(".env.example").contains("hunter2"));
    run("lock", &["--yes"], "").success();

    // `envcrew trust` approves the removal for scripts.
    set_strict(true);
    run("lock", &["--yes"], "").success();
    set_strict(false);
    run("lock", &["--yes"], "").failure();
    run("trust", &["--yes"], "").success();
    run("trust", &["--status"], "").success();
    run("lock", &["--yes"], "").success();
}

// TC-13-02
#[test]
fn lock_and_unlock_remove_plaintext_left_by_a_crash() {
    let repo = TempDir::new().expect("repo");
    let keys = TempDir::new().expect("keys");
    let id = age::x25519::Identity::generate();
    let key_path = write_age_key(keys.path(), "alice.age", &id);
    save_config(
        repo.path(),
        "dev",
        &[("alice", &id.to_public().to_string())],
    );
    fs::write(repo.path().join(".env"), "API_KEY=secret\n").expect("write .env");
    let leftover = repo.path().join(".env.envcrew-tmp-1-2");
    let leave_by_crash = || {
        let file = fs::File::create(&leftover).expect("create");
        let hour_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        file.set_modified(hour_ago).expect("mtime");
    };

    leave_by_crash();
    envcrew_cmd(repo.path()).arg("lock").assert().success();
    assert!(!leftover.exists());

    leave_by_crash();
    envcrew_cmd(repo.path())
        .args(["unlock", "--force", "--identity"])
        .arg(&key_path)
        .assert()
        .success();
    assert!(!leftover.exists());
}
