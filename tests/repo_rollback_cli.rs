//! Black-box acceptance & regression tests for GitHub Issues #91 and #106:
//! - #91: `envcrew-v2` repository-bound signature namespace (`repo_id`, `ENVCREW_REPO_ID`,
//!   `init --new-repo-id`, `trust` repo ID lifecycle, `v1` transition, multi-project isolation)
//! - #106: rollback & equivocation protection (`envcrew-v2:<repo_id>:<env>:<n>`,
//!   `last_verified`, `ENVCREW_MIN_VERSION`, `unlock --allow-older`, `trust --reset-version`,
//!   `u64::MAX` overflow refusal)
//!
//! 100% offline with ephemeral `ssh-ed25519` keys and isolated `TempDir` sandboxes.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use envcrew::commands::trust::{run_in_with_options_and_io as trust_run_in, SignerPolicyUpdate};
use envcrew::commands::unlock::run_in_with_all_options_and_io as unlock_run_in;
use envcrew::config::{generate_repo_id, ConfigError, EnvcrewConfig, REPO_ID_LEN};
use envcrew::signing::{
    ciphertext_sha256_hex, CiphertextSigner, ENVCREW_ALLOWED_SIGNERS_VAR, ENVCREW_MIN_VERSION_VAR,
    ENVCREW_REPO_ID_VAR, MAX_SIGNATURE_VERSION,
};
use envcrew::trust::{
    canonical_repo_key, load_trusted_repo_id, load_verified_version, trust_store_path, TrustError,
    TrustStore, ENVCREW_CONFIG_DIR_VAR,
};
use envcrew::{config, crypto, trust};
use predicates::prelude::*;
use tempfile::TempDir;

struct Key {
    path: PathBuf,
    pub_path: PathBuf,
    public: String,
    fp: String,
}

fn keygen(dir: &Path, name: &str) -> Key {
    let path = dir.join(name);
    let status = StdCommand::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", name, "-f"])
        .arg(&path)
        .status()
        .expect("ssh-keygen on PATH");
    assert!(status.success(), "ssh-keygen failed for {name}");
    let pub_path = dir.path_buf_pub(name);
    let public = fs::read_to_string(&pub_path)
        .expect("read .pub")
        .trim()
        .to_string();
    let fp = crypto::compute_fingerprint(&public).expect("fingerprint");
    Key {
        path,
        pub_path,
        public,
        fp,
    }
}

trait PathExt {
    fn path_buf_pub(&self, name: &str) -> PathBuf;
}

impl PathExt for Path {
    fn path_buf_pub(&self, name: &str) -> PathBuf {
        self.join(format!("{name}.pub"))
    }
}

fn cmd_in(repo: &Path, home: &Path, cfg_dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary");
    cmd.current_dir(repo)
        .env("NO_COLOR", "1")
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", cfg_dir)
        .env(ENVCREW_CONFIG_DIR_VAR, cfg_dir)
        .env_remove("CI")
        .env_remove(crypto::ENVCREW_IDENTITY_VAR)
        .env_remove(ENVCREW_ALLOWED_SIGNERS_VAR)
        .env_remove(ENVCREW_REPO_ID_VAR)
        .env_remove(ENVCREW_MIN_VERSION_VAR);
    cmd
}

/// Initializes a repository via `envcrew init` (creating `.envcrew.toml` with a random `repo_id`)
/// with `prod` (and optional `staging`) environments using `aman` (`ssh-ed25519`), and trusts `prod`
/// in `cfg_dir`.
fn setup_signed_repo(
    repo: &Path,
    home: &Path,
    cfg_dir: &Path,
    aman: &Key,
    envs: &[&str],
) -> String {
    fs::create_dir_all(repo.join(".git")).expect("create .git");
    cmd_in(repo, home, cfg_dir)
        .args([
            "init",
            "--env",
            envs[0],
            "--key",
            aman.pub_path.to_str().expect("utf8"),
            "--name",
            "aman",
            "--yes",
        ])
        .assert()
        .success();

    let mut cfg = EnvcrewConfig::load_from_dir(repo).expect("load initialized config");
    let repo_id = cfg.repo_id.clone().expect("init must generate repo_id");
    assert_eq!(repo_id.len(), REPO_ID_LEN);

    for env_name in envs {
        cfg.upsert_recipient(env_name, "aman", &aman.public)
            .expect("upsert aman");
        cfg.env.get_mut(*env_name).expect("env").sign = true;
    }
    cfg.save_to_dir(repo).expect("save config");

    for env_name in envs {
        cmd_in(repo, home, cfg_dir)
            .args(["trust", "-e", env_name, "--yes"])
            .assert()
            .success();
    }
    repo_id
}

fn copy_pair(from_repo: &Path, to_repo: &Path, env_name: &str) {
    let enc_name = if env_name == "dev" {
        ".env.enc".to_string()
    } else {
        format!(".env.{env_name}.enc")
    };
    let sig_name = format!("{enc_name}.sig");
    fs::copy(from_repo.join(&enc_name), to_repo.join(&enc_name)).expect("copy enc");
    fs::copy(from_repo.join(&sig_name), to_repo.join(&sig_name)).expect("copy sig");
}

fn tamper_sig_namespace_bytes(sig_pem: &str, find: &[u8], replace: &[u8]) -> String {
    assert_eq!(find.len(), replace.len());
    let body: String = sig_pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let mut raw = BASE64_STANDARD.decode(body).expect("decode SSHSIG base64");
    let pos = raw
        .windows(find.len())
        .position(|w| w == find)
        .expect("namespace pattern must exist in SSHSIG blob");
    raw[pos..pos + find.len()].copy_from_slice(replace);
    let encoded = BASE64_STANDARD.encode(&raw);
    let mut out = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for chunk in encoded.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii"));
        out.push('\n');
    }
    out.push_str("-----END SSH SIGNATURE-----\n");
    out
}

#[test]
fn tc_91_01_cross_repo_replay_and_staging_to_prod_refused() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");

    let home_a = TempDir::new().expect("home_a");
    let cfg_a = home_a.path().join("cfg");
    let repo_a = TempDir::new().expect("repo_a");
    let repo_a_id = setup_signed_repo(
        repo_a.path(),
        home_a.path(),
        &cfg_a,
        &aman,
        &["prod", "staging"],
    );

    let home_b = TempDir::new().expect("home_b");
    let cfg_b = home_b.path().join("cfg");
    let repo_b = TempDir::new().expect("repo_b");
    let repo_b_id = setup_signed_repo(repo_b.path(), home_b.path(), &cfg_b, &aman, &["prod"]);
    assert_ne!(repo_a_id, repo_b_id);

    fs::write(repo_a.path().join(".env.prod"), "API_KEY=from_repo_a\n").expect("write a prod");
    fs::write(repo_a.path().join(".env.staging"), "API_KEY=from_staging\n")
        .expect("write a staging");
    for env_name in ["prod", "staging"] {
        cmd_in(repo_a.path(), home_a.path(), &cfg_a)
            .args(["lock", "-e", env_name, "--sign", "-i"])
            .arg(&aman.path)
            .assert()
            .success();
    }

    const REPO_B_PLAINTEXT: &str = "API_KEY=repo_b_untouched\n";
    fs::write(repo_b.path().join(".env.prod"), REPO_B_PLAINTEXT).expect("write b prod");
    cmd_in(repo_b.path(), home_b.path(), &cfg_b)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();

    // Replay Repo A's valid signed prod pair into Repo B (same signer & env name).
    copy_pair(repo_a.path(), repo_b.path(), "prod");

    // 1. Local trust store rejects cross-repo replay before decryption.
    cmd_in(repo_b.path(), home_b.path(), &cfg_b)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "does not match expected repository ID",
        ));
    assert_eq!(
        fs::read_to_string(repo_b.path().join(".env.prod")).expect("read .env.prod"),
        REPO_B_PLAINTEXT
    );

    // 2. Stateless CI (`ENVCREW_REPO_ID`) rejects cross-repo replay before decryption.
    let ci_cfg = TempDir::new().expect("ci_cfg");
    cmd_in(repo_b.path(), home_b.path(), ci_cfg.path())
        .env(ENVCREW_REPO_ID_VAR, &repo_b_id)
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "does not match expected repository ID",
        ));
    assert_eq!(
        fs::read_to_string(repo_b.path().join(".env.prod")).expect("read .env.prod"),
        REPO_B_PLAINTEXT
    );

    // 3. Same-repo cross-environment replay (`staging` -> `prod`) remains refused.
    fs::copy(
        repo_a.path().join(".env.staging.enc"),
        repo_a.path().join(".env.prod.enc"),
    )
    .expect("copy staging enc");
    fs::copy(
        repo_a.path().join(".env.staging.enc.sig"),
        repo_a.path().join(".env.prod.enc.sig"),
    )
    .expect("copy staging sig");
    cmd_in(repo_a.path(), home_a.path(), &cfg_a)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("possible replay"));
    assert_eq!(
        fs::read_to_string(repo_a.path().join(".env.prod")).expect("read a prod"),
        "API_KEY=from_repo_a\n"
    );
}

#[test]
fn tc_91_02_tampering_config_repo_id_and_lock_sign_mismatch_refused() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");

    let home_a = TempDir::new().expect("home_a");
    let cfg_a = home_a.path().join("cfg");
    let repo_a = TempDir::new().expect("repo_a");
    let repo_a_id = setup_signed_repo(repo_a.path(), home_a.path(), &cfg_a, &aman, &["prod"]);

    let home_b = TempDir::new().expect("home_b");
    let cfg_b = home_b.path().join("cfg");
    let repo_b = TempDir::new().expect("repo_b");
    let repo_b_id = setup_signed_repo(repo_b.path(), home_b.path(), &cfg_b, &aman, &["prod"]);

    fs::write(repo_a.path().join(".env.prod"), "DB=from_a\n").expect("write a");
    cmd_in(repo_a.path(), home_a.path(), &cfg_a)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();

    const B_PLAIN: &str = "DB=keep_b\n";
    fs::write(repo_b.path().join(".env.prod"), B_PLAIN).expect("write b");
    cmd_in(repo_b.path(), home_b.path(), &cfg_b)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    let orig_b_enc = fs::read(repo_b.path().join(".env.prod.enc")).expect("read b enc");
    let orig_b_sig = fs::read(repo_b.path().join(".env.prod.enc.sig")).expect("read b sig");

    // Attacker tampers `.envcrew.toml` in Repo B to claim Repo A's `repo_id` and replays Repo A's pair.
    let mut cfg = EnvcrewConfig::load_from_dir(repo_b.path()).expect("load b cfg");
    cfg.repo_id = Some(repo_a_id.clone());
    cfg.save_to_dir(repo_b.path()).expect("save tampered cfg");
    copy_pair(repo_a.path(), repo_b.path(), "prod");

    // Refused on unlock with saved trusted.toml.
    cmd_in(repo_b.path(), home_b.path(), &cfg_b)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("differs from trusted"));
    assert_eq!(
        fs::read_to_string(repo_b.path().join(".env.prod")).expect("read b plain"),
        B_PLAIN
    );

    // Refused on unlock in stateless CI (`ENVCREW_REPO_ID`).
    let ci_cfg = TempDir::new().expect("ci_cfg");
    cmd_in(repo_b.path(), home_b.path(), ci_cfg.path())
        .env(ENVCREW_REPO_ID_VAR, &repo_b_id)
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("differs from trusted"));
    assert_eq!(
        fs::read_to_string(repo_b.path().join(".env.prod")).expect("read b plain"),
        B_PLAIN
    );

    // Restore Repo B's original pair before testing `lock --sign` refusal.
    fs::write(repo_b.path().join(".env.prod.enc"), &orig_b_enc).expect("restore enc");
    fs::write(repo_b.path().join(".env.prod.enc.sig"), &orig_b_sig).expect("restore sig");

    // `lock --sign` refuses when `.envcrew.toml` repo_id differs from `trusted.toml`.
    cmd_in(repo_b.path(), home_b.path(), &cfg_b)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("differs from trusted"));
    assert_eq!(
        fs::read(repo_b.path().join(".env.prod.enc")).expect("enc"),
        orig_b_enc
    );
    assert_eq!(
        fs::read(repo_b.path().join(".env.prod.enc.sig")).expect("sig"),
        orig_b_sig
    );

    // `lock --sign` refuses when `.envcrew.toml` has no `repo_id` while `trusted.toml` has one.
    cfg.repo_id = None;
    cfg.save_to_dir(repo_b.path()).expect("save missing id");
    cmd_in(repo_b.path(), home_b.path(), &cfg_b)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("has no `repo_id`"));

    // `lock --sign` refuses when `ENVCREW_REPO_ID` differs from `.envcrew.toml`.
    let fresh_cfg = TempDir::new().expect("fresh_cfg");
    cfg.repo_id = Some(repo_a_id.clone());
    cfg.save_to_dir(repo_b.path()).expect("save repo_a_id");
    cmd_in(repo_b.path(), home_b.path(), fresh_cfg.path())
        .env(ENVCREW_REPO_ID_VAR, &repo_b_id)
        .args(["lock", "-e", "prod", "--sign", "--yes", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("differs from trusted"));

    // `lock --sign --yes` refuses when `.envcrew.toml` has an untrusted `repo_id`.
    let mut cfg_b_only = EnvcrewConfig::load_from_dir(repo_b.path()).expect("load");
    cfg_b_only.repo_id = Some(repo_b_id.clone());
    cfg_b_only.save_to_dir(repo_b.path()).expect("save");
    cmd_in(repo_b.path(), home_b.path(), fresh_cfg.path())
        .args(["trust", "-e", "prod", "--yes"])
        .assert()
        .success();
    // Now rotate to a brand-new untrusted `repo_id` in `.envcrew.toml`.
    let rotated = generate_repo_id();
    cfg_b_only.repo_id = Some(rotated.clone());
    cfg_b_only.save_to_dir(repo_b.path()).expect("save");
    // On a fresh trust store where recipients are trusted without repo_id (simulated by clearing repo_id):
    trust::clear_trusted_repo_id(repo_b.path(), Some(fresh_cfg.path())).expect("clear");
    cmd_in(repo_b.path(), home_b.path(), fresh_cfg.path())
        .args(["lock", "-e", "prod", "--sign", "--yes", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("untrusted `repo_id`"));
}

#[test]
fn tc_91_03_untrusted_repo_id_warns_never_writes_and_legacy_v1_transition() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home = TempDir::new().expect("home");
    let cfg_dir = home.path().join("cfg");
    let repo = TempDir::new().expect("repo");
    fs::create_dir_all(repo.path().join(".git")).expect("git");

    // Pre-v0.7 repository without `repo_id`.
    fs::write(
        repo.path().join(".gitignore"),
        envcrew::git::REQUIRED_GITIGNORE_PATTERNS.join("\n") + "\n",
    )
    .expect("write .gitignore");
    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("prod", "aman", &aman.public)
        .expect("upsert");
    cfg.env.get_mut("prod").expect("prod").sign = true;
    cfg.save_to_dir(repo.path()).expect("save");
    fs::write(repo.path().join(".env.prod"), "LEGACY=v1_secret\n").expect("write env");

    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "prod", "--yes"])
        .assert()
        .success();
    assert_eq!(
        load_trusted_repo_id(repo.path(), Some(&cfg_dir)).expect("load"),
        None
    );

    // `lock --sign` falls back to `envcrew-v1:prod` with a warning.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stderr(predicate::str::contains("envcrew-v1"));

    // Unlock on a fresh machine without trusted `repo_id` or `ENVCREW_REPO_ID`:
    // warns about missing trusted repo_id & legacy v1, succeeds, and NEVER writes repo_id.
    let fresh_cfg = TempDir::new().expect("fresh_cfg");
    fs::remove_file(repo.path().join(".env.prod")).expect("rm plain");
    cmd_in(repo.path(), home.path(), fresh_cfg.path())
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("no trusted repo_id configured")
                .and(predicate::str::contains("legacy `envcrew-v1`")),
        );
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read"),
        "LEGACY=v1_secret\n"
    );
    assert_eq!(
        load_trusted_repo_id(repo.path(), Some(fresh_cfg.path())).expect("load fresh"),
        None
    );

    // Even when `.envcrew.toml` HAS a `repo_id`, `unlock` without a trusted ID warns and NEVER saves it.
    let repo_id = generate_repo_id();
    cfg.repo_id = Some(repo_id.clone());
    cfg.save_to_dir(repo.path()).expect("save with id");
    // Sign an unsigned v1/v2 or test unsigned unlock warning:
    let unsigned_cfg = TempDir::new().expect("unsigned_cfg");
    cmd_in(repo.path(), home.path(), unsigned_cfg.path())
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .success()
        .stderr(predicate::str::contains("no trusted repo_id configured"));
    assert_eq!(
        load_trusted_repo_id(repo.path(), Some(unsigned_cfg.path())).expect("load"),
        None
    );

    // Now set `ENVCREW_REPO_ID` in CI -> legacy `v1` signature MUST be refused before decryption.
    fs::write(repo.path().join(".env.prod"), "LEGACY=untouched\n").expect("write marker");
    cmd_in(repo.path(), home.path(), unsigned_cfg.path())
        .env(ENVCREW_REPO_ID_VAR, &repo_id)
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("refusing legacy v1 signature"));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read"),
        "LEGACY=untouched\n"
    );

    // Save `repo_id` locally via `envcrew trust` -> legacy `v1` signature MUST be refused locally.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "prod", "--yes"])
        .assert()
        .success();
    assert_eq!(
        load_trusted_repo_id(repo.path(), Some(&cfg_dir)).expect("load saved"),
        Some(repo_id)
    );
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("refusing legacy v1 signature"));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read"),
        "LEGACY=untouched\n"
    );
}

#[test]
fn tc_91_04_repo_id_validation_across_config_trust_and_env() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home = TempDir::new().expect("home");
    let cfg_dir = home.path().join("cfg");
    let repo = TempDir::new().expect("repo");
    let valid_id = setup_signed_repo(repo.path(), home.path(), &cfg_dir, &aman, &["prod"]);

    let bad_ids = [
        "".to_string(),
        "a".repeat(25),
        "a".repeat(27),
        format!("{}a", &valid_id[..25]).replacen('a', ":", 1),
        format!("{}-", &valid_id[..25]),
        format!("{}_", &valid_id[..25]),
        format!("{} ", &valid_id[..25]),
        format!("{}\x07", &valid_id[..25]),
    ];

    // 1. Direct config & trust store validation + INV-SEC-08 control-char escaping.
    for bad in &bad_ids {
        assert!(config::validate_repo_id(bad).is_err(), "bad={bad:?}");
        let bad_toml = toml::Value::String(bad.clone()).to_string();
        let cfg_toml = format!("version = 1\nrepo_id = {bad_toml}\n");
        let cfg_err = EnvcrewConfig::from_toml_str(&cfg_toml).expect_err("must reject bad repo_id");
        assert!(
            matches!(cfg_err, ConfigError::InvalidRepoId(_)),
            "{cfg_err:?}"
        );
        assert!(!cfg_err.to_string().contains('\x07'));

        let repo_key = canonical_repo_key(repo.path()).expect("repo key");
        let key_toml = toml::Value::String(repo_key).to_string();
        let trust_toml = format!("version = 2\n\n[repo_ids]\n{key_toml} = {bad_toml}\n");
        let trust_err =
            TrustStore::from_toml_str(&trust_toml).expect_err("must reject bad repo_id in trust");
        assert!(
            matches!(trust_err, TrustError::InvalidRepoId(_)),
            "{trust_err:?}"
        );
        assert!(!trust_err.to_string().contains('\x07'));

        // 2. CLI `ENVCREW_REPO_ID` fails closed on invalid format.
        cmd_in(repo.path(), home.path(), &cfg_dir)
            .env(ENVCREW_REPO_ID_VAR, bad)
            .args(["unlock", "-e", "prod", "--force", "-i"])
            .arg(&aman.path)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("invalid `ENVCREW_REPO_ID`"));

        cmd_in(repo.path(), home.path(), &cfg_dir)
            .env(ENVCREW_REPO_ID_VAR, bad)
            .args(["lock", "-e", "prod", "--sign", "-i"])
            .arg(&aman.path)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("invalid `ENVCREW_REPO_ID`"));
    }

    // 3. CLI rejects tampered `.envcrew.toml` and `trusted.toml` with invalid `repo_id`.
    let orig_cfg = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read cfg");
    fs::write(
        EnvcrewConfig::path_in(repo.path()),
        orig_cfg.replace(&valid_id, "bad:repo_id_with_colon_12345"),
    )
    .expect("write bad cfg");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "prod", "--status"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("invalid `repo_id`"));
    fs::write(EnvcrewConfig::path_in(repo.path()), &orig_cfg).expect("restore cfg");

    let store_file = trust_store_path(Some(&cfg_dir)).expect("store path");
    let orig_store = fs::read_to_string(&store_file).expect("read store");
    fs::write(&store_file, orig_store.replace(&valid_id, "short_id"))
        .expect("write bad trust store");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "prod", "--status"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("invalid `repo_id`"));
}

#[test]
fn tc_91_05_init_new_repo_id_trust_rotation_removed_and_multi_project() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home = TempDir::new().expect("home");
    let cfg_dir = home.path().join("cfg");
    let repo = TempDir::new().expect("repo");
    fs::create_dir_all(repo.path().join(".git/hooks")).expect("git");

    // Repository with ONLY `[env.staging]` (no `dev` profile!) and custom hook / gitignore.
    let old_id = setup_signed_repo(repo.path(), home.path(), &cfg_dir, &aman, &["staging"]);
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.env.get_mut("staging").expect("staging").local_keys =
        vec!["LOCAL_VAR".to_string()].into_iter().collect();
    cfg.save_to_dir(repo.path()).expect("save");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "staging", "--yes"])
        .assert()
        .success();

    fs::write(
        repo.path().join(".env.staging"),
        "API_KEY=staging_v1\nLOCAL_VAR=mine\n",
    )
    .expect("write env");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "staging", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "staging", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    let old_sig = fs::read(repo.path().join(".env.staging.enc.sig")).expect("old sig");
    let old_enc = fs::read(repo.path().join(".env.staging.enc")).expect("old enc");

    let gitignore_sentinel = "# custom sentinel\n.env\n";
    fs::write(repo.path().join(".gitignore"), gitignore_sentinel).expect("write gitignore");
    let hook_sentinel = "#!/bin/sh\necho custom\n";
    fs::write(repo.path().join(".git/hooks/pre-commit"), hook_sentinel).expect("write hook");

    // Conflicting flags with `--new-repo-id` are refused.
    for conflict in ["--hook", "--key", "--name"] {
        let mut args = vec!["init", "--new-repo-id", conflict];
        if conflict != "--hook" {
            args.push("val");
        }
        cmd_in(repo.path(), home.path(), &cfg_dir)
            .args(&args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("cannot combine `--new-repo-id`"));
    }

    let store_path = trust_store_path(Some(&cfg_dir)).expect("store path");
    let store_before = fs::read_to_string(&store_path).expect("read store before");

    // `init --new-repo-id` succeeds without `--env` (ignoring default `dev` even when only `staging` exists).
    let out = cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["init", "--new-repo-id"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("generated new `repo_id`")
                .and(predicate::str::contains("envcrew lock --sign"))
                .and(predicate::str::contains("envcrew trust"))
                .and(predicate::str::contains("ENVCREW_REPO_ID=")),
        )
        .get_output()
        .stdout
        .clone();
    let stdout_text = String::from_utf8(out).expect("utf8");

    let rotated_cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load rotated cfg");
    let new_id = rotated_cfg.repo_id.clone().expect("new repo_id");
    assert_ne!(new_id, old_id);
    assert_eq!(new_id.len(), REPO_ID_LEN);
    assert!(stdout_text.contains(&format!("ENVCREW_REPO_ID={new_id}")));
    // Only `repo_id` changed; recipients, env profiles, gitignore, hook, and trusted.toml untouched.
    assert_eq!(rotated_cfg.recipients, cfg.recipients);
    assert_eq!(rotated_cfg.env, cfg.env);
    assert_eq!(
        fs::read_to_string(repo.path().join(".gitignore")).expect("gitignore"),
        gitignore_sentinel
    );
    assert_eq!(
        fs::read_to_string(repo.path().join(".git/hooks/pre-commit")).expect("hook"),
        hook_sentinel
    );
    assert_eq!(
        fs::read_to_string(&store_path).expect("store unchanged"),
        store_before
    );
    // Restore `.gitignore` so subsequent `unlock` and `lock --sign` satisfy gitignore protection.
    fs::write(
        repo.path().join(".gitignore"),
        envcrew::git::REQUIRED_GITIGNORE_PATTERNS.join("\n") + "\n",
    )
    .expect("restore gitignore");

    // `trust --status` reports `REPO ID CHANGED` and exits 1.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "staging", "--status"])
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("REPO ID CHANGED")
                .and(predicate::str::contains(&old_id))
                .and(predicate::str::contains(&new_id)),
        );

    // `trust --yes` MUST NOT bypass typed confirmation for `REPO ID CHANGED`.
    for wrong in ["y\n", "", &format!("{old_id}\n")] {
        cmd_in(repo.path(), home.path(), &cfg_dir)
            .args(["trust", "-e", "staging", "--yes"])
            .write_stdin(wrong)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("REPO ID CHANGED"));
    }

    // Typing the new ID verbatim confirms the rotation and resets `last_verified`.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "staging", "--yes"])
        .write_stdin(format!("{new_id}\n"))
        .assert()
        .success();
    assert_eq!(
        load_trusted_repo_id(repo.path(), Some(&cfg_dir)).expect("load"),
        Some(new_id.clone())
    );
    assert_eq!(
        load_verified_version(repo.path(), "staging", Some(&cfg_dir)).expect("load ver"),
        None
    );

    // Pre-rotation signed pair is now refused!
    fs::write(repo.path().join(".env.staging.enc"), &old_enc).expect("restore old enc");
    fs::write(repo.path().join(".env.staging.enc.sig"), &old_sig).expect("restore old sig");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "staging", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "does not match expected repository ID",
        ));

    // Re-signing after rotation starts cleanly at version #1.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "staging", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #1)"));
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "staging", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success();

    // Removing `repo_id` from `.envcrew.toml` triggers `REPO ID REMOVED`, refuses `--yes`,
    // and requires typing the *previous* (`new_id`) verbatim.
    let mut removed_cfg = rotated_cfg;
    removed_cfg.repo_id = None;
    removed_cfg.save_to_dir(repo.path()).expect("save removed");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "staging", "--status"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("REPO ID REMOVED"));
    for wrong in ["y\n", "", &format!("{old_id}\n")] {
        cmd_in(repo.path(), home.path(), &cfg_dir)
            .args(["trust", "-e", "staging", "--yes"])
            .write_stdin(wrong)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("REPO ID REMOVED"));
    }
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "staging", "--yes"])
        .write_stdin(format!("{new_id}\n"))
        .assert()
        .success();
    assert_eq!(
        load_trusted_repo_id(repo.path(), Some(&cfg_dir)).expect("cleared"),
        None
    );
    assert_eq!(
        load_verified_version(repo.path(), "staging", Some(&cfg_dir)).expect("cleared ver"),
        None
    );

    // Multi-project isolation: two `.envcrew.toml` subdirectories inside one Git repository.
    let mono = TempDir::new().expect("monorepo");
    fs::create_dir_all(mono.path().join(".git")).expect("git");
    let api_dir = mono.path().join("services/api");
    let web_dir = mono.path().join("services/web");
    fs::create_dir_all(&api_dir).expect("mkdir api");
    fs::create_dir_all(&web_dir).expect("mkdir web");
    let mono_cfg = mono.path().join("cfg");
    let api_id = setup_signed_repo(&api_dir, home.path(), &mono_cfg, &aman, &["prod"]);
    let web_id = setup_signed_repo(&web_dir, home.path(), &mono_cfg, &aman, &["prod"]);
    assert_ne!(api_id, web_id);
    assert_eq!(
        load_trusted_repo_id(&api_dir, Some(&mono_cfg)).expect("api id"),
        Some(api_id)
    );
    assert_eq!(
        load_trusted_repo_id(&web_dir, Some(&mono_cfg)).expect("web id"),
        Some(web_id)
    );

    fs::write(api_dir.join(".env.prod"), "SVC=api\n").expect("write api");
    fs::write(web_dir.join(".env.prod"), "SVC=web\n").expect("write web");
    cmd_in(&api_dir, home.path(), &mono_cfg)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    copy_pair(&api_dir, &web_dir, "prod");
    cmd_in(&web_dir, home.path(), &mono_cfg)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "does not match expected repository ID",
        ));
    assert_eq!(
        fs::read_to_string(web_dir.join(".env.prod")).expect("web plain"),
        "SVC=web\n"
    );
}

#[test]
fn tc_106_01_rollback_and_version_tamper_refused() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home_author = TempDir::new().expect("home_author");
    let cfg_author = home_author.path().join("cfg");
    let home_reader = TempDir::new().expect("home_reader");
    let cfg_reader = home_reader.path().join("cfg");

    let repo = TempDir::new().expect("repo");
    let repo_id = setup_signed_repo(
        repo.path(),
        home_author.path(),
        &cfg_author,
        &aman,
        &["prod"],
    );

    // Author signs version 1, then version 2.
    fs::write(repo.path().join(".env.prod"), "DB_PASS=leaked_v1\n").expect("write v1");
    cmd_in(repo.path(), home_author.path(), &cfg_author)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #1)"));
    let enc_v1 = fs::read(repo.path().join(".env.prod.enc")).expect("enc v1");
    let sig_v1 = fs::read(repo.path().join(".env.prod.enc.sig")).expect("sig v1");

    fs::write(repo.path().join(".env.prod"), "DB_PASS=rotated_v2\n").expect("write v2");
    cmd_in(repo.path(), home_author.path(), &cfg_author)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #2)"));
    let enc_v2 = fs::read(repo.path().join(".env.prod.enc")).expect("enc v2");
    let sig_v2 = fs::read_to_string(repo.path().join(".env.prod.enc.sig")).expect("sig v2");

    // Reader machine trusts repo and unlocks v2.
    cmd_in(repo.path(), home_reader.path(), &cfg_reader)
        .args(["trust", "-e", "prod", "--yes"])
        .assert()
        .success();
    fs::remove_file(repo.path().join(".env.prod")).expect("rm plain");
    cmd_in(repo.path(), home_reader.path(), &cfg_reader)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #2)"));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read v2"),
        "DB_PASS=rotated_v2\n"
    );

    // 1. Rollback: attacker restores v1 pair -> refused before decryption, plaintext untouched.
    fs::write(repo.path().join(".env.prod.enc"), &enc_v1).expect("restore v1 enc");
    fs::write(repo.path().join(".env.prod.enc.sig"), &sig_v1).expect("restore v1 sig");
    cmd_in(repo.path(), home_reader.path(), &cfg_reader)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("older than remembered version 2"));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read plain"),
        "DB_PASS=rotated_v2\n"
    );

    // 2. Tampering `<n>` in `.sig` without re-signing fails cryptographic verification before decryption.
    let find = format!("envcrew-v2:{repo_id}:prod:2");
    let replace = format!("envcrew-v2:{repo_id}:prod:3");
    let tampered_sig = tamper_sig_namespace_bytes(&sig_v2, find.as_bytes(), replace.as_bytes());
    fs::write(repo.path().join(".env.prod.enc"), &enc_v2).expect("restore v2 enc");
    fs::write(repo.path().join(".env.prod.enc.sig"), tampered_sig).expect("write tampered sig");
    cmd_in(repo.path(), home_reader.path(), &cfg_reader)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("does not match the ciphertext"));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read plain"),
        "DB_PASS=rotated_v2\n"
    );
}

#[test]
fn tc_106_02_first_unlock_and_monotonic_max_local_sig_increment() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home_a = TempDir::new().expect("home_a");
    let cfg_a = home_a.path().join("cfg");
    let home_b = TempDir::new().expect("home_b");
    let cfg_b = home_b.path().join("cfg");

    let repo = TempDir::new().expect("repo");
    setup_signed_repo(repo.path(), home_a.path(), &cfg_a, &aman, &["prod"]);

    // Machine A signs 1, 2, 3.
    for n in 1..=3 {
        fs::write(repo.path().join(".env.prod"), format!("VAL=v{n}\n")).expect("write");
        cmd_in(repo.path(), home_a.path(), &cfg_a)
            .args(["lock", "-e", "prod", "--sign", "-i"])
            .arg(&aman.path)
            .assert()
            .success()
            .stdout(predicate::str::contains(format!("(v2, #{n})")));
    }

    // Machine B (no remembered version yet) trusts repo and unlocks #3 -> remembers 3.
    cmd_in(repo.path(), home_b.path(), &cfg_b)
        .args(["trust", "-e", "prod", "--yes"])
        .assert()
        .success();
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_b)).expect("none"),
        None
    );
    fs::remove_file(repo.path().join(".env.prod")).expect("rm plain");
    cmd_in(repo.path(), home_b.path(), &cfg_b)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stderr(predicate::str::contains("no minimum version remembered"));
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_b))
            .expect("load")
            .expect("some")
            .version,
        3
    );

    // Machine A pushes #4 (simulating pull onto Machine B while Machine B still has local_v = 3).
    fs::write(repo.path().join(".env.prod"), "VAL=v4_teammate\n").expect("write v4");
    cmd_in(repo.path(), home_a.path(), &cfg_a)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #4)"));

    // Machine B runs `lock --sign` -> `max(local=3, sig=4) + 1 = 5`.
    fs::write(repo.path().join(".env.prod"), "VAL=v5_merged\n").expect("write v5");
    cmd_in(repo.path(), home_b.path(), &cfg_b)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #5)"));
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_b))
            .expect("load")
            .expect("some")
            .version,
        5
    );

    // Even if `.sig` is missing on disk, Machine B's `local_v = 5` produces #6.
    fs::remove_file(repo.path().join(".env.prod.enc.sig")).expect("rm sig");
    cmd_in(repo.path(), home_b.path(), &cfg_b)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #6)"));
}

#[test]
fn tc_106_03_branch_collision_equivocation_and_identical_reunlock() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home = TempDir::new().expect("home");
    let cfg_dir = home.path().join("cfg");
    let repo = TempDir::new().expect("repo");
    let repo_id = setup_signed_repo(repo.path(), home.path(), &cfg_dir, &aman, &["prod"]);

    let allowed: BTreeSet<String> = [aman.fp.clone()].into_iter().collect();
    let signer = CiphertextSigner::load(&aman.path, &allowed, |_| unreachable!("no passphrase"))
        .expect("load signer");

    // Two conflicting branches independently sign version 1 with different ciphertexts.
    let ct_a = crypto::encrypt_armored(b"KEY=branch_a\n", std::slice::from_ref(&aman.public))
        .expect("enc a");
    let sig_a = signer
        .sign_v2(&repo_id, "prod", 1, ct_a.as_bytes())
        .expect("sign a");
    let ct_b = crypto::encrypt_armored(b"KEY=branch_b\n", std::slice::from_ref(&aman.public))
        .expect("enc b");
    let sig_b = signer
        .sign_v2(&repo_id, "prod", 1, ct_b.as_bytes())
        .expect("sign b");

    // Unlock branch A (#1).
    fs::write(repo.path().join(".env.prod.enc"), &ct_a).expect("write ct_a");
    fs::write(repo.path().join(".env.prod.enc.sig"), &sig_a).expect("write sig_a");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read a"),
        "KEY=branch_a\n"
    );

    // Same version, identical ciphertext (even CRLF checkout) succeeds.
    fs::write(
        repo.path().join(".env.prod.enc"),
        ct_a.replace('\n', "\r\n"),
    )
    .expect("write ct_a crlf");
    fs::write(
        repo.path().join(".env.prod.enc.sig"),
        sig_a.replace('\n', "\r\n"),
    )
    .expect("write sig_a crlf");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success();

    // Same version (#1), different ciphertext SHA-256 -> refused before decryption!
    fs::write(repo.path().join(".env.prod.enc"), &ct_b).expect("write ct_b");
    fs::write(repo.path().join(".env.prod.enc.sig"), &sig_b).expect("write sig_b");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "possible conflicting branch signature",
        ));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read a unchanged"),
        "KEY=branch_a\n"
    );

    // Even interactive `--allow-older` refuses equivocation (`v == stored.version`, hash mismatch).
    let mut reader = Cursor::new(b"y\n".to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let err = unlock_run_in(
        repo.path(),
        Some(home.path()),
        Some(&cfg_dir),
        None,
        None,
        "prod",
        Some(&aman.path),
        false,
        true,
        true,
        &[],
        None,
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
    .expect_err("equivocation must fail even with --allow-older");
    assert!(err
        .to_string()
        .contains("possible conflicting branch signature"));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read a unchanged"),
        "KEY=branch_a\n"
    );
}

#[test]
fn tc_106_04_allow_older_guards_and_envcrew_min_version() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home = TempDir::new().expect("home");
    let cfg_dir = home.path().join("cfg");
    let repo = TempDir::new().expect("repo");
    let repo_id = setup_signed_repo(repo.path(), home.path(), &cfg_dir, &aman, &["prod"]);

    // Sign #1, #2, #3.
    fs::write(repo.path().join(".env.prod"), "SECRET=v1_old\n").expect("write 1");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    let enc_1 = fs::read(repo.path().join(".env.prod.enc")).expect("enc 1");
    let sig_1 = fs::read(repo.path().join(".env.prod.enc.sig")).expect("sig 1");

    fs::write(repo.path().join(".env.prod"), "SECRET=v2_mid\n").expect("write 2");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    let enc_2 = fs::read(repo.path().join(".env.prod.enc")).expect("enc 2");
    let sig_2 = fs::read(repo.path().join(".env.prod.enc.sig")).expect("sig 2");

    fs::write(repo.path().join(".env.prod"), "SECRET=v3_new\n").expect("write 3");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    let enc_3 = fs::read(repo.path().join(".env.prod.enc")).expect("enc 3");
    let sig_3 = fs::read(repo.path().join(".env.prod.enc.sig")).expect("sig 3");

    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_dir))
            .expect("load")
            .expect("some")
            .version,
        3
    );

    // Restore #1 to test `--allow-older`.
    fs::write(repo.path().join(".env.prod.enc"), &enc_1).expect("restore 1 enc");
    fs::write(repo.path().join(".env.prod.enc.sig"), &sig_1).expect("restore 1 sig");

    // 1. Black-box CLI refuses `--allow-older` with `--force`.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--allow-older", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "cannot combine `--allow-older` with `--force`",
        ));

    // 2. Black-box CLI refuses `--allow-older` when `CI=true`.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .env("CI", "true")
        .args(["unlock", "-e", "prod", "--allow-older", "-i"])
        .arg(&aman.path)
        .write_stdin("y\ny\n")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cannot be used in CI"));

    // 3. Black-box CLI refuses `--allow-older` when stdin is non-TTY.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--allow-older", "-i"])
        .arg(&aman.path)
        .write_stdin("y\ny\n")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("requires an interactive terminal"));

    // 4. Interactive decline leaves `.env.prod` and `last_verified` untouched.
    let mut decline_in = Cursor::new(b"n\n".to_vec());
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    let err = unlock_run_in(
        repo.path(),
        Some(home.path()),
        Some(&cfg_dir),
        None,
        None,
        "prod",
        Some(&aman.path),
        false,
        true,
        true,
        &[],
        None,
        &mut decline_in,
        &mut out,
        &mut err_buf,
    )
    .expect_err("declined allow-older must abort");
    assert!(err.to_string().contains("aborted"));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read"),
        "SECRET=v3_new\n"
    );

    // 5. Interactive approval (`y\n` for older version, `y\n` for overwrite) succeeds and NEVER lowers `last_verified`!
    let mut approve_in = Cursor::new(b"y\ny\n".to_vec());
    out.clear();
    err_buf.clear();
    unlock_run_in(
        repo.path(),
        Some(home.path()),
        Some(&cfg_dir),
        None,
        None,
        "prod",
        Some(&aman.path),
        false,
        true,
        true,
        &[],
        None,
        &mut approve_in,
        &mut out,
        &mut err_buf,
    )
    .expect("interactive allow-older should succeed");
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read"),
        "SECRET=v1_old\n"
    );
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_dir))
            .expect("load")
            .expect("some")
            .version,
        3
    );

    // Subsequent normal `unlock` on #1 is still refused.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("older than remembered version 3"));

    // 6. `ENVCREW_MIN_VERSION` enforcement in stateless CI:
    let ci_cfg = TempDir::new().expect("ci_cfg");
    // Unset `ENVCREW_MIN_VERSION`: warns and unlocks #2.
    fs::write(repo.path().join(".env.prod.enc"), &enc_2).expect("write enc 2");
    fs::write(repo.path().join(".env.prod.enc.sig"), &sig_2).expect("write sig 2");
    cmd_in(repo.path(), home.path(), ci_cfg.path())
        .env(ENVCREW_REPO_ID_VAR, &repo_id)
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .success()
        .stderr(predicate::str::contains("no minimum version remembered"));

    // `ENVCREW_MIN_VERSION=3` refuses #2 (even with interactive `--allow-older`!).
    fs::write(repo.path().join(".env.prod"), "SECRET=keep_ci\n").expect("keep ci");
    cmd_in(repo.path(), home.path(), ci_cfg.path())
        .env(ENVCREW_REPO_ID_VAR, &repo_id)
        .env(ENVCREW_MIN_VERSION_VAR, "3")
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "older than `ENVCREW_MIN_VERSION`=3",
        ));
    assert_eq!(
        fs::read_to_string(repo.path().join(".env.prod")).expect("read"),
        "SECRET=keep_ci\n"
    );

    let mut min_v_in = Cursor::new(b"y\ny\n".to_vec());
    let min_v_err = unlock_run_in(
        repo.path(),
        Some(home.path()),
        Some(ci_cfg.path()),
        Some(OsStr::new(&repo_id)),
        Some(OsStr::new("3")),
        "prod",
        Some(&aman.path),
        false,
        true,
        true,
        std::slice::from_ref(&aman.fp),
        None,
        &mut min_v_in,
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect_err("ENVCREW_MIN_VERSION must not be bypassed by --allow-older");
    assert!(min_v_err.to_string().contains("ENVCREW_MIN_VERSION"));

    // `ENVCREW_MIN_VERSION=3` accepts #3.
    fs::write(repo.path().join(".env.prod.enc"), &enc_3).expect("write enc 3");
    fs::write(repo.path().join(".env.prod.enc.sig"), &sig_3).expect("write sig 3");
    cmd_in(repo.path(), home.path(), ci_cfg.path())
        .env(ENVCREW_REPO_ID_VAR, &repo_id)
        .env(ENVCREW_MIN_VERSION_VAR, "3")
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .success();

    // `ENVCREW_MIN_VERSION` refuses invalid formats before decryption.
    for bad in ["", "0", "01", "abc", "-1", &u64::MAX.to_string()] {
        cmd_in(repo.path(), home.path(), ci_cfg.path())
            .env(ENVCREW_REPO_ID_VAR, &repo_id)
            .env(ENVCREW_MIN_VERSION_VAR, bad)
            .args([
                "unlock",
                "-e",
                "prod",
                "--force",
                "--verify-signer",
                &aman.fp,
                "-i",
            ])
            .arg(&aman.path)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("invalid `ENVCREW_MIN_VERSION`"));
    }

    // `ENVCREW_MIN_VERSION` refuses `v1` signature and unsigned files.
    let allowed: BTreeSet<String> = [aman.fp.clone()].into_iter().collect();
    let signer = CiphertextSigner::load(&aman.path, &allowed, |_| unreachable!()).expect("signer");
    let sig_v1 = signer.sign("prod", &enc_3).expect("sign v1");
    fs::write(repo.path().join(".env.prod.enc.sig"), sig_v1).expect("write v1 sig");
    cmd_in(repo.path(), home.path(), ci_cfg.path())
        .env(ENVCREW_MIN_VERSION_VAR, "3")
        .args([
            "unlock",
            "-e",
            "prod",
            "--force",
            "--verify-signer",
            &aman.fp,
            "-i",
        ])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "requires a verified `envcrew-v2` signature",
        ));

    fs::remove_file(repo.path().join(".env.prod.enc.sig")).expect("rm sig");
    let mut unsigned_cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    unsigned_cfg.env.get_mut("prod").expect("prod").sign = false;
    unsigned_cfg.save_to_dir(repo.path()).expect("save");
    cmd_in(repo.path(), home.path(), ci_cfg.path())
        .env(ENVCREW_MIN_VERSION_VAR, "3")
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "requires a verified `envcrew-v2` signature",
        ));
}

#[test]
fn tc_106_05_trust_reset_version_and_u64_max_overflow() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home = TempDir::new().expect("home");
    let cfg_dir = home.path().join("cfg");
    let repo = TempDir::new().expect("repo");
    let repo_id = setup_signed_repo(repo.path(), home.path(), &cfg_dir, &aman, &["prod"]);

    fs::write(repo.path().join(".env.prod"), "SECRET=v1\n").expect("write");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    let enc_1 = fs::read(repo.path().join(".env.prod.enc")).expect("enc 1");
    let sig_1 = fs::read(repo.path().join(".env.prod.enc.sig")).expect("sig 1");
    let enc_1_sha = ciphertext_sha256_hex(&enc_1);

    // Bump remembered version artificially high (e.g. broken signer wrote #500).
    trust::record_verified_version(repo.path(), "prod", 500, &enc_1_sha, Some(&cfg_dir))
        .expect("record 500");

    // 1. CLI guards on `trust --reset-version`.
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "prod", "--reset-version", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--yes` is not allowed"));
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .env("CI", "true")
        .args(["trust", "-e", "prod", "--reset-version"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cannot be used in CI"));
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["trust", "-e", "prod", "--reset-version"])
        .write_stdin("y\n")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("requires an interactive terminal"));
    for conflict in ["--status", "--require-signature", "--allow-unsigned"] {
        cmd_in(repo.path(), home.path(), &cfg_dir)
            .args(["trust", "-e", "prod", "--reset-version", conflict])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("cannot combine `--reset-version`"));
    }

    // 2. Interactive `--reset-version` refuses tampered signature before confirmation.
    fs::write(repo.path().join(".env.prod.enc.sig"), b"corrupt").expect("corrupt sig");
    let err = trust_run_in(
        repo.path(),
        Some(&cfg_dir),
        "prod",
        false,
        None,
        false,
        true,
        true,
        SignerPolicyUpdate::default(),
        &mut Cursor::new(b"y\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect_err("tampered sig must fail reset-version");
    assert!(err.to_string().contains("signature verification failed"));
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_dir))
            .expect("load")
            .expect("some")
            .version,
        500
    );

    // 3. Interactive decline leaves remembered version at 500.
    fs::write(repo.path().join(".env.prod.enc.sig"), &sig_1).expect("restore sig 1");
    let err = trust_run_in(
        repo.path(),
        Some(&cfg_dir),
        "prod",
        false,
        None,
        false,
        true,
        true,
        SignerPolicyUpdate::default(),
        &mut Cursor::new(b"n\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect_err("declined reset-version must abort");
    assert!(err.to_string().contains("aborted"));
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_dir))
            .expect("load")
            .expect("some")
            .version,
        500
    );

    // 4. Interactive confirmation resets `last_verified` to 1, allowing unlock & lock #2.
    trust_run_in(
        repo.path(),
        Some(&cfg_dir),
        "prod",
        false,
        None,
        false,
        true,
        true,
        SignerPolicyUpdate::default(),
        &mut Cursor::new(b"y\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
    )
    .expect("confirmed reset-version");
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_dir))
            .expect("load")
            .expect("some")
            .version,
        1
    );
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("(v2, #2)"));

    // 5. `u64::MAX` overflow refusals:
    // (a) `lock --sign` refuses when `last_verified.version == MAX_SIGNATURE_VERSION`.
    trust::record_verified_version(
        repo.path(),
        "prod",
        MAX_SIGNATURE_VERSION,
        &enc_1_sha,
        Some(&cfg_dir),
    )
    .expect("record max");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("u64::MAX"));

    // (b) `.sig` with version `u64::MAX` is refused before decryption.
    let msg = keys.path().join("max_msg");
    fs::write(&msg, &enc_1).expect("write msg");
    let max_ns = format!("envcrew-v2:{repo_id}:prod:{}", u64::MAX);
    let status = StdCommand::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", &max_ns, "-f"])
        .arg(&aman.path)
        .arg(&msg)
        .status()
        .expect("ssh-keygen");
    assert!(status.success());
    fs::write(repo.path().join(".env.prod.enc"), &enc_1).expect("restore enc 1");
    fs::copy(
        keys.path().join("max_msg.sig"),
        repo.path().join(".env.prod.enc.sig"),
    )
    .expect("copy max sig");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("u64::MAX"));

    // (c) `trusted.toml` containing `version = u64::MAX` or `version = 0` or bad hex is refused on load.
    let repo_key = canonical_repo_key(repo.path()).expect("repo key");
    let store_path = trust_store_path(Some(&cfg_dir)).expect("store path");
    for (ver, hash) in [
        (u64::MAX, enc_1_sha.as_str()),
        (0, enc_1_sha.as_str()),
        (1, "not_64_hex"),
    ] {
        let bad_toml = format!(
            "version = 2\n\n[repos.{repo_key:?}.prod]\n\n[repos.{repo_key:?}.prod.last_verified]\nversion = {ver}\nciphertext_sha256 = {hash:?}\n"
        );
        assert!(matches!(
            TrustStore::from_toml_str(&bad_toml),
            Err(TrustError::InvalidVerifiedVersion { .. })
        ));
        fs::write(&store_path, &bad_toml).expect("write bad store");
        cmd_in(repo.path(), home.path(), &cfg_dir)
            .args(["unlock", "-e", "prod", "--force", "-i"])
            .arg(&aman.path)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("invalid `last_verified`"));
    }
}

#[test]
fn tc_91_106_env_repo_id_override_isolates_local_last_verified_and_symlink_redirect() {
    let keys = TempDir::new().expect("keys");
    let aman = keygen(keys.path(), "aman");
    let home = TempDir::new().expect("home");
    let cfg_dir = home.path().join("cfg");
    let repo = TempDir::new().expect("repo");
    let local_id = setup_signed_repo(repo.path(), home.path(), &cfg_dir, &aman, &["prod"]);

    fs::write(repo.path().join(".env.prod"), "K=local_v1\n").expect("write");
    cmd_in(repo.path(), home.path(), &cfg_dir)
        .args(["lock", "-e", "prod", "--sign", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    let local_ver = load_verified_version(repo.path(), "prod", Some(&cfg_dir))
        .expect("load")
        .expect("some");
    assert_eq!(local_ver.version, 1);

    // Simulate unlocking under a different `ENVCREW_REPO_ID` (e.g. a second project ID override)
    // in a separate directory or same directory with matching config `repo_id` = `override_id`:
    // `trusted.toml`'s `last_verified` for `local_id` MUST remain untouched!
    let override_id = generate_repo_id();
    assert_ne!(override_id, local_id);
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.repo_id = Some(override_id.clone());
    cfg.save_to_dir(repo.path()).expect("save override");
    let allowed: BTreeSet<String> = [aman.fp.clone()].into_iter().collect();
    let signer = CiphertextSigner::load(&aman.path, &allowed, |_| unreachable!()).expect("signer");
    let ct_override =
        crypto::encrypt_armored(b"K=override_v9\n", std::slice::from_ref(&aman.public))
            .expect("enc");
    let sig_override = signer
        .sign_v2(&override_id, "prod", 9, ct_override.as_bytes())
        .expect("sign");
    fs::write(repo.path().join(".env.prod.enc"), ct_override).expect("write enc");
    fs::write(repo.path().join(".env.prod.enc.sig"), sig_override).expect("write sig");

    cmd_in(repo.path(), home.path(), &cfg_dir)
        .env(ENVCREW_REPO_ID_VAR, &override_id)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&aman.path)
        .assert()
        .success();
    assert_eq!(
        load_verified_version(repo.path(), "prod", Some(&cfg_dir))
            .expect("load after")
            .expect("some"),
        local_ver
    );

    // Restore `local_id` in `.envcrew.toml` and test Unix symlink redirection refusal.
    #[cfg(unix)]
    {
        cfg.repo_id = Some(local_id);
        cfg.save_to_dir(repo.path()).expect("restore local id");
        let target_dir = TempDir::new().expect("target_dir");
        fs::create_dir_all(target_dir.path().join(".git")).expect("git");
        let target_id =
            setup_signed_repo(target_dir.path(), home.path(), &cfg_dir, &aman, &["prod"]);
        fs::write(target_dir.path().join(".env.prod"), "K=target\n").expect("write");
        cmd_in(target_dir.path(), home.path(), &cfg_dir)
            .args(["lock", "-e", "prod", "--sign", "-i"])
            .arg(&aman.path)
            .assert()
            .success();

        // Replace `repo` with a symlink pointing to `target_dir`.
        let symlink_parent = TempDir::new().expect("symlink_parent");
        let old_dir = symlink_parent.path().join("old_project");
        fs::create_dir_all(old_dir.join(".git")).expect("git");
        setup_signed_repo(&old_dir, home.path(), &cfg_dir, &aman, &["prod"]);
        fs::remove_dir_all(&old_dir).expect("rm old_dir");
        std::os::unix::fs::symlink(target_dir.path(), &old_dir).expect("symlink");

        // Unlock in `target_dir` now sees `old_dir` redirected to `target_dir` and refuses!
        let target_cfg = EnvcrewConfig::load_from_dir(target_dir.path()).expect("load");
        assert_eq!(target_cfg.repo_id.as_deref(), Some(target_id.as_str()));
        cmd_in(target_dir.path(), home.path(), &cfg_dir)
            .args(["unlock", "-e", "prod", "--force", "-i"])
            .arg(&aman.path)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("now a link to this one"));
    }
}
