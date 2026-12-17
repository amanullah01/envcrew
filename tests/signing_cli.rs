//! Black-box CLI tests for signed `lock` / verified `unlock` / signer policy
//! (`FEAT-16` / `TC-16-02`). 100% offline with ephemeral keys.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use envlock::config::EnvlockConfig;
use envlock::signing::ENVLOCK_ALLOWED_SIGNERS_VAR;
use envlock::{crypto, trust};
use predicates::prelude::*;
use tempfile::TempDir;

struct Key {
    path: PathBuf,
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
    assert!(status.success());
    let public = fs::read_to_string(dir.join(format!("{name}.pub")))
        .expect("read .pub")
        .trim()
        .to_string();
    let fp = crypto::compute_fingerprint(&public).expect("fingerprint");
    Key { path, public, fp }
}

/// `home` isolates `~/.ssh` and `cfg` the trust store from the real user.
struct Fixture {
    repo: TempDir,
    home: TempDir,
    aman: Key,
    bob: Key,
}

impl Fixture {
    /// `prod` repository with `aman` and `bob` as locally trusted recipients.
    fn new() -> Self {
        let repo = TempDir::new().expect("repo");
        let home = TempDir::new().expect("home");
        let aman = keygen(home.path(), "aman");
        let bob = keygen(home.path(), "bob");
        let mut cfg = EnvlockConfig::default();
        cfg.upsert_recipient("prod", "aman", &aman.public)
            .expect("aman");
        cfg.upsert_recipient("prod", "bob", &bob.public)
            .expect("bob");
        cfg.save_to_dir(repo.path()).expect("save config");
        fs::write(repo.path().join(".env.prod"), "TOKEN=signed_value\n").expect("write env");
        let fixture = Self {
            repo,
            home,
            aman,
            bob,
        };
        fixture
            .cmd(&["trust", "-e", "prod", "-y"])
            .assert()
            .success();
        fixture
    }

    fn cmd_with_cfg(&self, args: &[&str], cfg: &str) -> Command {
        let mut cmd = Command::cargo_bin("envlock").expect("binary");
        cmd.current_dir(self.repo.path())
            .env("NO_COLOR", "1")
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env_remove(crypto::ENVLOCK_IDENTITY_VAR)
            .env_remove(ENVLOCK_ALLOWED_SIGNERS_VAR)
            .env(trust::ENVLOCK_CONFIG_DIR_VAR, self.home.path().join(cfg))
            .args(args);
        cmd
    }

    fn cmd(&self, args: &[&str]) -> Command {
        self.cmd_with_cfg(args, "cfg")
    }

    fn lock_signed(&self) {
        self.cmd(&["lock", "-e", "prod", "--sign", "-i"])
            .arg(&self.aman.path)
            .assert()
            .success();
    }

    /// Non-interactive `unlock -e prod` as `aman`.
    fn unlock(&self, cfg: &str, extra: &[&str]) -> Command {
        let mut cmd = self.cmd_with_cfg(&["unlock", "-e", "prod", "--force", "-i"], cfg);
        cmd.arg(&self.aman.path).args(extra);
        cmd
    }

    fn file(&self, name: &str) -> PathBuf {
        self.repo.path().join(name)
    }
}

#[test]
fn tc_16_02_unsigned_lock_never_needs_a_private_key() {
    let f = Fixture::new();
    // No `~/.ssh/id_ed25519`, and an unusable ENVLOCK_IDENTITY that must never be read.
    f.cmd(&["lock", "-e", "prod"])
        .env(crypto::ENVLOCK_IDENTITY_VAR, "/nonexistent/key")
        .assert()
        .success()
        .stdout(predicate::str::contains("Signed").not());
    assert!(!f.file(".env.prod.enc.sig").exists());
    f.unlock("cfg", &[]).assert().success();

    f.cmd(&["lock", "-e", "prod", "-i"])
        .arg(&f.aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--sign"));
}

#[test]
fn tc_16_02_lock_sign_via_flag_config_env_and_home_key() {
    let f = Fixture::new();
    let sig = f.file(".env.prod.enc.sig");

    f.cmd(&["lock", "-e", "prod", "--sign", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("by aman ({})", f.aman.fp)));
    let armor = fs::read_to_string(&sig).expect("read sig");
    assert!(armor.starts_with("-----BEGIN SSH SIGNATURE-----\n"));
    assert!(armor.ends_with("-----END SSH SIGNATURE-----\n"));
    assert!(!armor.contains('\r'));
    f.unlock("cfg", &[])
        .assert()
        .success()
        .stdout(predicate::str::contains("Verified signature"));

    // An unsigned re-lock drops the now-outdated signature, with a warning.
    f.cmd(&["lock", "-e", "prod"])
        .assert()
        .success()
        .stderr(predicate::str::contains("removed outdated signature"));
    assert!(!sig.exists());

    // `sign = true` signs without the flag, via ENVLOCK_IDENTITY.
    let mut cfg = EnvlockConfig::load_from_dir(f.repo.path()).expect("load");
    cfg.env.get_mut("prod").expect("prod").sign = true;
    cfg.save_to_dir(f.repo.path()).expect("save");
    f.cmd(&["lock", "-e", "prod"])
        .env(crypto::ENVLOCK_IDENTITY_VAR, &f.bob.path)
        .assert()
        .success()
        .stdout(predicate::str::contains("by bob"));

    // ... and fails without writing anything when no signing key exists.
    let before = fs::read(f.file(".env.prod.enc")).expect("read enc");
    // A non-recipient key is refused too.
    let outsider = keygen(f.home.path(), "outsider");
    f.cmd(&["lock", "-e", "prod", "-i"])
        .arg(&outsider.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not a recipient"));
    if cfg!(unix) {
        f.cmd(&["lock", "-e", "prod"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("no signing key found"));
    }
    assert_eq!(fs::read(f.file(".env.prod.enc")).expect("enc"), before);

    if cfg!(unix) {
        fs::create_dir(f.home.path().join(".ssh")).expect("mkdir");
        fs::copy(&f.aman.path, f.home.path().join(".ssh/id_ed25519")).expect("copy key");
        f.cmd(&["lock", "-e", "prod"])
            .assert()
            .success()
            .stdout(predicate::str::contains("by aman"));
    }
}

#[test]
fn tc_16_02_stateless_verify_signer_flag_and_env_var() {
    let f = Fixture::new();
    f.lock_signed();

    f.unlock("fresh", &["--verify-signer", &f.aman.fp])
        .assert()
        .success();
    f.unlock("fresh", &[])
        .env(
            ENVLOCK_ALLOWED_SIGNERS_VAR,
            format!("{}, {}", f.bob.fp, f.aman.fp),
        )
        .assert()
        .success();
    // The flag overrides the environment variable.
    f.unlock("fresh", &["--verify-signer", &f.bob.fp])
        .env(ENVLOCK_ALLOWED_SIGNERS_VAR, &f.aman.fp)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not an allowed signer"));
    // Malformed allowlists fail closed instead of being skipped.
    f.unlock("fresh", &["--verify-signer", "aman"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("invalid signer fingerprint"));
    for bad in [",", "SHA256:short"] {
        f.unlock("fresh", &[])
            .env(ENVLOCK_ALLOWED_SIGNERS_VAR, bad)
            .assert()
            .code(1);
    }
    f.unlock("fresh", &[])
        .env(ENVLOCK_ALLOWED_SIGNERS_VAR, "")
        .assert()
        .success()
        .stderr(predicate::str::contains("set but empty"));

    // No out-of-repo policy: still verified, with a warning about the weaker source.
    f.unlock("fresh", &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("no local signer policy"));
}

#[test]
fn tc_16_02_crlf_checkout_verifies_but_tampering_does_not() {
    let f = Fixture::new();
    f.lock_signed();
    for name in [".env.prod.enc", ".env.prod.enc.sig"] {
        let text = fs::read_to_string(f.file(name)).expect("read");
        fs::write(f.file(name), text.replace('\n', "\r\n")).expect("write crlf");
    }
    fs::remove_file(f.file(".env.prod")).expect("rm");
    f.unlock("cfg", &["--verify-signer", &f.aman.fp])
        .assert()
        .success();
    assert_eq!(
        fs::read_to_string(f.file(".env.prod")).expect("read"),
        "TOKEN=signed_value\n"
    );

    fs::write(f.file(".env.prod.enc.sig"), "garbage\n").expect("write");
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("malformed signature"));
}

#[test]
fn tc_16_02_trust_policy_allow_status_and_revoke() {
    let f = Fixture::new();
    f.cmd(&["lock", "-e", "prod"]).assert().success();

    for conflict in [&["--status"][..], &["--revoke", "bob"]] {
        f.cmd(&["trust", "-e", "prod", "--require-signature"])
            .args(conflict)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("cannot combine"));
    }
    for bad in ["nobody", "SHA256:short"] {
        f.cmd(&["trust", "-e", "prod", "--allow-signer", bad])
            .assert()
            .code(1);
    }
    f.unlock("cfg", &[]).assert().success();

    f.cmd(&["trust", "-e", "prod", "--require-signature"])
        .args(["--allow-signer", "aman", "--allow-signer", &f.bob.fp])
        .assert()
        .success();
    f.cmd(&["trust", "-e", "prod", "--status"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("signature: required")
                .and(predicate::str::contains(format!("{} (aman)", f.aman.fp)))
                .and(predicate::str::contains(format!("{} (bob)", f.bob.fp))),
        );
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("signature is required"));
    f.cmd(&["lock", "-e", "prod"])
        .assert()
        .success()
        .stderr(predicate::str::contains("without a signature"));

    f.lock_signed();
    f.unlock("cfg", &[]).assert().success();

    // Revoking a signer (by alias or fingerprint) stops accepting it, and
    // revoking the last one never switches verification off.
    f.cmd(&["trust", "-e", "prod", "--revoke", "aman"])
        .assert()
        .success();
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not an allowed signer"));
    f.cmd(&["trust", "-e", "prod", "--revoke", &f.bob.fp])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "no explicit allowed signer remains",
        ));
    fs::remove_file(f.file(".env.prod.enc.sig")).expect("rm sig");
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no signer is trusted locally"));
}

#[test]
fn tc_16_02_allow_signer_rejects_keys_that_cannot_sign() {
    let f = Fixture::new();
    let age = age::x25519::Identity::generate().to_public().to_string();
    let mut cfg = EnvlockConfig::load_from_dir(f.repo.path()).expect("load");
    cfg.upsert_recipient("prod", "ci", &age).expect("ci");
    cfg.save_to_dir(f.repo.path()).expect("save");
    f.cmd(&["trust", "-e", "prod", "-y", "--allow-signer", "ci"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cannot sign"));
}

#[test]
fn tc_16_02_lock_warns_when_old_gitignore_hides_the_signature() {
    let f = Fixture::new();
    fs::create_dir(f.file(".git")).expect("mkdir .git");
    fs::write(
        f.file(".gitignore"),
        ".env\n.env.*\n!.env.example\n!.env.*.example\n!.env.enc\n!.env.*.enc\n",
    )
    .expect("old gitignore");
    f.cmd(&["lock", "-e", "prod", "--sign", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success()
        .stderr(predicate::str::contains("is ignored by `.gitignore`"));

    envlock::git::ensure_gitignore_patterns(f.repo.path()).expect("upgrade patterns");
    f.cmd(&["lock", "-e", "prod", "--sign", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success()
        .stderr(predicate::str::contains("is ignored by `.gitignore`").not());
}

#[cfg(unix)]
#[test]
fn tc_16_02_symlinked_signature_is_refused() {
    let f = Fixture::new();
    f.lock_signed();
    let sig = f.file(".env.prod.enc.sig");
    let moved = f.home.path().join("moved.sig");
    fs::rename(&sig, &moved).expect("move");
    std::os::unix::fs::symlink(&moved, &sig).expect("symlink");
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));
}

#[cfg(unix)]
#[test]
fn tc_16_02_git_tracks_signature_and_hook_validates_its_armor() {
    let f = Fixture::new();
    let git = |args: &[&str]| {
        StdCommand::new("git")
            .current_dir(f.repo.path())
            .args(args)
            .output()
            .expect("git")
    };
    assert!(git(&["init", "-q"]).status.success());
    f.cmd(&["init", "-e", "prod", "--hook", "--key", &f.aman.public])
        .args(["--name", "aman", "-y"])
        .assert()
        .success();
    f.lock_signed();

    // No `-f`: `.gitignore` must leave the sidecar trackable.
    let added = git(&["add", ".env.prod.enc", ".env.prod.enc.sig"]);
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let hook = || {
        StdCommand::new(f.file(".git/hooks/pre-commit"))
            .current_dir(f.repo.path())
            .output()
            .expect("run hook")
    };
    let ok = hook();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    let valid = fs::read_to_string(f.file(".env.prod.enc.sig")).expect("read");
    let begin = "-----BEGIN SSH SIGNATURE-----\n";
    let end = "-----END SSH SIGNATURE-----\n";
    let bad = [
        "TOKEN=plaintext\n".to_string(),
        String::new(),
        format!("{begin}{end}"),
        format!("{begin}TOKEN=plaintext\n{end}"),
        format!("{begin}c2VjcmV0\n{end}"),
        format!("{valid}TOKEN=trailing\n"),
        valid.replace(end, ""),
        format!("\0{valid}"),
    ];
    for content in bad {
        fs::write(f.file(".env.prod.enc.sig"), &content).expect("write");
        assert!(git(&["add", ".env.prod.enc.sig"]).status.success());
        let out = hook();
        assert_eq!(out.status.code(), Some(1), "hook accepted {content:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("invalid signature file"));
    }
}
