//! Black-box CLI tests for signed `lock` / verified `unlock` / signer policy
//! (`FEAT-16` / `TC-16-02`). 100% offline with ephemeral keys.

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use envcrew::config::EnvcrewConfig;
use envcrew::signing::ENVCREW_ALLOWED_SIGNERS_VAR;
use envcrew::{crypto, trust};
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
        let mut cfg = EnvcrewConfig::default();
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
        let mut cmd = Command::cargo_bin("envcrew").expect("binary");
        cmd.current_dir(self.repo.path())
            .env("NO_COLOR", "1")
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env_remove(crypto::ENVCREW_IDENTITY_VAR)
            .env_remove(ENVCREW_ALLOWED_SIGNERS_VAR)
            .env(trust::ENVCREW_CONFIG_DIR_VAR, self.home.path().join(cfg))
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
    // No `~/.ssh/id_ed25519`, and an unusable ENVCREW_IDENTITY that must never be read.
    f.cmd(&["lock", "-e", "prod"])
        .env(crypto::ENVCREW_IDENTITY_VAR, "/nonexistent/key")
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

    // `sign = true` signs without the flag, via ENVCREW_IDENTITY.
    let mut cfg = EnvcrewConfig::load_from_dir(f.repo.path()).expect("load");
    cfg.env.get_mut("prod").expect("prod").sign = true;
    cfg.save_to_dir(f.repo.path()).expect("save");
    f.cmd(&["lock", "-e", "prod"])
        .env(crypto::ENVCREW_IDENTITY_VAR, &f.bob.path)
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
            ENVCREW_ALLOWED_SIGNERS_VAR,
            format!("{}, {}", f.bob.fp, f.aman.fp),
        )
        .assert()
        .success();
    // The flag overrides the environment variable.
    f.unlock("fresh", &["--verify-signer", &f.bob.fp])
        .env(ENVCREW_ALLOWED_SIGNERS_VAR, &f.aman.fp)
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
            .env(ENVCREW_ALLOWED_SIGNERS_VAR, bad)
            .assert()
            .code(1);
    }
    f.unlock("fresh", &[])
        .env(ENVCREW_ALLOWED_SIGNERS_VAR, "")
        .assert()
        .code(1)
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
        .stderr(predicate::str::contains("no allowed signer remains"));
    fs::remove_file(f.file(".env.prod.enc.sig")).expect("rm sig");
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no signer is allowed"));
}

#[test]
fn tc_16_02_allow_signer_rejects_keys_that_cannot_sign() {
    let f = Fixture::new();
    let age = age::x25519::Identity::generate().to_public().to_string();
    let mut cfg = EnvcrewConfig::load_from_dir(f.repo.path()).expect("load");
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

    envcrew::git::ensure_gitignore_patterns(f.repo.path()).expect("upgrade patterns");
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

/// Rewrite `.envcrew.toml` the way a hostile or careless push would.
fn edit_config(f: &Fixture, edit: impl FnOnce(&mut EnvcrewConfig)) {
    let mut cfg = EnvcrewConfig::load_from_dir(f.repo.path()).expect("load");
    edit(&mut cfg);
    cfg.save_to_dir(f.repo.path()).expect("save");
}

/// Replace `.env.prod.enc` with attacker values encrypted to the real recipients.
fn forge_unsigned(f: &Fixture) {
    let keys = [f.aman.public.clone(), f.bob.public.clone()];
    let forged = crypto::encrypt_armored(b"TOKEN=evil\n", &keys).expect("encrypt");
    fs::write(f.file(".env.prod.enc"), forged).expect("forge");
    let _ = fs::remove_file(f.file(".env.prod.enc.sig"));
}

fn assert_not_forged(f: &Fixture) {
    let text = fs::read_to_string(f.file(".env.prod")).expect("read .env.prod");
    assert!(!text.contains("evil"), "forged value was written");
}

#[test]
fn tc_16_02_seen_signature_cannot_be_stripped_later() {
    // Plain `trust`, no explicit policy: either locking or unlocking a signed
    // environment once must make signatures mandatory on that machine.
    for seen_by_unlock in [false, true] {
        let f = Fixture::new();
        f.lock_signed();
        if seen_by_unlock {
            f.cmd(&["trust", "-e", "prod", "--allow-unsigned"])
                .assert()
                .success();
            f.unlock("cfg", &[])
                .assert()
                .success()
                .stdout(predicate::str::contains("Signatures are now required"));
        }
        forge_unsigned(&f);
        f.unlock("cfg", &[])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("signature is required"));
        assert_not_forged(&f);
    }
}

#[test]
fn tc_16_02_allow_unsigned_is_the_only_way_to_relax_the_policy() {
    let f = Fixture::new();
    f.lock_signed();
    f.cmd(&["lock", "-e", "prod"]).assert().success();
    f.unlock("cfg", &[]).assert().code(1);
    f.cmd(&["trust", "-e", "prod", "-y"]).assert().success();
    f.unlock("cfg", &[]).assert().code(1);

    for conflict in [
        &["--require-signature"][..],
        &["--allow-signer", "aman"],
        &["--status"],
        &["--revoke", "aman"],
    ] {
        f.cmd(&["trust", "-e", "prod", "--allow-unsigned"])
            .args(conflict)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("cannot combine"));
    }
    f.cmd(&["trust", "-e", "prod", "--allow-unsigned"])
        .assert()
        .success();
    f.unlock("cfg", &[]).assert().success();
}

#[test]
fn tc_16_02_rotated_or_removed_recipient_loses_signing_rights() {
    for removed in [false, true] {
        let f = Fixture::new();
        f.cmd(&["trust", "-e", "prod", "--allow-signer", "aman"])
            .args(["--allow-signer", "bob"])
            .assert()
            .success();
        f.lock_signed();
        let new_key = keygen(f.home.path(), "aman-new");
        edit_config(&f, |cfg| {
            if removed {
                cfg.remove_recipient("aman", "prod", false).expect("remove");
            } else {
                cfg.upsert_recipient("prod", "aman", &new_key.public)
                    .expect("rotate");
            }
        });
        f.cmd(&["trust", "-e", "prod", "-y"])
            .write_stdin("aman\n")
            .assert()
            .success()
            .stderr(predicate::str::contains("may no longer sign"));
        // The genuine file signed by aman's old key is no longer accepted.
        f.unlock("cfg", &[])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("not an allowed signer"));
    }
}

#[test]
fn tc_16_02_approving_a_recipient_never_lets_them_sign() {
    let f = Fixture::new();
    f.cmd(&["trust", "-e", "prod", "--require-signature"])
        .assert()
        .success();
    let eve = keygen(f.home.path(), "eve");
    edit_config(&f, |cfg| {
        cfg.upsert_recipient("prod", "eve", &eve.public)
            .expect("add eve");
    });
    f.cmd(&["trust", "-e", "prod", "-y"]).assert().success();
    f.cmd(&["lock", "-e", "prod", "--sign", "-i"])
        .arg(&eve.path)
        .assert()
        .success()
        .stderr(predicate::str::contains("not an allowed signer"));
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not an allowed signer"));
    f.cmd(&["trust", "-e", "prod", "--allow-signer", "eve"])
        .assert()
        .success();
    f.unlock("cfg", &[]).assert().success();
}

#[test]
fn tc_16_02_lock_yes_never_signs_a_redirected_file() {
    let f = Fixture::new();
    f.lock_signed();
    let before = fs::read(f.file(".env.prod.enc")).expect("read");
    fs::write(f.file(".env.alt"), "TOKEN=evil\n").expect("write");
    edit_config(&f, |cfg| {
        let prod = cfg.env.get_mut("prod").expect("prod");
        prod.file = PathBuf::from(".env.alt");
        prod.sign = true;
    });
    f.cmd(&["lock", "-e", "prod", "--yes", "-i"])
        .arg(&f.aman.path)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("never signs after a path change"));
    assert_eq!(fs::read(f.file(".env.prod.enc")).expect("read"), before);
}

#[test]
fn tc_16_02_stateless_unlock_refuses_redirected_output() {
    let f = Fixture::new();
    f.lock_signed();
    edit_config(&f, |cfg| {
        cfg.env.get_mut("prod").expect("prod").file = PathBuf::from(".env.unused");
    });
    let signer = ["--verify-signer", f.aman.fp.as_str()];
    f.unlock("fresh", &signer)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not the expected `.env.prod`"));
    assert!(!f.file(".env.unused").exists());
    f.unlock("fresh", &signer)
        .args(["--file", ".env.prod"])
        .assert()
        .code(1);
    // A project that really uses another path states it explicitly.
    f.unlock("fresh", &signer)
        .args(["--file", "./.env.unused"])
        .assert()
        .success();
}

#[test]
fn tc_16_02_pasted_private_keys_are_never_printed() {
    let f = Fixture::new();
    f.cmd(&["lock", "-e", "prod"]).assert().success();
    let pem = fs::read_to_string(&f.aman.path).expect("read key");
    let body = pem.lines().nth(1).expect("key body").to_string();
    let values = [
        (pem.clone(), body.as_str()),
        ("# key\nAGE-SECRET-KEY-1CANARY".to_string(), "CANARY"),
    ];
    for (value, secret) in &values {
        for args in [
            &["lock", "-e", "prod", "--sign"][..],
            &["unlock", "-e", "prod"],
        ] {
            f.cmd(args)
                .env(crypto::ENVCREW_IDENTITY_VAR, value)
                .assert()
                .code(1)
                .stderr(
                    predicate::str::contains("value hidden")
                        .and(predicate::str::contains(*secret).not()),
                );
        }
    }
    f.cmd(&["unlock", "-e", "prod", "-i", "AGE-SECRET-KEY-1CANARY"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("CANARY").not());
}

/// A push swaps the project folder for a symlink, so its canonical path (the
/// trust store key) changes and the signature policy seems to be gone.
#[cfg(unix)]
#[test]
fn tc_16_02_symlinked_project_folder_keeps_the_signature_policy() {
    let f = Fixture::new();
    let project = f.home.path().join("services-api");
    let moved = f.home.path().join("services-api2");
    fs::create_dir(&project).expect("mkdir");
    for name in [".envcrew.toml", ".env.prod"] {
        fs::copy(f.file(name), project.join(name)).expect("copy");
    }
    let run = |args: &[&str]| {
        let mut cmd = f.cmd(args);
        cmd.current_dir(&project);
        cmd
    };
    run(&["trust", "-e", "prod", "-y", "--require-signature"])
        .assert()
        .success();

    fs::rename(&project, &moved).expect("rename");
    std::os::unix::fs::symlink(&moved, &project).expect("symlink");
    forge_unsigned(&f);
    fs::copy(f.file(".env.prod.enc"), moved.join(".env.prod.enc")).expect("plant forgery");
    let unlock = || {
        let mut cmd = run(&["unlock", "-e", "prod", "--force", "-i"]);
        cmd.arg(&f.aman.path);
        cmd
    };
    unlock()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("now a link to this one"));
    assert!(!fs::read_to_string(moved.join(".env.prod"))
        .expect("read")
        .contains("evil"));

    // After a deliberate move, the operator sets the policy at the new place, but
    // never from names or keys in the untrusted config.
    for extra in [&[][..], &["--allow-signer", "aman"]] {
        run(&["trust", "-e", "prod", "-y", "--require-signature"])
            .args(extra)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("by fingerprint"));
    }
    run(&["trust", "-e", "prod", "-y", "--require-signature"])
        .args(["--allow-signer", &f.aman.fp])
        .assert()
        .success();
    unlock()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("signature is required"));
}

/// A Git repository with one project folder per name, sharing `f`'s trust store.
#[cfg(unix)]
fn monorepo(f: &Fixture, names: &[&str]) -> TempDir {
    let root = TempDir::new().expect("monorepo");
    fs::create_dir(root.path().join(".git")).expect("mkdir .git");
    fs::write(
        root.path().join(".gitignore"),
        ".env\n.env.*\n!.env.*.enc\n!.env.*.enc.sig\n",
    )
    .expect("gitignore");
    for name in names {
        add_project(f, root.path(), name);
    }
    root
}

#[cfg(unix)]
fn add_project(f: &Fixture, root: &Path, name: &str) {
    let dir = root.join(name);
    fs::create_dir(&dir).expect("mkdir project");
    fs::write(dir.join(".gitignore"), ".env\n.env.*\n!.env.*.enc\n").expect("gitignore");
    for file in [".envcrew.toml", ".env.prod"] {
        fs::copy(f.file(file), dir.join(file)).expect("copy");
    }
}

#[cfg(unix)]
#[test]
fn tc_16_02_retargeted_symlink_cannot_drop_or_borrow_a_policy() {
    let f = Fixture::new();
    let root = monorepo(&f, &["api-v1", "web"]);
    let at = |dir: &str, args: &[&str]| {
        let mut cmd = f.cmd(args);
        cmd.current_dir(root.path().join(dir));
        cmd
    };
    let unlock = |dir: &str| {
        let mut cmd = at(dir, &["unlock", "-e", "prod", "--force", "-i"]);
        cmd.arg(&f.aman.path);
        cmd
    };
    let link = root.path().join("api");
    let retarget = |target: &str| {
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(target, &link).expect("symlink");
    };

    // The deploy path is a committed symlink from the start.
    retarget("api-v1");
    at("api", &["trust", "-e", "prod", "-y", "--require-signature"])
        .args(["--allow-signer", "aman"])
        .assert()
        .success();
    add_project(&f, root.path(), "v2");
    forge_unsigned(&f);
    fs::copy(
        f.file(".env.prod.enc"),
        root.path().join("v2/.env.prod.enc"),
    )
    .expect("plant forgery");
    retarget("v2");
    unlock("api")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("in the same Git repository"));

    // A submodule has its own `.git` file but is still part of this repository.
    let gitfile = root.path().join("v2/.git");
    fs::write(&gitfile, "gitdir: ../.git/modules/v2\n").expect("submodule gitfile");
    unlock("api")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("in the same Git repository"));
    fs::remove_file(&gitfile).expect("rm gitfile");

    // An unsigned sibling project has a one-command way out.
    at("v2", &["trust", "-e", "prod", "--allow-unsigned"])
        .assert()
        .success();
    unlock("v2").assert().success();

    // A real folder swapped for a link to a sibling must not use its signers.
    at("web", &["trust", "-e", "prod", "-y", "--require-signature"])
        .args(["--allow-signer", "bob"])
        .assert()
        .success();
    at("web", &["lock", "-e", "prod", "--sign", "-i"])
        .arg(&f.bob.path)
        .assert()
        .success();
    unlock("web").assert().success();
    fs::remove_dir_all(root.path().join("api-v1")).expect("rm");
    std::os::unix::fs::symlink("web", root.path().join("api-v1")).expect("symlink");
    unlock("api-v1")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("now a link to this one"));
}

#[test]
fn tc_16_02_signing_an_unpinned_path_needs_the_default_or_file_flag() {
    let f = Fixture::new();
    fs::write(f.file(".env.alt"), "TOKEN=evil\n").expect("write");
    edit_config(&f, |cfg| {
        cfg.env.get_mut("prod").expect("prod").file = PathBuf::from(".env.alt");
    });
    // Fresh trust store: nothing is pinned, so there is no path change to notice.
    let lock = |extra: &[&str]| {
        let mut cmd = f.cmd_with_cfg(&["lock", "-e", "prod", "--yes", "--sign", "-i"], "fresh");
        cmd.arg(&f.aman.path)
            .args(["--trust-fingerprint", &f.aman.fp])
            .args(["--trust-fingerprint", &f.bob.fp])
            .args(extra);
        cmd
    };
    lock(&[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not the expected `.env.prod`"));
    assert!(!f.file(".env.prod.enc").exists());
    lock(&["--file", ".env.alt"]).assert().success();
}

#[cfg(unix)]
#[test]
fn tc_16_02_backslash_paths_are_rejected_on_unix() {
    let f = Fixture::new();
    edit_config(&f, |cfg| {
        cfg.env.get_mut("prod").expect("prod").file = PathBuf::from("apps\\api/.env.prod");
    });
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("unsafe"));
}

#[test]
fn tc_16_02_rerunning_require_signature_never_restores_revoked_signers() {
    let f = Fixture::new();
    let provision = || f.cmd(&["trust", "-e", "prod", "-y", "--require-signature"]);
    provision().assert().success();
    provision().assert().success();
    for alias in ["aman", "bob"] {
        f.cmd(&["trust", "-e", "prod", "--revoke", alias])
            .assert()
            .success();
    }
    provision()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("was revoked"));
    provision()
        .args(["--allow-signer", "bob"])
        .assert()
        .success();
    f.lock_signed();
    f.unlock("cfg", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not an allowed signer"));
}

#[test]
fn tc_16_02_legacy_trust_store_signer_is_dropped_on_removal() {
    let f = Fixture::new();
    f.lock_signed();
    let cfg_dir = f.home.path().join("legacy");
    trust::record_trusted_recipients(
        f.repo.path(),
        "prod",
        &[f.aman.fp.clone(), f.bob.fp.clone()],
        Some(&cfg_dir),
    )
    .expect("seed v1-style record");
    f.unlock("legacy", &[])
        .assert()
        .success()
        .stdout(predicate::str::contains("Signatures are now required"));
    edit_config(&f, |cfg| {
        cfg.remove_recipient("aman", "prod", false).expect("remove");
    });
    f.cmd_with_cfg(&["trust", "-e", "prod", "-y"], "legacy")
        .assert()
        .success()
        .stderr(predicate::str::contains("may no longer sign"));
    f.unlock("legacy", &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not an allowed signer"));
}

#[test]
fn tc_16_02_encoded_keys_are_hidden_but_odd_key_file_names_work() {
    use base64::Engine as _;
    let f = Fixture::new();
    f.lock_signed();
    let raw = fs::read(&f.aman.path).expect("read key");
    let encoded = base64::engine::general_purpose::STANDARD.encode(&raw);
    for args in [
        &["unlock", "-e", "prod"][..],
        &["lock", "-e", "prod", "--sign"],
    ] {
        f.cmd(args)
            .env(crypto::ENVCREW_IDENTITY_VAR, &encoded)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(&encoded[..40]).not());
        f.cmd(args)
            .args(["-i", &encoded])
            .assert()
            .code(1)
            .stderr(predicate::str::contains(&encoded[..40]).not());
    }
    let odd = f.home.path().join("age-secret-key-server.txt");
    fs::copy(&f.aman.path, &odd).expect("copy");
    f.cmd(&["unlock", "-e", "prod", "--force", "-i"])
        .arg(&odd)
        .assert()
        .success();
}

/// Run real `git` in `dir`, isolated from the user's configuration.
fn git_in(dir: &Path, args: &[&str]) -> std::process::Output {
    StdCommand::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", dir.join("no-global-config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git on PATH")
}

fn git_ok(dir: &Path, args: &[&str]) {
    let out = git_in(dir, args);
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn tc_16_02_tracked_plaintext_is_never_signed() {
    let f = Fixture::new();
    let repo = f.repo.path();
    git_ok(repo, &["init", "-q"]);
    envcrew::git::ensure_gitignore_patterns(repo).expect("gitignore");
    git_ok(repo, &["add", ".gitignore", ".envcrew.toml"]);
    f.lock_signed();
    let before = fs::read(f.file(".env.prod.enc")).expect("read");
    let sign = || {
        let mut cmd = f.cmd(&["lock", "-e", "prod", "--yes", "--sign", "-i"]);
        cmd.arg(&f.aman.path);
        cmd
    };

    // Someone force-adds their own values, which replace the ignored file.
    fs::write(f.file(".env.prod"), "TOKEN=evil\n").expect("write");
    git_ok(repo, &["add", "-f", ".env.prod"]);
    git_ok(repo, &["commit", "-q", "-m", "innocent change"]);
    sign().assert().code(1).stderr(
        predicate::str::contains("is tracked by Git")
            .and(predicate::str::contains("`envcrew unlock --env=prod`"))
            .and(predicate::str::contains("evil").not()),
    );
    assert_eq!(fs::read(f.file(".env.prod.enc")).expect("read"), before);

    // `unlock` and unsigned `lock` keep working, with a warning.
    f.unlock("cfg", &[])
        .assert()
        .success()
        .stderr(predicate::str::contains("is tracked by Git"));
    // ... and `unlock` is the advised recovery: it brings back the signed values.
    assert_eq!(
        fs::read_to_string(f.file(".env.prod")).expect("read"),
        "TOKEN=signed_value\n"
    );
    f.cmd(&["lock", "-e", "prod"])
        .assert()
        .success()
        .stderr(predicate::str::contains("is tracked by Git"));

    // The suggested fix works, and nothing is reported afterwards.
    git_ok(repo, &["rm", "-q", "--cached", ".env.prod"]);
    sign()
        .assert()
        .success()
        .stderr(predicate::str::contains("tracked").not());

    // An index that cannot be read blocks signing only.
    fs::write(f.file(".git/index"), "damaged").expect("damage index");
    sign()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("failed to read the Git index"));
    f.unlock("cfg", &[]).assert().success();
}

/// The directory name comes from `.envcrew.toml`, so a push can choose it.
#[test]
fn tc_16_02_tracked_file_advice_is_safe_to_paste() {
    let f = Fixture::new();
    let repo = f.repo.path();
    git_ok(repo, &["init", "-q"]);
    envcrew::git::ensure_gitignore_patterns(repo).expect("gitignore");
    for (dir, command) in [
        ("app", "`git rm --cached app/.env.prod`"),
        ("a;$(id)", "`git rm --cached <PATH>`"),
    ] {
        let mut cfg = EnvcrewConfig::load_from_dir(repo).expect("load");
        let profile = cfg.env.get_mut("prod").expect("prod");
        profile.file = Path::new(dir).join(".env.prod");
        cfg.save_to_dir(repo).expect("save");
        f.cmd(&["trust", "-e", "prod", "-y"]).assert().success();
        fs::create_dir(f.file(dir)).expect("mkdir");
        fs::write(f.file(dir).join(".env.prod"), "TOKEN=x\n").expect("write");
        git_ok(repo, &["add", "-f", dir]);

        f.cmd(&["lock", "-e", "prod"])
            .assert()
            .success()
            .stderr(predicate::str::contains(command));
        f.cmd(&["lock", "-e", "prod", "--sign", "-i"])
            .arg(&f.aman.path)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(command));
    }
}

/// The real attack: the file arrives through `git pull`.
#[test]
fn tc_16_02_pulled_plaintext_is_never_signed() {
    let f = Fixture::new();
    let origin = f.repo.path();
    git_ok(origin, &["init", "-q"]);
    envcrew::git::ensure_gitignore_patterns(origin).expect("gitignore");
    git_ok(origin, &["add", ".gitignore", ".envcrew.toml"]);
    git_ok(origin, &["commit", "-q", "-m", "setup"]);

    let holder = TempDir::new().expect("clone holder");
    let clone = holder.path().join("clone");
    let url = origin.to_str().expect("utf-8 path");
    git_ok(holder.path(), &["clone", "-q", url, "clone"]);
    fs::write(clone.join(".env.prod"), "TOKEN=mine\n").expect("write");

    fs::write(f.file(".env.prod"), "TOKEN=evil\n").expect("write");
    git_ok(origin, &["add", "-f", ".env.prod"]);
    git_ok(origin, &["commit", "-q", "-m", "innocent change"]);
    git_ok(&clone, &["pull", "-q", "--ff-only"]);
    let pulled = fs::read_to_string(clone.join(".env.prod")).expect("read");
    assert!(pulled.contains("evil"), "git replaced the ignored file");

    f.cmd(&["trust", "-e", "prod", "-y"])
        .current_dir(&clone)
        .assert()
        .success();
    let sign = || {
        let mut cmd = f.cmd(&["lock", "-e", "prod", "--yes", "--sign", "-i"]);
        cmd.arg(&f.aman.path).current_dir(&clone);
        cmd
    };
    // Nothing was locked yet, so there is no copy to restore from.
    sign().assert().code(1).stderr(
        predicate::str::contains("is tracked by Git")
            .and(predicate::str::contains("check every value")),
    );

    // Hiding the traces does not help: pulling the removal deletes the file.
    git_ok(origin, &["rm", "-q", ".env.prod"]);
    git_ok(origin, &["commit", "-q", "-m", "cleanup"]);
    git_ok(&clone, &["pull", "-q", "--ff-only"]);
    sign()
        .assert()
        .code(1)
        .stderr(predicate::str::contains("not found"));
    assert!(!clone.join(".env.prod.enc").exists());
}

#[test]
fn tc_16_02_git_index_formats_are_understood() {
    use envcrew::git_index::is_tracked;
    let names = [
        "a/b/.env.prod",
        "a/b/.env.staging",
        "a/bc/.env",
        "servic\u{e9}/.env",
        "x",
    ];
    let long = format!("{}/.env", "d".repeat(150));
    let check = |dir: &Path, label: &str| {
        for name in names.iter().copied().chain([long.as_str()]) {
            assert!(is_tracked(&dir.join(name)).expect(label), "{label}: {name}");
        }
        assert!(
            is_tracked(&dir.join("a/b/.ENV.PROD")).expect(label),
            "{label}"
        );
        for name in ["a/b/.env", "a/.env.prod", ".env", "a/b/.env.prod2"] {
            assert!(
                !is_tracked(&dir.join(name)).expect(label),
                "{label}: {name}"
            );
        }
    };
    let populate = |dir: &Path| {
        for name in names.iter().copied().chain([long.as_str()]) {
            let path = dir.join(name);
            fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            fs::write(path, "K=v\n").expect("write");
        }
        git_ok(dir, &["add", "-f", "."]);
    };

    for format in ["sha1", "sha256"] {
        for version in ["2", "3", "4"] {
            let dir = TempDir::new().expect("tempdir");
            let object_format = format!("--object-format={format}");
            git_ok(dir.path(), &["init", "-q", &object_format]);
            populate(dir.path());
            git_ok(dir.path(), &["commit", "-q", "-m", "c"]);
            git_ok(dir.path(), &["update-index", "--index-version", version]);
            if version == "3" {
                // Version 3 is written only when an entry has extended flags.
                git_ok(dir.path(), &["update-index", "--skip-worktree", "x"]);
            }
            let raw = fs::read(dir.path().join(".git/index")).expect("read index");
            assert_eq!(raw[7].to_string(), version, "{format}");
            check(dir.path(), &format!("{format} v{version}"));

            git_ok(dir.path(), &["update-index", "--split-index"]);
            fs::write(dir.path().join("later"), "x").expect("write");
            git_ok(dir.path(), &["add", "later"]);
            check(dir.path(), &format!("{format} v{version} split"));
            assert!(is_tracked(&dir.path().join("later")).expect("split"));
        }
    }

    // A linked worktree has a `.git` file and its own index.
    let main = TempDir::new().expect("tempdir");
    git_ok(main.path(), &["init", "-q"]);
    populate(main.path());
    git_ok(main.path(), &["commit", "-q", "-m", "c"]);
    let holder = TempDir::new().expect("tempdir");
    let linked = holder.path().join("linked");
    let target = linked.to_str().expect("utf-8 path");
    git_ok(main.path(), &["worktree", "add", "-q", "--detach", target]);
    assert!(linked.join(".git").is_file());
    check(&linked, "worktree");
}

/// A pusher who cannot sign adds a shared key to `local_keys`, so a signed
/// rotation would be ignored while `unlock` reports success.
#[test]
fn tc_17_01_pushed_local_keys_cannot_hide_signed_values() {
    let f = Fixture::new();
    edit_config(&f, |cfg| {
        let mut profile = cfg.env.remove("prod").expect("prod");
        profile.file = ".env.staging".into();
        profile.encrypted = ".env.staging.enc".into();
        cfg.env.insert("staging".into(), profile);
    });
    fs::write(f.file(".env.staging"), "TOKEN=rotated\n").expect("write env");
    f.cmd(&["trust", "-e", "staging", "-y"]).assert().success();
    f.cmd(&["lock", "-e", "staging", "--sign", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success();

    edit_config(&f, |cfg| {
        let profile = cfg.env.get_mut("staging").expect("staging");
        profile.local_keys = vec!["TOKEN".into()];
    });
    fs::write(f.file(".env.staging"), "TOKEN=old\n").expect("write env");
    f.cmd(&["unlock", "-e", "staging", "--force", "-i"])
        .arg(&f.aman.path)
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("shared values for TOKEN")
                .and(predicate::str::contains("rotated").not()),
        );
    assert_eq!(
        fs::read_to_string(f.file(".env.staging")).expect("read"),
        "TOKEN=old\n"
    );

    // After an allowed signer locks again, the setting is accepted.
    f.cmd(&["lock", "-e", "staging", "--sign", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success();
    f.cmd(&["unlock", "-e", "staging", "--force", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success();
}

/// A pushed config that gives `aman` the key of `bob` must not turn revoking or
/// removing `aman` into revoking `bob`.
#[test]
fn revoking_an_alias_ignores_the_key_in_the_untrusted_config() {
    for args in [
        &["trust", "-e", "prod", "--revoke", "aman"][..],
        &["remove", "aman", "-e", "prod"],
        &["remove", "aman", "--all"],
    ] {
        let f = Fixture::new();
        f.cmd(&["trust", "-e", "prod", "--allow-signer", "aman"])
            .args(["--allow-signer", "bob"])
            .assert()
            .success();
        edit_config(&f, |cfg| {
            cfg.recipients
                .insert("aman".to_string(), f.bob.public.clone());
        });
        // The key is reported, but no command would lock `bob` out.
        f.cmd(args).assert().success().stderr(
            predicate::str::contains(format!("lists {} for `aman`", f.bob.fp))
                .and(predicate::str::contains("check whose key it is"))
                .and(predicate::str::contains(format!("--revoke={}", f.bob.fp)).not())
                .and(predicate::str::contains("--revoke=bob").not()),
        );

        let policy =
            trust::load_signer_policy(f.repo.path(), "prod", Some(&f.home.path().join("cfg")))
                .expect("policy");
        assert!(policy.allowed_signers.contains(&f.bob.fp), "{args:?}");
        assert!(!policy.allowed_signers.contains(&f.aman.fp), "{args:?}");
        assert!(policy.trusted_recipients.contains(&f.bob.fp), "{args:?}");
        assert!(!policy.trusted_recipients.contains(&f.aman.fp), "{args:?}");
    }
}

/// Revoking one alias of a shared key stops that key from signing.
#[test]
fn revoking_an_alias_of_a_shared_key_fails_closed() {
    let f = Fixture::new();
    edit_config(&f, |cfg| {
        cfg.upsert_recipient("prod", "aman-laptop", &f.aman.public)
            .expect("second alias");
    });
    f.cmd(&["trust", "-e", "prod", "-y", "--allow-signer", "aman"])
        .assert()
        .success();
    f.cmd(&["trust", "-e", "prod", "--revoke", "aman"])
        .assert()
        .success();
    let policy = trust::load_signer_policy(f.repo.path(), "prod", Some(&f.home.path().join("cfg")))
        .expect("policy");
    assert!(!policy.allowed_signers.contains(&f.aman.fp));
    assert!(policy.require_signature);
    assert!(policy.trusted_recipients.contains(&f.aman.fp));
}

/// `v1` records hold no aliases, so revoking still finds the key by its config entry.
#[test]
fn revoking_an_alias_still_works_for_v1_trust_records() {
    let f = Fixture::new();
    f.lock_signed();
    let cfg_dir = f.home.path().join("legacy");
    trust::record_trusted_recipients(
        f.repo.path(),
        "prod",
        &[f.aman.fp.clone(), f.bob.fp.clone()],
        Some(&cfg_dir),
    )
    .expect("seed v1-style record");
    f.unlock("legacy", &[]).assert().success();
    f.cmd_with_cfg(&["trust", "-e", "prod", "--revoke", "aman"], "legacy")
        .assert()
        .success();
    let policy = trust::load_signer_policy(f.repo.path(), "prod", Some(&cfg_dir)).expect("policy");
    assert!(!policy.allowed_signers.contains(&f.aman.fp));
    assert!(!policy.trusted_recipients.contains(&f.aman.fp));
    assert!(policy.allowed_signers.contains(&f.bob.fp));
}

/// A key allowed by fingerprint has no alias in the trust store, so `remove --all`
/// must report it in every local environment, whatever the pushed config lists.
#[test]
fn remove_all_reports_signers_in_environments_the_config_omits() {
    for drop_env in [false, true] {
        let f = Fixture::new();
        let carol = keygen(f.home.path(), "carol");
        f.cmd(&["add", &carol.public, "--name", "carol", "-y"])
            .assert()
            .success();
        f.cmd(&["trust", "-e", "prod", "--allow-signer", &carol.fp])
            .args(["--allow-signer", "aman"])
            .assert()
            .success();
        if drop_env {
            edit_config(&f, |cfg| {
                cfg.env.remove("prod");
            });
        }
        let revoke = format!("envcrew trust --env=prod --revoke={}", carol.fp);
        f.cmd(&["remove", "carol", "--all"])
            .assert()
            .success()
            .stderr(predicate::str::contains(&revoke));

        // The suggested command works even when the config lacks the environment.
        f.cmd(&["trust", "--env", "prod", "--revoke", &carol.fp])
            .assert()
            .success();
        let policy =
            trust::load_signer_policy(f.repo.path(), "prod", Some(&f.home.path().join("cfg")))
                .expect("policy");
        assert!(!policy.allowed_signers.contains(&carol.fp));
        assert!(policy.allowed_signers.contains(&f.aman.fp));
    }
}

/// If any output cannot be written, `lock` keeps the old files, which still match.
#[test]
fn failed_signed_lock_keeps_the_old_file_and_signature() {
    for blocked in [
        ".env.prod.enc.sig.tmp",
        ".env.prod.example.tmp",
        ".env.prod.example",
    ] {
        let f = Fixture::new();
        edit_config(&f, |cfg| {
            cfg.env.get_mut("prod").expect("prod").example = Some(".env.prod.example".into());
        });
        f.lock_signed();
        let read = |name: &str| fs::read_to_string(f.file(name)).expect(name);
        let before = (read(".env.prod.enc"), read(".env.prod.enc.sig"));

        fs::write(f.file(".env.prod"), "TOKEN=changed\n").expect("edit");
        let _ = fs::remove_file(f.file(blocked));
        fs::create_dir(f.file(blocked)).expect("block");
        f.cmd(&["lock", "-e", "prod", "--sign", "-i"])
            .arg(&f.aman.path)
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains("is not a regular file")
                    .and(predicate::str::contains("already replaced").not()),
            );

        assert_eq!(
            (read(".env.prod.enc"), read(".env.prod.enc.sig")),
            before,
            "{blocked}"
        );
        assert!(!f.file(".env.prod.enc.tmp").exists(), "{blocked}");
        fs::remove_file(f.file(".env.prod")).expect("rm plaintext");
        f.unlock("cfg", &[]).assert().success();
        assert_eq!(read(".env.prod"), "TOKEN=signed_value\n");
    }
}

/// When a later file cannot be replaced, the error says how to recover.
#[test]
fn lock_explains_recovery_when_a_stale_signature_cannot_be_removed() {
    let f = Fixture::new();
    f.lock_signed();
    fs::remove_file(f.file(".env.prod.enc.sig")).expect("rm sig");
    fs::create_dir(f.file(".env.prod.enc.sig")).expect("block");
    f.cmd(&["lock", "-e", "prod"]).assert().code(1).stderr(
        predicate::str::contains("already replaced").and(predicate::str::contains(
            "run `envcrew lock --env=prod` again",
        )),
    );
}

/// Checked with Git itself, since `init` and Git must agree on the rules.
#[test]
fn init_repairs_a_gitignore_that_other_rules_defeat() {
    let f = Fixture::new();
    let repo = f.repo.path();
    git_ok(repo, &["init", "-q"]);
    let ignored = |name: &str| {
        git_in(repo, &["check-ignore", "-q", "--no-index", name])
            .status
            .success()
    };
    let init = || {
        f.cmd(&["init", "-e", "prod", "--key", &f.aman.public, "-y"])
            .assert()
            .success()
    };

    // A common Node.js layout: the exception comes before `.env.*` is added.
    fs::write(f.file(".gitignore"), ".env\n!.env.example\n").expect("write");
    init();
    assert!(ignored(".env") && ignored(".env.prod"));
    assert!(!ignored(".env.example") && !ignored(".env.prod.enc"));

    let mut text = fs::read_to_string(f.file(".gitignore")).expect("read");
    text.push_str("!.env.prod\n!.env.test\n");
    fs::write(f.file(".gitignore"), text).expect("write");
    assert!(!ignored(".env.prod"));
    init().stdout(predicate::str::contains(
        "moved the secret-protection patterns",
    ));
    assert!(ignored(".env.prod"));

    // A deliberate exception is reported, not changed.
    let mut text = fs::read_to_string(f.file(".gitignore")).expect("read");
    text.push_str("!.env.ci\n");
    fs::write(f.file(".gitignore"), text).expect("write");
    init()
        .stdout(predicate::str::contains("already up to date"))
        .stderr(predicate::str::contains(
            "let Git track plaintext `.env` files: `!.env.ci`",
        ));
    assert!(!ignored(".env.ci"));
}

#[test]
fn init_warns_when_a_nested_gitignore_exposes_the_plaintext() {
    let f = Fixture::new();
    git_ok(f.repo.path(), &["init", "-q"]);
    edit_config(&f, |cfg| {
        cfg.env.get_mut("prod").expect("prod").file = "apps/.env.prod".into();
    });
    fs::create_dir(f.file("apps")).expect("mkdir");
    fs::write(f.file("apps/.gitignore"), "!.env.prod\n").expect("write");
    f.cmd(&["init", "-e", "prod", "-y"])
        .assert()
        .success()
        .stderr(predicate::str::contains("not protected yet"));
}

/// `lock` must refuse whenever Git would add the plaintext file.
#[test]
fn lock_refuses_gitignore_rules_that_only_git_understands() {
    for (rules, ignore_case) in [
        ("!.env.prod\n.{env}.prod\n", "false"),
        ("!.ENV.prod\n", "true"),
        ("!.ENV.prod\n.[E]nv.prod\n", "true"),
    ] {
        let f = Fixture::new();
        let repo = f.repo.path();
        git_ok(repo, &["init", "-q"]);
        git_ok(repo, &["config", "core.ignorecase", ignore_case]);
        let init = || {
            f.cmd(&["init", "-e", "prod", "-y"]).assert().success();
        };
        let git_ignores = || {
            git_in(repo, &["check-ignore", "-q", "--no-index", ".env.prod"])
                .status
                .success()
        };
        init();
        let patterns = fs::read_to_string(f.file(".gitignore")).expect("read");
        fs::write(f.file(".gitignore"), format!("{patterns}{rules}")).expect("write");
        assert!(!git_ignores(), "{rules}");
        f.cmd(&["lock", "-e", "prod"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("run `envcrew init`"));
        assert!(!f.file(".env.prod.enc").exists());

        init();
        assert!(git_ignores(), "{rules}");
        f.cmd(&["lock", "-e", "prod"]).assert().success();
    }
}

/// Keys allowed by fingerprint have no local recipient, so revoking or removing an
/// alias lists them, even when the config entry is unreadable or gone.
#[test]
fn revoking_lists_signers_without_a_known_recipient() {
    for config_key in [Some("ssh-ed25519 not-a-key"), None] {
        for args in [
            &["trust", "-e", "prod", "--revoke", "bob"][..],
            &["remove", "bob", "--all"],
        ] {
            let f = Fixture::new();
            let old = keygen(f.home.path(), "bob-old");
            f.cmd(&["trust", "-e", "prod", "--allow-signer", "aman"])
                .args(["--allow-signer", &old.fp])
                .assert()
                .success();
            edit_config(&f, |cfg| {
                cfg.recipients.remove("bob");
                if let Some(key) = config_key {
                    cfg.recipients.insert("bob".to_string(), key.to_string());
                }
            });
            f.cmd(args).assert().success().stderr(
                predicate::str::contains("has no recipient for them")
                    .and(predicate::str::contains(format!("- {}", old.fp)))
                    .and(predicate::str::contains(&f.aman.fp).not()),
            );
        }
    }
}

/// A pushed config cannot hide such a signer by listing its key for someone else.
#[test]
fn config_entries_do_not_hide_a_signer_without_a_local_recipient() {
    let f = Fixture::new();
    let old = keygen(f.home.path(), "bob-old");
    f.cmd(&["trust", "-e", "prod", "--allow-signer", &old.fp])
        .assert()
        .success();
    edit_config(&f, |cfg| {
        cfg.recipients
            .insert("carol".to_string(), old.public.clone());
    });
    f.cmd(&["remove", "bob", "-e", "prod"])
        .assert()
        .success()
        .stderr(predicate::str::contains(format!(
            "- {} (`.envcrew.toml` lists it as `carol`)",
            old.fp
        )));
}

/// A `v1` fingerprint keeps its trust when the alias is bound to another key.
#[test]
fn remove_and_revoke_report_a_remaining_legacy_fingerprint() {
    for args in [
        &["trust", "-e", "prod", "--revoke", "bob"][..],
        &["remove", "bob", "-e", "prod"],
    ] {
        let f = Fixture::new();
        let new = keygen(f.home.path(), "bob-new");
        let cfg_dir = f.home.path().join("cfg");
        trust::record_trusted_recipients(
            f.repo.path(),
            "prod",
            std::slice::from_ref(&new.fp),
            Some(&cfg_dir),
        )
        .expect("seed legacy fingerprint");
        edit_config(&f, |cfg| {
            cfg.recipients.insert("bob".to_string(), new.public.clone());
        });
        f.cmd(args).assert().success().stderr(
            predicate::str::contains("is still a trusted recipient of `prod`").and(
                predicate::str::contains(format!("trust --env=prod --revoke={}", new.fp)),
            ),
        );
    }
}

/// Revoking one alias of a shared key names the others, even when a push dropped
/// them from `.envcrew.toml` and could add them back later.
#[test]
fn remove_and_revoke_report_the_same_key_under_other_local_aliases() {
    for (args, listed) in [
        (&["trust", "-e", "prod", "--revoke", "bob"][..], true),
        (&["trust", "-e", "prod", "--revoke", "bob"], false),
        (&["remove", "bob", "--all"], false),
    ] {
        let f = Fixture::new();
        edit_config(&f, |cfg| {
            cfg.upsert_recipient("prod", "bob-ci", &f.bob.public)
                .expect("second alias");
        });
        f.cmd(&["trust", "-e", "prod", "-y"]).assert().success();
        if !listed {
            edit_config(&f, |cfg| {
                cfg.remove_recipient("bob-ci", "prod", true).expect("drop");
            });
        }
        f.cmd(args).assert().success().stderr(
            predicate::str::contains("is still a trusted recipient of `prod` as `bob-ci`")
                .and(predicate::str::contains(
                    "`envcrew trust --env=prod --revoke=bob-ci`",
                ))
                .and(predicate::str::contains("as `aman`").not()),
        );
        f.cmd(&["trust", "--env=prod", "--revoke=bob-ci"])
            .assert()
            .success();
        let policy =
            trust::load_signer_policy(f.repo.path(), "prod", Some(&f.home.path().join("cfg")))
                .expect("policy");
        assert!(!policy.trusted_recipients.contains(&f.bob.fp));
        assert!(policy.trusted_recipients.contains(&f.aman.fp));
    }
}

/// `remove` already reports an alias that `.envcrew.toml` lists, so it is not
/// reported again from the trust store.
#[test]
fn remove_reports_a_listed_alias_of_a_shared_key_once() {
    let f = Fixture::new();
    edit_config(&f, |cfg| {
        cfg.upsert_recipient("prod", "bob-ci", &f.bob.public)
            .expect("second alias");
    });
    f.cmd(&["trust", "-e", "prod", "-y"]).assert().success();
    f.cmd(&["remove", "bob", "-e", "prod"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("envcrew remove bob-ci --env=prod")
                .and(predicate::str::contains("as `bob-ci`").count(1)),
        );
}

/// A push can list a teammate's key for the alias. The warning names the local
/// owner of that key and does not present it as a key of the removed alias.
#[test]
fn a_swapped_config_key_is_reported_with_its_local_owner() {
    let f = Fixture::new();
    edit_config(&f, |cfg| {
        cfg.recipients
            .insert("bob".to_string(), f.aman.public.clone());
    });
    f.cmd(&["trust", "-e", "prod", "--revoke", "bob"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("as `aman`; check whose key it is")
                .and(predicate::str::contains("a key of `bob`").not()),
        );
}

/// `v1` fingerprints have no alias, so a swapped config key cannot hide them.
#[test]
fn a_swapped_config_key_does_not_hide_a_legacy_fingerprint() {
    for (args, code) in [
        (&["trust", "-e", "prod", "--revoke", "bob"][..], 1),
        (&["remove", "bob", "--all"], 0),
    ] {
        let f = Fixture::new();
        let new = keygen(f.home.path(), "bob-new");
        trust::record_trusted_recipients(
            f.repo.path(),
            "prod",
            &[f.aman.fp.clone(), f.bob.fp.clone()],
            Some(&f.home.path().join("legacy")),
        )
        .expect("seed v1-style record");
        edit_config(&f, |cfg| {
            cfg.recipients.insert("bob".to_string(), new.public.clone());
        });
        f.cmd_with_cfg(args, "legacy").assert().code(code).stderr(
            predicate::str::contains("has no alias for them")
                .and(predicate::str::contains(format!("  - {}\n", f.bob.fp))),
        );
    }
}

/// The text of a pushed alias stays inside quotes, so it cannot pass for a part of
/// the warning.
#[test]
fn pushed_alias_text_cannot_imitate_a_warning() {
    let f = Fixture::new();
    let old = keygen(f.home.path(), "bob-old");
    f.cmd(&["trust", "-e", "prod", "--allow-signer", &old.fp])
        .assert()
        .success();
    let fake = "carol`) \"already revoked\", run `evil";
    edit_config(&f, |cfg| {
        cfg.recipients.insert(fake.to_string(), old.public.clone());
        cfg.upsert_recipient("prod", &format!("{fake}2"), &f.bob.public)
            .expect("shared key");
    });
    f.cmd(&["remove", "bob", "-e", "prod"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains(format!(
                "- {} (`.envcrew.toml` lists it as the alias {fake:?})",
                old.fp
            ))
            .and(predicate::str::contains(format!(
                "as the alias {:?}, so",
                format!("{fake}2")
            ))),
        );
}

/// With the keys of two teammates swapped in `.envcrew.toml`, no command may revoke
/// the other one, neither by alias nor by the fingerprint that can sign.
#[test]
fn swapped_keys_never_lead_to_a_command_that_revokes_the_teammate() {
    for command in [
        &["remove", "bob", "-e", "prod"][..],
        &["trust", "-e", "prod", "--revoke", "bob"],
    ] {
        let f = Fixture::new();
        f.cmd(&["trust", "-e", "prod", "--allow-signer", "aman"])
            .assert()
            .success();
        edit_config(&f, |cfg| {
            cfg.recipients
                .insert("bob".to_string(), f.aman.public.clone());
            cfg.recipients
                .insert("aman".to_string(), f.bob.public.clone());
        });
        let no_command = || {
            predicate::str::contains("check whose key it is before you revoke it")
                .and(predicate::str::contains("--revoke=aman").not())
                .and(predicate::str::contains(format!("--revoke={}", f.aman.fp)).not())
        };
        f.cmd(command)
            .assert()
            .success()
            .stderr(no_command().and(predicate::str::contains(
                "can still sign `prod`; check whose",
            )));
        // `bob` has no local key any more, but `aman` is still in the config.
        if command[0] == "trust" {
            f.cmd(&["remove", "bob", "-e", "prod"])
                .assert()
                .success()
                .stderr(no_command());
        }
    }
}

/// The same with the owner deleted from `.envcrew.toml`, for an alias that this
/// machine does not know.
#[test]
fn a_foreign_key_gets_no_command_when_its_owner_is_dropped_from_the_config() {
    let f = Fixture::new();
    f.cmd(&["trust", "-e", "prod", "--allow-signer", "bob"])
        .assert()
        .success();
    edit_config(&f, |cfg| {
        cfg.remove_recipient("bob", "prod", true).expect("drop");
        cfg.upsert_recipient("prod", "carol", &f.bob.public)
            .expect("carol");
    });
    f.cmd(&["remove", "carol", "-e", "prod"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("as `bob`; check whose key it is before you revoke it")
                .and(predicate::str::contains("--revoke=").not()),
        );
}

/// An old record has no alias, so it must not be revoked through a pushed key that
/// another environment binds to a teammate.
#[test]
fn a_legacy_record_of_a_teammates_key_is_not_revoked() {
    let f = Fixture::new();
    let cfg_dir = f.home.path().join("mixed");
    let record = |env: &str| {
        trust::record_trusted_recipients(
            f.repo.path(),
            env,
            std::slice::from_ref(&f.bob.fp),
            Some(&cfg_dir),
        )
        .expect("old record");
    };
    record("prod");
    trust::record_trusted_env(
        f.repo.path(),
        "dev",
        &[("bob".to_string(), f.bob.fp.clone())],
        (Path::new(".env"), Path::new(".env.enc")),
        Some(&cfg_dir),
    )
    .expect("bob in dev");
    edit_config(&f, |cfg| {
        cfg.upsert_recipient("prod", "carol", &f.bob.public)
            .expect("carol");
    });
    for args in [
        &["trust", "-e", "prod", "--revoke", "carol"][..],
        &["remove", "carol", "-e", "prod"],
    ] {
        f.cmd_with_cfg(args, "mixed").assert().stderr(
            predicate::str::contains("check whose key it is before you revoke it")
                .and(predicate::str::contains("--revoke=").not()),
        );
        let records = trust::load_local_records(f.repo.path(), Some(&cfg_dir)).expect("records");
        assert!(records["prod"].legacy_fingerprints.contains(&f.bob.fp));
    }

    // Locking again revokes nobody, so every environment is still named.
    for drop_prod in [false, true] {
        edit_config(&f, |cfg| {
            cfg.upsert_recipient("dev", "carol", &f.bob.public)
                .expect("carol");
            if drop_prod {
                cfg.env.remove("prod");
            }
        });
        let expected = if drop_prod {
            "was a trusted recipient of `prod`, which is no longer in"
        } else {
            "envcrew lock --env=prod"
        };
        f.cmd_with_cfg(&["remove", "carol", "--all"], "mixed")
            .assert()
            .success()
            .stderr(predicate::str::contains(expected));
    }
}

/// Each lock must replace the encrypted file and its signature as a pair.
#[test]
fn concurrent_signed_locks_leave_a_matching_pair() {
    let f = Fixture::new();
    f.lock_signed();
    for round in 0..15 {
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| f.lock_signed());
            }
        });
        let output = f.unlock("cfg", &[]).output().expect("unlock");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "round {round}: {stderr}");
    }
    let leftovers: Vec<_> = fs::read_dir(f.repo.path())
        .expect("read dir")
        .map(|entry| entry.expect("entry").file_name())
        .filter(|name| name.to_string_lossy().contains("tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn tc_105_unsigned_prod_lock_and_unlock_warn_while_non_prod_do_not() {
    for (env, file_name, enc_name) in [
        ("prod", ".env.prod", ".env.prod.enc"),
        ("production", ".env.production", ".env.production.enc"),
        ("app", ".env.prod", ".env.prod.enc"),
    ] {
        let f = Fixture::new();
        if env != "prod" {
            edit_config(&f, |cfg| {
                cfg.env.remove("prod");
                cfg.env.insert(
                    env.to_string(),
                    envcrew::config::EnvProfile {
                        file: PathBuf::from(file_name),
                        encrypted: PathBuf::from(enc_name),
                        example: None,
                        recipients: vec!["aman".to_string(), "bob".to_string()],
                        sign: false,
                        local_keys: Vec::new(),
                        strict_example: false,
                    },
                );
            });
            fs::write(f.file(file_name), "TOKEN=unsigned_prod\n").expect("write env");
            f.cmd(&["trust", "-e", env, "-y"]).assert().success();
        }

        let lock_sign_cmd = format!("envcrew lock --env={env} --sign");
        let allow_unsigned_cmd = format!("envcrew trust --env={env} --allow-unsigned");
        let require_sig_cmd = format!("envcrew trust --env={env} --require-signature");

        f.cmd(&["lock", "-e", env]).assert().success().stderr(
            predicate::str::contains("warning:")
                .and(predicate::str::contains(format!(
                    "production environment `{env}` was locked without a signature"
                )))
                .and(predicate::str::contains(&lock_sign_cmd))
                .and(predicate::str::contains(&allow_unsigned_cmd)),
        );

        f.cmd(&["unlock", "-e", env, "--force", "-i"])
            .arg(&f.aman.path)
            .assert()
            .success()
            .stderr(
                predicate::str::contains("warning:")
                    .and(predicate::str::contains(format!(
                        "production environment `{env}` is not signed"
                    )))
                    .and(predicate::str::contains(&lock_sign_cmd))
                    .and(predicate::str::contains(&require_sig_cmd))
                    .and(predicate::str::contains(&allow_unsigned_cmd)),
            );
    }

    for (env, file_name, enc_name) in [
        ("dev", ".env", ".env.enc"),
        ("product-demo", ".env.product-demo", ".env.product-demo.enc"),
    ] {
        let f = Fixture::new();
        edit_config(&f, |cfg| {
            cfg.env.remove("prod");
            cfg.env.insert(
                env.to_string(),
                envcrew::config::EnvProfile {
                    file: PathBuf::from(file_name),
                    encrypted: PathBuf::from(enc_name),
                    example: None,
                    recipients: vec!["aman".to_string(), "bob".to_string()],
                    sign: false,
                    local_keys: Vec::new(),
                    strict_example: false,
                },
            );
        });
        fs::write(f.file(file_name), "TOKEN=non_prod\n").expect("write env");
        f.cmd(&["trust", "-e", env, "-y"]).assert().success();

        for output in [
            f.cmd(&["lock", "-e", env]).output().expect("lock"),
            f.cmd(&["unlock", "-e", env, "--force", "-i"])
                .arg(&f.aman.path)
                .output()
                .expect("unlock"),
        ] {
            assert!(output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stderr.contains("production environment") && !stderr.contains("--allow-unsigned"),
                "unexpected prod warning for `{env}`: {stderr}"
            );
        }
    }
}

#[test]
fn tc_105_signed_lock_and_verified_unlock_do_not_warn() {
    let f = Fixture::new();
    let no_unsigned_warn = || {
        predicate::str::contains("without a signature")
            .not()
            .and(predicate::str::contains("is not signed").not())
            .and(predicate::str::contains("--allow-unsigned").not())
    };

    f.cmd(&["lock", "-e", "prod", "--sign", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success()
        .stderr(no_unsigned_warn());

    edit_config(&f, |cfg| {
        cfg.env.get_mut("prod").expect("prod").sign = true;
    });
    f.cmd(&["lock", "-e", "prod", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success()
        .stderr(no_unsigned_warn());

    // 1. Local trust policy
    f.unlock("cfg", &[])
        .assert()
        .success()
        .stderr(no_unsigned_warn());
    // 2. Explicit --verify-signer
    f.unlock("fresh-flag", &["--verify-signer", &f.aman.fp])
        .assert()
        .success()
        .stderr(no_unsigned_warn());
    // 3. ENVCREW_ALLOWED_SIGNERS
    f.unlock("fresh-env", &[])
        .env(ENVCREW_ALLOWED_SIGNERS_VAR, &f.aman.fp)
        .assert()
        .success()
        .stderr(no_unsigned_warn());
    // 4. `.sig` present without local policy
    f.unlock("fresh-sig", &[])
        .assert()
        .success()
        .stderr(no_unsigned_warn());
}

#[test]
fn tc_105_allow_unsigned_suppresses_warning_per_machine() {
    let f = Fixture::new();
    f.cmd(&["trust", "-e", "prod", "--allow-unsigned"])
        .assert()
        .success();

    let no_unsigned_warn = || {
        predicate::str::contains("production environment")
            .not()
            .and(predicate::str::contains("--allow-unsigned").not())
    };

    f.cmd(&["lock", "-e", "prod"])
        .assert()
        .success()
        .stderr(no_unsigned_warn());
    f.unlock("cfg", &[])
        .assert()
        .success()
        .stderr(no_unsigned_warn());

    // A separate machine / XDG_CONFIG_HOME without `allow_unsigned` still warns on unlock.
    let other_xdg = f.home.path().join("other-xdg");
    let mut cmd = Command::cargo_bin("envcrew").expect("binary");
    cmd.current_dir(f.repo.path())
        .env("NO_COLOR", "1")
        .env("HOME", f.home.path())
        .env("USERPROFILE", f.home.path())
        .env_remove(crypto::ENVCREW_IDENTITY_VAR)
        .env_remove(ENVCREW_ALLOWED_SIGNERS_VAR)
        .env_remove(trust::ENVCREW_CONFIG_DIR_VAR)
        .env("XDG_CONFIG_HOME", &other_xdg)
        .args(["unlock", "-e", "prod", "--force", "-i"])
        .arg(&f.aman.path)
        .assert()
        .success()
        .stderr(
            predicate::str::contains("warning:")
                .and(predicate::str::contains(
                    "production environment `prod` is not signed",
                ))
                .and(predicate::str::contains(
                    "envcrew trust --env=prod --allow-unsigned",
                )),
        );
}
