//! Ephemeral OpenSSH (`ssh-ed25519`, `ssh-rsa`, and passphrase-protected
//! `ssh-ed25519`) + `age` cryptography integration tests (`TC-04-01`..`TC-04-04`).
//!
//! Uses `ssh-keygen` inside isolated `tempfile::TempDir` sandboxes to generate
//! fresh ephemeral keypairs at test time (never committing private keys) while
//! keeping `src/` 100% free of external process invocations (`INV-SEC-04`).

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use envlock::crypto::{
    compute_fingerprint, decrypt_bytes, decrypt_bytes_with_identities, encrypt_armored,
    load_identities_with_passphrase, parse_recipient, CryptoError, IdentitySource,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn generate_ssh_key(
    dir: &Path,
    name: &str,
    key_type: &str,
    bits: Option<&str>,
    passphrase: &str,
) -> (PathBuf, String) {
    let priv_path = dir.join(name);
    let mut cmd = Command::new("ssh-keygen");
    cmd.args(["-q", "-t", key_type, "-N", passphrase, "-C", name, "-f"]);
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

fn ssh_keygen_fingerprint(pub_path: &Path) -> String {
    let output = Command::new("ssh-keygen")
        .args(["-lf"])
        .arg(pub_path)
        .output()
        .expect("ssh-keygen -lf");
    assert!(
        output.status.success(),
        "ssh-keygen -lf failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    // Format: "<bits> SHA256:<b64> <comment> (<TYPE>)"
    stdout
        .split_whitespace()
        .nth(1)
        .expect("fingerprint token")
        .to_string()
}

#[test]
fn tc_04_02_multi_recipient_age_ssh_ed25519_and_ssh_rsa_round_trip() {
    let dir = TempDir::new().expect("tempdir");

    let age_id = age::x25519::Identity::generate();
    let age_pub = age_id.to_public().to_string();

    let (ed_priv, ed_pub) = generate_ssh_key(dir.path(), "id_ed25519", "ed25519", None, "");
    let (rsa_priv, rsa_pub) = generate_ssh_key(dir.path(), "id_rsa", "rsa", Some("2048"), "");

    // TC-04-01: Both ssh-ed25519 and ssh-rsa parse cleanly
    assert_eq!(
        parse_recipient(&ed_pub).expect("ed25519").kind_label(),
        "ssh"
    );
    assert_eq!(parse_recipient(&rsa_pub).expect("rsa").kind_label(), "ssh");

    let recipients = vec![age_pub, ed_pub, rsa_pub];
    let plaintext = b"# Dev secrets\nDATABASE_URL=postgres://u:p@db/app\nSTRIPE_KEY=sk_live_demo\n";
    let ciphertext = encrypt_armored(plaintext, &recipients).expect("encrypt multi-recipient");

    assert!(ciphertext.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
    assert!(ciphertext.ends_with("-----END AGE ENCRYPTED FILE-----\n"));
    assert!(!ciphertext.contains('\r'));

    // 1. age x25519 decrypts
    let dec_age = decrypt_bytes(ciphertext.as_bytes(), &age_id).expect("age decrypt");
    assert_eq!(dec_age.as_slice(), plaintext);

    // 2. ssh-ed25519 decrypts
    let ed_ids = load_identities_with_passphrase(&IdentitySource::File(ed_priv), |_| {
        Ok(Zeroizing::new(String::new()))
    })
    .expect("load ed25519");
    let dec_ed =
        decrypt_bytes_with_identities(ciphertext.as_bytes(), ed_ids.iter().map(|i| i.as_ref()))
            .expect("ed25519 decrypt");
    assert_eq!(dec_ed.as_slice(), plaintext);

    // 3. ssh-rsa decrypts
    let rsa_ids = load_identities_with_passphrase(&IdentitySource::File(rsa_priv), |_| {
        Ok(Zeroizing::new(String::new()))
    })
    .expect("load rsa");
    let dec_rsa =
        decrypt_bytes_with_identities(ciphertext.as_bytes(), rsa_ids.iter().map(|i| i.as_ref()))
            .expect("rsa decrypt");
    assert_eq!(dec_rsa.as_slice(), plaintext);
}

#[test]
fn tc_04_03_passphrase_protected_ssh_key_and_unauthorized_ssh_key() {
    let dir = TempDir::new().expect("tempdir");

    let passphrase = "correct-horse-battery-staple";
    let (enc_priv, enc_pub) =
        generate_ssh_key(dir.path(), "id_ed25519_enc", "ed25519", None, passphrase);
    let (unauth_priv, _unauth_pub) =
        generate_ssh_key(dir.path(), "id_ed25519_other", "ed25519", None, "");

    let plaintext = b"SECRET_API_TOKEN=super_secret_token_999\n";
    let ciphertext = encrypt_armored(plaintext, &[enc_pub]).expect("encrypt");

    // Correct passphrase decrypts cleanly
    let good_ids =
        load_identities_with_passphrase(&IdentitySource::File(enc_priv.clone()), move |_| {
            Ok(Zeroizing::new(passphrase.to_string()))
        })
        .expect("load encrypted key");
    let decrypted =
        decrypt_bytes_with_identities(ciphertext.as_bytes(), good_ids.iter().map(|i| i.as_ref()))
            .expect("decrypt with correct passphrase");
    assert_eq!(decrypted.as_slice(), plaintext);

    // Wrong passphrase fails cleanly without leaking passphrase or secret
    let wrong_pass = "definitely-wrong-passphrase-xyz";
    let bad_ids = load_identities_with_passphrase(&IdentitySource::File(enc_priv), move |_| {
        Ok(Zeroizing::new(wrong_pass.to_string()))
    })
    .expect("load encrypted key with bad passphrase callback");
    let err =
        decrypt_bytes_with_identities(ciphertext.as_bytes(), bad_ids.iter().map(|i| i.as_ref()))
            .expect_err("wrong passphrase must fail");
    assert!(matches!(err, CryptoError::DecryptionFailed));
    let msg = err.to_string();
    assert!(!msg.contains(wrong_pass));
    assert!(!msg.contains("super_secret_token_999"));

    // Unpinned SSH key fails cleanly
    let unauth_ids = load_identities_with_passphrase(&IdentitySource::File(unauth_priv), |_| {
        Ok(Zeroizing::new(String::new()))
    })
    .expect("load unauthorized key");
    let err =
        decrypt_bytes_with_identities(ciphertext.as_bytes(), unauth_ids.iter().map(|i| i.as_ref()))
            .expect_err("unauthorized key must fail");
    assert!(matches!(err, CryptoError::DecryptionFailed));
}

#[test]
fn tc_04_04_fingerprints_match_ssh_keygen_lf_verbatim() {
    let dir = TempDir::new().expect("tempdir");

    let (_ed_priv, ed_pub) = generate_ssh_key(dir.path(), "fp_ed25519", "ed25519", None, "");
    let (_rsa_priv, rsa_pub) = generate_ssh_key(dir.path(), "fp_rsa", "rsa", Some("2048"), "");

    let expected_ed = ssh_keygen_fingerprint(&dir.path().join("fp_ed25519.pub"));
    let expected_rsa = ssh_keygen_fingerprint(&dir.path().join("fp_rsa.pub"));

    assert_eq!(compute_fingerprint(&ed_pub).expect("ed fp"), expected_ed);
    assert_eq!(compute_fingerprint(&rsa_pub).expect("rsa fp"), expected_rsa);
}
