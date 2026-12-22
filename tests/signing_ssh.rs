//! OpenSSH `SSHSIG` signing & verification engine tests (`FEAT-16` / `TC-16-01`).
//!
//! Uses `ssh-keygen` with ephemeral keys, both to create keys and to prove
//! interoperability, keeping `src/` free of process invocations (`INV-SEC-04`).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use envcrew::crypto;
use envcrew::signing::{resolve_signing_key_path, verify_detached, CiphertextSigner, SigningError};
use ssh_key::SshSig;
use std::process::Command;
use tempfile::TempDir;
use zeroize::Zeroizing;

const CIPHERTEXT: &[u8] =
    b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n";

fn keygen(dir: &Path, name: &str, key_type: &str, passphrase: &str) -> (PathBuf, String) {
    let path = dir.join(name);
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", key_type, "-N", passphrase, "-C", name, "-f"])
        .arg(&path)
        .status()
        .expect("ssh-keygen on PATH");
    assert!(status.success());
    let public = fs::read_to_string(dir.join(format!("{name}.pub"))).expect("read .pub");
    let fp = crypto::compute_fingerprint(&public).expect("fingerprint");
    (path, fp)
}

fn set(fps: &[&str]) -> BTreeSet<String> {
    fps.iter().map(|fp| fp.to_string()).collect()
}

fn no_prompt(_: &str) -> Result<Zeroizing<String>, std::io::Error> {
    panic!("must not prompt for a passphrase")
}

// TC-16-01
#[test]
fn tc_16_01_sign_verify_and_reject_tamper_untrusted_and_replay() {
    let dir = TempDir::new().expect("tempdir");
    let (aman, aman_fp) = keygen(dir.path(), "aman", "ed25519", "");
    let (_, sarah_fp) = keygen(dir.path(), "sarah", "ed25519", "");

    let signer = CiphertextSigner::load(&aman, &set(&[&aman_fp]), no_prompt).expect("load");
    assert_eq!(signer.fingerprint(), aman_fp);
    let sig = signer.sign("prod", CIPHERTEXT).expect("sign");
    assert!(sig.starts_with("-----BEGIN SSH SIGNATURE-----\n"));
    assert!(sig.ends_with("-----END SSH SIGNATURE-----\n"));
    assert!(!sig.contains('\r'));

    let allowed = set(&[&aman_fp]);
    let verify = |sig: &[u8], ct: &[u8], env: &str, fps: &BTreeSet<String>| {
        verify_detached(sig, ct, env, fps)
    };
    assert_eq!(
        verify(sig.as_bytes(), CIPHERTEXT, "prod", &allowed).expect("valid"),
        aman_fp
    );
    // Git autocrlf checkout of the `.sig` file.
    let crlf = sig.replace('\n', "\r\n");
    assert!(verify(crlf.as_bytes(), CIPHERTEXT, "prod", &allowed).is_ok());

    let mut tampered = CIPHERTEXT.to_vec();
    tampered[40] ^= 1;
    assert!(matches!(
        verify(sig.as_bytes(), &tampered, "prod", &allowed),
        Err(SigningError::InvalidSignature)
    ));
    assert!(matches!(
        verify(sig.as_bytes(), CIPHERTEXT, "prod", &set(&[&sarah_fp])),
        Err(SigningError::UntrustedSigner(fp)) if fp == aman_fp
    ));
    let staging = signer.sign("staging", CIPHERTEXT).expect("sign staging");
    assert!(matches!(
        verify(staging.as_bytes(), CIPHERTEXT, "prod", &allowed),
        Err(SigningError::NamespaceMismatch { .. })
    ));
    assert!(matches!(
        verify(sig.as_bytes(), CIPHERTEXT, "prod", &BTreeSet::new()),
        Err(SigningError::NoAllowedSigners)
    ));
    for garbage in [&b""[..], b"\xff\xfe", b"not a signature"] {
        assert!(matches!(
            verify(garbage, CIPHERTEXT, "prod", &allowed),
            Err(SigningError::MalformedSignature)
        ));
    }
}

#[test]
fn tc_16_01_passphrase_protected_key() {
    let dir = TempDir::new().expect("tempdir");
    let (path, fp) = keygen(dir.path(), "enc", "ed25519", "correct horse");

    let signer = CiphertextSigner::load(&path, &set(&[&fp]), |_| {
        Ok(Zeroizing::new("correct horse".to_string()))
    })
    .expect("decrypt and load");
    let sig = signer.sign("dev", CIPHERTEXT).expect("sign");
    assert_eq!(
        verify_detached(sig.as_bytes(), CIPHERTEXT, "dev", &set(&[&fp])).expect("verify"),
        fp
    );

    let err = CiphertextSigner::load(&path, &set(&[&fp]), |_| {
        Ok(Zeroizing::new("wrong-pass-xyz".to_string()))
    })
    .expect_err("wrong passphrase");
    assert!(matches!(err, SigningError::IncorrectPassphrase));
    assert!(!err.to_string().contains("wrong-pass-xyz"));

    // A non-recipient key is refused before any passphrase prompt.
    assert!(matches!(
        CiphertextSigner::load(&path, &BTreeSet::new(), no_prompt),
        Err(SigningError::SignerNotRecipient(found)) if found == fp
    ));
}

#[test]
fn tc_16_01_interoperates_with_openssh_ssh_keygen() {
    let dir = TempDir::new().expect("tempdir");
    let (path, fp) = keygen(dir.path(), "interop", "ed25519", "");
    let message = dir.path().join("msg");
    fs::write(&message, CIPHERTEXT).expect("write message");
    let status = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", "envcrew-v1:prod", "-f"])
        .arg(&path)
        .arg(&message)
        .status()
        .expect("ssh-keygen -Y sign");
    assert!(status.success());
    let openssh_sig = fs::read(dir.path().join("msg.sig")).expect("read sig");
    assert_eq!(
        verify_detached(&openssh_sig, CIPHERTEXT, "prod", &set(&[&fp])).expect("verify"),
        fp
    );

    // Ed25519 is deterministic, so both implementations must agree.
    let ours = CiphertextSigner::load(&path, &set(&[&fp]), no_prompt)
        .expect("load")
        .sign("prod", CIPHERTEXT)
        .expect("sign");
    let ours = SshSig::from_pem(&ours).expect("parse ours");
    let theirs = SshSig::from_pem(&openssh_sig).expect("parse theirs");
    assert_eq!(ours, theirs);
}

#[test]
fn tc_16_01_newer_signature_format_asks_to_upgrade() {
    let dir = TempDir::new().expect("tempdir");
    let (path, fp) = keygen(dir.path(), "newer", "ed25519", "");
    let message = dir.path().join("msg");
    fs::write(&message, CIPHERTEXT).expect("write message");
    let openssh_sign = |namespace: &str| {
        let _ = fs::remove_file(dir.path().join("msg.sig"));
        let status = Command::new("ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", namespace, "-f"])
            .arg(&path)
            .arg(&message)
            .status()
            .expect("ssh-keygen -Y sign");
        assert!(status.success());
        fs::read(dir.path().join("msg.sig")).expect("read sig")
    };

    // A valid signature from a trusted signer, in a format this build lacks.
    let newer = openssh_sign("envcrew-v2:0123456789abcdef:prod");
    let err = verify_detached(&newer, CIPHERTEXT, "prod", &set(&[&fp])).expect_err("newer");
    assert!(
        matches!(
            err,
            SigningError::NewerFormat {
                found: 2,
                supported: 1
            }
        ),
        "{err:?}"
    );
    let text = err.to_string();
    assert!(text.contains("newer envcrew"), "{text}");
    assert!(text.contains(envcrew::UPGRADE_GUIDE_URL), "{text}");
    assert!(!text.contains("replay"), "{text}");

    // Unknown namespaces still read as a replay.
    for namespace in ["other-v2:prod", "envcrew-v1:staging"] {
        let sig = openssh_sign(namespace);
        assert!(
            matches!(
                verify_detached(&sig, CIPHERTEXT, "prod", &set(&[&fp])),
                Err(SigningError::NamespaceMismatch { .. })
            ),
            "{namespace}"
        );
    }
}

#[test]
fn tc_16_01_rejects_non_ed25519_signing_keys_and_resolves_key_paths() {
    let dir = TempDir::new().expect("tempdir");
    let (rsa, rsa_fp) = keygen(dir.path(), "rsa", "rsa", "");
    assert!(matches!(
        CiphertextSigner::load(&rsa, &set(&[&rsa_fp]), no_prompt),
        Err(SigningError::UnsupportedSigningKey(kind)) if kind.contains("ssh-rsa")
    ));
    let age_key = dir.path().join("key.txt");
    fs::write(&age_key, "AGE-SECRET-KEY-1QQQ\n").expect("write age key");
    let err = CiphertextSigner::load(&age_key, &BTreeSet::new(), no_prompt)
        .expect_err("age key cannot sign");
    assert!(matches!(err, SigningError::UnsupportedSigningKey(_)));
    assert!(!err.to_string().contains("1QQQ"));

    let inline = OsStr::new("AGE-SECRET-KEY-1QQQ");
    assert!(matches!(
        resolve_signing_key_path(None, Some(inline), None),
        Err(SigningError::UnsupportedSigningKey(_))
    ));
    assert!(matches!(
        resolve_signing_key_path(None, None, Some(dir.path())),
        Err(SigningError::NoSigningKey)
    ));
    // An explicit missing key never falls back to `~/.ssh/id_ed25519`.
    fs::create_dir(dir.path().join(".ssh")).expect("mkdir");
    let home_key = dir.path().join(".ssh").join("id_ed25519");
    fs::write(&home_key, "x").expect("write");
    assert_eq!(
        resolve_signing_key_path(None, None, Some(dir.path())).expect("home key"),
        home_key
    );
    assert!(
        resolve_signing_key_path(Some(&dir.path().join("missing")), None, Some(dir.path()))
            .is_err()
    );
    assert_eq!(
        resolve_signing_key_path(None, Some(rsa.as_os_str()), Some(dir.path())).expect("env"),
        rsa
    );
}
