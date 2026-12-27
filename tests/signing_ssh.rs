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
    let newer = openssh_sign("envcrew-v3:0123456789abcdef0123456789:prod:1");
    let err = verify_detached(&newer, CIPHERTEXT, "prod", &set(&[&fp])).expect_err("newer");
    assert!(
        matches!(
            err,
            SigningError::NewerFormat {
                found: 3,
                supported: 2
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

#[test]
fn tc_91_106_v2_sign_verify_interop_and_validation() {
    use envcrew::config::{generate_repo_id, validate_repo_id, REPO_ID_LEN};
    use envcrew::signing::{
        ciphertext_sha256_hex, parse_min_version_env, parse_repo_id_env, read_v2_signature_version,
        signature_namespace_v2, verify_detached_with_repo, MAX_SIGNATURE_VERSION,
    };

    let dir = TempDir::new().expect("tempdir");
    let (aman, aman_fp) = keygen(dir.path(), "aman", "ed25519", "");
    let allowed = set(&[&aman_fp]);
    let repo_a = generate_repo_id();
    let repo_b = generate_repo_id();
    assert_eq!(repo_a.len(), REPO_ID_LEN);
    assert_ne!(repo_a, repo_b);
    assert!(validate_repo_id(&repo_a).is_ok());

    let signer = CiphertextSigner::load(&aman, &allowed, no_prompt).expect("load");
    let sig_v2 = signer
        .sign_v2(&repo_a, "prod", 7, CIPHERTEXT)
        .expect("sign_v2");
    assert!(!sig_v2.contains('\r'));

    // Interoperates with `ssh-keygen -Y sign -n envcrew-v2:<repo_id>:<env>:<n>`.
    let message = dir.path().join("msg_v2");
    fs::write(&message, CIPHERTEXT).expect("write msg");
    let ns = signature_namespace_v2(&repo_a, "prod", 7);
    let status = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", &ns, "-f"])
        .arg(&aman)
        .arg(&message)
        .status()
        .expect("ssh-keygen -Y sign");
    assert!(status.success());
    let theirs = fs::read(dir.path().join("msg_v2.sig")).expect("read sig");
    assert_eq!(
        SshSig::from_pem(&sig_v2).expect("ours"),
        SshSig::from_pem(&theirs).expect("theirs")
    );

    let verified = verify_detached_with_repo(
        sig_v2.as_bytes(),
        CIPHERTEXT,
        "prod",
        &allowed,
        Some(&repo_a),
        Some(&repo_a),
    )
    .expect("verify v2");
    assert_eq!(verified.format_version, 2);
    assert_eq!(verified.repo_id.as_deref(), Some(repo_a.as_str()));
    assert_eq!(verified.version, Some(7));
    assert_eq!(verified.signer_fingerprint, aman_fp);
    assert_eq!(
        read_v2_signature_version(sig_v2.as_bytes(), &repo_a, "prod").expect("read version"),
        Some(7)
    );
    assert_eq!(
        read_v2_signature_version(sig_v2.as_bytes(), &repo_b, "prod").expect("other repo"),
        None
    );

    // Cross-repo and cross-env replay refused.
    assert!(matches!(
        verify_detached_with_repo(
            sig_v2.as_bytes(),
            CIPHERTEXT,
            "prod",
            &allowed,
            Some(&repo_b),
            Some(&repo_b),
        ),
        Err(SigningError::RepoIdMismatch { .. })
    ));
    assert!(matches!(
        verify_detached_with_repo(
            sig_v2.as_bytes(),
            CIPHERTEXT,
            "staging",
            &allowed,
            Some(&repo_a),
            Some(&repo_a),
        ),
        Err(SigningError::NamespaceMismatch { .. })
    ));

    // Legacy v1 accepted when no trusted repo_id, refused once repo_id is trusted.
    let sig_v1 = signer.sign("prod", CIPHERTEXT).expect("sign v1");
    let v1_verified =
        verify_detached_with_repo(sig_v1.as_bytes(), CIPHERTEXT, "prod", &allowed, None, None)
            .expect("v1 allowed before trust");
    assert_eq!(v1_verified.format_version, 1);
    assert_eq!(v1_verified.version, None);
    assert!(matches!(
        verify_detached_with_repo(
            sig_v1.as_bytes(),
            CIPHERTEXT,
            "prod",
            &allowed,
            Some(&repo_a),
            Some(&repo_a),
        ),
        Err(SigningError::LegacySignatureRefused { .. })
    ));

    // u64::MAX version refused in signing, verification, and read_v2_signature_version.
    assert!(matches!(
        signer.sign_v2(&repo_a, "prod", u64::MAX, CIPHERTEXT),
        Err(SigningError::VersionOverflow)
    ));
    let _ = fs::remove_file(dir.path().join("msg_v2.sig"));
    let max_ns = format!("envcrew-v2:{repo_a}:prod:{}", u64::MAX);
    let status = Command::new("ssh-keygen")
        .args(["-q", "-Y", "sign", "-n", &max_ns, "-f"])
        .arg(&aman)
        .arg(&message)
        .status()
        .expect("ssh-keygen -Y sign max");
    assert!(status.success());
    let max_sig = fs::read(dir.path().join("msg_v2.sig")).expect("read max sig");
    assert!(matches!(
        verify_detached_with_repo(
            &max_sig,
            CIPHERTEXT,
            "prod",
            &allowed,
            Some(&repo_a),
            Some(&repo_a),
        ),
        Err(SigningError::VersionOverflow)
    ));
    assert!(matches!(
        read_v2_signature_version(&max_sig, &repo_a, "prod"),
        Err(SigningError::VersionOverflow)
    ));

    // Malformed v2 namespace (bad repo_id / missing parts / leading-zero version) -> NamespaceMismatch.
    for bad_ns in [
        format!("envcrew-v2:{}:prod:1", &repo_a[..25]),
        format!("envcrew-v2:{repo_a}:prod:0"),
        format!("envcrew-v2:{repo_a}:prod:01"),
        format!("envcrew-v2:{repo_a}:prod"),
        format!("envcrew-v2:{repo_a}:prod:1:extra"),
    ] {
        let _ = fs::remove_file(dir.path().join("msg_v2.sig"));
        let status = Command::new("ssh-keygen")
            .args(["-q", "-Y", "sign", "-n", &bad_ns, "-f"])
            .arg(&aman)
            .arg(&message)
            .status()
            .expect("ssh-keygen");
        assert!(status.success());
        let bad_sig = fs::read(dir.path().join("msg_v2.sig")).expect("read bad sig");
        assert!(
            matches!(
                verify_detached_with_repo(
                    &bad_sig,
                    CIPHERTEXT,
                    "prod",
                    &allowed,
                    Some(&repo_a),
                    Some(&repo_a),
                ),
                Err(SigningError::NamespaceMismatch { .. })
            ),
            "bad_ns={bad_ns}"
        );
    }

    // ENVCREW_REPO_ID & ENVCREW_MIN_VERSION strict validation.
    assert_eq!(
        parse_repo_id_env(Some(OsStr::new(&repo_a))).expect("valid"),
        Some(repo_a.clone())
    );
    for bad_id in [
        "",
        "short",
        &"a".repeat(25),
        &"a".repeat(27),
        &format!("{}a", &repo_a[..25]).replace('a', ":"),
        &format!("{}-", &repo_a[..25]),
        &format!("{}_", &repo_a[..25]),
        &format!("{} ", &repo_a[..25]),
        &format!("{}\x07", &repo_a[..25]),
    ] {
        assert!(
            parse_repo_id_env(Some(OsStr::new(bad_id))).is_err(),
            "bad_id={bad_id:?}"
        );
        assert!(validate_repo_id(bad_id).is_err(), "bad_id={bad_id:?}");
    }
    assert_eq!(
        parse_min_version_env(Some(OsStr::new("42"))).expect("valid"),
        Some(42)
    );
    assert_eq!(
        parse_min_version_env(Some(OsStr::new(&MAX_SIGNATURE_VERSION.to_string()))).expect("max"),
        Some(MAX_SIGNATURE_VERSION)
    );
    for bad_min in ["", "0", "01", "abc", "-1", &u64::MAX.to_string()] {
        assert!(
            parse_min_version_env(Some(OsStr::new(bad_min))).is_err(),
            "bad_min={bad_min:?}"
        );
    }

    // Canonical ciphertext SHA-256 normalizes CRLF -> LF.
    let crlf_ct = String::from_utf8_lossy(CIPHERTEXT).replace('\n', "\r\n");
    assert_eq!(
        ciphertext_sha256_hex(CIPHERTEXT),
        ciphertext_sha256_hex(crlf_ct.as_bytes())
    );
}
