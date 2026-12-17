//! OpenSSH `SSHSIG` detached ciphertext signing & sender verification
//! (`FEAT-16`, Finding `N2`).
//!
//! `age` encryption is anonymous: anyone who knows the recipients' public keys
//! can produce a valid `.env*.enc`. This module authenticates *who* produced a
//! ciphertext via a standard `SSHSIG` sidecar (`<encrypted>.sig`) whose
//! namespace (`envlock-v1:<env>`) binds it to exactly one environment.
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-01`: Zero custom cryptography; delegates to the RustCrypto
//!   `ssh-key` crate and accepts `ssh-ed25519` + `sha512` only.
//! - `INV-SEC-03` / `INV-SEC-04`: Zero network I/O and zero shelling out.
//! - `INV-SEC-08`: Never embeds private keys or passphrases in errors.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::crypto::{self, CryptoError, IdentitySource};

/// Comma-separated `SHA256:...` signer allowlist read by `envlock unlock`.
pub const ENVLOCK_ALLOWED_SIGNERS_VAR: &str = "ENVLOCK_ALLOWED_SIGNERS";

/// Versioned `SSHSIG` namespace prefix; the environment name is appended.
const NAMESPACE_PREFIX: &str = "envlock-v1:";

/// Typed errors for signing-key loading, signing, and verification.
#[derive(Debug, Error)]
pub enum SigningError {
    #[error(
        "no signing key found; tried --identity, ENVLOCK_IDENTITY, and ~/.ssh/id_ed25519 (signing requires an `ssh-ed25519` private key)"
    )]
    NoSigningKey,
    #[error(
        "cannot sign with {0}; signing requires an `ssh-ed25519` private key (pass `--identity <PATH>` or create one with `ssh-keygen -t ed25519`)"
    )]
    UnsupportedSigningKey(String),
    #[error("invalid OpenSSH private signing key `{}`", .0.display())]
    InvalidSigningKey(PathBuf),
    #[error("failed to decrypt the signing key: incorrect passphrase")]
    IncorrectPassphrase,
    #[error("failed to read the signing key passphrase: {0}")]
    Passphrase(#[source] std::io::Error),
    #[error("signing key {0} is not a recipient of this environment")]
    SignerNotRecipient(String),
    #[error("failed to create the ciphertext signature")]
    SignFailed,
    #[error("no allowed signers are configured, so the signature cannot be trusted")]
    NoAllowedSigners,
    #[error("malformed signature file (expected one `-----BEGIN SSH SIGNATURE-----` block)")]
    MalformedSignature,
    #[error("unsupported signature algorithm (only `ssh-ed25519` with `sha512` is accepted)")]
    UnsupportedSignature,
    #[error("signature was made for namespace {found:?}, not {expected:?} (possible replay from another environment)")]
    NamespaceMismatch { expected: String, found: String },
    #[error("signature does not match the ciphertext (file was modified or replaced)")]
    InvalidSignature,
    #[error("ciphertext was signed by {0}, which is not an allowed signer")]
    UntrustedSigner(String),
    #[error("invalid signer fingerprint {0:?} (expected `SHA256:` followed by 43 base64 characters, as printed by `ssh-keygen -lf`)")]
    InvalidFingerprint(String),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("failed to read signing key: {0}")]
    Io(#[from] std::io::Error),
}

/// `SSHSIG` namespace binding a signature to one environment.
pub fn signature_namespace(env_name: &str) -> String {
    format!("{NAMESPACE_PREFIX}{env_name}")
}

/// Sidecar path `<encrypted>.sig` (e.g. `.env.prod.enc.sig`).
pub fn signature_path(encrypted: &Path) -> PathBuf {
    let mut path = encrypted.as_os_str().to_os_string();
    path.push(".sig");
    PathBuf::from(path)
}

/// Undo Git `core.autocrlf` conversion (CRLF -> LF) so signatures made over the
/// LF ciphertext still verify on Windows checkouts. Callers must decrypt the
/// returned bytes, i.e. exactly what was verified.
pub fn canonical_ciphertext(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'\r' && bytes.get(idx + 1) == Some(&b'\n') {
            continue;
        }
        out.push(byte);
    }
    out
}

/// Validate a trimmed OpenSSH `SHA256:<43 unpadded base64 chars>` fingerprint.
pub fn parse_fingerprint(raw: &str) -> Result<String, SigningError> {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("SHA256:")
        .and_then(|b64| STANDARD_NO_PAD.decode(b64).ok())
        .filter(|digest| digest.len() == 32)
        .map(|_| trimmed.to_string())
        .ok_or_else(|| SigningError::InvalidFingerprint(trimmed.to_string()))
}

/// Resolve the private signing key path: `--identity`, then `ENVLOCK_IDENTITY`,
/// then `<home>/.ssh/id_ed25519`. Explicit sources never fall through.
pub fn resolve_signing_key_path(
    cli_identity: Option<&Path>,
    env_identity: Option<&OsStr>,
    home_dir: Option<&Path>,
) -> Result<PathBuf, SigningError> {
    let source = match (cli_identity, env_identity) {
        (Some(path), _) => Some(crypto::resolve_identity_source_with(
            Some(path),
            None,
            None,
            None,
        )?),
        (None, Some(raw)) => match raw.to_str().map(str::trim) {
            Some("") => None,
            Some(text) if text.to_ascii_uppercase().starts_with("AGE-SECRET-KEY-") => {
                return Err(SigningError::UnsupportedSigningKey(
                    "the `age` X25519 key in ENVLOCK_IDENTITY".to_string(),
                ));
            }
            Some(text) => Some(crypto::env_identity_file(Path::new(text))?),
            None => Some(crypto::env_identity_file(Path::new(raw))?),
        },
        (None, None) => None,
    };
    if let Some(source) = source {
        return match source {
            IdentitySource::File(path) => Ok(path),
            IdentitySource::InlineAgeKey(_) => Err(SigningError::NoSigningKey),
        };
    }

    home_dir
        .map(|home| home.join(".ssh").join("id_ed25519"))
        .filter(|path| path.is_file())
        .ok_or(SigningError::NoSigningKey)
}

/// Fingerprints of the `(alias, public_key)` recipients that are able to sign.
pub fn signing_capable(recipients: &[(String, String)]) -> Result<BTreeSet<String>, CryptoError> {
    recipients
        .iter()
        .filter(|(_, key)| is_signing_key(key))
        .map(|(_, key)| crypto::compute_fingerprint(key))
        .collect()
}

/// Whether a recipient public key is an `ssh-ed25519` key.
pub fn is_signing_key(public_key: &str) -> bool {
    public_key.split_whitespace().next() == Some("ssh-ed25519")
}

/// A decrypted `ssh-ed25519` key known to belong to an allowed recipient.
pub struct CiphertextSigner {
    key: PrivateKey,
    fingerprint: String,
}

impl fmt::Debug for CiphertextSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CiphertextSigner")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl CiphertextSigner {
    /// Load an OpenSSH `ssh-ed25519` private key whose fingerprint is in
    /// `recipient_fingerprints`, calling `passphrase_provider` only when the
    /// key is encrypted and already known to be a recipient.
    pub fn load<F>(
        path: &Path,
        recipient_fingerprints: &BTreeSet<String>,
        passphrase_provider: F,
    ) -> Result<Self, SigningError>
    where
        F: FnOnce(&str) -> Result<Zeroizing<String>, std::io::Error>,
    {
        let raw = Zeroizing::new(fs::read(path)?);
        let invalid = || SigningError::InvalidSigningKey(path.to_path_buf());
        let text = std::str::from_utf8(&raw).map_err(|_| invalid())?.trim();

        if text.contains("AGE-SECRET-KEY-") {
            return Err(SigningError::UnsupportedSigningKey(
                "an `age` X25519 key".to_string(),
            ));
        }
        if text.contains("-----BEGIN RSA PRIVATE KEY-----") {
            return Err(SigningError::UnsupportedSigningKey(
                "an `ssh-rsa` key".to_string(),
            ));
        }

        let key = PrivateKey::from_openssh(text).map_err(|err| match err {
            ssh_key::Error::AlgorithmUnsupported { algorithm } => {
                SigningError::UnsupportedSigningKey(format!("an `{}` key", algorithm.as_str()))
            }
            _ => invalid(),
        })?;
        if key.algorithm() != Algorithm::Ed25519 {
            return Err(SigningError::UnsupportedSigningKey(format!(
                "an `{}` key",
                key.algorithm().as_str()
            )));
        }
        ensure_recipient(&key, recipient_fingerprints)?;

        let key = if key.is_encrypted() {
            let passphrase = passphrase_provider(&format!(
                "Enter passphrase for signing key `{}`",
                path.display()
            ))
            .map_err(SigningError::Passphrase)?;
            key.decrypt(passphrase.as_bytes())
                .map_err(|_| SigningError::IncorrectPassphrase)?
        } else {
            key
        };
        // The public half of an encrypted file is unauthenticated: re-check it.
        let fingerprint = ensure_recipient(&key, recipient_fingerprints)?;
        Ok(Self { key, fingerprint })
    }

    /// OpenSSH `SHA256:...` fingerprint of the signing key.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Sign `ciphertext` for `env_name`, returning LF-only `SSHSIG` armor.
    pub fn sign(&self, env_name: &str, ciphertext: &[u8]) -> Result<String, SigningError> {
        let mut armor = self
            .key
            .sign(&signature_namespace(env_name), HashAlg::Sha512, ciphertext)
            .and_then(|sig| sig.to_pem(LineEnding::LF))
            .map_err(|_| SigningError::SignFailed)?;
        if !armor.ends_with('\n') {
            armor.push('\n');
        }
        Ok(armor)
    }
}

fn ensure_recipient(
    key: &PrivateKey,
    recipient_fingerprints: &BTreeSet<String>,
) -> Result<String, SigningError> {
    let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
    if recipient_fingerprints.contains(&fingerprint) {
        Ok(fingerprint)
    } else {
        Err(SigningError::SignerNotRecipient(fingerprint))
    }
}

/// Verify a detached `SSHSIG` over `ciphertext` for `env_name`, returning the
/// signer's `SHA256:...` fingerprint only if it is in `allowed_signers`.
pub fn verify_detached(
    signature_armor: &[u8],
    ciphertext: &[u8],
    env_name: &str,
    allowed_signers: &BTreeSet<String>,
) -> Result<String, SigningError> {
    if allowed_signers.is_empty() {
        return Err(SigningError::NoAllowedSigners);
    }

    let text =
        std::str::from_utf8(signature_armor).map_err(|_| SigningError::MalformedSignature)?;
    let signature = SshSig::from_pem(text.replace("\r\n", "\n").trim())
        .map_err(|_| SigningError::MalformedSignature)?;

    if signature.public_key().algorithm() != Algorithm::Ed25519
        || signature.algorithm() != Algorithm::Ed25519
        || signature.hash_alg() != HashAlg::Sha512
    {
        return Err(SigningError::UnsupportedSignature);
    }

    let expected = signature_namespace(env_name);
    if signature.namespace() != expected {
        return Err(SigningError::NamespaceMismatch {
            expected,
            found: signature.namespace().to_string(),
        });
    }

    PublicKey::from(signature.public_key().clone())
        .verify(&expected, ciphertext, &signature)
        .map_err(|_| SigningError::InvalidSignature)?;

    let fingerprint = signature
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    if !allowed_signers.contains(&fingerprint) {
        return Err(SigningError::UntrustedSigner(fingerprint));
    }
    Ok(fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tc_16_01_fingerprint_and_canonical_helpers() {
        let digest = STANDARD_NO_PAD.encode([7u8; 32]);
        let good = format!(" SHA256:{digest} ");
        assert_eq!(parse_fingerprint(&good).expect("valid"), good.trim());
        for bad in ["", "SHA256:", "SHA256:abc", "MD5:aa", "alice", &digest] {
            assert!(parse_fingerprint(bad).is_err(), "{bad}");
        }
        assert_eq!(canonical_ciphertext(b"a\r\nb\rc\n"), b"a\nb\rc\n");
        assert_eq!(
            signature_path(Path::new(".env.prod.enc")),
            PathBuf::from(".env.prod.enc.sig")
        );
    }
}
