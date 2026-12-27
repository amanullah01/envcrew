//! OpenSSH `SSHSIG` detached ciphertext signing & sender verification
//! (`FEAT-16`, Finding `N2`, `#91`, `#106`).
//!
//! `age` encryption is anonymous: anyone who knows the recipients' public keys
//! can produce a valid `.env*.enc`. This module authenticates *who* produced a
//! ciphertext via a standard `SSHSIG` sidecar (`<encrypted>.sig`) whose
//! namespace binds it to one repository, environment, and monotonic version
//! (`envcrew-v2:<repo-id>:<env>:<n>`), while preserving legacy `envcrew-v1:<env>`
//! verification until a repository ID is trusted.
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
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{self, ConfigError};
use crate::crypto::{self, CryptoError, IdentitySource};

/// Comma-separated `SHA256:...` signer allowlist read by `envcrew unlock`.
pub const ENVCREW_ALLOWED_SIGNERS_VAR: &str = "ENVCREW_ALLOWED_SIGNERS";
/// Trusted repository ID environment variable for stateless CI (`#91`).
pub const ENVCREW_REPO_ID_VAR: &str = "ENVCREW_REPO_ID";
/// Minimum accepted `envcrew-v2` signature version for stateless CI (`#106`).
pub const ENVCREW_MIN_VERSION_VAR: &str = "ENVCREW_MIN_VERSION";

/// Maximum permitted `envcrew-v2` monotonic signature version (`u64::MAX` is refused).
pub const MAX_SIGNATURE_VERSION: u64 = u64::MAX - 1;

/// Legacy `SSHSIG` namespace prefix (`envcrew-v1:<env>`).
const LEGACY_V1_PREFIX: &str = "envcrew-v1:";
/// Current repository- and version-bound `SSHSIG` namespace prefix (`envcrew-v2:<repo-id>:<env>:<n>`).
const V2_PREFIX: &str = "envcrew-v2:";
/// Start of every `envcrew` namespace; the signature format version follows.
const NAMESPACE_FAMILY: &str = "envcrew-v";
/// Signature format version this build makes and verifies.
const SIGNATURE_FORMAT_VERSION: u32 = 2;

/// Typed errors for signing-key loading, signing, and verification.
#[derive(Debug, Error)]
pub enum SigningError {
    #[error(
        "no signing key found; tried --identity, ENVCREW_IDENTITY, and ~/.ssh/id_ed25519 (signing requires an `ssh-ed25519` private key)"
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
    #[error("refusing legacy v1 signature: this machine/CI trusts repository ID `{trusted_repo_id}`, which requires an `envcrew-v2` signature")]
    LegacySignatureRefused { trusted_repo_id: String },
    #[error("signature repository ID {found:?} does not match expected repository ID {expected:?} (possible cross-repository replay)")]
    RepoIdMismatch { expected: String, found: String },
    #[error("signature version exceeds maximum supported version ({MAX_SIGNATURE_VERSION}; `u64::MAX` is refused)")]
    VersionOverflow,
    #[error(
        "invalid `{ENVCREW_REPO_ID_VAR}` {} (must be exactly {} ASCII alphanumeric characters `[A-Za-z0-9]` with no `:`, whitespace, or symbols)",
        config::escaped_debug(.0),
        config::REPO_ID_LEN
    )]
    InvalidRepoId(String),
    #[error(
        "invalid `{ENVCREW_MIN_VERSION_VAR}` {} (must be a canonical integer in 1..={MAX_SIGNATURE_VERSION})",
        config::escaped_debug(.0)
    )]
    InvalidMinVersion(String),
    #[error("invalid signature version {0} (must be in 1..={MAX_SIGNATURE_VERSION})")]
    InvalidSignatureVersion(u64),
    #[error("signature uses format v{found}, made by a newer envcrew (this envcrew supports v{supported}) — upgrade envcrew: {}", crate::UPGRADE_GUIDE_URL)]
    NewerFormat { found: u32, supported: u32 },
    #[error("signature does not match the ciphertext (file was modified or replaced)")]
    InvalidSignature,
    #[error("ciphertext was signed by {0}, which is not an allowed signer")]
    UntrustedSigner(String),
    #[error("invalid signer fingerprint {0:?} (expected `SHA256:` followed by 43 base64 characters, as printed by `ssh-keygen -lf`)")]
    InvalidFingerprint(String),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("failed to read signing key: {0}")]
    Io(#[from] std::io::Error),
}

/// Metadata produced by [`verify_detached_with_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub signer_fingerprint: String,
    pub format_version: u32,
    pub repo_id: Option<String>,
    pub version: Option<u64>,
}

/// Legacy `envcrew-v1` `SSHSIG` namespace binding a signature to one environment.
pub fn signature_namespace(env_name: &str) -> String {
    format!("{LEGACY_V1_PREFIX}{env_name}")
}

/// Alias for [`signature_namespace`].
pub fn signature_namespace_v1(env_name: &str) -> String {
    signature_namespace(env_name)
}

/// Repository- and version-bound `envcrew-v2` `SSHSIG` namespace
/// (`envcrew-v2:<repo-id>:<env>:<n>`).
pub fn signature_namespace_v2(repo_id: &str, env_name: &str, version: u64) -> String {
    format!("{V2_PREFIX}{repo_id}:{env_name}:{version}")
}

/// Parse and validate `ENVCREW_REPO_ID` if set (fail closed on any invalid value).
pub fn parse_repo_id_env(raw: Option<&OsStr>) -> Result<Option<String>, SigningError> {
    let Some(os) = raw else {
        return Ok(None);
    };
    let Some(text) = os.to_str() else {
        return Err(SigningError::InvalidRepoId("<non-utf8>".to_string()));
    };
    let trimmed = text.trim();
    config::validate_repo_id(trimmed)
        .map(|()| Some(trimmed.to_string()))
        .map_err(|_| SigningError::InvalidRepoId(trimmed.to_string()))
}

/// Parse and validate `ENVCREW_MIN_VERSION` if set (fail closed on any invalid value).
pub fn parse_min_version_env(raw: Option<&OsStr>) -> Result<Option<u64>, SigningError> {
    let Some(os) = raw else {
        return Ok(None);
    };
    let Some(text) = os.to_str() else {
        return Err(SigningError::InvalidMinVersion("<non-utf8>".to_string()));
    };
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('0')
        || !trimmed.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SigningError::InvalidMinVersion(trimmed.to_string()));
    }
    let parsed = trimmed
        .parse::<u64>()
        .ok()
        .filter(|v| (1..=MAX_SIGNATURE_VERSION).contains(v))
        .ok_or_else(|| SigningError::InvalidMinVersion(trimmed.to_string()))?;
    Ok(Some(parsed))
}

/// Compute lowercase hex `SHA-256` digest of canonicalized ciphertext bytes.
pub fn ciphertext_sha256_hex(ciphertext: &[u8]) -> String {
    let canonical = canonical_ciphertext(ciphertext);
    let digest = Sha256::digest(&canonical);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedNamespace {
    V1 {
        env: String,
    },
    V2 {
        repo_id: String,
        env: String,
        version: u64,
    },
}

fn parse_canonical_version(version_str: &str) -> Option<Result<u64, SigningError>> {
    if version_str.is_empty()
        || version_str.starts_with('0')
        || !version_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    match version_str.parse::<u64>() {
        Ok(v) if v <= MAX_SIGNATURE_VERSION => Some(Ok(v)),
        Ok(_) | Err(_) => Some(Err(SigningError::VersionOverflow)),
    }
}

fn parse_namespace(
    namespace: &str,
    expected_for_error: &str,
) -> Result<ParsedNamespace, SigningError> {
    let mismatch = || SigningError::NamespaceMismatch {
        expected: expected_for_error.to_string(),
        found: namespace.to_string(),
    };

    if let Some(rest) = namespace.strip_prefix(LEGACY_V1_PREFIX) {
        if !rest.contains(':') && config::is_safe_env_suffix(rest) {
            return Ok(ParsedNamespace::V1 {
                env: rest.to_string(),
            });
        }
        return Err(mismatch());
    }

    if let Some(rest) = namespace.strip_prefix(V2_PREFIX) {
        let mut parts = rest.split(':');
        let (Some(repo_id), Some(env), Some(version_str), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(mismatch());
        };
        if config::validate_repo_id(repo_id).is_err() || !config::is_safe_env_suffix(env) {
            return Err(mismatch());
        }
        let version = match parse_canonical_version(version_str) {
            Some(Ok(v)) => v,
            Some(Err(err)) => return Err(err),
            None => return Err(mismatch()),
        };
        return Ok(ParsedNamespace::V2 {
            repo_id: repo_id.to_string(),
            env: env.to_string(),
            version,
        });
    }

    Err(mismatch())
}

/// Format version of an `envcrew-v<N>:` namespace, if it is newer than this
/// build supports. Anything else is left to the namespace parser.
fn newer_format_version(namespace: &str) -> Option<u32> {
    let (digits, _) = namespace.strip_prefix(NAMESPACE_FAMILY)?.split_once(':')?;
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u32>()
        .ok()
        .filter(|version| *version > SIGNATURE_FORMAT_VERSION)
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

/// Resolve the private signing key path: `--identity`, then `ENVCREW_IDENTITY`,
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
            Some(text) if crypto::starts_with_ignore_case(text, "AGE-SECRET-KEY-") => {
                return Err(SigningError::UnsupportedSigningKey(
                    "the `age` X25519 key in ENVCREW_IDENTITY".to_string(),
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

    /// Sign `ciphertext` for `env_name` using `envcrew-v1`, returning LF-only `SSHSIG` armor.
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

    /// Sign `ciphertext` for `(repo_id, env_name, version)` using `envcrew-v2`,
    /// returning LF-only `SSHSIG` armor.
    pub fn sign_v2(
        &self,
        repo_id: &str,
        env_name: &str,
        version: u64,
        ciphertext: &[u8],
    ) -> Result<String, SigningError> {
        config::validate_repo_id(repo_id)?;
        config::validate_env_name(env_name)?;
        if version == 0 {
            return Err(SigningError::InvalidSignatureVersion(version));
        }
        if version > MAX_SIGNATURE_VERSION {
            return Err(SigningError::VersionOverflow);
        }
        let namespace = signature_namespace_v2(repo_id, env_name, version);
        let mut armor = self
            .key
            .sign(&namespace, HashAlg::Sha512, ciphertext)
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

fn parse_ssh_sig(signature_armor: &[u8]) -> Result<SshSig, SigningError> {
    let text =
        std::str::from_utf8(signature_armor).map_err(|_| SigningError::MalformedSignature)?;
    let signature = SshSig::from_pem(text.replace("\r\n", "\n").trim())
        .map_err(|_| SigningError::MalformedSignature)?;

    // A newer format may change more than the namespace, so check it first.
    if let Some(found) = newer_format_version(signature.namespace()) {
        return Err(SigningError::NewerFormat {
            found,
            supported: SIGNATURE_FORMAT_VERSION,
        });
    }
    Ok(signature)
}

/// Inspect an existing `<encrypted>.sig` to determine its `envcrew-v2` version
/// for `(expected_repo_id, expected_env)` before computing `n + 1` in `lock --sign`.
///
/// Fails closed on `MalformedSignature`, `NewerFormat`, and `VersionOverflow`
/// (for matching `(expected_repo_id, expected_env)`), and returns `Ok(None)` for
/// `v1` or `v2` signatures belonging to a different `repo_id` or `env`.
pub fn read_v2_signature_version(
    signature_armor: &[u8],
    expected_repo_id: &str,
    expected_env: &str,
) -> Result<Option<u64>, SigningError> {
    let signature = parse_ssh_sig(signature_armor)?;
    let Some(rest) = signature.namespace().strip_prefix(V2_PREFIX) else {
        return Ok(None);
    };
    let mut parts = rest.split(':');
    let (Some(repo_id), Some(env), Some(version_str), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Ok(None);
    };
    if repo_id != expected_repo_id || env != expected_env {
        return Ok(None);
    }
    match parse_canonical_version(version_str) {
        Some(Ok(v)) => Ok(Some(v)),
        Some(Err(err)) => Err(err),
        None => Ok(None),
    }
}

/// Verify a detached `SSHSIG` (`envcrew-v1` or `envcrew-v2`) over `ciphertext`
/// for `env_name`, returning [`VerifiedSignature`] only if the namespace,
/// repository ID, cryptographic signature, and signer allowlist all pass.
pub fn verify_detached_with_repo(
    signature_armor: &[u8],
    ciphertext: &[u8],
    env_name: &str,
    allowed_signers: &BTreeSet<String>,
    trusted_repo_id: Option<&str>,
    config_repo_id: Option<&str>,
) -> Result<VerifiedSignature, SigningError> {
    if allowed_signers.is_empty() {
        return Err(SigningError::NoAllowedSigners);
    }

    let signature = parse_ssh_sig(signature_armor)?;

    if signature.public_key().algorithm() != Algorithm::Ed25519
        || signature.algorithm() != Algorithm::Ed25519
        || signature.hash_alg() != HashAlg::Sha512
    {
        return Err(SigningError::UnsupportedSignature);
    }

    let expected_repo_id = trusted_repo_id.or(config_repo_id);
    let expected_for_error = expected_repo_id.map_or_else(
        || signature_namespace(env_name),
        |id| format!("{V2_PREFIX}{id}:{env_name}:<version>"),
    );

    let parsed = parse_namespace(signature.namespace(), &expected_for_error)?;
    let (format_version, repo_id, version) = match parsed {
        ParsedNamespace::V1 { env } => {
            if env != env_name {
                return Err(SigningError::NamespaceMismatch {
                    expected: expected_for_error,
                    found: signature.namespace().to_string(),
                });
            }
            if let Some(trusted) = trusted_repo_id {
                return Err(SigningError::LegacySignatureRefused {
                    trusted_repo_id: trusted.to_string(),
                });
            }
            (1, None, None)
        }
        ParsedNamespace::V2 {
            repo_id,
            env,
            version,
        } => {
            if env != env_name {
                return Err(SigningError::NamespaceMismatch {
                    expected: expected_for_error,
                    found: signature.namespace().to_string(),
                });
            }
            match expected_repo_id {
                None => {
                    return Err(SigningError::RepoIdMismatch {
                        expected: "(none)".to_string(),
                        found: repo_id,
                    });
                }
                Some(expected) if repo_id != expected => {
                    return Err(SigningError::RepoIdMismatch {
                        expected: expected.to_string(),
                        found: repo_id,
                    });
                }
                Some(_) => {}
            }
            (2, Some(repo_id), Some(version))
        }
    };

    PublicKey::from(signature.public_key().clone())
        .verify(signature.namespace(), ciphertext, &signature)
        .map_err(|_| SigningError::InvalidSignature)?;

    let fingerprint = signature
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    if !allowed_signers.contains(&fingerprint) {
        return Err(SigningError::UntrustedSigner(fingerprint));
    }
    Ok(VerifiedSignature {
        signer_fingerprint: fingerprint,
        format_version,
        repo_id,
        version,
    })
}

/// Verify a detached `envcrew-v1` `SSHSIG` over `ciphertext` for `env_name`,
/// returning the signer's `SHA256:...` fingerprint only if it is in `allowed_signers`.
pub fn verify_detached(
    signature_armor: &[u8],
    ciphertext: &[u8],
    env_name: &str,
    allowed_signers: &BTreeSet<String>,
) -> Result<String, SigningError> {
    verify_detached_with_repo(
        signature_armor,
        ciphertext,
        env_name,
        allowed_signers,
        None,
        None,
    )
    .map(|verified| verified.signer_fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tc_16_01_detects_newer_signature_formats_only() {
        assert_eq!(signature_namespace("prod"), "envcrew-v1:prod");
        assert_eq!(
            signature_namespace_v2("a1b2c3d4e5f6g7h8i9j0k1l2m3", "prod", 7),
            "envcrew-v2:a1b2c3d4e5f6g7h8i9j0k1l2m3:prod:7"
        );
        assert!(LEGACY_V1_PREFIX.starts_with(NAMESPACE_FAMILY));
        assert!(V2_PREFIX.starts_with(NAMESPACE_FAMILY));
        assert_eq!(newer_format_version("envcrew-v3:repo-id:prod:1"), Some(3));
        assert_eq!(newer_format_version("envcrew-v10:prod"), Some(10));
        for other in [
            "envcrew-v1:prod",
            "envcrew-v2:a1b2c3d4e5f6g7h8i9j0k1l2m3:prod:1",
            "envcrew-v0:prod",
            "envcrew-v03:prod",
            "envcrew-v:prod",
            "envcrew-v3",
            "envcrew-v+3:prod",
            "envcrew-v3x:prod",
            "envcrew-v99999999999:prod",
            "other-v3:prod",
            "",
        ] {
            assert_eq!(newer_format_version(other), None, "{other:?}");
        }
        let message = SigningError::NewerFormat {
            found: 3,
            supported: 2,
        }
        .to_string();
        assert!(message.contains("newer envcrew"), "{message}");
        assert!(message.contains(crate::UPGRADE_GUIDE_URL), "{message}");
    }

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
            ciphertext_sha256_hex(b"a\r\nb\n"),
            ciphertext_sha256_hex(b"a\nb\n")
        );
        assert_eq!(
            signature_path(Path::new(".env.prod.enc")),
            PathBuf::from(".env.prod.enc.sig")
        );
    }

    #[test]
    fn env_var_parsers_validate_strictly() {
        let valid_id = "a1b2c3d4e5f6g7h8i9j0k1l2m3";
        assert_eq!(parse_repo_id_env(None).expect("none"), None);
        assert_eq!(
            parse_repo_id_env(Some(OsStr::new(valid_id))).expect("valid"),
            Some(valid_id.to_string())
        );
        for bad in ["", "   ", "short", "abc:def0123456789012345678"] {
            assert!(
                matches!(
                    parse_repo_id_env(Some(OsStr::new(bad))),
                    Err(SigningError::InvalidRepoId(_))
                ),
                "{bad:?}"
            );
        }

        assert_eq!(parse_min_version_env(None).expect("none"), None);
        assert_eq!(
            parse_min_version_env(Some(OsStr::new("42"))).expect("42"),
            Some(42)
        );
        assert_eq!(
            parse_min_version_env(Some(OsStr::new(&MAX_SIGNATURE_VERSION.to_string())))
                .expect("max"),
            Some(MAX_SIGNATURE_VERSION)
        );
        for bad in ["", "0", "01", "+1", "-1", "abc", &u64::MAX.to_string()] {
            assert!(
                matches!(
                    parse_min_version_env(Some(OsStr::new(bad))),
                    Err(SigningError::InvalidMinVersion(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn v2_sign_verify_and_read_version() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let key_path = dir.path().join("id_ed25519");
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[7u8; 32]);
        let priv_key = PrivateKey::from(kp);
        let pem = priv_key.to_openssh(LineEnding::LF).expect("pem");
        fs::write(&key_path, &*pem).expect("write key");
        let fp = priv_key.fingerprint(HashAlg::Sha256).to_string();
        let allowed: BTreeSet<String> = [fp.clone()].into_iter().collect();

        let signer = CiphertextSigner::load(&key_path, &allowed, |_| {
            Err(std::io::Error::other("unexpected prompt"))
        })
        .expect("load signer");

        let repo_a = "a1b2c3d4e5f6g7h8i9j0k1l2m3";
        let repo_b = "z9y8x7w6v5u4t3s2r1q0p9o8n7";
        let ct = b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n";

        let sig_v2 = signer.sign_v2(repo_a, "prod", 3, ct).expect("sign v2");
        assert_eq!(
            read_v2_signature_version(sig_v2.as_bytes(), repo_a, "prod").expect("read v2"),
            Some(3)
        );
        assert_eq!(
            read_v2_signature_version(sig_v2.as_bytes(), repo_b, "prod").expect("other repo"),
            None
        );
        assert_eq!(
            read_v2_signature_version(sig_v2.as_bytes(), repo_a, "staging").expect("other env"),
            None
        );

        let verified = verify_detached_with_repo(
            sig_v2.as_bytes(),
            ct,
            "prod",
            &allowed,
            Some(repo_a),
            Some(repo_a),
        )
        .expect("verify v2");
        assert_eq!(
            verified,
            VerifiedSignature {
                signer_fingerprint: fp.clone(),
                format_version: 2,
                repo_id: Some(repo_a.to_string()),
                version: Some(3),
            }
        );

        // Cross-repo replay refused (even if config_repo_id were tampered to repo_a, trusted repo_b wins).
        assert!(matches!(
            verify_detached_with_repo(
                sig_v2.as_bytes(),
                ct,
                "prod",
                &allowed,
                Some(repo_b),
                Some(repo_a),
            ),
            Err(SigningError::RepoIdMismatch { .. })
        ));
        // Missing repo_id on both sides refuses v2.
        assert!(matches!(
            verify_detached_with_repo(sig_v2.as_bytes(), ct, "prod", &allowed, None, None),
            Err(SigningError::RepoIdMismatch { .. })
        ));
        // Cross-env replay refused.
        assert!(matches!(
            verify_detached_with_repo(
                sig_v2.as_bytes(),
                ct,
                "staging",
                &allowed,
                Some(repo_a),
                Some(repo_a),
            ),
            Err(SigningError::NamespaceMismatch { .. })
        ));

        // Legacy v1 accepted when no trusted repo_id, refused once trusted_repo_id is set.
        let sig_v1 = signer.sign("prod", ct).expect("sign v1");
        assert_eq!(
            read_v2_signature_version(sig_v1.as_bytes(), repo_a, "prod").expect("v1 -> None"),
            None
        );
        let v1_ok =
            verify_detached_with_repo(sig_v1.as_bytes(), ct, "prod", &allowed, None, Some(repo_a))
                .expect("v1 allowed without trusted_repo_id");
        assert_eq!(v1_ok.format_version, 1);
        assert_eq!(v1_ok.repo_id, None);
        assert_eq!(v1_ok.version, None);
        assert!(matches!(
            verify_detached_with_repo(
                sig_v1.as_bytes(),
                ct,
                "prod",
                &allowed,
                Some(repo_a),
                Some(repo_a),
            ),
            Err(SigningError::LegacySignatureRefused { .. })
        ));

        // u64::MAX is refused by sign_v2, read_v2_signature_version, and verify_detached_with_repo.
        assert!(matches!(
            signer.sign_v2(repo_a, "prod", u64::MAX, ct),
            Err(SigningError::VersionOverflow)
        ));
        let max_ns = signature_namespace_v2(repo_a, "prod", u64::MAX);
        let max_sig = priv_key
            .sign(&max_ns, HashAlg::Sha512, ct)
            .expect("sign raw max")
            .to_pem(LineEnding::LF)
            .expect("pem");
        assert!(matches!(
            read_v2_signature_version(max_sig.as_bytes(), repo_a, "prod"),
            Err(SigningError::VersionOverflow)
        ));
        assert!(matches!(
            verify_detached_with_repo(
                max_sig.as_bytes(),
                ct,
                "prod",
                &allowed,
                Some(repo_a),
                Some(repo_a),
            ),
            Err(SigningError::VersionOverflow)
        ));

        // Malformed v2 namespaces return NamespaceMismatch (not MalformedSignature).
        for bad_ns in [
            format!("envcrew-v2:{repo_a}:prod"),
            format!("envcrew-v2:{repo_a}:prod:1:extra"),
            "envcrew-v2:short:prod:1".to_string(),
            format!("envcrew-v2:{repo_a}:prod:0"),
            format!("envcrew-v2:{repo_a}:prod:01"),
            format!("envcrew-v2:{repo_a}:prod:+1"),
        ] {
            let bad_sig = priv_key
                .sign(&bad_ns, HashAlg::Sha512, ct)
                .expect("sign raw bad")
                .to_pem(LineEnding::LF)
                .expect("pem");
            assert!(
                matches!(
                    verify_detached_with_repo(
                        bad_sig.as_bytes(),
                        ct,
                        "prod",
                        &allowed,
                        Some(repo_a),
                        Some(repo_a),
                    ),
                    Err(SigningError::NamespaceMismatch { .. })
                ),
                "{bad_ns}"
            );
        }

        // Newer v3 format returns NewerFormat from both verify and read_v2_signature_version.
        let v3_sig = priv_key
            .sign(&format!("envcrew-v3:{repo_a}:prod:1"), HashAlg::Sha512, ct)
            .expect("sign raw v3")
            .to_pem(LineEnding::LF)
            .expect("pem");
        assert!(matches!(
            read_v2_signature_version(v3_sig.as_bytes(), repo_a, "prod"),
            Err(SigningError::NewerFormat {
                found: 3,
                supported: 2
            })
        ));
        assert!(matches!(
            verify_detached_with_repo(
                v3_sig.as_bytes(),
                ct,
                "prod",
                &allowed,
                Some(repo_a),
                Some(repo_a),
            ),
            Err(SigningError::NewerFormat {
                found: 3,
                supported: 2
            })
        ));
    }
}
