//! Audited `age` cryptography, strict recipient allowlisting, SHA-256
//! fingerprints, 5-step identity discovery, and restrictive secret file writer
//! (`FEAT-04`).
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-01`: Zero custom cryptography — delegates exclusively to the
//!   audited `age` crate (`features = ["ssh", "armor"]`).
//! - `INV-SEC-02`: Strict recipient allowlist (`age1...` native x25519,
//!   `ssh-ed25519`, `ssh-rsa` only; rejects `age1plugin*`, `ecdsa-*`, `sk-*`,
//!   and unknown formats).
//! - `INV-SEC-03`: Zero network I/O.
//! - `INV-SEC-04`: Zero shelling out to external `ssh`, `age`, or `git`
//!   binaries.
//! - `INV-SEC-05`: Decrypted secret files are written with `0o600` permissions
//!   on Unix (`#[cfg(unix)]`), tightened before secret bytes are written.
//! - `INV-SEC-08`: Never logs or embeds plaintext secrets, private keys, or
//!   passphrases in errors or `Debug` output.

use std::fmt;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use age::armor::{ArmoredReader, ArmoredWriter, Format};
use age::secrecy::SecretString;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::fs_util::{self, Access, TempFile};

/// Environment variable checked in step 2 of private identity discovery.
pub const ENVCREW_IDENTITY_VAR: &str = "ENVCREW_IDENTITY";

/// Typed errors for recipient validation, encryption, identity discovery,
/// decryption, and restrictive secret file writes.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("recipient key cannot be empty or a comment")]
    EmptyRecipient,
    #[error("unsupported recipient key type: {0}")]
    UnsupportedKeyType(String),
    #[error(
        "unsupported SSH key type `{0}` (only `ssh-ed25519`, `ssh-rsa`, and `age1...` keys are supported)"
    )]
    UnsupportedSshKeyType(String),
    #[error("invalid recipient public key format: {0}")]
    InvalidRecipientFormat(String),
    #[error("no recipients provided for encryption")]
    NoRecipients,
    #[error("encryption failed: {0}")]
    Encrypt(String),
    #[error(
        "no private key identity found; tried --identity, ENVCREW_IDENTITY, ~/.ssh/id_ed25519, ~/.ssh/id_rsa, and <config>/envcrew/key.txt"
    )]
    IdentityNotFound,
    #[error("explicit identity file `{path}` not found or unreadable: {1}", path = .0.display())]
    ExplicitIdentityUnavailable(PathBuf, #[source] std::io::Error),
    #[error("ENVCREW_IDENTITY does not name a readable key file (value hidden because it may be a key; set it to a file path or a bare `AGE-SECRET-KEY-1...`)")]
    EnvIdentityUnavailable(#[source] std::io::Error),
    #[error("--identity looks like key material, not a file path; save the key to a file and pass its path")]
    InlineKeyInPath,
    #[error("invalid private identity key: {0}")]
    InvalidIdentity(String),
    #[error("decryption failed: no matching identity or incorrect passphrase")]
    DecryptionFailed,
    #[error("decryption failed: {0}")]
    Decrypt(String),
    #[error("refusing to write secret file through symlink `{}`", .0.display())]
    SymlinkNotAllowed(PathBuf),
    #[error("target path `{}` escapes repository root `{}`", .path.display(), .repo_root.display())]
    PathEscapesRepo { path: PathBuf, repo_root: PathBuf },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// A validated public key recipient permitted by `INV-SEC-02`.
// `age` deprecates non-post-quantum keys. They are the only types allowed by
// `INV-SEC-02`, and GitHub SSH keys have no post-quantum form.
#[allow(deprecated)]
#[derive(Clone)]
pub enum ValidatedRecipient {
    /// Native `age` x25519 recipient (`age1...`).
    Age(age::x25519::Recipient),
    /// Supported OpenSSH recipient (`ssh-ed25519` or `ssh-rsa`).
    Ssh(age::ssh::Recipient),
}

impl ValidatedRecipient {
    /// Returns a static label for the recipient key family.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::Age(_) => "age",
            Self::Ssh(_) => "ssh",
        }
    }

    fn as_age_recipient(&self) -> &dyn age::Recipient {
        match self {
            Self::Age(r) => r,
            Self::Ssh(r) => r,
        }
    }
}

impl fmt::Debug for ValidatedRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Age(_) => f.write_str("ValidatedRecipient::Age(..)"),
            Self::Ssh(_) => f.write_str("ValidatedRecipient::Ssh(..)"),
        }
    }
}

/// Parse and strictly validate a recipient public key (`INV-SEC-02`).
///
/// Accepts only:
/// - Native `age1...` (x25519) public keys
/// - `ssh-ed25519 <base64> [comment]`
/// - `ssh-rsa <base64> [comment]`
///
/// Explicitly rejects `age1plugin*` (and any other `age` plugin recipient),
/// `ecdsa-*`, `sk-*`, `ssh-dss`, empty/comment lines, and malformed strings.
#[allow(deprecated)] // Same reason as `ValidatedRecipient`.
pub fn parse_recipient(raw: &str) -> Result<ValidatedRecipient, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err(CryptoError::EmptyRecipient);
    }
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return Err(CryptoError::InvalidRecipientFormat(
            "recipient key must be a single line".to_string(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("age1plugin") {
        return Err(CryptoError::UnsupportedKeyType(
            "age plugins are disabled for security".to_string(),
        ));
    }

    if let Some(payload) = lower.strip_prefix("age1") {
        // In Bech32, `1` is the separator and never appears in the payload.
        // A second `1` after `age1` indicates a plugin recipient (`age1<name>1<data>`).
        if payload.contains('1') {
            return Err(CryptoError::UnsupportedKeyType(
                "age plugins are disabled for security".to_string(),
            ));
        }
        // Bech32 allows all-uppercase text, but `age` parses lowercase only.
        // Mixed case stays invalid.
        let is_uppercase = !trimmed.contains(|c: char| c.is_ascii_lowercase());
        let encoded = if is_uppercase { &lower } else { trimmed };
        let recipient = encoded
            .parse::<age::x25519::Recipient>()
            .map_err(|err| CryptoError::InvalidRecipientFormat(err.to_string()))?;
        return Ok(ValidatedRecipient::Age(recipient));
    }

    let first_token = trimmed.split_whitespace().next().unwrap_or("");
    if first_token.starts_with("ecdsa-")
        || first_token.starts_with("sk-")
        || first_token == "ssh-dss"
    {
        // Escaped because the key may come from an untrusted `.envcrew.toml`.
        return Err(CryptoError::UnsupportedSshKeyType(
            first_token.escape_debug().to_string(),
        ));
    }

    if first_token == "ssh-ed25519" || first_token == "ssh-rsa" {
        let recipient = trimmed.parse::<age::ssh::Recipient>().map_err(|err| {
            CryptoError::InvalidRecipientFormat(format!(
                "invalid {first_token} public key: {err:?}"
            ))
        })?;
        return Ok(ValidatedRecipient::Ssh(recipient));
    }

    Err(CryptoError::InvalidRecipientFormat(
        "expected an `age1...`, `ssh-ed25519`, or `ssh-rsa` public key".to_string(),
    ))
}

/// Alias for [`parse_recipient`] for callers validating recipient strings.
pub fn validate_recipient(raw: &str) -> Result<ValidatedRecipient, CryptoError> {
    parse_recipient(raw)
}

/// Compute an OpenSSH-compatible `SHA256:<unpadded-base64>` fingerprint for a
/// validated public key.
///
/// - For `ssh-ed25519` and `ssh-rsa`: hashes the decoded OpenSSH wire-format
///   base64 key blob, matching `ssh-keygen -lf` bit-for-bit.
/// - For native `age1...`: hashes the canonical lowercase trimmed key string.
pub fn compute_fingerprint(raw: &str) -> Result<String, CryptoError> {
    let recipient = parse_recipient(raw)?;
    let trimmed = raw.trim();

    let digest = match recipient {
        ValidatedRecipient::Ssh(_) => {
            let b64_blob = trimmed.split_whitespace().nth(1).ok_or_else(|| {
                CryptoError::InvalidRecipientFormat("missing SSH base64 key blob".to_string())
            })?;
            let wire_bytes = STANDARD
                .decode(b64_blob)
                .or_else(|_| STANDARD_NO_PAD.decode(b64_blob.trim_end_matches('=')))
                .map_err(|err| {
                    CryptoError::InvalidRecipientFormat(format!("invalid SSH key base64: {err}"))
                })?;
            Sha256::digest(&wire_bytes)
        }
        ValidatedRecipient::Age(_) => {
            let canonical = trimmed.to_ascii_lowercase();
            Sha256::digest(canonical.as_bytes())
        }
    };

    Ok(format!("SHA256:{}", STANDARD_NO_PAD.encode(digest)))
}

/// Encrypt `plaintext` for multiple raw recipient key strings into an
/// LF-normalized ASCII-armored `age` ciphertext string.
///
/// Validates every recipient against `INV-SEC-02` before encryption and fails
/// cleanly with [`CryptoError::NoRecipients`] if `recipient_keys` is empty.
pub fn encrypt_armored(plaintext: &[u8], recipient_keys: &[String]) -> Result<String, CryptoError> {
    if recipient_keys.is_empty() {
        return Err(CryptoError::NoRecipients);
    }

    let mut validated = Vec::with_capacity(recipient_keys.len());
    for raw in recipient_keys {
        validated.push(parse_recipient(raw)?);
    }

    encrypt_armored_for_recipients(plaintext, &validated)
}

/// Encrypt `plaintext` for pre-validated recipients into an LF-normalized
/// ASCII-armored `age` ciphertext string.
pub fn encrypt_armored_for_recipients(
    plaintext: &[u8],
    recipients: &[ValidatedRecipient],
) -> Result<String, CryptoError> {
    if recipients.is_empty() {
        return Err(CryptoError::NoRecipients);
    }

    let encryptor = age::Encryptor::with_recipients(
        recipients.iter().map(ValidatedRecipient::as_age_recipient),
    )
    .map_err(|err| CryptoError::Encrypt(err.to_string()))?;

    let mut encrypted = Vec::new();
    let armor = ArmoredWriter::wrap_output(&mut encrypted, Format::AsciiArmor)
        .map_err(|err| CryptoError::Encrypt(err.to_string()))?;
    let mut writer = encryptor
        .wrap_output(armor)
        .map_err(|err| CryptoError::Encrypt(err.to_string()))?;
    writer
        .write_all(plaintext)
        .map_err(|err| CryptoError::Encrypt(err.to_string()))?;
    let armor = writer
        .finish()
        .map_err(|err| CryptoError::Encrypt(err.to_string()))?;
    armor
        .finish()
        .map_err(|err| CryptoError::Encrypt(err.to_string()))?;

    let armored = String::from_utf8(encrypted)
        .map_err(|err| CryptoError::Encrypt(format!("non-UTF-8 armored output: {err}")))?;

    Ok(normalize_lf(&armored))
}

/// Inline secret key string with redacted `Debug` output (`INV-SEC-08`).
#[derive(Clone, PartialEq, Eq)]
pub struct InlineSecretKey(Zeroizing<String>);

impl InlineSecretKey {
    fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for InlineSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InlineSecretKey(<redacted>)")
    }
}

/// Resolved private identity source from the 5-step discovery chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentitySource {
    /// Path to an OpenSSH private key or `age` identity file.
    File(PathBuf),
    /// Inline `AGE-SECRET-KEY-1...` string from `ENVCREW_IDENTITY`.
    InlineAgeKey(InlineSecretKey),
}

/// Resolve the private identity using the 5-step discovery chain:
/// 1. Explicit `--identity <PATH>` (fails explicitly if missing/unreadable)
/// 2. `ENVCREW_IDENTITY` env var (inline `AGE-SECRET-KEY-1...` or file path)
/// 3. `<HOME>/.ssh/id_ed25519`
/// 4. `<HOME>/.ssh/id_rsa`
/// 5. `<CONFIG_DIR>/envcrew/key.txt`
pub fn resolve_identity_source(cli_identity: Option<&Path>) -> Result<IdentitySource, CryptoError> {
    let env_val = std::env::var(ENVCREW_IDENTITY_VAR).ok().map(Zeroizing::new);
    let home_dir = dirs::home_dir();
    let config_dir = dirs::config_dir();

    resolve_identity_source_with(
        cli_identity,
        env_val.as_deref().map(|s| s.as_str()),
        home_dir.as_deref(),
        config_dir.as_deref(),
    )
}

/// Deterministic, dependency-injected version of [`resolve_identity_source`]
/// suitable for isolated unit tests.
pub fn resolve_identity_source_with(
    cli_identity: Option<&Path>,
    env_identity: Option<&str>,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
) -> Result<IdentitySource, CryptoError> {
    // Step 1: Explicit CLI --identity (no silent fallback)
    if let Some(path) = cli_identity {
        return verify_explicit_identity_file(path);
    }

    // Step 2: ENVCREW_IDENTITY (inline AGE-SECRET-KEY-1... or explicit file path)
    if let Some(raw_env) = env_identity {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            if starts_with_ignore_case(trimmed, "AGE-SECRET-KEY-1") {
                return Ok(IdentitySource::InlineAgeKey(InlineSecretKey(
                    Zeroizing::new(trimmed.to_string()),
                )));
            }
            return env_identity_file(Path::new(trimmed));
        }
    }

    // Step 3: <HOME>/.ssh/id_ed25519
    if let Some(home) = home_dir {
        let ed25519 = home.join(".ssh").join("id_ed25519");
        if ed25519.is_file() {
            return Ok(IdentitySource::File(ed25519));
        }

        // Step 4: <HOME>/.ssh/id_rsa
        let rsa = home.join(".ssh").join("id_rsa");
        if rsa.is_file() {
            return Ok(IdentitySource::File(rsa));
        }
    }

    // Step 5: <CONFIG_DIR>/envcrew/key.txt
    if let Some(config) = config_dir {
        let age_key = config.join("envcrew").join("key.txt");
        if age_key.is_file() {
            return Ok(IdentitySource::File(age_key));
        }
    }

    Err(CryptoError::IdentityNotFound)
}

/// Resolve a file named by `ENVCREW_IDENTITY`. CI secrets often hold the key
/// itself in some encoding, so a failure never echoes the value (`INV-SEC-08`).
pub(crate) fn env_identity_file(path: &Path) -> Result<IdentitySource, CryptoError> {
    regular_file(path).map_err(CryptoError::EnvIdentityUnavailable)
}

fn verify_explicit_identity_file(path: &Path) -> Result<IdentitySource, CryptoError> {
    regular_file(path).map_err(|err| {
        // Compared in place: a copy of a key would not be wiped.
        let text = path.as_os_str().as_encoded_bytes();
        let contains = |marker: &str| {
            text.windows(marker.len())
                .any(|part| part.eq_ignore_ascii_case(marker.as_bytes()))
        };
        let may_be_key = text.len() > MAX_ECHOED_PATH_LEN
            || ["\n", "\r", "-----BEGIN", "AGE-SECRET-KEY-"]
                .into_iter()
                .any(contains);
        if may_be_key {
            CryptoError::InlineKeyInPath
        } else {
            CryptoError::ExplicitIdentityUnavailable(path.to_path_buf(), err)
        }
    })
}

/// Longest missing `--identity` value shown in an error. Encoded private keys
/// are longer than this, while real paths rarely are.
const MAX_ECHOED_PATH_LEN: usize = 200;

fn regular_file(path: &Path) -> Result<IdentitySource, std::io::Error> {
    if fs::metadata(path)?.is_file() {
        Ok(IdentitySource::File(path.to_path_buf()))
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "identity path is not a regular file",
        ))
    }
}

/// Interactive `age::Callbacks` adapter backed by a passphrase provider closure.
struct PassphraseCallbacks<F>
where
    F: Fn(&str) -> Result<Zeroizing<String>, std::io::Error> + Send + Sync,
{
    prompt: Arc<F>,
}

impl<F> Clone for PassphraseCallbacks<F>
where
    F: Fn(&str) -> Result<Zeroizing<String>, std::io::Error> + Send + Sync,
{
    fn clone(&self) -> Self {
        Self {
            prompt: Arc::clone(&self.prompt),
        }
    }
}

impl<F> age::Callbacks for PassphraseCallbacks<F>
where
    F: Fn(&str) -> Result<Zeroizing<String>, std::io::Error> + Send + Sync + 'static,
{
    fn display_message(&self, _message: &str) {}

    fn confirm(&self, _message: &str, _yes_string: &str, _no_string: Option<&str>) -> Option<bool> {
        None
    }

    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        (self.prompt)(description)
            .ok()
            .map(|mut s| SecretString::from(std::mem::take(&mut *s)))
    }
}

/// Prompt the terminal for a key passphrase without echoing characters.
pub fn prompt_passphrase_tty(prompt: &str) -> Result<Zeroizing<String>, std::io::Error> {
    rpassword::prompt_password(format!("{prompt}: ")).map(Zeroizing::new)
}

/// Load one or more `age::Identity` instances from an [`IdentitySource`] using
/// the interactive terminal passphrase prompt (`rpassword`).
pub fn load_identities(
    source: &IdentitySource,
) -> Result<Vec<Box<dyn age::Identity>>, CryptoError> {
    load_identities_with_passphrase(source, prompt_passphrase_tty)
}

/// Load one or more `age::Identity` instances from an [`IdentitySource`] using
/// a caller-supplied passphrase provider (enabling deterministic unit tests).
pub fn load_identities_with_passphrase<F>(
    source: &IdentitySource,
    passphrase_provider: F,
) -> Result<Vec<Box<dyn age::Identity>>, CryptoError>
where
    F: Fn(&str) -> Result<Zeroizing<String>, std::io::Error> + Send + Sync + 'static,
{
    match source {
        IdentitySource::InlineAgeKey(secret) => {
            // As for recipients, accept single-case text; `age` parses uppercase only.
            let mut encoded = Zeroizing::new(secret.as_str().to_string());
            if !encoded.contains(|c: char| c.is_ascii_uppercase()) {
                encoded.make_ascii_uppercase();
            }
            let identity = encoded.parse::<age::x25519::Identity>().map_err(|_| {
                CryptoError::InvalidIdentity("invalid inline `age` secret key".to_string())
            })?;
            Ok(vec![Box::new(identity)])
        }
        IdentitySource::File(path) => {
            let bytes = Zeroizing::new(fs::read(path)?);
            load_identities_from_bytes(&bytes, Some(path), passphrase_provider)
        }
    }
}

/// Parse an `age` or OpenSSH private key from raw bytes.
fn load_identities_from_bytes<F>(
    bytes: &[u8],
    path: Option<&Path>,
    passphrase_provider: F,
) -> Result<Vec<Box<dyn age::Identity>>, CryptoError>
where
    F: Fn(&str) -> Result<Zeroizing<String>, std::io::Error> + Send + Sync + 'static,
{
    let text = std::str::from_utf8(bytes).map_err(|_| {
        CryptoError::InvalidIdentity("identity file is not valid UTF-8".to_string())
    })?;

    // Reject age plugin identity lines (`INV-SEC-02`).
    for line in text.lines() {
        let trimmed = line.trim();
        if starts_with_ignore_case(trimmed, "AGE-PLUGIN-") {
            return Err(CryptoError::UnsupportedKeyType(
                "age plugins are disabled for security".to_string(),
            ));
        }
    }

    if text.contains("-----BEGIN ") {
        let filename = path.map(|p| p.display().to_string());
        let identity =
            age::ssh::Identity::from_buffer(Cursor::new(bytes), filename).map_err(|err| {
                CryptoError::InvalidIdentity(format!("invalid SSH private key: {err}"))
            })?;

        let identity = match identity {
            age::ssh::Identity::Unsupported(kind) => {
                return Err(CryptoError::UnsupportedSshKeyType(format!("{kind:?}")));
            }
            other => other.with_callbacks(PassphraseCallbacks {
                prompt: Arc::new(passphrase_provider),
            }),
        };

        return Ok(vec![Box::new(identity)]);
    }

    let identity_file = age::IdentityFile::from_buffer(Cursor::new(bytes))
        .map_err(|err| CryptoError::InvalidIdentity(format!("invalid age identity file: {err}")))?;
    let identities = identity_file.into_identities().map_err(|_| {
        CryptoError::InvalidIdentity("failed to parse age identity file entries".to_string())
    })?;
    if identities.is_empty() {
        return Err(CryptoError::InvalidIdentity(
            "identity file contains no usable keys".to_string(),
        ));
    }

    Ok(identities
        .into_iter()
        .map(|identity| identity as Box<dyn age::Identity>)
        .collect())
}

/// Decrypt an `age` ciphertext (ASCII-armored or binary) using a single
/// [`age::Identity`].
pub fn decrypt_bytes(
    ciphertext: &[u8],
    identity: &dyn age::Identity,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    decrypt_bytes_with_identities(ciphertext, std::iter::once(identity))
}

/// Decrypt an `age` ciphertext (ASCII-armored or binary) using an iterator of
/// identities.
pub fn decrypt_bytes_with_identities<'a>(
    ciphertext: &[u8],
    identities: impl Iterator<Item = &'a dyn age::Identity>,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let reader = ArmoredReader::new(Cursor::new(ciphertext));
    // `Decryptor::new` takes quadratic time in the number of recipients.
    let decryptor = age::Decryptor::new_buffered(reader).map_err(|err| match err {
        age::DecryptError::NoMatchingKeys | age::DecryptError::KeyDecryptionFailed => {
            CryptoError::DecryptionFailed
        }
        other => CryptoError::Decrypt(other.to_string()),
    })?;

    let mut plain_reader = decryptor.decrypt(identities).map_err(|err| match err {
        age::DecryptError::NoMatchingKeys | age::DecryptError::KeyDecryptionFailed => {
            CryptoError::DecryptionFailed
        }
        other => CryptoError::Decrypt(other.to_string()),
    })?;

    // The plaintext is smaller than the ciphertext, so this never grows and leaves
    // no copy of the secrets behind.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    plain_reader
        .read_to_end(&mut plaintext)
        .map_err(|err| CryptoError::Decrypt(err.to_string()))?;

    Ok(plaintext)
}

/// Verify that `path` is not a symlink and that its canonical parent directory
/// stays inside the canonical `repo_root`.
pub fn ensure_path_within_repo(repo_root: &Path, path: &Path) -> Result<(), CryptoError> {
    let full_path = if path.is_relative() {
        repo_root.join(path)
    } else {
        path.to_path_buf()
    };

    reject_symlink(&full_path)?;

    let canonical_root = fs::canonicalize(repo_root)?;
    let parent = match full_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => repo_root,
    };
    let canonical_parent = fs::canonicalize(parent)?;
    if !canonical_parent.starts_with(&canonical_root) {
        return Err(CryptoError::PathEscapesRepo {
            path: full_path,
            repo_root: repo_root.to_path_buf(),
        });
    }

    Ok(())
}

/// Atomically write decrypted secret bytes to `path` with restrictive
/// permissions (`INV-SEC-05`).
///
/// - Writes to a sibling `<filename>.envcrew-tmp-<pid>-<counter>` first, created
///   exclusively and with `0o600` (`rw-------`) on Unix before it holds any
///   secret, then renames it over `path`. It is deleted on any error, and files
///   left by an earlier crash are removed.
/// - Refuses to write through a symlink at `path`, or at the fixed temporary name
///   `<filename>.envcrew-tmp` of older versions (`SymlinkNotAllowed`).
pub fn write_secret_file(path: &Path, contents: &[u8]) -> Result<(), CryptoError> {
    reject_symlink(path)?;
    remove_legacy_temp_file(path)?;
    let temp = TempFile::write(path, contents, Access::OwnerOnly)?;
    // The destination may have been swapped in the meantime.
    reject_symlink(path)?;
    Ok(temp.commit()?)
}

/// Remove the temporary file that a crash of version 0.5.2 or older left behind.
fn remove_legacy_temp_file(path: &Path) -> Result<(), CryptoError> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(fs_util::TEMP_SUFFIX);
    let legacy = path.with_file_name(name);
    reject_symlink(&legacy)?;
    match fs::remove_file(&legacy) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

fn reject_symlink(path: &Path) -> Result<(), CryptoError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(CryptoError::SymlinkNotAllowed(path.to_path_buf()))
        }
        _ => Ok(()),
    }
}

/// Whether `text` starts with the ASCII `prefix` in any case. Compares in place,
/// because an uppercase copy of a secret key would not be wiped (`INV-SEC-08`).
pub(crate) fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.as_bytes()
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// Convert CRLF (and lone CR) to LF.
fn normalize_lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // `age::x25519::Identity::generate`

    use super::*;
    use age::secrecy::ExposeSecret;
    use tempfile::TempDir;

    /// Public-only OpenSSH `ssh-ed25519` test vector built from the RFC 8032
    /// Section 7.1 test vector 1 public key (`d75a9801...511a`).
    const RFC8032_ED25519_PUB: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea rfc8032-test1";

    // -----------------------------------------------------------------------
    // TC-04-01: Strict recipient allowlist (INV-SEC-02)
    // -----------------------------------------------------------------------

    #[test]
    fn tc_04_01_allows_valid_age_and_ssh_ed25519_recipients() {
        let identity = age::x25519::Identity::generate();
        let age_pub = identity.to_public().to_string();

        let parsed_age = parse_recipient(&age_pub).expect("valid age1 recipient");
        assert_eq!(parsed_age.kind_label(), "age");

        let parsed_ed = validate_recipient(RFC8032_ED25519_PUB).expect("valid ssh-ed25519");
        assert_eq!(parsed_ed.kind_label(), "ssh");
    }

    #[test]
    fn tc_04_01_rejects_plugins_ecdsa_sk_and_malformed_keys() {
        // age1plugin* must be rejected with UnsupportedKeyType
        let err = parse_recipient("age1plugin1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw")
            .expect_err("age1plugin must be rejected");
        assert!(matches!(err, CryptoError::UnsupportedKeyType(_)));

        // Non-`plugin`-named age plugin (e.g., age1yubikey1...) must also be rejected
        let err = parse_recipient("age1yubikey1qvzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw")
            .expect_err("age1yubikey plugin must be rejected");
        assert!(matches!(err, CryptoError::UnsupportedKeyType(_)));

        // ecdsa-* must be rejected with UnsupportedSshKeyType
        let err = parse_recipient(
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFakeKeyData user@host",
        )
        .expect_err("ecdsa must be rejected");
        assert!(
            matches!(err, CryptoError::UnsupportedSshKeyType(ref t) if t == "ecdsa-sha2-nistp256")
        );

        // sk-* hardware keys must be rejected with UnsupportedSshKeyType
        let err = parse_recipient(
            "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIFakeKeyData user@host",
        )
        .expect_err("sk-ssh-ed25519 must be rejected");
        assert!(
            matches!(err, CryptoError::UnsupportedSshKeyType(ref t) if t == "sk-ssh-ed25519@openssh.com")
        );

        // ssh-dss must be rejected
        let err = parse_recipient("ssh-dss AAAAB3NzaC1kc3MAAACB user@host")
            .expect_err("ssh-dss must be rejected");
        assert!(matches!(err, CryptoError::UnsupportedSshKeyType(ref t) if t == "ssh-dss"));

        // Empty, comment, multiline, and garbage strings
        assert!(matches!(
            parse_recipient(""),
            Err(CryptoError::EmptyRecipient)
        ));
        assert!(matches!(
            parse_recipient("   # a comment"),
            Err(CryptoError::EmptyRecipient)
        ));
        assert!(matches!(
            parse_recipient(&format!("{RFC8032_ED25519_PUB}\nextra")),
            Err(CryptoError::InvalidRecipientFormat(_))
        ));
        assert!(matches!(
            parse_recipient("not-a-valid-key"),
            Err(CryptoError::InvalidRecipientFormat(_))
        ));
        assert!(matches!(
            parse_recipient("ssh-ed25519 not_valid_base64!!!"),
            Err(CryptoError::InvalidRecipientFormat(_))
        ));
    }

    // -----------------------------------------------------------------------
    // TC-04-02: Ephemeral multi-recipient encryption & LF ASCII armor
    // -----------------------------------------------------------------------

    #[test]
    fn tc_04_02_ephemeral_multi_recipient_age_round_trip_and_lf_armor() {
        let alice = age::x25519::Identity::generate();
        let bob = age::x25519::Identity::generate();
        let recipients = vec![alice.to_public().to_string(), bob.to_public().to_string()];

        let plaintext = b"DATABASE_URL=postgres://user:pass@localhost/db\nAPI_KEY=sk_test_12345\n";
        let ciphertext = encrypt_armored(plaintext, &recipients).expect("encrypt");

        assert!(ciphertext.starts_with("-----BEGIN AGE ENCRYPTED FILE-----\n"));
        assert!(ciphertext.ends_with("-----END AGE ENCRYPTED FILE-----\n"));
        assert!(!ciphertext.contains('\r'), "armored output must be LF-only");

        let dec_alice = decrypt_bytes(ciphertext.as_bytes(), &alice).expect("alice decrypts");
        let dec_bob = decrypt_bytes(ciphertext.as_bytes(), &bob).expect("bob decrypts");
        assert_eq!(dec_alice.as_slice(), plaintext);
        assert_eq!(dec_bob.as_slice(), plaintext);
    }

    #[test]
    fn tc_04_02_empty_recipients_returns_no_recipients_error() {
        let err = encrypt_armored(b"KEY=val\n", &[]).expect_err("empty recipients must fail");
        assert!(matches!(err, CryptoError::NoRecipients));
    }

    // -----------------------------------------------------------------------
    // TC-04-03: Unauthorized key rejection & identity loading hygiene
    // -----------------------------------------------------------------------

    #[test]
    fn tc_04_03_unauthorized_ephemeral_key_fails_cleanly() {
        let authorized = age::x25519::Identity::generate();
        let intruder = age::x25519::Identity::generate();

        let secret_payload = b"SUPER_SECRET_VALUE_XYZ=never_leak_this_string\n";
        let ciphertext = encrypt_armored(secret_payload, &[authorized.to_public().to_string()])
            .expect("encrypt");

        let err = decrypt_bytes(ciphertext.as_bytes(), &intruder)
            .expect_err("intruder key must fail decryption");
        assert!(matches!(err, CryptoError::DecryptionFailed));
        let err_msg = err.to_string();
        assert!(!err_msg.contains("never_leak_this_string"));
    }

    #[test]
    fn tc_04_03_inline_age_identity_and_debug_redaction() {
        let id = age::x25519::Identity::generate();
        let pub_key = id.to_public().to_string();
        let secret_str = id.to_string();
        let exposed = secret_str.expose_secret().to_string();

        let source = resolve_identity_source_with(None, Some(&exposed), None, None)
            .expect("resolve inline age key");
        // INV-SEC-08: Debug output must never leak the raw secret key.
        let debug_repr = format!("{source:?}");
        assert!(debug_repr.contains("<redacted>"));
        assert!(!debug_repr.contains(&exposed));

        let loaded =
            load_identities_with_passphrase(&source, |_| Ok(Zeroizing::new(String::new())))
                .expect("load inline identity");
        let ct = encrypt_armored(b"TOKEN=abc\n", &[pub_key]).expect("encrypt");
        let pt = decrypt_bytes_with_identities(ct.as_bytes(), loaded.iter().map(|i| i.as_ref()))
            .expect("decrypt");
        assert_eq!(pt.as_slice(), b"TOKEN=abc\n");
    }

    #[test]
    fn tc_04_03_rejects_plugin_identity_file() {
        let dir = TempDir::new().expect("tempdir");
        let key_path = dir.path().join("key.txt");
        fs::write(&key_path, "AGE-PLUGIN-YUBIKEY-1FAKEIDENTITYDATA\n").expect("write");

        let source = IdentitySource::File(key_path);
        let err = load_identities_with_passphrase(&source, |_| Ok(Zeroizing::new(String::new())))
            .err()
            .expect("plugin identity must be rejected");
        assert!(matches!(err, CryptoError::UnsupportedKeyType(_)));
    }

    // -----------------------------------------------------------------------
    // TC-04-04: SHA-256 fingerprint accuracy & 5-step identity discovery
    // -----------------------------------------------------------------------

    #[test]
    fn tc_04_04_ssh_ed25519_fingerprint_matches_wire_sha256_vector() {
        // Compute expected SHA-256 over the decoded OpenSSH wire blob independently.
        let blob = RFC8032_ED25519_PUB.split_whitespace().nth(1).expect("blob");
        let wire = STANDARD.decode(blob).expect("b64");
        let expected = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&wire)));

        let actual = compute_fingerprint(RFC8032_ED25519_PUB).expect("fingerprint");
        assert_eq!(actual, expected);
        assert!(actual.starts_with("SHA256:"));
        assert!(!actual.ends_with('='));
    }

    #[test]
    fn tc_04_04_age_fingerprint_is_case_insensitive_canonical() {
        let id = age::x25519::Identity::generate();
        let lower = id.to_public().to_string();
        let upper = lower.to_ascii_uppercase();

        let fp_lower = compute_fingerprint(&lower).expect("lower fp");
        let fp_upper = compute_fingerprint(&upper).expect("upper fp");
        assert_eq!(fp_lower, fp_upper);
        assert!(fp_lower.starts_with("SHA256:"));
    }

    // `age` 0.13 accepts one letter case per key type; envcrew keeps accepting
    // both for pinned recipients and `ENVCREW_IDENTITY`, but never mixed case.
    #[test]
    fn tc_04_02_single_case_age_keys_round_trip() {
        let id = age::x25519::Identity::generate();
        let upper = id.to_public().to_string().to_ascii_uppercase();
        let ct = encrypt_armored(b"S=1", std::slice::from_ref(&upper)).expect("encrypt");
        let secret = id.to_string().expose_secret().to_ascii_lowercase();
        let source = IdentitySource::InlineAgeKey(InlineSecretKey(Zeroizing::new(secret)));
        let loaded = load_identities(&source).expect("lowercase identity");
        let plain = decrypt_bytes_with_identities(ct.as_bytes(), loaded.iter().map(|i| i.as_ref()))
            .expect("decrypt");
        assert_eq!(plain.as_slice(), b"S=1");

        let mixed = format!("AGE1{}", upper[4..].to_ascii_lowercase());
        assert!(parse_recipient(&mixed).is_err());
    }

    // Post-quantum recipients are outside the `INV-SEC-02` allowlist.
    #[test]
    fn tc_04_01_post_quantum_recipients_are_rejected() {
        let recipient = age::pq::Identity::generate().to_public().to_string();
        assert!(recipient.starts_with("age1pq1"), "{recipient}");
        assert!(matches!(
            parse_recipient(&recipient),
            Err(CryptoError::UnsupportedKeyType(_))
        ));
    }

    #[test]
    fn tc_04_04_five_step_identity_discovery_priority() {
        let tmp = TempDir::new().expect("tempdir");
        let cli_key = tmp.path().join("cli_key");
        let env_key = tmp.path().join("env_key");
        let home = tmp.path().join("home");
        let config = tmp.path().join("config");

        fs::create_dir_all(home.join(".ssh")).expect("mkdir .ssh");
        fs::create_dir_all(config.join("envcrew")).expect("mkdir config/envcrew");

        let ed25519 = home.join(".ssh").join("id_ed25519");
        let rsa = home.join(".ssh").join("id_rsa");
        let age_cfg = config.join("envcrew").join("key.txt");

        fs::write(&cli_key, "cli").expect("write cli");
        fs::write(&env_key, "env").expect("write env");
        fs::write(&ed25519, "ed").expect("write ed");
        fs::write(&rsa, "rsa").expect("write rsa");
        fs::write(&age_cfg, "age").expect("write age");

        // Step 1 wins over everything
        assert_eq!(
            resolve_identity_source_with(
                Some(&cli_key),
                Some(env_key.to_str().expect("utf8")),
                Some(&home),
                Some(&config),
            )
            .expect("step 1"),
            IdentitySource::File(cli_key.clone())
        );

        // Missing explicit --identity MUST fail (never fall back silently)
        let missing = tmp.path().join("does_not_exist");
        assert!(matches!(
            resolve_identity_source_with(
                Some(&missing),
                Some(env_key.to_str().expect("utf8")),
                Some(&home),
                Some(&config),
            ),
            Err(CryptoError::ExplicitIdentityUnavailable(_, _))
        ));

        // Step 2 (ENVCREW_IDENTITY file path) wins over steps 3-5
        assert_eq!(
            resolve_identity_source_with(
                None,
                Some(env_key.to_str().expect("utf8")),
                Some(&home),
                Some(&config),
            )
            .expect("step 2"),
            IdentitySource::File(env_key.clone())
        );

        // Step 3 (<HOME>/.ssh/id_ed25519) wins over steps 4-5
        assert_eq!(
            resolve_identity_source_with(None, None, Some(&home), Some(&config)).expect("step 3"),
            IdentitySource::File(ed25519.clone())
        );

        // Step 4 (<HOME>/.ssh/id_rsa) wins over step 5 when id_ed25519 is absent
        fs::remove_file(&ed25519).expect("rm ed25519");
        assert_eq!(
            resolve_identity_source_with(None, None, Some(&home), Some(&config)).expect("step 4"),
            IdentitySource::File(rsa.clone())
        );

        // Step 5 (<CONFIG_DIR>/envcrew/key.txt) is used when SSH keys are absent
        fs::remove_file(&rsa).expect("rm rsa");
        assert_eq!(
            resolve_identity_source_with(None, None, Some(&home), Some(&config)).expect("step 5"),
            IdentitySource::File(age_cfg.clone())
        );

        // None found -> IdentityNotFound
        fs::remove_file(&age_cfg).expect("rm age_cfg");
        assert!(matches!(
            resolve_identity_source_with(None, None, Some(&home), Some(&config)),
            Err(CryptoError::IdentityNotFound)
        ));
    }

    // -----------------------------------------------------------------------
    // TC-04-05: Restrictive Unix 0o600 secret file writer (INV-SEC-05)
    // -----------------------------------------------------------------------

    #[test]
    fn tc_04_05_write_secret_file_contents_and_unix_0600_permissions() {
        let dir = TempDir::new().expect("tempdir");
        let env_path = dir.path().join(".env");

        write_secret_file(&env_path, b"SECRET=first\n").expect("write new file");
        assert_eq!(fs::read(&env_path).expect("read"), b"SECRET=first\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = fs::metadata(&env_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "newly created .env must have 0o600 mode");

            // Loosen permissions to 0o644 and verify overwrite tightens back to 0o600
            fs::set_permissions(&env_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            assert_eq!(
                fs::metadata(&env_path).expect("meta").permissions().mode() & 0o777,
                0o644
            );

            write_secret_file(&env_path, b"SECRET=second\n").expect("overwrite");
            assert_eq!(fs::read(&env_path).expect("read"), b"SECRET=second\n");
            let tightened = fs::metadata(&env_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(
                tightened, 0o600,
                "overwritten pre-existing .env must be tightened to 0o600"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn tc_04_05_write_secret_file_refuses_symlinks_and_repo_escape() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("outside tempdir");

        let real_target = outside.path().join("outside.txt");
        fs::write(&real_target, b"original").expect("write target");

        let link_path = dir.path().join(".env");
        symlink(&real_target, &link_path).expect("symlink");

        let err = write_secret_file(&link_path, b"SECRET=leak\n")
            .expect_err("symlink target must be refused");
        assert!(matches!(err, CryptoError::SymlinkNotAllowed(_)));
        assert_eq!(fs::read(&real_target).expect("read"), b"original");

        // Repo boundary check rejects symlinked directory escape
        let linked_subdir = dir.path().join("linked_dir");
        symlink(outside.path(), &linked_subdir).expect("symlink dir");
        let escaped_file = linked_subdir.join(".env");
        let err = ensure_path_within_repo(dir.path(), &escaped_file)
            .expect_err("symlinked parent escaping repo must fail");
        assert!(matches!(err, CryptoError::PathEscapesRepo { .. }));

        // Normal in-repo file succeeds
        let normal_file = dir.path().join(".env.dev");
        ensure_path_within_repo(dir.path(), &normal_file).expect("in-repo path is allowed");
    }

    // -----------------------------------------------------------------------
    // TC-13-02: Atomic .envcrew-tmp secret writer & symlink refusal
    // -----------------------------------------------------------------------

    #[test]
    fn tc_13_02_write_secret_file_atomic_replaces_stale_tmp_and_leaves_no_tmp() {
        let dir = TempDir::new().expect("tempdir");
        let env_path = dir.path().join(".env");
        let tmp_path = dir.path().join(".env.envcrew-tmp");

        // Pre-existing regular stale temp file should be cleaned up and replaced.
        fs::write(&tmp_path, b"STALE=old_tmp\n").expect("write stale tmp");
        write_secret_file(&env_path, b"SECRET=fresh_one\n").expect("atomic write");
        assert_eq!(fs::read(&env_path).expect("read"), b"SECRET=fresh_one\n");
        assert!(
            !tmp_path.exists(),
            "no leftover .envcrew-tmp file may remain after write"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let mode = fs::metadata(&env_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Loosen destination permissions to 0o644 and verify atomic replacement restores 0o600.
            fs::set_permissions(&env_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
            write_secret_file(&env_path, b"SECRET=fresh_two\n").expect("atomic overwrite");
            assert_eq!(fs::read(&env_path).expect("read"), b"SECRET=fresh_two\n");
            assert_eq!(
                fs::metadata(&env_path).expect("meta").permissions().mode() & 0o777,
                0o600
            );
            assert!(
                !tmp_path.exists(),
                "no leftover .envcrew-tmp file may remain after overwrite"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn tc_13_02_write_secret_file_refuses_symlinked_envcrew_tmp() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("outside tempdir");
        let victim = outside.path().join("victim.txt");
        fs::write(&victim, b"untouched").expect("write victim");

        let env_path = dir.path().join(".env");
        let tmp_path = dir.path().join(".env.envcrew-tmp");
        symlink(&victim, &tmp_path).expect("symlink tmp");

        let err = write_secret_file(&env_path, b"SECRET=leak\n")
            .expect_err("symlinked .envcrew-tmp must be refused");
        assert!(matches!(err, CryptoError::SymlinkNotAllowed(ref p) if p == &tmp_path));
        assert_eq!(fs::read(&victim).expect("read victim"), b"untouched");
        assert!(!env_path.exists());
    }

    // TC-07-01
    #[test]
    fn decrypt_time_stays_low_with_many_recipients() {
        let identity = age::x25519::Identity::generate();
        // The matching recipient comes last, so the whole header is needed.
        let mut keys: Vec<String> = (0..400)
            .map(|_| age::x25519::Identity::generate().to_public().to_string())
            .collect();
        keys.push(identity.to_public().to_string());
        let armored = encrypt_armored(b"A=1\n", &keys).expect("encrypt");

        let started = std::time::Instant::now();
        let plaintext = decrypt_bytes(armored.as_bytes(), &identity).expect("decrypt");
        let elapsed = started.elapsed();
        assert_eq!(plaintext.as_slice(), b"A=1\n");
        // About 2 s in a debug build, against 50 s when the header is parsed
        // again after every read.
        assert!(elapsed < std::time::Duration::from_secs(20), "{elapsed:?}");
    }

    // TC-13-02
    #[test]
    fn key_prefixes_match_in_any_case() {
        assert!(starts_with_ignore_case(
            "age-Secret-Key-1abc",
            "AGE-SECRET-KEY-1"
        ));
        for text in [
            "",
            "AGE-SECRET-KEY-",
            "AGE-SECRET-KEY-2",
            "xAGE-SECRET-KEY-1",
            "äöüäöüäöü",
        ] {
            assert!(!starts_with_ignore_case(text, "AGE-SECRET-KEY-1"), "{text}");
        }
        for missing in ["keys/age-secret-key-1abc", "-----begin key", "a\nb"] {
            let err = verify_explicit_identity_file(Path::new(missing)).expect_err("missing");
            assert!(matches!(err, CryptoError::InlineKeyInPath), "{missing:?}");
        }
    }

    // TC-13-02
    #[test]
    fn decrypted_bytes_are_never_moved_to_a_larger_buffer() {
        let identity = age::x25519::Identity::generate();
        let secret = vec![b'x'; 200_000];
        let keys = [identity.to_public().to_string()];
        let armored = encrypt_armored(&secret, &keys).expect("encrypt");
        let plaintext = decrypt_bytes(armored.as_bytes(), &identity).expect("decrypt");
        assert_eq!(*plaintext, secret);
        assert_eq!(plaintext.capacity(), armored.len());
    }
}
