//! Local out-of-repo recipient, path & signer trust store (`FEAT-11`, `FEAT-15`).
//!
//! Remediates silent recipient injection, key-swap attacks, and path tampering
//! in `.envcrew.toml` by persisting user-approved `alias -> SHA256:...`
//! recipient bindings, pinned `(file, encrypted)` relative paths, and signer
//! policies outside Git control at `<config_dir>/envcrew/trusted.toml`, keyed
//! by canonical repository root path and environment name.
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-03`: Zero network I/O; validates pinned alias-bound recipient
//!   fingerprints against out-of-repo local TOFU state before `envcrew lock`.
//! - `INV-SEC-04`: Zero shelling out to external binaries.
//! - `INV-SEC-05`: Creates `<config_dir>/envcrew` with `0o700` and writes
//!   `trusted.toml` atomically via a `create_new(true)` sibling temp file with
//!   `0o600` permissions on Unix (`#[cfg(unix)]`), refusing symlinks.
//! - `INV-SEC-07`: Zero telemetry.
//! - `INV-SEC-08`: Never echoes arbitrary raw TOML values on parse failure.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::fs_util::{Access, FileLock, LockError, TempFile};

/// Environment variable overriding the base configuration directory for
/// `trusted.toml` (`<ENVCREW_CONFIG_DIR>/envcrew/trusted.toml`).
pub const ENVCREW_CONFIG_DIR_VAR: &str = "ENVCREW_CONFIG_DIR";

/// Current schema version for `trusted.toml`.
pub const CURRENT_TRUST_STORE_VERSION: u32 = 2;

/// Subdirectory inside the user config directory owned by `envcrew`.
const ENVCREW_APP_DIR_NAME: &str = "envcrew";

/// File name of the local recipient fingerprint trust store.
const TRUST_STORE_FILE_NAME: &str = "trusted.toml";

/// File next to the trust store that [`StoreLock`] locks. It is never deleted: a
/// process still waiting for a deleted one would not exclude the next.
const LOCK_FILE_NAME: &str = "trusted.toml.lock";

/// Prefix of the files next to the trust store that [`ConfigLock`] locks, one
/// per project. Like [`LOCK_FILE_NAME`], they are never deleted.
const CONFIG_LOCK_PREFIX: &str = "config-";

/// How long to wait for another process. The lock is held only for milliseconds
/// and never while waiting for an answer.
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Typed errors for local trust-store resolution, parsing, symlink checks, and
/// atomic persistence.
#[derive(Debug, Error)]
pub enum TrustError {
    #[error(
        "could not determine user configuration directory (set `{ENVCREW_CONFIG_DIR_VAR}` to an absolute path)"
    )]
    NoConfigDir,
    /// A relative folder would put the trust store inside the project, where a
    /// commit could change who is trusted.
    #[error("`{ENVCREW_CONFIG_DIR_VAR}` must be an absolute path, not {0:?}")]
    RelativeConfigDir(PathBuf),
    #[error("refusing to access trust store through symlink `{}`", .0.display())]
    SymlinkDetected(PathBuf),
    #[error(
        "unsupported `trusted.toml` version {found} (this envcrew supports version {expected})"
    )]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("`trusted.toml` version {found} needs a newer envcrew (this envcrew supports version {supported}) — upgrade envcrew: {}", crate::UPGRADE_GUIDE_URL)]
    NewerVersion { found: u32, supported: u32 },
    #[error(
        "failed to parse `trusted.toml` at line {line}, column {column} (invalid TOML or unexpected value)"
    )]
    ParseError { line: usize, column: usize },
    #[error("failed to serialize `trusted.toml`: {0}")]
    SerializeError(#[from] toml::ser::Error),
    #[error("failed to canonicalize repository path `{}`: {source}", .path.display())]
    CanonicalizeRepo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("another `envcrew` process is using the trust store (`{}` is locked); try again when it has finished", .0.display())]
    Locked(PathBuf),
    #[error("another `envcrew` process is changing `{}`; nothing was changed, try again when it has finished", .0.display())]
    ConfigLocked(PathBuf),
    /// The reason is part of the message, so it is not also the `source`.
    #[error("cannot create the lock for `.envcrew.toml` in `{}`: {reason}; nothing was changed (set `{ENVCREW_CONFIG_DIR_VAR}` to a writable absolute folder)", .folder.display())]
    ConfigLockUnavailable {
        folder: PathBuf,
        reason: std::io::Error,
    },
    #[error(
        "invalid `repo_id` {} in `trusted.toml` (must be exactly {} ASCII alphanumeric characters `[A-Za-z0-9]`)",
        crate::config::escaped_debug(.0),
        crate::config::REPO_ID_LEN
    )]
    InvalidRepoId(String),
    #[error("invalid `last_verified` record for environment {env:?} in `trusted.toml`: {reason}")]
    InvalidVerifiedVersion { env: String, reason: String },
    #[error("I/O error on trust store: {0}")]
    Io(#[from] std::io::Error),
}

/// A recipient configured in `.envcrew.toml` whose `SHA256:...` fingerprint has
/// not yet been approved in the local trust store for `(repo, env)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedRecipient {
    pub alias: String,
    pub fingerprint: String,
}

fn default_version() -> u32 {
    CURRENT_TRUST_STORE_VERSION
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Highest verified `envcrew-v2` signature version and canonical ciphertext
/// SHA-256 hex digest for rollback & branch-collision protection (`#106`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedVersionRecord {
    pub version: u64,
    pub ciphertext_sha256: String,
}

/// Per-`(repo, env)` trust record in `version = 2` `trusted.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EnvTrustRecord {
    /// Approved `alias -> "SHA256:..."` map (`FEAT-15` / `N3`).
    #[serde(default)]
    pub recipients: BTreeMap<String, String>,
    /// Legacy v1 unmapped fingerprints migrated transparently until bound by alias.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub legacy_fingerprints: BTreeSet<String>,
    /// Approved relative plaintext & ciphertext paths (`FEAT-15` / `N1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_encrypted: Option<PathBuf>,
    /// Out-of-repo allowed `SSHSIG` signer `SHA256:...` fingerprints (`FEAT-16` / `N2`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_signers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_signature: bool,
    /// The operator chose to accept unsigned files here (`FEAT-16`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_unsigned: bool,
    /// `local_keys` seen on this machine, so `lock` notices a push that drops
    /// one and would expose the developer's own value (`FEAT-17`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub local_keys: BTreeSet<String>,
    /// `strict_example` was seen on this machine, so `lock` notices a push that
    /// turns it off and would publish comments (`FEAT-17`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_example: bool,
    /// Highest verified `envcrew-v2` signature version and canonical ciphertext
    /// SHA-256 hex digest for rollback & branch-collision protection (`#106`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified: Option<VerifiedVersionRecord>,
}

impl EnvTrustRecord {
    /// Whether this record demands a signature. Only `allowed_signers` may then
    /// sign, so an active policy with an empty list refuses everything.
    fn requires_signature(&self) -> bool {
        self.require_signature || !self.allowed_signers.is_empty()
    }

    fn requires_repo_policy(&self) -> bool {
        self.requires_signature() || self.last_verified.is_some()
    }
}

/// Classification of a recipient entry in `.envcrew.toml` vs local `trusted.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientTrustDiff {
    Unchanged {
        alias: String,
        fingerprint: String,
    },
    New {
        alias: String,
        fingerprint: String,
    },
    KeyChanged {
        alias: String,
        old_fingerprint: String,
        new_fingerprint: String,
    },
    Removed {
        alias: String,
        old_fingerprint: String,
    },
}

/// Difference between a pinned path in `trusted.toml` and `.envcrew.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChange {
    pub field: &'static str,
    pub pinned: PathBuf,
    pub current: PathBuf,
}

impl fmt::Display for PathChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: was `{}`, now `{}`",
            self.field,
            self.pinned.display(),
            self.current.display()
        )
    }
}

/// Audit summary comparing `.envcrew.toml` recipients and paths against local
/// Trust status of a repository's `repo_id` compared to local `trusted.toml` (`#91`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RepoIdTrustStatus {
    #[default]
    None,
    Matched(String),
    New(String),
    Changed {
        trusted: String,
        current: String,
    },
    Removed {
        trusted: String,
    },
}

/// `trusted.toml` state for one `(repo, env)`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustAuditReport {
    pub diffs: Vec<RecipientTrustDiff>,
    pub path_changes: Vec<PathChange>,
    pub has_legacy_fingerprints: bool,
    pub had_prior_record: bool,
    pub pinned_file: Option<PathBuf>,
    pub pinned_encrypted: Option<PathBuf>,
    pub allowed_signers: BTreeSet<String>,
    pub require_signature: bool,
    /// Whether the operator explicitly chose to accept unsigned files here (`FEAT-16`, `#105`).
    pub allow_unsigned: bool,
    /// `local_keys` remembered on this machine.
    pub pinned_local_keys: BTreeSet<String>,
    /// Whether `strict_example` is remembered on this machine.
    pub pinned_strict_example: bool,
    /// Status of `.envcrew.toml`'s `repo_id` against local `trusted.toml` (`#91`).
    pub repo_id_status: RepoIdTrustStatus,
    /// Highest verified `envcrew-v2` signature version remembered for this environment (`#106`).
    pub last_verified_version: Option<u64>,
}

impl TrustAuditReport {
    /// Remembered local keys that `.envcrew.toml` no longer lists, sorted.
    pub fn removed_local_keys(&self, current: &[String]) -> Vec<&str> {
        self.pinned_local_keys
            .iter()
            .filter(|key| !current.contains(key))
            .map(String::as_str)
            .collect()
    }

    /// Returns `true` if any recipient is `New`, `KeyChanged`, or `Removed`.
    pub fn has_recipient_changes(&self) -> bool {
        self.diffs
            .iter()
            .any(|diff| !matches!(diff, RecipientTrustDiff::Unchanged { .. }))
    }

    /// Returns `true` if there are any unapproved recipient or path changes.
    pub fn has_unapproved_changes(&self) -> bool {
        self.has_recipient_changes() || !self.path_changes.is_empty()
    }

    /// Returns `true` if `repo_id` is `New`, `Changed`, or `Removed`.
    pub fn has_unapproved_repo_id(&self) -> bool {
        !matches!(
            self.repo_id_status,
            RepoIdTrustStatus::None | RepoIdTrustStatus::Matched(_)
        )
    }

    /// Returns `true` if there are any unapproved recipient, path, or `repo_id` changes.
    pub fn has_any_unapproved_changes(&self) -> bool {
        self.has_unapproved_changes() || self.has_unapproved_repo_id()
    }
}

/// Deterministic schema for `<config_dir>/envcrew/trusted.toml`.
///
/// Maps `canonical_repo_key -> env_name -> EnvTrustRecord`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustStore {
    #[serde(default = "default_version")]
    pub version: u32,
    /// Locally confirmed `repo_id` per canonical project directory (`#91`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repo_ids: BTreeMap<String, String>,
    #[serde(default)]
    pub repos: BTreeMap<String, BTreeMap<String, EnvTrustRecord>>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self {
            version: CURRENT_TRUST_STORE_VERSION,
            repo_ids: BTreeMap::new(),
            repos: BTreeMap::new(),
        }
    }
}

/// Legacy `version = 1` schema (`canonical_repo_key -> env_name -> BTreeSet<fingerprint>`).
#[derive(Deserialize)]
struct LegacyTrustStoreV1 {
    #[serde(default)]
    #[allow(dead_code)]
    version: u32,
    #[serde(default)]
    repos: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

/// Minimal probe parsed first so future schema versions report
/// [`TrustError::NewerVersion`] or [`TrustError::UnsupportedVersion`] instead
/// of a generic field error.
#[derive(Deserialize)]
struct VersionProbe {
    #[serde(default = "default_version")]
    version: u32,
}

impl TrustStore {
    /// The record for one environment of one repository, created if missing.
    fn record_mut(&mut self, repo_key: &str, env: &str) -> &mut EnvTrustRecord {
        self.repos
            .entry(repo_key.to_string())
            .or_default()
            .entry(env.to_string())
            .or_default()
    }

    /// Parse and validate `trusted.toml` content (accepting LF or CRLF),
    /// losslessly migrating `version = 1` stores to `version = 2` in memory.
    pub fn from_toml_str(text: &str) -> Result<Self, TrustError> {
        let normalized = normalize_lf(text);
        let probe: VersionProbe =
            toml::from_str(&normalized).map_err(|err| parse_error(&normalized, &err))?;

        match probe.version {
            1 => {
                let legacy: LegacyTrustStoreV1 =
                    toml::from_str(&normalized).map_err(|err| parse_error(&normalized, &err))?;
                let repos = legacy
                    .repos
                    .into_iter()
                    .map(|(repo_key, envs)| {
                        let converted_envs = envs
                            .into_iter()
                            .map(|(env_name, fps)| {
                                let legacy_fingerprints = fps
                                    .into_iter()
                                    .map(|fp| fp.trim().to_string())
                                    .filter(|fp| !fp.is_empty())
                                    .collect();
                                (
                                    env_name,
                                    EnvTrustRecord {
                                        legacy_fingerprints,
                                        ..EnvTrustRecord::default()
                                    },
                                )
                            })
                            .collect();
                        (repo_key, converted_envs)
                    })
                    .collect();
                Ok(Self {
                    version: CURRENT_TRUST_STORE_VERSION,
                    repo_ids: BTreeMap::new(),
                    repos,
                })
            }
            CURRENT_TRUST_STORE_VERSION => {
                let store: Self =
                    toml::from_str(&normalized).map_err(|err| parse_error(&normalized, &err))?;
                store.validate()?;
                Ok(store)
            }
            found if found > CURRENT_TRUST_STORE_VERSION => Err(TrustError::NewerVersion {
                found,
                supported: CURRENT_TRUST_STORE_VERSION,
            }),
            found => Err(TrustError::UnsupportedVersion {
                found,
                expected: CURRENT_TRUST_STORE_VERSION,
            }),
        }
    }

    /// Serialize deterministically with LF (`\n`) line endings and a trailing
    /// newline.
    pub fn to_toml_string(&self) -> Result<String, TrustError> {
        if self.version != CURRENT_TRUST_STORE_VERSION {
            return Err(TrustError::UnsupportedVersion {
                found: self.version,
                expected: CURRENT_TRUST_STORE_VERSION,
            });
        }
        let mut out = normalize_lf(&toml::to_string(self)?);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }

    fn validate(&self) -> Result<(), TrustError> {
        for repo_id in self.repo_ids.values() {
            crate::config::validate_repo_id(repo_id)
                .map_err(|_| TrustError::InvalidRepoId(repo_id.clone()))?;
        }
        for envs in self.repos.values() {
            for (env_name, record) in envs {
                if let Some(ref lv) = record.last_verified {
                    validate_verified_version_record(env_name, lv.version, &lv.ciphertext_sha256)?;
                }
            }
        }
        Ok(())
    }
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_verified_version_record(
    env: &str,
    version: u64,
    ciphertext_sha256: &str,
) -> Result<(), TrustError> {
    if version == 0 || version == u64::MAX {
        return Err(TrustError::InvalidVerifiedVersion {
            env: env.to_string(),
            reason: format!("version {version} must be in 1..={}", u64::MAX - 1),
        });
    }
    if !is_valid_sha256_hex(ciphertext_sha256) {
        return Err(TrustError::InvalidVerifiedVersion {
            env: env.to_string(),
            reason: "ciphertext_sha256 must be 64 lowercase hexadecimal characters".to_string(),
        });
    }
    Ok(())
}

/// Resolve the base user configuration directory for `envcrew`'s local trust
/// store (`<resolved>/envcrew/trusted.toml`).
///
/// Priority order:
/// 1. `explicit` (`Some(path)`) when passed directly by callers or tests.
/// 2. `ENVCREW_CONFIG_DIR` environment variable when set and non-empty. A
///    relative path is [`TrustError::RelativeConfigDir`].
/// 3. On Unix (`#[cfg(unix)]`), `XDG_CONFIG_HOME` when set to an absolute path
///    (keeping CLI behavior consistent across Linux and macOS), else
///    [`dirs::config_dir`]. On non-Unix targets, [`dirs::config_dir`]. The XDG
///    specification says to ignore relative paths.
/// 4. [`TrustError::NoConfigDir`] if none is available.
pub fn resolve_config_dir(explicit: Option<&Path>) -> Result<PathBuf, TrustError> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err(TrustError::NoConfigDir);
        }
        return Ok(dir.to_path_buf());
    }

    let env_override = std::env::var_os(ENVCREW_CONFIG_DIR_VAR);
    #[cfg(unix)]
    let xdg_override = std::env::var_os("XDG_CONFIG_HOME");
    #[cfg(not(unix))]
    let xdg_override: Option<OsString> = None;

    resolve_config_dir_from_sources(env_override, xdg_override, dirs::config_dir())
}

fn resolve_config_dir_from_sources(
    env_override: Option<OsString>,
    xdg_override: Option<OsString>,
    platform_default: Option<PathBuf>,
) -> Result<PathBuf, TrustError> {
    if let Some(val) = env_override.filter(|v| !v.is_empty()) {
        let dir = PathBuf::from(val);
        if !dir.is_absolute() {
            return Err(TrustError::RelativeConfigDir(dir));
        }
        return Ok(dir);
    }
    // The platform default is relative when `HOME` is.
    xdg_override
        .map(PathBuf::from)
        .into_iter()
        .chain(platform_default)
        .find(|dir| dir.is_absolute())
        .ok_or(TrustError::NoConfigDir)
}

/// Resolve `<config_dir>/envcrew/trusted.toml`.
pub fn trust_store_path(config_dir: Option<&Path>) -> Result<PathBuf, TrustError> {
    let base = resolve_config_dir(config_dir)?;
    Ok(base.join(ENVCREW_APP_DIR_NAME).join(TRUST_STORE_FILE_NAME))
}

/// Canonicalize `repo_root` into a normalized deterministic UTF-8 map key for
/// `trusted.toml` (stripping Windows `\\?\` verbatim prefixes and trailing
/// directory separators).
pub fn canonical_repo_key(repo_root: &Path) -> Result<String, TrustError> {
    let canonical = fs::canonicalize(repo_root).map_err(|source| TrustError::CanonicalizeRepo {
        path: repo_root.to_path_buf(),
        source,
    })?;
    Ok(normalize_canonical_key(&canonical.to_string_lossy()))
}

fn normalize_canonical_key(raw: &str) -> String {
    let stripped = if let Some(unc_rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc_rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    };

    if stripped.len() > 1 && !stripped.ends_with(":\\") {
        stripped.trim_end_matches(['/', '\\']).to_string()
    } else {
        stripped
    }
}

/// Normalize a relative repository path for cross-platform comparison and
/// storage by replacing backslashes, stripping `Component::CurDir` (`.`), and
/// joining normal segments with `/`.
pub fn normalize_rel_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let slash_normalized = raw.replace('\\', "/");
    let segments: Vec<&str> = Path::new(&slash_normalized)
        .components()
        .filter_map(|component| match component {
            Component::Normal(seg) => seg.to_str(),
            Component::CurDir => None,
            Component::ParentDir => Some(".."),
            Component::RootDir | Component::Prefix(_) => None,
        })
        .collect();
    PathBuf::from(segments.join("/"))
}

/// Load `<config_dir>/envcrew/trusted.toml`, returning an empty version-2
/// [`TrustStore`] when the file does not exist yet.
///
/// Refuses symlinks on both `<config_dir>/envcrew` and `trusted.toml`.
pub fn load_trust_store(config_dir: Option<&Path>) -> Result<TrustStore, TrustError> {
    let base_dir = resolve_config_dir(config_dir)?;
    let app_dir = base_dir.join(ENVCREW_APP_DIR_NAME);
    let store_path = app_dir.join(TRUST_STORE_FILE_NAME);

    reject_if_symlink(&app_dir)?;
    reject_if_symlink(&store_path)?;

    let text = match fs::read_to_string(&store_path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(TrustStore::default());
        }
        Err(err) => return Err(TrustError::Io(err)),
    };

    TrustStore::from_toml_str(&text)
}

/// Advisory lock on the trust store, held until dropped. Not reentrant: do not
/// call a function that changes the store while holding it.
pub(crate) struct StoreLock {
    _file: FileLock,
}

impl StoreLock {
    pub(crate) fn acquire(config_dir: Option<&Path>) -> Result<Self, TrustError> {
        Self::acquire_within(config_dir, LOCK_TIMEOUT)
    }

    fn acquire_within(config_dir: Option<&Path>, timeout: Duration) -> Result<Self, TrustError> {
        let path = app_dir_file(config_dir, LOCK_FILE_NAME)?;
        match FileLock::acquire(&path, timeout) {
            Ok(file) => Ok(Self { _file: file }),
            Err(LockError::Busy) => Err(TrustError::Locked(path)),
            Err(LockError::Io(err)) => Err(TrustError::Io(err)),
        }
    }
}

/// Advisory lock on one project's `.envcrew.toml`, held until dropped, so that
/// `init`, `add` and `remove` running at once do not undo each other's changes.
///
/// The lock file is in the config directory next to the trust store, never in
/// the repository, where it could be committed. Its name comes from the
/// canonical repository path, so every path to the same folder shares it.
/// Commands with another config directory (another `ENVCREW_CONFIG_DIR`, or
/// another user in a shared checkout) use another lock file and do not wait for
/// each other; a lost change is then only possible between reload and save.
/// Hold it only while reloading, changing and saving: never while waiting for
/// an answer or for GitHub. Taking [`StoreLock`] while holding it is allowed;
/// the reverse order is not.
pub(crate) struct ConfigLock {
    _file: FileLock,
}

impl ConfigLock {
    pub(crate) fn acquire(repo_root: &Path, config_dir: Option<&Path>) -> Result<Self, TrustError> {
        Self::acquire_within(repo_root, config_dir, LOCK_TIMEOUT)
    }

    fn acquire_within(
        repo_root: &Path,
        config_dir: Option<&Path>,
        timeout: Duration,
    ) -> Result<Self, TrustError> {
        let name = config_lock_name(repo_root)?;
        // A folder that cannot be written fails closed, with a message that
        // says so: the command must not save without the lock.
        let unavailable = |reason| TrustError::ConfigLockUnavailable {
            folder: resolve_config_dir(config_dir)
                .map_or_else(|_| PathBuf::new(), |dir| dir.join(ENVCREW_APP_DIR_NAME)),
            reason,
        };
        let path = app_dir_file(config_dir, &name).map_err(|err| match err {
            TrustError::Io(reason) => unavailable(reason),
            other => other,
        })?;
        match FileLock::acquire(&path, timeout) {
            Ok(file) => Ok(Self { _file: file }),
            Err(LockError::Busy) => Err(TrustError::ConfigLocked(
                crate::config::EnvcrewConfig::path_in(repo_root),
            )),
            Err(LockError::Io(reason)) => Err(unavailable(reason)),
        }
    }
}

/// `config-<sha256 of the canonical repository key>.lock`.
fn config_lock_name(repo_root: &Path) -> Result<String, TrustError> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(canonical_repo_key(repo_root)?.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!("{CONFIG_LOCK_PREFIX}{hex}.lock"))
}

/// Path of `name` in `<config_dir>/envcrew`, creating the folder if needed and
/// refusing symlinks.
fn app_dir_file(config_dir: Option<&Path>, name: &str) -> Result<PathBuf, TrustError> {
    let base_dir = resolve_config_dir(config_dir)?;
    let app_dir = base_dir.join(ENVCREW_APP_DIR_NAME);
    ensure_app_dir(&base_dir, &app_dir)?;
    let path = app_dir.join(name);
    reject_if_symlink(&path)?;
    Ok(path)
}

/// Apply `change` to the store while holding [`StoreLock`], so that concurrent
/// processes do not undo each other's changes. `change` returns whether to save
/// the store, and a result for the caller.
///
/// It first runs on a copy without the lock, so that a call that changes nothing
/// also works when the config directory is read-only.
fn update_store<T>(
    config_dir: Option<&Path>,
    change: impl Fn(&mut TrustStore) -> (bool, T),
) -> Result<T, TrustError> {
    let (must_save, result) = change(&mut load_trust_store(config_dir)?);
    if !must_save {
        return Ok(result);
    }
    let _lock = StoreLock::acquire(config_dir)?;
    let mut store = load_trust_store(config_dir)?;
    let (must_save, result) = change(&mut store);
    if must_save {
        save_trust_store(&store, config_dir)?;
    }
    Ok(result)
}

/// Atomically write `store` to `<config_dir>/envcrew/trusted.toml` with LF
/// line endings and `0o600` permissions on Unix (`#[cfg(unix)]`).
///
/// Refuses symlinks on both `<config_dir>/envcrew` and `trusted.toml`. Does not
/// lock the store against other processes.
pub fn save_trust_store(
    store: &TrustStore,
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    let serialized = store.to_toml_string()?;
    let base_dir = resolve_config_dir(config_dir)?;
    let app_dir = base_dir.join(ENVCREW_APP_DIR_NAME);
    let store_path = app_dir.join(TRUST_STORE_FILE_NAME);

    ensure_app_dir(&base_dir, &app_dir)?;
    reject_if_symlink(&store_path)?;

    let temp = TempFile::write(&store_path, serialized.as_bytes(), Access::OwnerOnly)?;
    reject_if_symlink(&store_path)?;
    temp.commit()?;

    Ok(store_path)
}

fn diff_pinned_paths(record: &EnvTrustRecord, current_paths: (&Path, &Path)) -> Vec<PathChange> {
    let mut changes = Vec::new();
    let cur_file = normalize_rel_path(current_paths.0);
    let cur_enc = normalize_rel_path(current_paths.1);

    if let Some(ref pinned_file) = record.pinned_file {
        let norm_pinned = normalize_rel_path(pinned_file);
        if norm_pinned != cur_file {
            changes.push(PathChange {
                field: "file",
                pinned: norm_pinned,
                current: cur_file,
            });
        }
    }

    if let Some(ref pinned_encrypted) = record.pinned_encrypted {
        let norm_pinned = normalize_rel_path(pinned_encrypted);
        if norm_pinned != cur_enc {
            changes.push(PathChange {
                field: "encrypted",
                pinned: norm_pinned,
                current: cur_enc,
            });
        }
    }

    changes
}

/// Audit `.envcrew.toml` `current_recipients` and `current_paths` `(file, encrypted)`
/// against `<config_dir>/envcrew/trusted.toml` for `(canonical_repo_key(repo_root), env)`.
///
/// Classifies recipients (preserving `current_recipients` order, followed by
/// alphabetically sorted `Removed` aliases) into [`RecipientTrustDiff`], detects
/// any diverging [`PathChange`] entries, and flags migrated `v1` records via
/// `has_legacy_fingerprints`.
pub fn audit_env_trust(
    repo_root: &Path,
    env: &str,
    current_recipients: &[(String, String)],
    current_paths: (&Path, &Path),
    config_dir: Option<&Path>,
) -> Result<TrustAuditReport, TrustError> {
    audit_env_trust_with_repo_id(
        repo_root,
        env,
        None,
        current_recipients,
        current_paths,
        config_dir,
    )
}

/// Audit `.envcrew.toml` `current_repo_id`, `current_recipients`, and
/// `current_paths` `(file, encrypted)` against `<config_dir>/envcrew/trusted.toml`
/// for `(canonical_repo_key(repo_root), env)`.
pub fn audit_env_trust_with_repo_id(
    repo_root: &Path,
    env: &str,
    current_repo_id: Option<&str>,
    current_recipients: &[(String, String)],
    current_paths: (&Path, &Path),
    config_dir: Option<&Path>,
) -> Result<TrustAuditReport, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    let repo_id_status = match (store.repo_ids.get(&repo_key), current_repo_id) {
        (None, None) => RepoIdTrustStatus::None,
        (Some(trusted), Some(current)) if trusted == current => {
            RepoIdTrustStatus::Matched(current.to_string())
        }
        (None, Some(current)) => RepoIdTrustStatus::New(current.to_string()),
        (Some(trusted), Some(current)) => RepoIdTrustStatus::Changed {
            trusted: trusted.clone(),
            current: current.to_string(),
        },
        (Some(trusted), None) => RepoIdTrustStatus::Removed {
            trusted: trusted.clone(),
        },
    };
    let Some(record) = store.repos.get(&repo_key).and_then(|envs| envs.get(env)) else {
        let diffs = current_recipients
            .iter()
            .map(|(alias, fingerprint)| RecipientTrustDiff::New {
                alias: alias.clone(),
                fingerprint: fingerprint.clone(),
            })
            .collect();
        return Ok(TrustAuditReport {
            diffs,
            path_changes: Vec::new(),
            has_legacy_fingerprints: false,
            had_prior_record: false,
            pinned_file: None,
            pinned_encrypted: None,
            allowed_signers: BTreeSet::new(),
            require_signature: false,
            allow_unsigned: false,
            pinned_local_keys: BTreeSet::new(),
            pinned_strict_example: false,
            repo_id_status,
            last_verified_version: None,
        });
    };

    let mut diffs = Vec::with_capacity(current_recipients.len());
    let mut current_aliases = BTreeSet::new();

    for (alias, fingerprint) in current_recipients {
        current_aliases.insert(alias.as_str());
        if let Some(pinned_fp) = record.recipients.get(alias) {
            if pinned_fp == fingerprint {
                diffs.push(RecipientTrustDiff::Unchanged {
                    alias: alias.clone(),
                    fingerprint: fingerprint.clone(),
                });
            } else {
                diffs.push(RecipientTrustDiff::KeyChanged {
                    alias: alias.clone(),
                    old_fingerprint: pinned_fp.clone(),
                    new_fingerprint: fingerprint.clone(),
                });
            }
        } else if record.legacy_fingerprints.contains(fingerprint.as_str()) {
            diffs.push(RecipientTrustDiff::Unchanged {
                alias: alias.clone(),
                fingerprint: fingerprint.clone(),
            });
        } else {
            diffs.push(RecipientTrustDiff::New {
                alias: alias.clone(),
                fingerprint: fingerprint.clone(),
            });
        }
    }

    for (pinned_alias, pinned_fp) in &record.recipients {
        if !current_aliases.contains(pinned_alias.as_str()) {
            diffs.push(RecipientTrustDiff::Removed {
                alias: pinned_alias.clone(),
                old_fingerprint: pinned_fp.clone(),
            });
        }
    }

    let path_changes = diff_pinned_paths(record, current_paths);

    Ok(TrustAuditReport {
        diffs,
        path_changes,
        has_legacy_fingerprints: !record.legacy_fingerprints.is_empty(),
        had_prior_record: true,
        pinned_file: record.pinned_file.as_deref().map(normalize_rel_path),
        pinned_encrypted: record.pinned_encrypted.as_deref().map(normalize_rel_path),
        allowed_signers: record.allowed_signers.clone(),
        require_signature: record.require_signature,
        allow_unsigned: record.allow_unsigned,
        pinned_local_keys: record.local_keys.clone(),
        pinned_strict_example: record.strict_example,
        repo_id_status,
        last_verified_version: record.last_verified.as_ref().map(|v| v.version),
    })
}

/// Check whether `current_paths` `(file, encrypted)` differ from previously pinned
/// paths for `(canonical_repo_key(repo_root), env)`. Returns an empty `Vec`
/// when `(repo, env)` has no prior pinned paths.
pub fn check_pinned_paths(
    repo_root: &Path,
    env: &str,
    current_paths: (&Path, &Path),
    config_dir: Option<&Path>,
) -> Result<Vec<PathChange>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    let Some(record) = store.repos.get(&repo_key).and_then(|envs| envs.get(env)) else {
        return Ok(Vec::new());
    };
    Ok(diff_pinned_paths(record, current_paths))
}

/// Out-of-repo signature policy for one `(repo, env)` (`FEAT-16` / `N2`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SignerPolicy {
    pub allowed_signers: BTreeSet<String>,
    pub require_signature: bool,
    /// Every locally trusted recipient fingerprint (alias-bound and legacy).
    pub trusted_recipients: BTreeSet<String>,
    /// Whether the plaintext path is pinned outside the repository.
    pub has_pinned_file: bool,
    /// The operator chose to accept unsigned files here.
    pub allow_unsigned: bool,
}

impl SignerPolicy {
    /// Whether this machine demands a signature for the environment.
    pub fn is_active(&self) -> bool {
        self.require_signature || !self.allowed_signers.is_empty()
    }
}

/// Find a recorded project directory holding a signature policy for `env` that
/// has since been replaced by a link to `repo_root`.
///
/// Records are keyed by canonical path, so a push that swaps a project folder
/// for a symlink would otherwise drop its policy or borrow another project's.
pub fn redirected_signer_policy(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<Option<String>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    Ok(store
        .repos
        .iter()
        .filter(|(_, envs)| {
            envs.get(env)
                .is_some_and(EnvTrustRecord::requires_signature)
        })
        .find(|(key, _)| is_redirected_to(key, &repo_key))
        .map(|(key, _)| key.clone()))
}

/// Find another project in the same Git work tree that has a signature policy
/// for `env`. Covers a project reached through a committed symlink that a push
/// points at a new folder: the original folder still exists, so
/// [`redirected_signer_policy`] cannot see the change.
pub fn work_tree_signer_policy(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<Option<String>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    // A submodule has a `.git` file, and a push can add one, so keep climbing to
    // the enclosing repository. Stop at the first real `.git` directory.
    let mut outermost = None;
    for dir in Path::new(&repo_key).ancestors() {
        if let Ok(meta) = fs::symlink_metadata(dir.join(".git")) {
            outermost = Some(dir);
            if meta.is_dir() {
                break;
            }
        }
    }
    let Some(work_tree) = outermost else {
        return Ok(None);
    };
    let store = load_trust_store(config_dir)?;
    Ok(store
        .repos
        .iter()
        .filter(|(key, _)| **key != repo_key && Path::new(key).starts_with(work_tree))
        .find(|(_, envs)| {
            envs.get(env)
                .is_some_and(EnvTrustRecord::requires_signature)
        })
        .map(|(key, _)| key.clone()))
}

fn is_redirected_to(recorded_key: &str, repo_key: &str) -> bool {
    recorded_key != repo_key
        && canonical_repo_key(Path::new(recorded_key)).is_ok_and(|now| now == repo_key)
}

/// Find a recorded project directory holding a signature policy, `repo_id`, or
/// `last_verified` version state for `env` that has since been replaced by a
/// symlink to `repo_root`.
pub fn redirected_repo_policy(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<Option<String>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    let candidate_keys: BTreeSet<&str> = store
        .repo_ids
        .keys()
        .chain(store.repos.keys())
        .map(String::as_str)
        .collect();
    let found = candidate_keys
        .into_iter()
        .filter(|key| is_redirected_to(key, &repo_key))
        .find(|key| {
            store.repo_ids.contains_key(*key)
                || store
                    .repos
                    .get(*key)
                    .and_then(|envs| envs.get(env))
                    .is_some_and(EnvTrustRecord::requires_repo_policy)
        })
        .map(str::to_string);
    Ok(found)
}

/// Drop signature policies, `repo_ids`, and `last_verified` state of
/// directories that now link to `repo_root`, once the operator has explicitly
/// confirmed trust here. Returns their paths.
pub fn forget_redirected_repo_policies(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<Vec<String>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let mut forgotten = BTreeSet::new();
        let redirected_repo_id_keys: Vec<String> = store
            .repo_ids
            .keys()
            .filter(|key| is_redirected_to(key, &repo_key))
            .cloned()
            .collect();
        for key in redirected_repo_id_keys {
            store.repo_ids.remove(&key);
            forgotten.insert(key);
        }
        for (key, envs) in &mut store.repos {
            if !is_redirected_to(key, &repo_key) {
                continue;
            }
            if envs
                .get(env)
                .is_some_and(EnvTrustRecord::requires_repo_policy)
            {
                envs.remove(env);
                forgotten.insert(key.clone());
            }
        }
        (!forgotten.is_empty(), forgotten.into_iter().collect())
    })
}

/// Load the locally trusted `repo_id` for `repo_root`, if any (`#91`).
pub fn load_trusted_repo_id(
    repo_root: &Path,
    config_dir: Option<&Path>,
) -> Result<Option<String>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    Ok(store.repo_ids.get(&repo_key).cloned())
}

/// Record a locally approved `repo_id` for `repo_root` (`#91`).
///
/// When changing an already-trusted `repo_id` to a different value, resets
/// `last_verified = None` across all environments for `repo_root` so the new
/// repository ID can start from `n = 1` without false rollback errors.
pub fn record_trusted_repo_id(
    repo_root: &Path,
    repo_id: &str,
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    crate::config::validate_repo_id(repo_id)
        .map_err(|_| TrustError::InvalidRepoId(repo_id.to_string()))?;
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let prev = store.repo_ids.get(&repo_key).cloned();
        if prev.as_deref() == Some(repo_id) {
            return (false, ());
        }
        store.repo_ids.insert(repo_key.clone(), repo_id.to_string());
        if prev.is_some() {
            if let Some(envs) = store.repos.get_mut(&repo_key) {
                for record in envs.values_mut() {
                    record.last_verified = None;
                }
            }
        }
        (true, ())
    })?;
    trust_store_path(config_dir)
}

/// Clear the locally trusted `repo_id` for `repo_root` and reset `last_verified`
/// across all environments for `repo_root`. Returns whether an entry existed.
pub fn clear_trusted_repo_id(
    repo_root: &Path,
    config_dir: Option<&Path>,
) -> Result<bool, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let removed = store.repo_ids.remove(&repo_key).is_some();
        if removed {
            if let Some(envs) = store.repos.get_mut(&repo_key) {
                for record in envs.values_mut() {
                    record.last_verified = None;
                }
            }
        }
        (removed, removed)
    })
}

/// Load the highest verified `envcrew-v2` signature version and canonical
/// ciphertext SHA-256 hex digest for `(repo_root, env)` (`#106`).
pub fn load_verified_version(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<Option<VerifiedVersionRecord>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    Ok(store
        .repos
        .get(&repo_key)
        .and_then(|envs| envs.get(env))
        .and_then(|record| record.last_verified.clone()))
}

/// Monotonically record a verified `envcrew-v2` signature version and canonical
/// ciphertext SHA-256 hex digest for `(repo_root, env)` (`#106`).
///
/// Never lowers an already-remembered version and never overwrites the digest
/// of an already-recorded equal version.
pub fn record_verified_version(
    repo_root: &Path,
    env: &str,
    version: u64,
    ciphertext_sha256: &str,
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    validate_verified_version_record(env, version, ciphertext_sha256)?;
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let record = store.record_mut(&repo_key, env);
        let should_update = match &record.last_verified {
            None => true,
            Some(existing) => version > existing.version,
        };
        if !should_update {
            return (false, ());
        }
        record.last_verified = Some(VerifiedVersionRecord {
            version,
            ciphertext_sha256: ciphertext_sha256.to_string(),
        });
        (true, ())
    })?;
    trust_store_path(config_dir)
}

/// Explicitly reset the remembered rollback version for `(repo_root, env)` to
/// `version` and `ciphertext_sha256` (`envcrew trust --reset-version`, `#106`).
pub fn reset_verified_version(
    repo_root: &Path,
    env: &str,
    version: u64,
    ciphertext_sha256: &str,
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    validate_verified_version_record(env, version, ciphertext_sha256)?;
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        store.record_mut(&repo_key, env).last_verified = Some(VerifiedVersionRecord {
            version,
            ciphertext_sha256: ciphertext_sha256.to_string(),
        });
        (true, ())
    })?;
    trust_store_path(config_dir)
}

/// Drop signature policies of directories that now link to `repo_root`, once
/// the operator has explicitly set the policy here. Returns their paths.
pub fn forget_redirected_policies(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<Vec<String>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let mut forgotten = Vec::new();
        for (key, envs) in &mut store.repos {
            if !is_redirected_to(key, &repo_key) {
                continue;
            }
            if envs
                .get(env)
                .is_some_and(EnvTrustRecord::requires_signature)
            {
                envs.remove(env);
                forgotten.push(key.clone());
            }
        }
        (!forgotten.is_empty(), forgotten)
    })
}

/// Turn off the signature policy for `(repo_root, env)` and remember that this
/// was deliberate. Returns whether a policy was active.
pub fn clear_signer_policy(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<bool, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let record = store.record_mut(&repo_key, env);
        let was_active = record.requires_signature();
        record.require_signature = false;
        record.allowed_signers.clear();
        record.allow_unsigned = true;
        (true, was_active)
    })
}

/// Load every local trust record of `repo_root`, keyed by environment. Unlike
/// `.envcrew.toml`, this cannot be changed by a push.
pub fn load_local_records(
    repo_root: &Path,
    config_dir: Option<&Path>,
) -> Result<BTreeMap<String, EnvTrustRecord>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let mut store = load_trust_store(config_dir)?;
    Ok(store.repos.remove(&repo_key).unwrap_or_default())
}

/// Load the locally pinned signature policy for `(repo_root, env)`, or an
/// empty policy when there is no trust record.
pub fn load_signer_policy(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
) -> Result<SignerPolicy, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    Ok(store
        .repos
        .get(&repo_key)
        .and_then(|envs| envs.get(env))
        .map(|record| SignerPolicy {
            allowed_signers: record.allowed_signers.clone(),
            require_signature: record.require_signature,
            trusted_recipients: record
                .recipients
                .values()
                .chain(&record.legacy_fingerprints)
                .cloned()
                .collect(),
            has_pinned_file: record.pinned_file.is_some(),
            allow_unsigned: record.allow_unsigned,
        })
        .unwrap_or_default())
}

/// Tighten the signature policy for `(repo_root, env)`: add `allow_signers` and
/// optionally set `require_signature`. Never removes or relaxes anything.
pub fn tighten_signer_policy(
    repo_root: &Path,
    env: &str,
    require_signature: bool,
    allow_signers: &BTreeSet<String>,
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let record = store.record_mut(&repo_key, env);
        record.allow_unsigned = false;
        record.require_signature |= require_signature;
        record.allowed_signers.extend(allow_signers.iter().cloned());
        (true, ())
    })?;
    trust_store_path(config_dir)
}

/// Remove `fingerprint` from `allowed_signers`. Emptying the list turns on
/// `require_signature`, so revoking the last signer can never silently disable
/// verification.
fn remove_allowed_signer(record: &mut EnvTrustRecord, fingerprint: &str) -> bool {
    let removed = record.allowed_signers.remove(fingerprint);
    if removed && record.allowed_signers.is_empty() {
        record.require_signature = true;
    }
    removed
}

/// Drop the signing rights of a former recipient key, unless another alias
/// still holds the same key.
fn drop_signer_unless_recipient(record: &mut EnvTrustRecord, fingerprint: &str) {
    if !record.recipients.values().any(|fp| fp == fingerprint) {
        remove_allowed_signer(record, fingerprint);
    }
}

/// Revoke a `SHA256:...` fingerprint for `(repo_root, env)` everywhere it is
/// trusted: as an allowed signer and as a recipient. Returns whether anything
/// was removed.
pub fn revoke_fingerprint(
    repo_root: &Path,
    env: &str,
    fingerprint: &str,
    config_dir: Option<&Path>,
) -> Result<bool, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let Some(record) = store
            .repos
            .get_mut(&repo_key)
            .and_then(|envs| envs.get_mut(env))
        else {
            return (false, false);
        };

        let recipients_before = record.recipients.len();
        record.recipients.retain(|_, fp| fp != fingerprint);
        let mut changed = record.recipients.len() != recipients_before;
        changed |= record.legacy_fingerprints.remove(fingerprint);
        changed |= remove_allowed_signer(record, fingerprint);
        (changed, changed)
    })
}

/// Record the full approved `(alias, fingerprint)` snapshot and normalized
/// `(file, encrypted)` paths for `(canonical_repo_key(repo_root), env)`.
///
/// Replaces old alias bindings on approved rotations, prunes approved removals,
/// clears migrated `legacy_fingerprints`, and revokes signing rights of keys that
/// were rotated out or removed. Signing rights are never granted here.
pub fn record_trusted_env(
    repo_root: &Path,
    env: &str,
    recipients: &[(String, String)],
    paths: (&Path, &Path),
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let record = store.record_mut(&repo_key, env);
        let mut previous = std::mem::take(&mut record.legacy_fingerprints);
        previous.extend(std::mem::take(&mut record.recipients).into_values());
        for (alias, fingerprint) in recipients {
            let fp = fingerprint.trim();
            if !fp.is_empty() {
                record.recipients.insert(alias.clone(), fp.to_string());
            }
        }
        for old_fp in &previous {
            drop_signer_unless_recipient(record, old_fp);
        }
        record.pinned_file = Some(normalize_rel_path(paths.0));
        record.pinned_encrypted = Some(normalize_rel_path(paths.1));
        (true, ())
    })?;
    trust_store_path(config_dir)
}

/// Remember `current` as local keys of `(repo_root, env)` and forget those in
/// `approved_removals`. Other remembered keys stay, so a removal the developer
/// never confirmed is still noticed later. Writes only when something changes.
pub fn remember_local_keys(
    repo_root: &Path,
    env: &str,
    current: &[String],
    approved_removals: &[&str],
    config_dir: Option<&Path>,
) -> Result<(), TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let keys = &mut store.record_mut(&repo_key, env).local_keys;
        let before = keys.clone();
        keys.retain(|key| !approved_removals.contains(&key.as_str()));
        keys.extend(current.iter().cloned());
        (*keys != before, ())
    })
}

/// Remember that `(repo_root, env)` uses `strict_example`, or forget it when
/// `approved_removal` is set. Otherwise a missing setting changes nothing, so a
/// removal the developer never confirmed is still noticed later.
pub fn remember_strict_example(
    repo_root: &Path,
    env: &str,
    current: bool,
    approved_removal: bool,
    config_dir: Option<&Path>,
) -> Result<(), TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    update_store(config_dir, |store| {
        let remembered = &mut store.record_mut(&repo_key, env).strict_example;
        let before = *remembered;
        *remembered = current || (before && !approved_removal);
        (*remembered != before, ())
    })
}

/// Incrementally insert/update `recipients` `(alias, fingerprint)` for
/// `(canonical_repo_key(repo_root), env)` without pruning existing trusted
/// recipients and while preserving any already-pinned diverging `pinned_file`
/// or `pinned_encrypted` values.
pub fn upsert_trusted_env(
    repo_root: &Path,
    env: &str,
    recipients: &[(String, String)],
    paths: (&Path, &Path),
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let cleaned: Vec<(&str, &str)> = recipients
        .iter()
        .map(|(alias, fp)| (alias.as_str(), fp.trim()))
        .filter(|(_, fp)| !fp.is_empty())
        .collect();

    if cleaned.is_empty() {
        let _ = load_trust_store(config_dir)?;
        return trust_store_path(config_dir);
    }

    update_store(config_dir, |store| {
        let record = store.record_mut(&repo_key, env);
        for &(alias, fp) in &cleaned {
            let replaced = record.recipients.insert(alias.to_string(), fp.to_string());
            record.legacy_fingerprints.remove(fp);
            if let Some(old_fp) = replaced {
                drop_signer_unless_recipient(record, &old_fp);
            }
        }
        if record.pinned_file.is_none() {
            record.pinned_file = Some(normalize_rel_path(paths.0));
        }
        if record.pinned_encrypted.is_none() {
            record.pinned_encrypted = Some(normalize_rel_path(paths.1));
        }
        (true, ())
    })?;
    trust_store_path(config_dir)
}

/// Remove `alias` from local trust for `env_opt` (`Some(env)`) or all
/// environments (`None`) of `repo_root`.
///
/// Returns `Ok(true)` if any entry was removed and persisted, or `Ok(false)`
/// when `trusted.toml` does not exist or did not contain `alias`.
pub fn revoke_trusted_recipient(
    repo_root: &Path,
    alias: &str,
    env_opt: Option<&str>,
    config_dir: Option<&Path>,
) -> Result<bool, TrustError> {
    revoke_trusted_recipient_with_fingerprint(repo_root, alias, None, env_opt, config_dir)
}

/// Remove `alias`, and the signing rights of the key bound to it, from local
/// trust for `env_opt` (`Some(env)`) or all environments (`None`) of `repo_root`.
///
/// The key comes from `trusted.toml`. `config_fingerprint` is read from the
/// untrusted `.envcrew.toml`, so it is used only where `alias` has no binding and
/// the fingerprint is an unmigrated `v1` one, which was stored without an alias.
/// Otherwise a pushed config could name another signer's key and revoke it.
///
/// Revocation fails closed: if another alias shares the key, it keeps its
/// recipient trust but the key can no longer sign.
///
/// Returns `Ok(true)` if any entry was removed and persisted, or `Ok(false)`
/// when `trusted.toml` does not exist or contained no matching entry.
pub fn revoke_trusted_recipient_with_fingerprint(
    repo_root: &Path,
    alias: &str,
    config_fingerprint: Option<&str>,
    env_opt: Option<&str>,
    config_dir: Option<&Path>,
) -> Result<bool, TrustError> {
    revoke_alias(repo_root, alias, config_fingerprint, env_opt, config_dir)
        .map(|(changed, _)| changed)
}

/// [`revoke_trusted_recipient_with_fingerprint`] that also returns the records of
/// `repo_root` as they are now, so that callers do not have to read the store again
/// after everything is saved, when an error could hide what is left to do.
pub(crate) fn revoke_alias(
    repo_root: &Path,
    alias: &str,
    config_fingerprint: Option<&str>,
    env_opt: Option<&str>,
    config_dir: Option<&Path>,
) -> Result<(bool, BTreeMap<String, EnvTrustRecord>), TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let config_fp = config_fingerprint
        .map(str::trim)
        .filter(|fp| !fp.is_empty());

    update_store(config_dir, |store| {
        let Some(envs) = store.repos.get_mut(&repo_key) else {
            return (false, (false, BTreeMap::new()));
        };
        let mut changed = false;
        for (env, record) in envs.iter_mut() {
            if env_opt.is_some_and(|only| only != env) {
                continue;
            }
            if let Some(removed_fp) = record.recipients.remove(alias) {
                changed = true;
                record.legacy_fingerprints.remove(&removed_fp);
                remove_allowed_signer(record, &removed_fp);
            } else if let Some(fp) = config_fp {
                if record.legacy_fingerprints.remove(fp) {
                    changed = true;
                    remove_allowed_signer(record, fp);
                }
            }
        }
        (changed, (changed, envs.clone()))
    })
}

/// Return all `(alias, fingerprint)` pairs in `recipients` (preserving input
/// order) whose `fingerprint` is not yet approved in `trusted.toml` for
/// `(canonical_repo_key(repo_root), env)`.
///
/// Backward-compatible wrapper over v2/legacy trust records.
pub fn find_untrusted_recipients(
    repo_root: &Path,
    env: &str,
    recipients: &[(String, String)],
    config_dir: Option<&Path>,
) -> Result<Vec<UntrustedRecipient>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    let record = store.repos.get(&repo_key).and_then(|envs| envs.get(env));

    let mut untrusted = Vec::new();
    for (alias, fingerprint) in recipients {
        let is_trusted = record.is_some_and(|rec| {
            if let Some(pinned_fp) = rec.recipients.get(alias) {
                pinned_fp == fingerprint
            } else {
                rec.legacy_fingerprints.contains(fingerprint.as_str())
            }
        });
        if !is_trusted {
            untrusted.push(UntrustedRecipient {
                alias: alias.clone(),
                fingerprint: fingerprint.clone(),
            });
        }
    }

    Ok(untrusted)
}

/// Record `fingerprints` (`SHA256:...`) as locally trusted for
/// `(canonical_repo_key(repo_root), env)` in `<config_dir>/envcrew/trusted.toml`.
///
/// Backward-compatible helper recording unaliased fingerprints into
/// `legacy_fingerprints` when alias bindings are not supplied.
pub fn record_trusted_recipients(
    repo_root: &Path,
    env: &str,
    fingerprints: &[String],
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let cleaned: Vec<&str> = fingerprints
        .iter()
        .map(|fp| fp.trim())
        .filter(|fp| !fp.is_empty())
        .collect();

    if cleaned.is_empty() {
        let _ = load_trust_store(config_dir)?;
        return trust_store_path(config_dir);
    }

    update_store(config_dir, |store| {
        let record = store.record_mut(&repo_key, env);
        for fp in &cleaned {
            record.legacy_fingerprints.insert((*fp).to_string());
        }
        (true, ())
    })?;
    trust_store_path(config_dir)
}

fn reject_if_symlink(path: &Path) -> Result<(), TrustError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(TrustError::SymlinkDetected(path.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(TrustError::Io(err)),
    }
}

fn ensure_app_dir(base_dir: &Path, app_dir: &Path) -> Result<(), TrustError> {
    reject_if_symlink(app_dir)?;

    match fs::symlink_metadata(app_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(TrustError::SymlinkDetected(app_dir.to_path_buf()));
            }
            if !meta.is_dir() {
                return Err(TrustError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("`{}` exists and is not a directory", app_dir.display()),
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !base_dir.as_os_str().is_empty() {
                fs::create_dir_all(base_dir)?;
            }
            create_private_dir(app_dir)?;
            reject_if_symlink(app_dir)?;
            Ok(())
        }
        Err(err) => Err(TrustError::Io(err)),
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<(), TrustError> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            reject_if_symlink(dir)?;
            Ok(())
        }
        Err(err) => Err(TrustError::Io(err)),
    }
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> Result<(), TrustError> {
    match fs::create_dir(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            reject_if_symlink(dir)?;
            Ok(())
        }
        Err(err) => Err(TrustError::Io(err)),
    }
}

fn normalize_lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Build a [`TrustError::ParseError`] from a TOML error without echoing raw
/// source values (`INV-SEC-08`).
fn parse_error(text: &str, err: &toml::de::Error) -> TrustError {
    let (line, column) = err
        .span()
        .and_then(|span| text.get(..span.start))
        .map(|before| {
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            (line, column)
        })
        .unwrap_or((1, 1));
    TrustError::ParseError { line, column }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const FP_ALICE: &str = "SHA256:1111111111111111111111111111111111111111111";
    const FP_BOB: &str = "SHA256:2222222222222222222222222222222222222222222";
    const FP_LEAD_INJECTED: &str = "SHA256:9999999999999999999999999999999999999999999";
    const FP_ATTACKER_SWAP: &str = "SHA256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    fn pair(alias: &str, fingerprint: &str) -> (String, String) {
        (alias.to_string(), fingerprint.to_string())
    }

    #[test]
    fn tc_11_01_trust_store_tracks_fingerprints_detects_swapped_keys_and_sets_0600() {
        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo_a = TempDir::new().expect("temp repo A");
        let repo_b = TempDir::new().expect("temp repo B");

        // 1. Nonexistent store loads empty version-2 state and marks all recipients untrusted.
        let empty = load_trust_store(Some(cfg_dir.path())).expect("load nonexistent store");
        assert_eq!(empty.version, CURRENT_TRUST_STORE_VERSION);
        assert!(empty.repos.is_empty());

        let initial_recipients = vec![pair("alice", FP_ALICE), pair("bob", FP_BOB)];
        let untrusted = find_untrusted_recipients(
            repo_a.path(),
            "dev",
            &initial_recipients,
            Some(cfg_dir.path()),
        )
        .expect("check untrusted on empty store");
        assert_eq!(
            untrusted,
            vec![
                UntrustedRecipient {
                    alias: "alice".to_string(),
                    fingerprint: FP_ALICE.to_string(),
                },
                UntrustedRecipient {
                    alias: "bob".to_string(),
                    fingerprint: FP_BOB.to_string(),
                },
            ]
        );

        // 2. Approve Alice for (repo_a, dev); Bob remains untrusted, and `prod` / `repo_b` stay isolated.
        let saved_path = record_trusted_recipients(
            repo_a.path(),
            "dev",
            &[FP_ALICE.to_string()],
            Some(cfg_dir.path()),
        )
        .expect("record alice trust");
        assert_eq!(
            saved_path,
            cfg_dir.path().join("envcrew").join("trusted.toml")
        );
        assert!(saved_path.is_file());

        let after_alice = find_untrusted_recipients(
            repo_a.path(),
            "dev",
            &initial_recipients,
            Some(cfg_dir.path()),
        )
        .expect("check untrusted after alice");
        assert_eq!(
            after_alice,
            vec![UntrustedRecipient {
                alias: "bob".to_string(),
                fingerprint: FP_BOB.to_string(),
            }]
        );

        // Environment isolation: `prod` in repo_a does NOT automatically trust `dev` keys.
        let prod_untrusted = find_untrusted_recipients(
            repo_a.path(),
            "prod",
            &[pair("alice", FP_ALICE)],
            Some(cfg_dir.path()),
        )
        .expect("check prod isolation");
        assert_eq!(prod_untrusted.len(), 1);
        assert_eq!(prod_untrusted[0].alias, "alice");

        // Repository isolation: `dev` in repo_b does NOT trust repo_a keys.
        let other_repo_untrusted = find_untrusted_recipients(
            repo_b.path(),
            "dev",
            &[pair("alice", FP_ALICE)],
            Some(cfg_dir.path()),
        )
        .expect("check repo isolation");
        assert_eq!(other_repo_untrusted.len(), 1);

        // 3. Approve Bob incrementally; now (repo_a, dev) has zero untrusted recipients.
        record_trusted_recipients(
            repo_a.path(),
            "dev",
            &[FP_BOB.to_string()],
            Some(cfg_dir.path()),
        )
        .expect("record bob trust");
        let all_trusted = find_untrusted_recipients(
            repo_a.path(),
            "dev",
            &initial_recipients,
            Some(cfg_dir.path()),
        )
        .expect("all trusted");
        assert!(all_trusted.is_empty());

        // 4. Detect injected new recipient alias (`lead-laptop`).
        let with_injected = vec![
            pair("alice", FP_ALICE),
            pair("bob", FP_BOB),
            pair("lead-laptop", FP_LEAD_INJECTED),
        ];
        let detected_injected =
            find_untrusted_recipients(repo_a.path(), "dev", &with_injected, Some(cfg_dir.path()))
                .expect("detect injected recipient");
        assert_eq!(
            detected_injected,
            vec![UntrustedRecipient {
                alias: "lead-laptop".to_string(),
                fingerprint: FP_LEAD_INJECTED.to_string(),
            }]
        );

        // 5. Detect swapped key under an already-trusted alias (`alice` -> attacker key).
        let with_swapped_alice = vec![pair("alice", FP_ATTACKER_SWAP), pair("bob", FP_BOB)];
        let detected_swap = find_untrusted_recipients(
            repo_a.path(),
            "dev",
            &with_swapped_alice,
            Some(cfg_dir.path()),
        )
        .expect("detect swapped alice key");
        assert_eq!(
            detected_swap,
            vec![UntrustedRecipient {
                alias: "alice".to_string(),
                fingerprint: FP_ATTACKER_SWAP.to_string(),
            }]
        );

        // 6. Verify LF-only deterministic serialization and zero leftover temp files.
        let raw_bytes = fs::read(&saved_path).expect("read trusted.toml bytes");
        assert!(
            !raw_bytes.contains(&b'\r'),
            "trusted.toml must use LF-only line endings"
        );
        assert!(raw_bytes.ends_with(b"\n"));

        for entry in fs::read_dir(cfg_dir.path().join("envcrew")).expect("read envcrew dir") {
            let name = entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(
                !name.contains("envcrew-tmp"),
                "leftover temp file found: {name}"
            );
        }

        // 7. On Unix, verify `0o700` dir + `0o600` file, including atomic re-tightening from `0o644`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let dir_mode = fs::metadata(cfg_dir.path().join("envcrew"))
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "envcrew config dir must be 0o700");

            let file_mode = fs::metadata(&saved_path)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "trusted.toml must be 0o600");

            // Loosen to 0o644 and re-save; atomic rename of 0o600 temp file must restore 0o600.
            fs::set_permissions(&saved_path, fs::Permissions::from_mode(0o644))
                .expect("loosen permissions");
            let reloaded = load_trust_store(Some(cfg_dir.path())).expect("reload store");
            save_trust_store(&reloaded, Some(cfg_dir.path())).expect("re-save store");

            let tightened_mode = fs::metadata(&saved_path)
                .expect("tightened metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                tightened_mode, 0o600,
                "re-saving trusted.toml must restore 0o600"
            );
        }
    }

    #[test]
    fn resolve_config_dir_priority_order_is_deterministic() {
        let tmp = TempDir::new().expect("temp dir");
        assert_eq!(
            resolve_config_dir(Some(tmp.path())).expect("explicit config dir"),
            tmp.path()
        );
        assert!(matches!(
            resolve_config_dir(Some(Path::new(""))),
            Err(TrustError::NoConfigDir)
        ));

        // Absolute on every OS, unlike `/custom` on Windows.
        let custom = tmp.path().join("custom");
        let xdg = tmp.path().join("xdg");
        let default = tmp.path().join("default");
        let resolve = |env: &Path, xdg: &Path, default: &Path| {
            resolve_config_dir_from_sources(
                Some(env.as_os_str().to_owned()),
                Some(xdg.as_os_str().to_owned()),
                Some(default.to_path_buf()),
            )
        };
        let empty = Path::new("");

        // Priority: ENVCREW_CONFIG_DIR > XDG_CONFIG_HOME > platform default > NoConfigDir.
        assert_eq!(resolve(&custom, &xdg, &default).expect("env"), custom);
        assert_eq!(resolve(empty, &xdg, &default).expect("xdg"), xdg);
        assert_eq!(resolve(empty, empty, &default).expect("default"), default);
        assert!(matches!(
            resolve_config_dir_from_sources(None, None, None),
            Err(TrustError::NoConfigDir)
        ));

        // A relative folder would put the store inside the project.
        for relative in [".config", "./cfg", "../cfg"].map(Path::new) {
            assert!(matches!(
                resolve(relative, &xdg, &default),
                Err(TrustError::RelativeConfigDir(dir)) if dir == relative
            ));
            assert_eq!(resolve(empty, relative, &default).expect("skip"), default);
            assert!(matches!(
                resolve(empty, relative, relative),
                Err(TrustError::NoConfigDir)
            ));
        }
    }

    #[test]
    fn canonical_repo_key_normalizes_paths_and_windows_verbatim_prefixes() {
        let repo = TempDir::new().expect("temp repo");
        let direct = canonical_repo_key(repo.path()).expect("canonical direct");
        let with_dot = canonical_repo_key(&repo.path().join(".")).expect("canonical dot");
        assert_eq!(direct, with_dot);

        let missing = repo.path().join("does-not-exist");
        let err = canonical_repo_key(&missing).expect_err("missing repo must error");
        assert!(matches!(err, TrustError::CanonicalizeRepo { .. }));

        assert_eq!(
            normalize_canonical_key(r"\\?\C:\Users\alice\repo\"),
            r"C:\Users\alice\repo"
        );
        assert_eq!(normalize_canonical_key(r"\\?\C:\"), r"C:\");
        assert_eq!(
            normalize_canonical_key(r"\\?\UNC\srv\share\repo\"),
            r"\\srv\share\repo"
        );
        assert_eq!(normalize_canonical_key("/"), "/");
    }

    #[test]
    fn toml_parsing_handles_crlf_and_rejects_unsupported_version() {
        let crlf_v1 = "version = 1\r\n\r\n[repos.\"/repo\"]\r\ndev = [\"SHA256:abc\"]\r\n";
        let migrated = TrustStore::from_toml_str(crlf_v1).expect("migrate v1 CRLF");
        assert_eq!(migrated.version, CURRENT_TRUST_STORE_VERSION);
        assert!(migrated.repos["/repo"]["dev"]
            .legacy_fingerprints
            .contains("SHA256:abc"));

        let out = migrated.to_toml_string().expect("serialize LF");
        assert!(!out.contains('\r'));
        assert!(out.contains("version = 2"));

        let crlf_v2 = "version = 2\r\n\r\n[repos.\"/repo\".dev]\r\npinned_file = \".env\"\r\npinned_encrypted = \".env.enc\"\r\n\r\n[repos.\"/repo\".dev.recipients]\r\nalice = \"SHA256:abc\"\r\n";
        let parsed_v2 = TrustStore::from_toml_str(crlf_v2).expect("parse v2 CRLF");
        assert_eq!(parsed_v2.version, 2);
        assert_eq!(
            parsed_v2.repos["/repo"]["dev"]
                .recipients
                .get("alice")
                .map(String::as_str),
            Some("SHA256:abc")
        );

        let win_key = r"C:\Users\RUNNER~1\AppData\Local\Temp\.tmpRepo";
        let win_v1 = format!("version = 1\r\n\r\n[repos.{win_key:?}]\r\ndev = [{FP_ALICE:?}]\r\n");
        let win_migrated = TrustStore::from_toml_str(&win_v1).expect("migrate Windows key v1");
        assert!(win_migrated.repos[win_key]["dev"]
            .legacy_fingerprints
            .contains(FP_ALICE));
        let win_roundtrip =
            TrustStore::from_toml_str(&win_migrated.to_toml_string().expect("serialize win v2"))
                .expect("reparse win v2");
        assert_eq!(win_roundtrip, win_migrated);

        let future = TrustStore::from_toml_str("version = 99\n").expect_err("reject v99");
        assert!(matches!(
            future,
            TrustError::NewerVersion {
                found: 99,
                supported: 2
            }
        ));
        assert!(future.to_string().contains(crate::UPGRADE_GUIDE_URL));

        let v0 = TrustStore::from_toml_str("version = 0\n").expect_err("reject v0");
        assert!(matches!(
            v0,
            TrustError::UnsupportedVersion {
                found: 0,
                expected: 2
            }
        ));

        let bad = TrustStore::from_toml_str("version = \"SUPER_SECRET_TOKEN_VALUE\"\n")
            .expect_err("invalid version type");
        assert!(matches!(bad, TrustError::ParseError { .. }));
        assert!(
            !bad.to_string().contains("SUPER_SECRET_TOKEN_VALUE"),
            "INV-SEC-08: parse errors must never echo raw source values"
        );
    }

    #[test]
    fn record_empty_fingerprints_returns_path_without_creating_store() {
        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo = TempDir::new().expect("temp repo");

        let path = record_trusted_recipients(repo.path(), "dev", &[], Some(cfg_dir.path()))
            .expect("empty fingerprints");
        assert_eq!(path, cfg_dir.path().join("envcrew").join("trusted.toml"));
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_trusted_toml_and_symlinked_envcrew_dir() {
        use std::os::unix::fs::symlink;

        let cfg_dir = TempDir::new().expect("temp config dir");
        let outside = TempDir::new().expect("outside dir");
        let repo = TempDir::new().expect("temp repo");

        // Case 1: `<cfg>/envcrew/trusted.toml` is a symlink to an outside file.
        let app_dir = cfg_dir.path().join("envcrew");
        fs::create_dir_all(&app_dir).expect("mkdir envcrew");
        let target_file = outside.path().join("victim.toml");
        fs::write(&target_file, "version = 1\n").expect("write target");
        let store_link = app_dir.join("trusted.toml");
        symlink(&target_file, &store_link).expect("create file symlink");

        assert!(matches!(
            load_trust_store(Some(cfg_dir.path())),
            Err(TrustError::SymlinkDetected(_))
        ));
        assert!(matches!(
            save_trust_store(&TrustStore::default(), Some(cfg_dir.path())),
            Err(TrustError::SymlinkDetected(_))
        ));
        assert!(matches!(
            record_trusted_recipients(
                repo.path(),
                "dev",
                &[FP_ALICE.to_string()],
                Some(cfg_dir.path())
            ),
            Err(TrustError::SymlinkDetected(_))
        ));
        assert_eq!(
            fs::read_to_string(&target_file).expect("victim untouched"),
            "version = 1\n"
        );

        // Case 2: `<cfg>/envcrew` directory itself is a symlink.
        let cfg_dir_2 = TempDir::new().expect("temp config dir 2");
        let dir_link = cfg_dir_2.path().join("envcrew");
        symlink(outside.path(), &dir_link).expect("create dir symlink");

        assert!(matches!(
            load_trust_store(Some(cfg_dir_2.path())),
            Err(TrustError::SymlinkDetected(_))
        ));
        assert!(matches!(
            save_trust_store(&TrustStore::default(), Some(cfg_dir_2.path())),
            Err(TrustError::SymlinkDetected(_))
        ));
    }

    #[test]
    fn tc_15_01_v1_migration_and_atomic_upgrade_to_v2() {
        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo = TempDir::new().expect("temp repo");
        let repo_key = canonical_repo_key(repo.path()).expect("repo key");

        let app_dir = cfg_dir.path().join("envcrew");
        fs::create_dir_all(&app_dir).expect("mkdir envcrew");
        let store_path = app_dir.join("trusted.toml");
        let v1_toml =
            format!("version = 1\n\n[repos.{repo_key:?}]\ndev = [{FP_ALICE:?}, {FP_BOB:?}]\n");
        fs::write(&store_path, v1_toml).expect("write v1 trusted.toml");

        let loaded = load_trust_store(Some(cfg_dir.path())).expect("load v1 store");
        assert_eq!(loaded.version, 2);
        let rec = &loaded.repos[&repo_key]["dev"];
        assert!(rec.recipients.is_empty());
        assert!(rec.legacy_fingerprints.contains(FP_ALICE));
        assert!(rec.legacy_fingerprints.contains(FP_BOB));

        let current_paths = (Path::new(".env"), Path::new(".env.enc"));
        let report = audit_env_trust(
            repo.path(),
            "dev",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            current_paths,
            Some(cfg_dir.path()),
        )
        .expect("audit v1 store");
        assert!(report.has_legacy_fingerprints);
        assert!(!report.has_recipient_changes());
        assert!(!report.has_unapproved_changes());
        assert_eq!(
            report.diffs,
            vec![
                RecipientTrustDiff::Unchanged {
                    alias: "alice".to_string(),
                    fingerprint: FP_ALICE.to_string(),
                },
                RecipientTrustDiff::Unchanged {
                    alias: "bob".to_string(),
                    fingerprint: FP_BOB.to_string(),
                },
            ]
        );

        // Saving promotes legacy fingerprints into alias-bound v2 entries.
        record_trusted_env(
            repo.path(),
            "dev",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            current_paths,
            Some(cfg_dir.path()),
        )
        .expect("upgrade v1 to v2");

        let raw_upgraded = fs::read_to_string(&store_path).expect("read upgraded trusted.toml");
        assert!(raw_upgraded.contains("version = 2"));
        assert!(!raw_upgraded.contains("legacy_fingerprints"));
        assert!(!raw_upgraded.contains('\r'));

        let post_report = audit_env_trust(
            repo.path(),
            "dev",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            current_paths,
            Some(cfg_dir.path()),
        )
        .expect("audit upgraded v2 store");
        assert!(!post_report.has_legacy_fingerprints);
        assert!(!post_report.has_unapproved_changes());
        assert!(post_report.had_prior_record);
        assert_eq!(post_report.pinned_file, Some(PathBuf::from(".env")));
        assert_eq!(
            post_report.pinned_encrypted,
            Some(PathBuf::from(".env.enc"))
        );
        assert!(post_report.allowed_signers.is_empty());
        assert!(!post_report.require_signature);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&store_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "upgraded trusted.toml must remain 0o600");
        }
    }

    #[test]
    fn tc_15_01_audit_classifies_unchanged_new_key_changed_and_removed() {
        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo = TempDir::new().expect("temp repo");
        let paths = (Path::new(".env.prod"), Path::new(".env.prod.enc"));

        // 1. Fresh repo/env classifies all recipients as New with no path changes.
        let initial = vec![pair("alice", FP_ALICE), pair("bob", FP_BOB)];
        let fresh_report =
            audit_env_trust(repo.path(), "prod", &initial, paths, Some(cfg_dir.path()))
                .expect("audit fresh");
        assert!(fresh_report.has_recipient_changes());
        assert!(fresh_report.has_unapproved_changes());
        assert!(!fresh_report.has_legacy_fingerprints);
        assert!(!fresh_report.had_prior_record);
        assert_eq!(fresh_report.pinned_file, None);
        assert_eq!(fresh_report.pinned_encrypted, None);
        assert!(fresh_report.allowed_signers.is_empty());
        assert!(!fresh_report.require_signature);
        assert!(fresh_report.path_changes.is_empty());
        assert_eq!(
            fresh_report.diffs,
            vec![
                RecipientTrustDiff::New {
                    alias: "alice".to_string(),
                    fingerprint: FP_ALICE.to_string(),
                },
                RecipientTrustDiff::New {
                    alias: "bob".to_string(),
                    fingerprint: FP_BOB.to_string(),
                },
            ]
        );

        // 2. Record initial trust + signer metadata to verify signer policy preservation.
        record_trusted_env(repo.path(), "prod", &initial, paths, Some(cfg_dir.path()))
            .expect("record initial");
        let repo_key = canonical_repo_key(repo.path()).expect("repo key");
        let mut store = load_trust_store(Some(cfg_dir.path())).expect("load");
        let rec = store
            .repos
            .get_mut(&repo_key)
            .and_then(|m| m.get_mut("prod"))
            .expect("prod record");
        rec.allowed_signers.insert(FP_ALICE.to_string());
        rec.allowed_signers.insert("SHA256:ci-signer".to_string());
        rec.require_signature = true;
        save_trust_store(&store, Some(cfg_dir.path())).expect("save signer metadata");

        // 3. Audit mixed diff: alice=KeyChanged, carol=New, bob=Removed.
        let mutated = vec![
            pair("alice", FP_ATTACKER_SWAP),
            pair("carol", FP_LEAD_INJECTED),
        ];
        let diff_report =
            audit_env_trust(repo.path(), "prod", &mutated, paths, Some(cfg_dir.path()))
                .expect("audit mixed diff");
        assert!(diff_report.has_recipient_changes());
        assert!(diff_report.has_unapproved_changes());
        assert!(diff_report.had_prior_record);
        assert_eq!(diff_report.pinned_file, Some(PathBuf::from(".env.prod")));
        assert_eq!(
            diff_report.pinned_encrypted,
            Some(PathBuf::from(".env.prod.enc"))
        );
        assert!(diff_report.allowed_signers.contains(FP_ALICE));
        assert!(diff_report.require_signature);
        assert_eq!(
            diff_report.diffs,
            vec![
                RecipientTrustDiff::KeyChanged {
                    alias: "alice".to_string(),
                    old_fingerprint: FP_ALICE.to_string(),
                    new_fingerprint: FP_ATTACKER_SWAP.to_string(),
                },
                RecipientTrustDiff::New {
                    alias: "carol".to_string(),
                    fingerprint: FP_LEAD_INJECTED.to_string(),
                },
                RecipientTrustDiff::Removed {
                    alias: "bob".to_string(),
                    old_fingerprint: FP_BOB.to_string(),
                },
            ]
        );

        // 4. Approved record_trusted_env replaces rotated key, prunes bob, and preserves the signer
        //    policy while withdrawing signing rights from the rotated-out key (`FEAT-16`).
        record_trusted_env(repo.path(), "prod", &mutated, paths, Some(cfg_dir.path()))
            .expect("record approved state");
        let after = load_trust_store(Some(cfg_dir.path())).expect("reload");
        let after_rec = &after.repos[&repo_key]["prod"];
        assert_eq!(
            after_rec.recipients.get("alice").map(String::as_str),
            Some(FP_ATTACKER_SWAP)
        );
        assert_eq!(
            after_rec.recipients.get("carol").map(String::as_str),
            Some(FP_LEAD_INJECTED)
        );
        assert!(!after_rec.recipients.contains_key("bob"));
        assert_eq!(
            after_rec.allowed_signers,
            BTreeSet::from(["SHA256:ci-signer".to_string()])
        );
        assert!(after_rec.require_signature);
    }

    #[test]
    fn tc_15_01_path_change_detection_and_normalize_rel_path() {
        assert_eq!(
            normalize_rel_path(Path::new("./.env")),
            PathBuf::from(".env")
        );
        assert_eq!(
            normalize_rel_path(Path::new(r".\.env")),
            PathBuf::from(".env")
        );
        assert_eq!(
            normalize_rel_path(Path::new(r"apps\api\.env.staging")),
            PathBuf::from("apps/api/.env.staging")
        );
        assert_eq!(
            normalize_rel_path(Path::new("./apps/./api/.env.staging")),
            PathBuf::from("apps/api/.env.staging")
        );

        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo = TempDir::new().expect("temp repo");

        // Unpinned repo/env returns empty path changes (zero-friction CI).
        let unpinned = check_pinned_paths(
            repo.path(),
            "dev",
            (Path::new(".env"), Path::new(".env.enc")),
            Some(cfg_dir.path()),
        )
        .expect("check unpinned");
        assert!(unpinned.is_empty());

        record_trusted_env(
            repo.path(),
            "dev",
            &[pair("alice", FP_ALICE)],
            (
                Path::new("./apps/api/.env"),
                Path::new(r"apps\api\.env.enc"),
            ),
            Some(cfg_dir.path()),
        )
        .expect("record normalized paths");

        // Equivalent normalized paths (`./` vs none, `\` vs `/`) report zero changes.
        let equivalent = check_pinned_paths(
            repo.path(),
            "dev",
            (
                Path::new(r"apps\api\.env"),
                Path::new("./apps/api/.env.enc"),
            ),
            Some(cfg_dir.path()),
        )
        .expect("equivalent paths");
        assert!(equivalent.is_empty());

        // Mutated file or encrypted path triggers PathChange.
        let changed_report = audit_env_trust(
            repo.path(),
            "dev",
            &[pair("alice", FP_ALICE)],
            (
                Path::new("apps/web/.env"),
                Path::new("apps/api/.env.other.enc"),
            ),
            Some(cfg_dir.path()),
        )
        .expect("audit path changes");
        assert!(!changed_report.has_recipient_changes());
        assert!(changed_report.has_unapproved_changes());
        assert_eq!(
            changed_report.path_changes,
            vec![
                PathChange {
                    field: "file",
                    pinned: PathBuf::from("apps/api/.env"),
                    current: PathBuf::from("apps/web/.env"),
                },
                PathChange {
                    field: "encrypted",
                    pinned: PathBuf::from("apps/api/.env.enc"),
                    current: PathBuf::from("apps/api/.env.other.enc"),
                },
            ]
        );
    }

    #[test]
    fn tc_15_01_revoke_trusted_recipient_scopes_and_missing_store() {
        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo_a = TempDir::new().expect("temp repo A");
        let repo_b = TempDir::new().expect("temp repo B");

        // 1. Missing trusted.toml returns Ok(false) and does not create the file.
        let revoked_missing =
            revoke_trusted_recipient(repo_a.path(), "bob", Some("dev"), Some(cfg_dir.path()))
                .expect("revoke on missing store");
        assert!(!revoked_missing);
        assert!(!trust_store_path(Some(cfg_dir.path()))
            .expect("path")
            .exists());

        // 2. Seed (repo_a, dev), (repo_a, prod), and (repo_b, dev).
        let dev_paths = (Path::new(".env"), Path::new(".env.enc"));
        let prod_paths = (Path::new(".env.prod"), Path::new(".env.prod.enc"));
        record_trusted_env(
            repo_a.path(),
            "dev",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            dev_paths,
            Some(cfg_dir.path()),
        )
        .expect("seed repo_a dev");
        record_trusted_env(
            repo_a.path(),
            "prod",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            prod_paths,
            Some(cfg_dir.path()),
        )
        .expect("seed repo_a prod");
        record_trusted_env(
            repo_b.path(),
            "dev",
            &[pair("bob", FP_BOB)],
            dev_paths,
            Some(cfg_dir.path()),
        )
        .expect("seed repo_b dev");

        // 3. Revoke bob in (repo_a, dev) only -> prod and repo_b untouched; pinned paths preserved.
        assert!(
            revoke_trusted_recipient(repo_a.path(), "bob", Some("dev"), Some(cfg_dir.path()))
                .expect("revoke dev")
        );
        assert!(
            !revoke_trusted_recipient(repo_a.path(), "bob", Some("dev"), Some(cfg_dir.path()))
                .expect("second revoke is no-op")
        );

        let dev_audit = audit_env_trust(
            repo_a.path(),
            "dev",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            dev_paths,
            Some(cfg_dir.path()),
        )
        .expect("audit repo_a dev");
        assert_eq!(
            dev_audit.diffs,
            vec![
                RecipientTrustDiff::Unchanged {
                    alias: "alice".to_string(),
                    fingerprint: FP_ALICE.to_string(),
                },
                RecipientTrustDiff::New {
                    alias: "bob".to_string(),
                    fingerprint: FP_BOB.to_string(),
                },
            ]
        );
        assert!(
            check_pinned_paths(repo_a.path(), "dev", dev_paths, Some(cfg_dir.path()))
                .expect("pinned paths still present")
                .is_empty()
        );

        let prod_audit = audit_env_trust(
            repo_a.path(),
            "prod",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            prod_paths,
            Some(cfg_dir.path()),
        )
        .expect("audit repo_a prod");
        assert!(!prod_audit.has_unapproved_changes());

        // 4. Revoke alice with `--all` (env_opt = None) across repo_a; repo_b untouched.
        assert!(
            revoke_trusted_recipient(repo_a.path(), "alice", None, Some(cfg_dir.path()))
                .expect("revoke all")
        );
        let prod_after_all = audit_env_trust(
            repo_a.path(),
            "prod",
            &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
            prod_paths,
            Some(cfg_dir.path()),
        )
        .expect("audit repo_a prod after --all");
        assert_eq!(
            prod_after_all.diffs,
            vec![
                RecipientTrustDiff::New {
                    alias: "alice".to_string(),
                    fingerprint: FP_ALICE.to_string(),
                },
                RecipientTrustDiff::Unchanged {
                    alias: "bob".to_string(),
                    fingerprint: FP_BOB.to_string(),
                },
            ]
        );
        let repo_b_audit = audit_env_trust(
            repo_b.path(),
            "dev",
            &[pair("bob", FP_BOB)],
            dev_paths,
            Some(cfg_dir.path()),
        )
        .expect("audit repo_b");
        assert!(!repo_b_audit.has_unapproved_changes());

        // 5. Revoke legacy v1 fingerprint via revoke_trusted_recipient_with_fingerprint.
        let repo_c = TempDir::new().expect("temp repo C");
        let repo_c_key = canonical_repo_key(repo_c.path()).expect("repo_c key");
        let store_path = trust_store_path(Some(cfg_dir.path())).expect("store path");
        let v1 = format!("version = 1\n\n[repos.{repo_c_key:?}]\ndev = [{FP_BOB:?}]\n");
        fs::write(&store_path, v1).expect("write v1 store");

        assert!(revoke_trusted_recipient_with_fingerprint(
            repo_c.path(),
            "bob",
            Some(FP_BOB),
            Some("dev"),
            Some(cfg_dir.path()),
        )
        .expect("revoke v1 legacy fingerprint"));
        let after_v1_revoke = audit_env_trust(
            repo_c.path(),
            "dev",
            &[pair("bob", FP_BOB)],
            dev_paths,
            Some(cfg_dir.path()),
        )
        .expect("audit repo_c");
        assert_eq!(
            after_v1_revoke.diffs,
            vec![RecipientTrustDiff::New {
                alias: "bob".to_string(),
                fingerprint: FP_BOB.to_string(),
            }]
        );
    }

    #[test]
    fn revoke_alias_returns_the_records_that_were_saved() {
        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo = TempDir::new().expect("temp repo");
        let config_dir = Some(cfg_dir.path());
        let revoke = || revoke_alias(repo.path(), "bob", None, None, config_dir).expect("revoke");
        assert_eq!(revoke(), (false, BTreeMap::new()));

        for env in ["dev", "prod"] {
            record_trusted_env(
                repo.path(),
                env,
                &[pair("alice", FP_ALICE), pair("bob", FP_BOB)],
                (Path::new(".env"), Path::new(".env.enc")),
                config_dir,
            )
            .expect("record");
        }
        for expected_change in [true, false] {
            let (changed, records) = revoke();
            assert_eq!(changed, expected_change);
            assert_eq!(records.len(), 2);
            assert!(records.values().all(|r| !r.recipients.contains_key("bob")));
            assert_eq!(
                records,
                load_local_records(repo.path(), config_dir).expect("load")
            );
        }
    }

    #[test]
    fn tc_15_01_upsert_trusted_env_preserves_existing_diverging_pinned_paths() {
        let cfg_dir = TempDir::new().expect("temp config dir");
        let repo = TempDir::new().expect("temp repo");
        let safe_paths = (Path::new(".env"), Path::new(".env.enc"));
        let diverging_paths = (Path::new("evil/.env"), Path::new("evil/.env.enc"));

        // First upsert pins initial recipient and paths.
        upsert_trusted_env(
            repo.path(),
            "dev",
            &[pair("alice", FP_ALICE)],
            safe_paths,
            Some(cfg_dir.path()),
        )
        .expect("initial upsert");

        // Second upsert adds bob but MUST preserve already-pinned `.env` / `.env.enc`.
        upsert_trusted_env(
            repo.path(),
            "dev",
            &[pair("bob", FP_BOB)],
            diverging_paths,
            Some(cfg_dir.path()),
        )
        .expect("second upsert");

        let repo_key = canonical_repo_key(repo.path()).expect("repo key");
        let store = load_trust_store(Some(cfg_dir.path())).expect("load");
        let rec = &store.repos[&repo_key]["dev"];
        assert_eq!(
            rec.recipients.get("alice").map(String::as_str),
            Some(FP_ALICE)
        );
        assert_eq!(rec.recipients.get("bob").map(String::as_str), Some(FP_BOB));
        assert_eq!(rec.pinned_file, Some(PathBuf::from(".env")));
        assert_eq!(rec.pinned_encrypted, Some(PathBuf::from(".env.enc")));

        // Diverging paths in `.envcrew.toml` are still flagged by check_pinned_paths.
        let path_changes =
            check_pinned_paths(repo.path(), "dev", diverging_paths, Some(cfg_dir.path()))
                .expect("check diverging paths");
        assert_eq!(path_changes.len(), 2);
    }

    // TC-11-01
    #[test]
    fn concurrent_updates_are_all_kept() {
        let cfg_dir = TempDir::new().expect("cfg");
        let repo = TempDir::new().expect("repo");
        std::thread::scope(|scope| {
            for writer in 0..8 {
                let (cfg_dir, repo) = (&cfg_dir, &repo);
                scope.spawn(move || {
                    for round in 0..5 {
                        upsert_trusted_env(
                            repo.path(),
                            "dev",
                            &[pair(&format!("w{writer}-{round}"), FP_ALICE)],
                            (Path::new(".env"), Path::new(".env.enc")),
                            Some(cfg_dir.path()),
                        )
                        .expect("upsert");
                    }
                });
            }
        });
        let records = load_local_records(repo.path(), Some(cfg_dir.path())).expect("load");
        assert_eq!(records["dev"].recipients.len(), 40);
    }

    // TC-11-01
    #[test]
    fn config_lock_is_per_project_and_outside_the_repository() {
        let cfg_dir = TempDir::new().expect("cfg");
        let cfg = Some(cfg_dir.path());
        let repo = TempDir::new().expect("repo");
        let other = TempDir::new().expect("other repo");

        let held = ConfigLock::acquire(repo.path(), cfg).expect("first");
        // Another path to the same folder shares the lock.
        let Err(err) =
            ConfigLock::acquire_within(&repo.path().join("."), cfg, Duration::from_millis(30))
        else {
            panic!("a held config lock must not be acquired");
        };
        assert!(
            matches!(&err, TrustError::ConfigLocked(path) if path.ends_with(".envcrew.toml")),
            "{err:?}"
        );
        // Neither another project nor the trust store waits for it.
        ConfigLock::acquire_within(other.path(), cfg, Duration::ZERO).expect("other project");
        StoreLock::acquire_within(cfg, Duration::ZERO).expect("trust store");

        // Nothing that could be committed is left in the repository.
        assert_eq!(fs::read_dir(repo.path()).expect("read repo").count(), 0);
        let lock_files: Vec<String> = fs::read_dir(cfg_dir.path().join(ENVCREW_APP_DIR_NAME))
            .expect("read app dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.starts_with(CONFIG_LOCK_PREFIX))
            .collect();
        assert_eq!(lock_files.len(), 2, "{lock_files:?}");

        drop(held);
        ConfigLock::acquire_within(repo.path(), cfg, Duration::ZERO).expect("released");
    }

    #[cfg(unix)]
    #[test]
    fn config_lock_explains_a_folder_that_cannot_be_written() {
        use std::os::unix::fs::PermissionsExt;
        let cfg_dir = TempDir::new().expect("cfg");
        let repo = TempDir::new().expect("repo");
        let app_dir = cfg_dir.path().join(ENVCREW_APP_DIR_NAME);
        fs::create_dir_all(&app_dir).expect("app dir");
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o500)).expect("chmod");
        let root = fs::write(app_dir.join("probe"), "").is_ok();
        let result = ConfigLock::acquire(repo.path(), Some(cfg_dir.path()));
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700)).expect("chmod back");
        if root {
            return; // Permissions do not apply to root.
        }
        let Err(err) = result else {
            panic!("a lock file that cannot be created must be an error");
        };
        assert!(
            matches!(&err, TrustError::ConfigLockUnavailable { folder, .. } if *folder == app_dir),
            "{err:?}"
        );
        let message = err.to_string();
        assert!(message.contains("nothing was changed"), "{message}");
        assert!(message.contains(ENVCREW_CONFIG_DIR_VAR), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn config_lock_refuses_a_symlinked_lock_file() {
        let cfg_dir = TempDir::new().expect("cfg");
        let repo = TempDir::new().expect("repo");
        let app_dir = cfg_dir.path().join(ENVCREW_APP_DIR_NAME);
        fs::create_dir_all(&app_dir).expect("app dir");
        let victim = cfg_dir.path().join("victim");
        fs::write(&victim, "keep").expect("victim");
        let name = config_lock_name(repo.path()).expect("name");
        std::os::unix::fs::symlink(&victim, app_dir.join(name)).expect("symlink");

        let Err(err) = ConfigLock::acquire(repo.path(), Some(cfg_dir.path())) else {
            panic!("a symlinked lock file must be refused");
        };
        assert!(matches!(err, TrustError::SymlinkDetected(_)), "{err:?}");
        assert_eq!(fs::read_to_string(&victim).expect("read"), "keep");
    }

    #[test]
    fn lock_wait_is_limited_and_ends_with_the_holder() {
        let cfg_dir = TempDir::new().expect("cfg");
        let cfg = Some(cfg_dir.path());
        let held = StoreLock::acquire(cfg).expect("first");
        let Err(err) = StoreLock::acquire_within(cfg, Duration::from_millis(30)) else {
            panic!("a held lock must not be acquired");
        };
        assert!(matches!(err, TrustError::Locked(_)), "{err:?}");
        // Reading never waits.
        load_trust_store(cfg).expect("load");
        drop(held);
        StoreLock::acquire_within(cfg, Duration::ZERO).expect("released");
    }

    // TC-17-01
    #[cfg(unix)]
    #[test]
    fn updates_without_changes_need_no_write_access() {
        use std::os::unix::fs::PermissionsExt;

        let cfg_dir = TempDir::new().expect("cfg");
        let repo = TempDir::new().expect("repo");
        let cfg = Some(cfg_dir.path());
        let keys = ["DB_PASSWORD".to_string()];
        remember_local_keys(repo.path(), "dev", &keys, &[], cfg).expect("first");

        let app_dir = cfg_dir.path().join("envcrew");
        let lock_file = app_dir.join(LOCK_FILE_NAME);
        fs::remove_file(&lock_file).expect("remove lock file");
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o500)).expect("chmod");
        let unchanged = remember_local_keys(repo.path(), "dev", &keys, &[], cfg);
        fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700)).expect("chmod back");
        unchanged.expect("no change");
        assert!(!lock_file.exists());
    }

    #[test]
    fn repo_id_and_verified_version_round_trip_and_validation() {
        let cfg_dir = TempDir::new().expect("cfg");
        let repo = TempDir::new().expect("repo");
        let cfg = Some(cfg_dir.path());
        let id1 = "a1b2c3d4e5f6g7h8i9j0k1l2m3";
        let id2 = "z9y8x7w6v5u4t3s2r1q0p9o8n7";
        let sha_a = "0".repeat(64);
        let sha_b = "a".repeat(64);

        assert_eq!(load_trusted_repo_id(repo.path(), cfg).expect("load"), None);
        record_trusted_repo_id(repo.path(), id1, cfg).expect("record id1");
        assert_eq!(
            load_trusted_repo_id(repo.path(), cfg).expect("load"),
            Some(id1.to_string())
        );

        record_verified_version(repo.path(), "prod", 2, &sha_a, cfg).expect("record v2");
        assert_eq!(
            load_verified_version(repo.path(), "prod", cfg).expect("load v2"),
            Some(VerifiedVersionRecord {
                version: 2,
                ciphertext_sha256: sha_a.clone()
            })
        );
        // Never lowers or overwrites same version with different hash.
        record_verified_version(repo.path(), "prod", 1, &sha_b, cfg).expect("ignore lower");
        record_verified_version(repo.path(), "prod", 2, &sha_b, cfg).expect("ignore equal");
        assert_eq!(
            load_verified_version(repo.path(), "prod", cfg).expect("still v2"),
            Some(VerifiedVersionRecord {
                version: 2,
                ciphertext_sha256: sha_a.clone()
            })
        );

        // Audit report tracks repo_id_status and last_verified_version without altering has_unapproved_changes.
        let report_new_env = audit_env_trust_with_repo_id(
            repo.path(),
            "prod",
            Some(id1),
            &[],
            (Path::new(".env.prod"), Path::new(".env.prod.enc")),
            cfg,
        )
        .expect("audit");
        assert_eq!(
            report_new_env.repo_id_status,
            RepoIdTrustStatus::Matched(id1.to_string())
        );
        assert_eq!(report_new_env.last_verified_version, Some(2));
        assert!(!report_new_env.has_unapproved_changes());
        assert!(!report_new_env.has_unapproved_repo_id());

        let report_changed = audit_env_trust_with_repo_id(
            repo.path(),
            "prod",
            Some(id2),
            &[],
            (Path::new(".env.prod"), Path::new(".env.prod.enc")),
            cfg,
        )
        .expect("audit changed");
        assert_eq!(
            report_changed.repo_id_status,
            RepoIdTrustStatus::Changed {
                trusted: id1.to_string(),
                current: id2.to_string()
            }
        );
        assert!(!report_changed.has_unapproved_changes());
        assert!(report_changed.has_unapproved_repo_id());
        assert!(report_changed.has_any_unapproved_changes());

        // Reset version allows lowering explicitly.
        reset_verified_version(repo.path(), "prod", 1, &sha_b, cfg).expect("reset v1");
        assert_eq!(
            load_verified_version(repo.path(), "prod", cfg).expect("load v1"),
            Some(VerifiedVersionRecord {
                version: 1,
                ciphertext_sha256: sha_b.clone()
            })
        );

        // Changing repo_id resets last_verified across all envs.
        record_trusted_repo_id(repo.path(), id2, cfg).expect("change id");
        assert_eq!(
            load_verified_version(repo.path(), "prod", cfg).expect("cleared"),
            None
        );

        // Clearing repo_id also resets last_verified.
        record_verified_version(repo.path(), "prod", 3, &sha_a, cfg).expect("v3");
        assert!(clear_trusted_repo_id(repo.path(), cfg).expect("clear"));
        assert_eq!(load_trusted_repo_id(repo.path(), cfg).expect("none"), None);
        assert_eq!(
            load_verified_version(repo.path(), "prod", cfg).expect("cleared2"),
            None
        );

        // Invalid entries in trusted.toml are rejected on load.
        let store_path = trust_store_path(cfg).expect("path");
        fs::write(
            &store_path,
            "version = 2\n\n[repo_ids]\n\"/tmp/a\" = \"bad:id\"\n",
        )
        .expect("write bad repo_id");
        assert!(matches!(
            load_trust_store(cfg),
            Err(TrustError::InvalidRepoId(_))
        ));

        fs::write(
            &store_path,
            format!("version = 2\n\n[repos.\"/tmp/a\".prod.last_verified]\nversion = 0\nciphertext_sha256 = \"{sha_a}\"\n"),
        )
        .expect("write bad version 0");
        assert!(matches!(
            load_trust_store(cfg),
            Err(TrustError::InvalidVerifiedVersion { .. })
        ));

        fs::write(
            &store_path,
            format!("version = 2\n\n[repos.\"/tmp/a\".prod.last_verified]\nversion = {}\nciphertext_sha256 = \"{sha_a}\"\n", u64::MAX),
        )
        .expect("write bad version max");
        assert!(matches!(
            load_trust_store(cfg),
            Err(TrustError::InvalidVerifiedVersion { .. })
        ));

        fs::write(
            &store_path,
            "version = 2\n\n[repos.\"/tmp/a\".prod.last_verified]\nversion = 1\nciphertext_sha256 = \"not-hex\"\n",
        )
        .expect("write bad sha");
        assert!(matches!(
            load_trust_store(cfg),
            Err(TrustError::InvalidVerifiedVersion { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn redirected_repo_policy_detects_symlinked_repo_id_and_version() {
        let cfg_dir = TempDir::new().expect("cfg");
        let root = TempDir::new().expect("root");
        let real_dir = root.path().join("real");
        let other_dir = root.path().join("other");
        fs::create_dir_all(&real_dir).expect("mkdir");
        fs::create_dir_all(&other_dir).expect("mkdir");
        let cfg = Some(cfg_dir.path());
        let id = "a1b2c3d4e5f6g7h8i9j0k1l2m3";

        let other_key = canonical_repo_key(&other_dir).expect("other key");
        record_trusted_repo_id(&other_dir, id, cfg).expect("record other");
        fs::remove_dir_all(&other_dir).expect("rm other");
        std::os::unix::fs::symlink(&real_dir, &other_dir).expect("symlink");

        let found = redirected_repo_policy(&real_dir, "prod", cfg)
            .expect("redirect check")
            .expect("should detect");
        assert_eq!(found, other_key);

        let forgotten = forget_redirected_repo_policies(&real_dir, "prod", cfg).expect("forget");
        assert_eq!(forgotten.len(), 1);
        assert_eq!(
            redirected_repo_policy(&real_dir, "prod", cfg).expect("cleared"),
            None
        );
    }

    #[test]
    fn tc_105_audit_report_tracks_allow_unsigned_and_resets_on_tighten() {
        let cfg_dir = TempDir::new().expect("cfg");
        let repo = TempDir::new().expect("repo");
        let cfg = Some(cfg_dir.path());
        let paths = (Path::new(".env.prod"), Path::new(".env.prod.enc"));
        let recipients = vec![("alice".to_string(), "SHA256:alice".to_string())];

        let initial =
            audit_env_trust_with_repo_id(repo.path(), "prod", None, &recipients, paths, cfg)
                .expect("initial audit");
        assert!(!initial.allow_unsigned);

        clear_signer_policy(repo.path(), "prod", cfg).expect("allow unsigned");
        let allowed =
            audit_env_trust_with_repo_id(repo.path(), "prod", None, &recipients, paths, cfg)
                .expect("allowed audit");
        assert!(allowed.allow_unsigned);

        // `record_trusted_env` preserves `allow_unsigned`.
        record_trusted_env(repo.path(), "prod", &recipients, paths, cfg).expect("record trusted");
        let preserved =
            audit_env_trust_with_repo_id(repo.path(), "prod", None, &recipients, paths, cfg)
                .expect("preserved audit");
        assert!(preserved.allow_unsigned);

        // `tighten_signer_policy` resets `allow_unsigned` to false.
        let signers = BTreeSet::from(["SHA256:alice".to_string()]);
        tighten_signer_policy(repo.path(), "prod", true, &signers, cfg).expect("tighten");
        let tightened =
            audit_env_trust_with_repo_id(repo.path(), "prod", None, &recipients, paths, cfg)
                .expect("tightened audit");
        assert!(!tightened.allow_unsigned);
    }
}
