//! Local out-of-repo recipient fingerprint trust store (`FEAT-11` / `TASK-11-01`).
//!
//! Remediates silent recipient injection in `.envlock.toml` by persisting
//! user-approved `SHA256:...` recipient fingerprints outside Git control at
//! `<config_dir>/envlock/trusted.toml`, keyed by canonical repository root path
//! and environment name.
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-03`: Zero network I/O; validates pinned recipient fingerprints
//!   against out-of-repo local TOFU state before `envlock lock` encrypts secrets.
//! - `INV-SEC-04`: Zero shelling out to external binaries.
//! - `INV-SEC-05`: Creates `<config_dir>/envlock` with `0o700` and writes
//!   `trusted.toml` atomically via a `create_new(true)` sibling temp file with
//!   `0o600` permissions on Unix (`#[cfg(unix)]`), refusing symlinks.
//! - `INV-SEC-07`: Zero telemetry.
//! - `INV-SEC-08`: Never echoes arbitrary raw TOML values on parse failure.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Environment variable overriding the base configuration directory for
/// `trusted.toml` (`<ENVLOCK_CONFIG_DIR>/envlock/trusted.toml`).
pub const ENVLOCK_CONFIG_DIR_VAR: &str = "ENVLOCK_CONFIG_DIR";

/// Current schema version for `trusted.toml`.
pub const CURRENT_TRUST_STORE_VERSION: u32 = 1;

/// Subdirectory inside the user config directory owned by `envlock`.
const ENVLOCK_APP_DIR_NAME: &str = "envlock";

/// File name of the local recipient fingerprint trust store.
const TRUST_STORE_FILE_NAME: &str = "trusted.toml";

/// Monotonic counter combined with PID for unique sibling temp filenames.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Typed errors for local trust-store resolution, parsing, symlink checks, and
/// atomic persistence.
#[derive(Debug, Error)]
pub enum TrustError {
    #[error(
        "could not determine user configuration directory (set `{ENVLOCK_CONFIG_DIR_VAR}` or `XDG_CONFIG_HOME`)"
    )]
    NoConfigDir,
    #[error("refusing to access trust store through symlink `{}`", .0.display())]
    SymlinkDetected(PathBuf),
    #[error(
        "unsupported `trusted.toml` version {found} (this envlock supports version {expected})"
    )]
    UnsupportedVersion { found: u32, expected: u32 },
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
    #[error("I/O error on trust store: {0}")]
    Io(#[from] std::io::Error),
}

/// A recipient configured in `.envlock.toml` whose `SHA256:...` fingerprint has
/// not yet been approved in the local trust store for `(repo, env)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedRecipient {
    pub alias: String,
    pub fingerprint: String,
}

fn default_version() -> u32 {
    CURRENT_TRUST_STORE_VERSION
}

/// Deterministic schema for `<config_dir>/envlock/trusted.toml`.
///
/// Maps `canonical_repo_key -> env_name -> sorted set of approved "SHA256:..." fingerprints`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustStore {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub repos: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self {
            version: CURRENT_TRUST_STORE_VERSION,
            repos: BTreeMap::new(),
        }
    }
}

/// Minimal probe parsed first so future schema versions report
/// [`TrustError::UnsupportedVersion`] instead of a generic field error.
#[derive(Deserialize)]
struct VersionProbe {
    #[serde(default = "default_version")]
    version: u32,
}

impl TrustStore {
    /// Parse and validate `trusted.toml` content (accepting LF or CRLF).
    pub fn from_toml_str(text: &str) -> Result<Self, TrustError> {
        let normalized = normalize_lf(text);
        let probe: VersionProbe =
            toml::from_str(&normalized).map_err(|err| parse_error(&normalized, &err))?;
        if probe.version != CURRENT_TRUST_STORE_VERSION {
            return Err(TrustError::UnsupportedVersion {
                found: probe.version,
                expected: CURRENT_TRUST_STORE_VERSION,
            });
        }
        toml::from_str(&normalized).map_err(|err| parse_error(&normalized, &err))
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
}

/// Resolve the base user configuration directory for `envlock`'s local trust
/// store (`<resolved>/envlock/trusted.toml`).
///
/// Priority order:
/// 1. `explicit` (`Some(path)`) when passed directly by callers or tests.
/// 2. `ENVLOCK_CONFIG_DIR` environment variable when set and non-empty.
/// 3. On Unix (`#[cfg(unix)]`), `XDG_CONFIG_HOME` when set and non-empty
///    (keeping CLI behavior consistent across Linux and macOS), else
///    [`dirs::config_dir`]. On non-Unix targets, [`dirs::config_dir`].
/// 4. [`TrustError::NoConfigDir`] if none is available.
pub fn resolve_config_dir(explicit: Option<&Path>) -> Result<PathBuf, TrustError> {
    if let Some(dir) = explicit {
        if dir.as_os_str().is_empty() {
            return Err(TrustError::NoConfigDir);
        }
        return Ok(dir.to_path_buf());
    }

    let env_override = std::env::var_os(ENVLOCK_CONFIG_DIR_VAR);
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
        return Ok(PathBuf::from(val));
    }
    if let Some(val) = xdg_override.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(val));
    }
    if let Some(dir) = platform_default.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(dir);
    }
    Err(TrustError::NoConfigDir)
}

/// Resolve `<config_dir>/envlock/trusted.toml`.
pub fn trust_store_path(config_dir: Option<&Path>) -> Result<PathBuf, TrustError> {
    let base = resolve_config_dir(config_dir)?;
    Ok(base.join(ENVLOCK_APP_DIR_NAME).join(TRUST_STORE_FILE_NAME))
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

/// Load `<config_dir>/envlock/trusted.toml`, returning an empty version-1
/// [`TrustStore`] when the file does not exist yet.
///
/// Refuses symlinks on both `<config_dir>/envlock` and `trusted.toml`.
pub fn load_trust_store(config_dir: Option<&Path>) -> Result<TrustStore, TrustError> {
    let base_dir = resolve_config_dir(config_dir)?;
    let app_dir = base_dir.join(ENVLOCK_APP_DIR_NAME);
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

/// Atomically write `store` to `<config_dir>/envlock/trusted.toml` with LF
/// line endings and `0o600` permissions on Unix (`#[cfg(unix)]`).
///
/// Refuses symlinks on both `<config_dir>/envlock` and `trusted.toml`.
pub fn save_trust_store(
    store: &TrustStore,
    config_dir: Option<&Path>,
) -> Result<PathBuf, TrustError> {
    let serialized = store.to_toml_string()?;
    let base_dir = resolve_config_dir(config_dir)?;
    let app_dir = base_dir.join(ENVLOCK_APP_DIR_NAME);
    let store_path = app_dir.join(TRUST_STORE_FILE_NAME);

    ensure_app_dir(&base_dir, &app_dir)?;
    reject_if_symlink(&store_path)?;

    let (tmp_path, mut tmp_file) = open_unique_temp_file(&app_dir)?;
    let write_and_rename = (|| -> Result<(), TrustError> {
        tmp_file.write_all(serialized.as_bytes())?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        reject_if_symlink(&store_path)?;
        fs::rename(&tmp_path, &store_path)?;
        Ok(())
    })();

    if let Err(err) = write_and_rename {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(store_path)
}

/// Return all `(alias, fingerprint)` pairs in `recipients` (preserving input
/// order) whose `fingerprint` is not yet approved in `trusted.toml` for
/// `(canonical_repo_key(repo_root), env)`.
///
/// Because approval is tracked by `SHA256:...` fingerprint per `(repo, env)`,
/// both newly added recipient aliases and key swaps under an existing alias
/// are returned as untrusted.
pub fn find_untrusted_recipients(
    repo_root: &Path,
    env: &str,
    recipients: &[(String, String)],
    config_dir: Option<&Path>,
) -> Result<Vec<UntrustedRecipient>, TrustError> {
    let repo_key = canonical_repo_key(repo_root)?;
    let store = load_trust_store(config_dir)?;
    let approved = store.repos.get(&repo_key).and_then(|envs| envs.get(env));

    let mut untrusted = Vec::new();
    for (alias, fingerprint) in recipients {
        let is_trusted = approved.is_some_and(|set| set.contains(fingerprint.as_str()));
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
/// `(canonical_repo_key(repo_root), env)` in `<config_dir>/envlock/trusted.toml`.
///
/// Returns the resolved `trusted.toml` path. When `fingerprints` contains no
/// non-empty entries, validates `repo_root` and `config_dir` (including symlink
/// refusal if `trusted.toml` exists) without performing unnecessary writes.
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

    let mut store = load_trust_store(config_dir)?;
    let env_set = store
        .repos
        .entry(repo_key)
        .or_default()
        .entry(env.to_string())
        .or_default();

    for fp in cleaned {
        env_set.insert(fp.to_string());
    }

    save_trust_store(&store, config_dir)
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

fn open_unique_temp_file(app_dir: &Path) -> Result<(PathBuf, fs::File), TrustError> {
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = app_dir.join(format!(".{TRUST_STORE_FILE_NAME}.envlock-tmp-{pid}-{seq}"));
        match create_new_private_file(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(TrustError::Io(err)),
        }
    }
    Err(TrustError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "failed to allocate unique temporary file for `trusted.toml`",
    )))
}

#[cfg(unix)]
fn create_new_private_file(path: &Path) -> Result<fs::File, std::io::Error> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(not(unix))]
fn create_new_private_file(path: &Path) -> Result<fs::File, std::io::Error> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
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

        // 1. Nonexistent store loads empty version-1 state and marks all recipients untrusted.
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
            cfg_dir.path().join("envlock").join("trusted.toml")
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

        for entry in fs::read_dir(cfg_dir.path().join("envlock")).expect("read envlock dir") {
            let name = entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned();
            assert!(
                !name.contains("envlock-tmp"),
                "leftover temp file found: {name}"
            );
        }

        // 7. On Unix, verify `0o700` dir + `0o600` file, including atomic re-tightening from `0o644`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let dir_mode = fs::metadata(cfg_dir.path().join("envlock"))
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "envlock config dir must be 0o700");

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

        // Priority: ENVLOCK_CONFIG_DIR > XDG_CONFIG_HOME > platform default > NoConfigDir.
        assert_eq!(
            resolve_config_dir_from_sources(
                Some(OsString::from("/custom/envlock-cfg")),
                Some(OsString::from("/xdg/cfg")),
                Some(PathBuf::from("/default/cfg")),
            )
            .expect("env override"),
            PathBuf::from("/custom/envlock-cfg")
        );
        assert_eq!(
            resolve_config_dir_from_sources(
                Some(OsString::from("")),
                Some(OsString::from("/xdg/cfg")),
                Some(PathBuf::from("/default/cfg")),
            )
            .expect("empty env falls back to xdg"),
            PathBuf::from("/xdg/cfg")
        );
        assert_eq!(
            resolve_config_dir_from_sources(
                None,
                Some(OsString::from("")),
                Some(PathBuf::from("/default/cfg")),
            )
            .expect("empty xdg falls back to default"),
            PathBuf::from("/default/cfg")
        );
        assert!(matches!(
            resolve_config_dir_from_sources(None, None, None),
            Err(TrustError::NoConfigDir)
        ));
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
    fn toml_parsing_handles_crlf_rejects_bad_version_and_redacts_parse_values() {
        let crlf = "version = 1\r\n\r\n[repos.\"/repo\"]\r\ndev = [\"SHA256:abc\"]\r\n";
        let parsed = TrustStore::from_toml_str(crlf).expect("parse CRLF");
        assert!(parsed.repos["/repo"]["dev"].contains("SHA256:abc"));

        let out = parsed.to_toml_string().expect("serialize LF");
        assert!(!out.contains('\r'));

        let future = TrustStore::from_toml_str("version = 99\n").expect_err("reject v99");
        assert!(matches!(
            future,
            TrustError::UnsupportedVersion {
                found: 99,
                expected: 1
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
        assert_eq!(path, cfg_dir.path().join("envlock").join("trusted.toml"));
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_trusted_toml_and_symlinked_envlock_dir() {
        use std::os::unix::fs::symlink;

        let cfg_dir = TempDir::new().expect("temp config dir");
        let outside = TempDir::new().expect("outside dir");
        let repo = TempDir::new().expect("temp repo");

        // Case 1: `<cfg>/envlock/trusted.toml` is a symlink to an outside file.
        let app_dir = cfg_dir.path().join("envlock");
        fs::create_dir_all(&app_dir).expect("mkdir envlock");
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

        // Case 2: `<cfg>/envlock` directory itself is a symlink.
        let cfg_dir_2 = TempDir::new().expect("temp config dir 2");
        let dir_link = cfg_dir_2.path().join("envlock");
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
}
