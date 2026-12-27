//! `.envcrew.toml` schema and environment resolution (`FEAT-02`).
//!
//! The config stores pinned recipient public keys and per-environment file
//! mappings. `BTreeMap` keeps key order deterministic so Git diffs never
//! shuffle, and every save is normalized to LF (`\n`) line endings.
//!
//! This module performs **no network access** (`INV-SEC-03`) and never holds
//! secret values — only public keys and file paths (`INV-SEC-08`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use rand::RngExt as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::env_parser::is_valid_key;
use crate::fs_util::{Access, TempFile, TEMP_SUFFIX};

/// Name of the config file at the repository root.
pub const CONFIG_FILE_NAME: &str = ".envcrew.toml";

/// Config name used before the project was renamed from `envlock` (`FEAT-18`).
/// Only its presence is checked, to point at the upgrade steps; it is never read.
pub const LEGACY_CONFIG_FILE_NAME: &str = ".envlock.toml";
/// The only schema version this build understands.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;
/// Environment name that maps to the unsuffixed `.env` files.
pub const DEFAULT_ENV_NAME: &str = "dev";

/// Exact length of a repository identifier (`repo_id`, `#91`).
pub const REPO_ID_LEN: usize = 26;

/// Alphabet used when generating new random `repo_id` values (`[0-9a-z]`).
const REPO_ID_ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// Maximum character length allowed for an environment name or `.env.<suffix>` token (`FEAT-14`).
pub const MAX_ENV_SUFFIX_LEN: usize = 32;

/// Maximum number of `local_keys` entries per environment (`FEAT-17`).
pub const MAX_LOCAL_KEYS: usize = 200;

/// Executable, script, web, config, or internal-artifact suffixes disallowed in
/// environment names and `.env.<suffix>` role filenames (`FEAT-14`, `N1`).
pub const FORBIDDEN_ROLE_SUFFIXES: &[&str] = &[
    "phtml",
    "phar",
    "inc",
    "cgi",
    "fcgi",
    "pl",
    "py",
    "pyc",
    "rb",
    "erb",
    "sh",
    "bash",
    "zsh",
    "ksh",
    "fish",
    "csh",
    "js",
    "mjs",
    "cjs",
    "jsx",
    "ts",
    "tsx",
    "html",
    "htm",
    "xhtml",
    "shtml",
    "svg",
    "xml",
    "wasm",
    "asp",
    "aspx",
    "jsp",
    "jspx",
    "ps1",
    "psm1",
    "bat",
    "cmd",
    "vbs",
    "exe",
    "dll",
    "so",
    "dylib",
    "bin",
    "jar",
    "war",
    "htaccess",
    "htpasswd",
    "conf",
    "config",
    "ini",
    "json",
    "yml",
    "yaml",
    "toml",
    "sql",
    "enc",
    "example",
    "sig",
    "tmp",
    "envcrew-tmp",
    "bak",
    "swp",
];

/// Directory names associated with public HTTP document roots that must never
/// receive decrypted `.env*` plaintext files (`FEAT-14`, `N1`).
pub const FORBIDDEN_WEB_ROOT_COMPONENTS: &[&str] = &[
    "public", "www", "htdocs", "wwwroot", "webroot", "cgi-bin", "static",
];

/// Path components a config must never point at: writing decrypted output
/// there could alter Git behaviour or CI.
const PROTECTED_COMPONENTS: [&str; 2] = [".git", ".github"];

/// Typed errors for config parsing, validation and mutation.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("`{}` not found — run `envcrew init` first", .0.display())]
    NotFound(PathBuf),
    #[error("found `.envlock.toml`, but `envlock` is now `envcrew` and no longer reads that file — follow the upgrade steps: https://github.com/amanullah01/envcrew/blob/main/docs/GUIDE.md#10-upgrading-from-envlock")]
    LegacyConfig,
    #[error(
        "unsupported `.envcrew.toml` version {found} (this envcrew supports version {expected})"
    )]
    UnsupportedVersion { found: u32, expected: u32 },
    #[error("`.envcrew.toml` version {found} needs a newer envcrew (this envcrew supports version {supported}) — upgrade envcrew: {}", crate::UPGRADE_GUIDE_URL)]
    NewerVersion { found: u32, supported: u32 },
    #[error("environment {0:?} is not defined in `.envcrew.toml`")]
    EnvironmentNotFound(String),
    #[error("environment {env:?} references unknown recipient alias {alias:?}")]
    UnknownRecipientAlias { env: String, alias: String },
    #[error("environment {0:?} has no recipients configured — run `envcrew add` first")]
    NoRecipientsConfigured(String),
    #[error(
        "invalid `repo_id` {} (must be exactly {REPO_ID_LEN} ASCII alphanumeric characters `[A-Za-z0-9]` with no `:`, whitespace, or symbols)",
        escaped_debug(.0)
    )]
    InvalidRepoId(String),
    #[error(
        "invalid environment name {0:?} (use 1..=32 ASCII letters, digits, `-` or `_`; reserved or executable/config suffixes such as `enc`, `example`, `php`, `js`, `sh` are disallowed)"
    )]
    InvalidEnvName(String),
    #[error(
        "invalid recipient alias {} (control, text-direction and invisible characters are not allowed)",
        escape_where(&format!("{:?}", .0), is_alias_unsafe)
    )]
    InvalidAlias(String),
    #[error("environment {env:?} uses an unsafe, duplicate, or non-.env path {} (must be a unique relative path inside the repo using `.env` / `.env.<name>`, `.env*.enc`, and `.env*.example` filenames)", escaped_debug(.path))]
    InvalidPath { env: String, path: PathBuf },
    /// `reason` never quotes an invalid entry, which could be a pasted `KEY=secret`.
    #[error("invalid `local_keys` for environment {env:?}: {reason}")]
    InvalidLocalKey { env: String, reason: String },
    /// Location only — never the offending source line or value (serde
    /// messages quote values), which could be a secret if the file is not
    /// really a config.
    #[error("failed to parse `.envcrew.toml` at line {line}, column {column} (invalid TOML, unknown setting or unexpected value)")]
    ParseError { line: usize, column: usize },
    #[error("failed to serialize `.envcrew.toml`: {0}")]
    SerializeError(#[from] toml::ser::Error),
    #[error("I/O error on `.envcrew.toml`: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed `.envcrew.toml`.
///
/// Unknown settings are errors: `sign = true` outside `[env.<name>]` or a
/// misspelled `[envs.prod]` must not silently turn a protection off.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvcrewConfig {
    pub version: u32,
    /// Random repository identifier binding `envcrew-v2` signatures to this project (`#91`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    /// Pinned recipient public keys, keyed by alias.
    #[serde(default)]
    pub recipients: BTreeMap<String, String>,
    /// Per-environment file mappings and recipient alias lists.
    #[serde(default)]
    pub env: BTreeMap<String, EnvProfile>,
}

/// One `[env.<name>]` section.
///
/// Unknown settings are errors: a misspelled `local_keys` or `sign` must not
/// silently turn a protection off.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvProfile {
    pub file: PathBuf,
    pub encrypted: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<PathBuf>,
    /// Aliases into the top-level `[recipients]` table.
    #[serde(default)]
    pub recipients: Vec<String>,
    /// Per-developer variables that `lock` never encrypts and `unlock` keeps from
    /// the existing plaintext file (`FEAT-17`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_keys: Vec<String>,
    /// Policy making `envcrew lock` always emit `<encrypted>.sig` (`FEAT-16`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub sign: bool,
    /// Policy dropping prose comments from the generated example file (`FEAT-17`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_example: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// An environment's files resolved against a repository root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEnvPaths {
    pub file: PathBuf,
    pub encrypted: PathBuf,
    pub example: Option<PathBuf>,
}

impl EnvProfile {
    /// Default profile for an environment name: `dev` maps to `.env`,
    /// anything else to `.env.<name>`.
    pub fn for_env(env_name: &str) -> Self {
        if env_name == DEFAULT_ENV_NAME {
            Self {
                file: PathBuf::from(".env"),
                encrypted: PathBuf::from(".env.enc"),
                example: Some(PathBuf::from(".env.example")),
                recipients: Vec::new(),
                local_keys: Vec::new(),
                sign: false,
                strict_example: false,
            }
        } else {
            Self {
                file: PathBuf::from(format!(".env.{env_name}")),
                encrypted: PathBuf::from(format!(".env.{env_name}.enc")),
                example: None,
                recipients: Vec::new(),
                local_keys: Vec::new(),
                sign: false,
                strict_example: false,
            }
        }
    }

    /// Whether this profile targets a production environment (by name or file role).
    pub fn is_production(&self, env_name: &str) -> bool {
        is_production_profile(env_name, self)
    }
}

impl Default for EnvcrewConfig {
    fn default() -> Self {
        Self {
            version: CURRENT_SCHEMA_VERSION,
            repo_id: None,
            recipients: BTreeMap::new(),
            env: BTreeMap::new(),
        }
    }
}

/// Only the schema version, parsed first so a future-version file reports
/// `NewerVersion` or `UnsupportedVersion` instead of a confusing field error.
#[derive(Deserialize)]
struct VersionProbe {
    version: u32,
}

impl EnvcrewConfig {
    /// Path of the config file inside `repo_root`.
    pub fn path_in(repo_root: &Path) -> PathBuf {
        repo_root.join(CONFIG_FILE_NAME)
    }

    /// Error if `repo_root` still has a pre-rename `.envlock.toml`. Call only
    /// when `.envcrew.toml` is missing.
    pub fn reject_legacy_config(repo_root: &Path) -> Result<(), ConfigError> {
        if fs::symlink_metadata(repo_root.join(LEGACY_CONFIG_FILE_NAME)).is_ok() {
            return Err(ConfigError::LegacyConfig);
        }
        Ok(())
    }

    /// Parse and validate config text (LF or CRLF).
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let text = normalize_lf(text);
        let probe: VersionProbe = toml::from_str(&text).map_err(|e| parse_error(&text, &e))?;
        if probe.version > CURRENT_SCHEMA_VERSION {
            return Err(ConfigError::NewerVersion {
                found: probe.version,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        if probe.version != CURRENT_SCHEMA_VERSION {
            return Err(ConfigError::UnsupportedVersion {
                found: probe.version,
                expected: CURRENT_SCHEMA_VERSION,
            });
        }
        let config: Self = toml::from_str(&text).map_err(|e| parse_error(&text, &e))?;
        config.validate()?;
        Ok(config)
    }

    /// Serialize deterministically, LF-only, with a trailing newline.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        let mut out = normalize_lf(&toml::to_string(self)?);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        Ok(out)
    }

    /// Load `.envcrew.toml` from `repo_root`.
    pub fn load_from_dir(repo_root: &Path) -> Result<Self, ConfigError> {
        Ok(Self::load_from_dir_with_text(repo_root)?.0)
    }

    /// Like [`Self::load_from_dir`], also returning the text that was parsed, so
    /// a command can check later that the file did not change.
    pub fn load_from_dir_with_text(repo_root: &Path) -> Result<(Self, String), ConfigError> {
        let path = Self::path_in(repo_root);
        reject_symlink(&path)?;
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Self::reject_legacy_config(repo_root)?;
                return Err(ConfigError::NotFound(path));
            }
            Err(err) => return Err(ConfigError::Io(err)),
        };
        Ok((Self::from_toml_str(&text)?, text))
    }

    /// Save `.envcrew.toml` into `repo_root` with LF line endings.
    pub fn save_to_dir(&self, repo_root: &Path) -> Result<(), ConfigError> {
        let text = self.to_toml_string()?;
        let path = Self::path_in(repo_root);
        reject_symlink(&path)?;
        // Write a sibling temp file then rename, so a crash never leaves a
        // truncated config (it holds the pinned TOFU keys).
        Ok(TempFile::write(&path, text.as_bytes(), Access::Default)?.commit()?)
    }

    /// Reject env names and paths that could escape the repository root,
    /// target Git/CI internals or the config itself, overwrite non-`.env`
    /// repository files, or collide with each other (case-insensitively).
    fn validate(&self) -> Result<(), ConfigError> {
        if let Some(ref repo_id) = self.repo_id {
            validate_repo_id(repo_id)?;
        }

        let listed = self.env.values().flat_map(|profile| &profile.recipients);
        for alias in self.recipients.keys().chain(listed) {
            validate_alias(alias)?;
        }

        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (name, profile) in &self.env {
            validate_env_name(name)?;
            validate_profile_roles(name, profile)?;
            validate_local_keys(name, profile)?;
            let paths = [
                Some(&profile.file),
                Some(&profile.encrypted),
                profile.example.as_ref(),
            ];
            for path in paths.into_iter().flatten() {
                if path.to_string_lossy().chars().any(is_display_unsafe)
                    || !is_safe_relative(path)
                    || !seen.insert(path_key(path))
                {
                    return Err(ConfigError::InvalidPath {
                        env: name.clone(),
                        path: path.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Profile for `env_name`, or `EnvironmentNotFound`.
    pub fn profile(&self, env_name: &str) -> Result<&EnvProfile, ConfigError> {
        self.env
            .get(env_name)
            .ok_or_else(|| ConfigError::EnvironmentNotFound(env_name.to_string()))
    }

    /// Resolve an environment's `file`, `encrypted` and `example` paths
    /// relative to `repo_root`.
    pub fn resolve_env_profile(
        &self,
        repo_root: &Path,
        env_name: &str,
    ) -> Result<ResolvedEnvPaths, ConfigError> {
        let profile = self.profile(env_name)?;
        Ok(ResolvedEnvPaths {
            file: repo_root.join(&profile.file),
            encrypted: repo_root.join(&profile.encrypted),
            example: profile.example.as_ref().map(|p| repo_root.join(p)),
        })
    }

    /// Pin `alias` -> `public_key` and add the alias to `env_name`, creating
    /// the environment with default paths if it does not exist yet. The alias
    /// list never contains duplicates.
    pub fn upsert_recipient(
        &mut self,
        env_name: &str,
        alias: &str,
        public_key: &str,
    ) -> Result<(), ConfigError> {
        validate_env_name(env_name)?;
        validate_alias(alias)?;
        self.recipients
            .insert(alias.to_string(), public_key.to_string());
        let profile = self
            .env
            .entry(env_name.to_string())
            .or_insert_with(|| EnvProfile::for_env(env_name));
        if !profile.recipients.iter().any(|a| a == alias) {
            profile.recipients.push(alias.to_string());
        }
        Ok(())
    }

    /// Resolve `(alias, public_key)` pairs for an environment, in the order
    /// the aliases are listed. Fails on an unknown environment, zero
    /// recipients, or an alias missing from `[recipients]`.
    pub fn resolve_env_recipient_keys(
        &self,
        env_name: &str,
    ) -> Result<Vec<(String, String)>, ConfigError> {
        let profile = self.profile(env_name)?;
        if profile.recipients.is_empty() {
            return Err(ConfigError::NoRecipientsConfigured(env_name.to_string()));
        }
        profile
            .recipients
            .iter()
            .map(|alias| {
                self.recipients
                    .get(alias)
                    .map(|key| (alias.clone(), key.clone()))
                    .ok_or_else(|| ConfigError::UnknownRecipientAlias {
                        env: env_name.to_string(),
                        alias: alias.clone(),
                    })
            })
            .collect()
    }

    /// Remove `alias` from `env_name`, or from every environment when
    /// `remove_all` is set. Afterwards the `[recipients]` entry is pruned if
    /// no environment references it any more.
    ///
    /// Fails with `UnknownRecipientAlias` when the alias is absent from the
    /// target scope, and `EnvironmentNotFound` for an unknown single env.
    pub fn remove_recipient(
        &mut self,
        alias: &str,
        env_name: &str,
        remove_all: bool,
    ) -> Result<(), ConfigError> {
        if remove_all {
            let mut found = self.recipients.contains_key(alias);
            for profile in self.env.values_mut() {
                let before = profile.recipients.len();
                profile.recipients.retain(|a| a != alias);
                found |= profile.recipients.len() != before;
            }
            if !found {
                return Err(ConfigError::UnknownRecipientAlias {
                    env: "all".to_string(),
                    alias: alias.to_string(),
                });
            }
            self.recipients.remove(alias);
            return Ok(());
        }

        let profile = self
            .env
            .get_mut(env_name)
            .ok_or_else(|| ConfigError::EnvironmentNotFound(env_name.to_string()))?;
        let before = profile.recipients.len();
        profile.recipients.retain(|a| a != alias);
        if profile.recipients.len() == before {
            return Err(ConfigError::UnknownRecipientAlias {
                env: env_name.to_string(),
                alias: alias.to_string(),
            });
        }
        let still_used = self
            .env
            .values()
            .any(|p| p.recipients.iter().any(|a| a == alias));
        if !still_used {
            self.recipients.remove(alias);
        }
        Ok(())
    }
}

/// A linked config could be read from outside the repository.
fn reject_symlink(path: &Path) -> Result<(), ConfigError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ConfigError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "`.envcrew.toml` is a symlink; refusing to use it",
        ))),
        _ => Ok(()),
    }
}

fn validate_alias(alias: &str) -> Result<(), ConfigError> {
    if alias.chars().any(is_alias_unsafe) {
        return Err(ConfigError::InvalidAlias(alias.to_string()));
    }
    Ok(())
}

/// Convert CRLF (and lone CR) to LF.
fn normalize_lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Validate a single-token environment name or `.env.<suffix>` role suffix (`FEAT-14`).
///
/// Allows `1..=MAX_ENV_SUFFIX_LEN` ASCII `[A-Za-z0-9_-]` characters (no dots,
/// slashes, or whitespace) and rejects `php*` prefixes, `FORBIDDEN_ROLE_SUFFIXES`
/// and names of temporary files, which are deleted when they are old.
pub fn is_safe_env_suffix(s: &str) -> bool {
    if !(1..=MAX_ENV_SUFFIX_LEN).contains(&s.len()) {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    !lower.starts_with("php")
        && !lower.starts_with(TEMP_SUFFIX.trim_start_matches('.'))
        && !FORBIDDEN_ROLE_SUFFIXES.contains(&lower.as_str())
}

/// Validate that `id` is an exact 26-character ASCII alphanumeric `repo_id`.
pub fn validate_repo_id(id: &str) -> Result<(), ConfigError> {
    if id.len() == REPO_ID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(ConfigError::InvalidRepoId(id.to_string()))
    }
}

/// Generate a cryptographically random 26-character lowercase alphanumeric
/// repository identifier using OS-seeded CSPRNG.
pub fn generate_repo_id() -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(REPO_ID_LEN);
    for _ in 0..REPO_ID_LEN {
        let idx = rng.random_range(0..REPO_ID_ALPHABET.len());
        out.push(char::from(REPO_ID_ALPHABET[idx]));
    }
    out
}

/// Env names become part of file names, so keep them to a safe single-token suffix.
pub fn validate_env_name(name: &str) -> Result<(), ConfigError> {
    if is_safe_env_suffix(name) {
        Ok(())
    } else {
        Err(ConfigError::InvalidEnvName(name.to_string()))
    }
}

/// Case-insensitive, `.`-normalized identity of a path, for collision checks.
fn path_key(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Characters that can rewrite terminal output or make two names look the same:
/// control characters, line separators, bidi controls, and invisible characters
/// (`Default_Ignorable_Code_Point`), except the variation selectors U+FE00 to
/// U+FE0F, which emoji in directory names use.
pub(crate) fn is_display_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}')
}

/// Like [`is_display_unsafe`], but stricter, because an alias identifies a person:
/// also variation selectors, the blank U+2800, and any space but the plain one.
pub(crate) fn is_alias_unsafe(c: char) -> bool {
    is_display_unsafe(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{2800}')
        || (c.is_whitespace() && c != ' ')
}

/// Quoted `value` with every [`is_display_unsafe`] character escaped. `Debug`
/// alone prints some invisible characters, such as U+3164, as they are.
pub(crate) fn escaped_debug<T: std::fmt::Debug + ?Sized>(value: &T) -> String {
    escape_unsafe(&format!("{value:?}"))
}

/// `text` with every [`is_display_unsafe`] character escaped, for messages that
/// quote a committed file.
pub(crate) fn escape_unsafe(text: &str) -> String {
    escape_where(text, is_display_unsafe)
}

fn escape_where(text: &str, is_unsafe: fn(char) -> bool) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Lowercased filename component of `path`, if any.
fn file_name_lower(path: &Path) -> Option<String> {
    path.file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
}

/// Enforce `.env`-family basenames per role (`FEAT-10` / `TASK-10-01`) and
/// single-token suffixes + web-root directory refusal (`FEAT-14` / `TASK-14-01`)
/// so a hostile `.envcrew.toml` can never trick `unlock` or `lock` into
/// overwriting arbitrary scripts/code, multi-dot web shells (`.env.prod.php`),
/// or public HTTP document-root directories (`public/`, `www/`, etc.).
fn validate_profile_roles(env_name: &str, profile: &EnvProfile) -> Result<(), ConfigError> {
    let invalid = |path: &Path| ConfigError::InvalidPath {
        env: env_name.to_string(),
        path: path.to_path_buf(),
    };

    // 1. Plaintext file: `.env` or `.env.<safe_suffix>`, never inside a
    //    forbidden HTTP public document-root directory.
    if let Some(parent) = profile.file.parent() {
        for component in parent.components() {
            if let Component::Normal(name) = component {
                let lower = name.to_string_lossy().to_lowercase();
                if FORBIDDEN_WEB_ROOT_COMPONENTS.contains(&lower.as_str()) {
                    return Err(invalid(&profile.file));
                }
            }
        }
    }
    let plain_name = file_name_lower(&profile.file).ok_or_else(|| invalid(&profile.file))?;
    let valid_plain = plain_name == ".env"
        || plain_name
            .strip_prefix(".env.")
            .is_some_and(is_safe_env_suffix);
    if !valid_plain {
        return Err(invalid(&profile.file));
    }

    // 2. Encrypted file: `.env.enc` or `.env.<safe_suffix>.enc`.
    let enc_name =
        file_name_lower(&profile.encrypted).ok_or_else(|| invalid(&profile.encrypted))?;
    let valid_enc = enc_name == ".env.enc"
        || enc_name
            .strip_prefix(".env.")
            .and_then(|rest| rest.strip_suffix(".enc"))
            .is_some_and(is_safe_env_suffix);
    if !valid_enc {
        return Err(invalid(&profile.encrypted));
    }

    // 3. Optional example file: `.env.example` or `.env.<safe_suffix>.example`.
    if let Some(ref example_path) = profile.example {
        let ex_name = file_name_lower(example_path).ok_or_else(|| invalid(example_path))?;
        let valid_ex = ex_name == ".env.example"
            || ex_name
                .strip_prefix(".env.")
                .and_then(|rest| rest.strip_suffix(".example"))
                .is_some_and(is_safe_env_suffix);
        if !valid_ex {
            return Err(invalid(example_path));
        }
    }

    Ok(())
}

/// Lowercased role suffix of a `.env.<role><extension>` filename, if any.
fn env_path_role(path: &Path, extension: &str) -> Option<String> {
    let name = file_name_lower(path)?;
    name.strip_prefix(".env.")
        .and_then(|rest| rest.strip_suffix(extension))
        .map(str::to_string)
}

/// Whether a `-` / `_` separated segment of an environment name is `prod` or
/// `production` (any case). Names such as `product-demo` are not production.
pub fn is_production_env(name: &str) -> bool {
    name.split(['-', '_']).any(|segment| {
        segment.eq_ignore_ascii_case("prod") || segment.eq_ignore_ascii_case("production")
    })
}

/// Whether an environment name or any of its configured `.env` filenames
/// names a production role (`prod` or `production`).
pub fn is_production_profile(env_name: &str, profile: &EnvProfile) -> bool {
    is_production_env(env_name)
        || env_path_role(&profile.file, "")
            .as_deref()
            .is_some_and(is_production_env)
        || env_path_role(&profile.encrypted, ".enc")
            .as_deref()
            .is_some_and(is_production_env)
        || profile
            .example
            .as_deref()
            .and_then(|path| env_path_role(path, ".example"))
            .as_deref()
            .is_some_and(is_production_env)
}

/// Validate `local_keys` names, and refuse them on production environments,
/// where every machine needs the same values (`FEAT-17`). The file names count
/// too: `[env.app]` with `file = ".env.prod"` is a production environment.
fn validate_local_keys(env_name: &str, profile: &EnvProfile) -> Result<(), ConfigError> {
    let local_keys = &profile.local_keys;
    let invalid = |reason: String| {
        Err(ConfigError::InvalidLocalKey {
            env: env_name.to_string(),
            reason,
        })
    };
    if local_keys.is_empty() {
        return Ok(());
    }
    if is_production_env(env_name) {
        return invalid("not allowed on production environments".to_string());
    }
    for (field, path, extension) in [
        ("file", &profile.file, ""),
        ("encrypted", &profile.encrypted, ".enc"),
    ] {
        if env_path_role(path, extension)
            .as_deref()
            .is_some_and(is_production_env)
        {
            return invalid(format!(
                "not allowed on production environments (`{field}` is `{}`)",
                escape_unsafe(&path.to_string_lossy())
            ));
        }
    }
    if local_keys.len() > MAX_LOCAL_KEYS {
        return invalid(format!("more than {MAX_LOCAL_KEYS} entries"));
    }
    let mut seen = BTreeSet::new();
    for (idx, key) in local_keys.iter().enumerate() {
        if !is_valid_key(key) {
            return invalid(format!(
                "entry {} is not a variable name matching [A-Za-z_][A-Za-z0-9_]*",
                idx + 1
            ));
        }
        if !seen.insert(key) {
            return invalid(format!("`{key}` is listed more than once"));
        }
    }
    Ok(())
}

/// A path is safe if it only descends from the repo root (no `..`, root or
/// drive prefix), names at least one real component, avoids `.git`,
/// `.github`, alternate-data-stream `:` names, and trailing dots or spaces, and is
/// not the config itself.
fn is_safe_relative(path: &Path) -> bool {
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                let name = name.to_string_lossy().to_lowercase();
                // On Unix `a\b` is one odd directory name, yet it reads (and compares,
                // after normalization) like `a/b`, so it could bypass path pinning.
                // A backtick could end the quoting of a path in a message and forge a
                // suggested command.
                // Windows drops trailing dots and spaces, so `public.` is `public`.
                if name.contains([':', '\\', '`'])
                    || name.ends_with(['.', ' '])
                    || PROTECTED_COMPONENTS.contains(&name.as_str())
                {
                    return false;
                }
                has_normal = true;
            }
            Component::CurDir => {}
            _ => return false,
        }
    }
    has_normal && path_key(path) != CONFIG_FILE_NAME
}

/// Build a `ParseError` from a TOML error without echoing source text.
fn parse_error(text: &str, err: &toml::de::Error) -> ConfigError {
    let (line, column) = err
        .span()
        .and_then(|span| text.get(..span.start))
        .map(|before| {
            let line = before.matches('\n').count() + 1;
            let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
            (line, column)
        })
        .unwrap_or((1, 1));
    ConfigError::ParseError { line, column }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BRD_TOML: &str = r#"version = 1

[recipients]
aman = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey1"
prod-ci = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
teammate = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey2"

[env.dev]
file = ".env"
encrypted = ".env.enc"
example = ".env.example"
recipients = ["aman", "teammate"]

[env.prod]
file = ".env.prod"
encrypted = ".env.prod.enc"
recipients = ["aman", "prod-ci"]
"#;

    fn sample() -> EnvcrewConfig {
        EnvcrewConfig::from_toml_str(BRD_TOML).expect("BRD sample parses")
    }

    // TC-02-01
    #[test]
    fn round_trip_is_deterministic_lf_only() {
        let config = sample();
        let first = config.to_toml_string().expect("serialize");
        let second = EnvcrewConfig::from_toml_str(&first)
            .expect("reparse")
            .to_toml_string()
            .expect("serialize again");
        assert_eq!(first, second);
        assert!(!first.contains('\r'));
        assert_eq!(first, BRD_TOML);
    }

    #[test]
    fn crlf_input_is_accepted_and_saved_as_lf() {
        let crlf = BRD_TOML.replace('\n', "\r\n");
        let config = EnvcrewConfig::from_toml_str(&crlf).expect("CRLF parses");
        assert_eq!(config, sample());
        assert!(!config.to_toml_string().expect("serialize").contains('\r'));
    }

    // TC-02-02
    #[test]
    fn default_env_paths() {
        let dev = EnvProfile::for_env("dev");
        assert_eq!(dev.file, PathBuf::from(".env"));
        assert_eq!(dev.encrypted, PathBuf::from(".env.enc"));
        assert_eq!(dev.example, Some(PathBuf::from(".env.example")));

        let prod = EnvProfile::for_env("prod");
        assert_eq!(prod.file, PathBuf::from(".env.prod"));
        assert_eq!(prod.encrypted, PathBuf::from(".env.prod.enc"));
        assert_eq!(prod.example, None);
    }

    #[test]
    fn resolve_env_profile_joins_repo_root() {
        let root = Path::new("repo");
        let resolved = sample().resolve_env_profile(root, "dev").expect("dev");
        assert_eq!(resolved.file, root.join(".env"));
        assert_eq!(resolved.encrypted, root.join(".env.enc"));
        assert_eq!(resolved.example, Some(root.join(".env.example")));
        assert_eq!(
            sample()
                .resolve_env_profile(root, "prod")
                .expect("prod")
                .example,
            None
        );
    }

    // TC-02-03
    #[test]
    fn upsert_creates_env_and_dedupes_aliases() {
        let mut config = EnvcrewConfig::default();
        config
            .upsert_recipient("dev", "aman", "key-a")
            .expect("add");
        config
            .upsert_recipient("dev", "aman", "key-a")
            .expect("re-add");
        config
            .upsert_recipient("prod", "aman", "key-a")
            .expect("prod");
        assert_eq!(config.env["dev"].recipients, vec!["aman"]);
        assert_eq!(config.env["dev"], {
            let mut p = EnvProfile::for_env("dev");
            p.recipients = vec!["aman".to_string()];
            p
        });
        assert_eq!(config.env["prod"].file, PathBuf::from(".env.prod"));
        assert_eq!(config.recipients.len(), 1);
    }

    #[test]
    fn single_env_removal_keeps_alias_used_elsewhere() {
        let mut config = sample();
        config
            .remove_recipient("aman", "dev", false)
            .expect("remove");
        assert_eq!(config.env["dev"].recipients, vec!["teammate"]);
        assert!(config.env["prod"].recipients.contains(&"aman".to_string()));
        assert!(config.recipients.contains_key("aman"));
    }

    #[test]
    fn single_env_removal_prunes_unreferenced_alias() {
        let mut config = sample();
        config
            .remove_recipient("teammate", "dev", false)
            .expect("remove");
        assert!(!config.recipients.contains_key("teammate"));
    }

    #[test]
    fn remove_all_clears_every_env_and_global_entry() {
        let mut config = sample();
        config
            .remove_recipient("aman", "dev", true)
            .expect("remove all");
        assert!(!config.recipients.contains_key("aman"));
        assert!(config
            .env
            .values()
            .all(|p| !p.recipients.contains(&"aman".to_string())));
    }

    #[test]
    fn removing_absent_alias_or_env_fails() {
        let mut config = sample();
        assert!(matches!(
            config.remove_recipient("ghost", "dev", false),
            Err(ConfigError::UnknownRecipientAlias { .. })
        ));
        assert!(matches!(
            config.remove_recipient("ghost", "dev", true),
            Err(ConfigError::UnknownRecipientAlias { .. })
        ));
        assert!(matches!(
            config.remove_recipient("aman", "staging", false),
            Err(ConfigError::EnvironmentNotFound(_))
        ));
        // prod-ci is not in dev
        assert!(matches!(
            config.remove_recipient("prod-ci", "dev", false),
            Err(ConfigError::UnknownRecipientAlias { .. })
        ));
    }

    #[test]
    fn resolve_keys_returns_pinned_keys_in_order() {
        let keys = sample().resolve_env_recipient_keys("dev").expect("keys");
        assert_eq!(keys[0].0, "aman");
        assert_eq!(keys[1].0, "teammate");
        assert!(keys[0].1.starts_with("ssh-ed25519 "));
    }

    // TC-02-04
    #[test]
    fn load_missing_file_is_not_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            EnvcrewConfig::load_from_dir(dir.path()),
            Err(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn unsupported_version_is_rejected() {
        for v in [2, 99, u32::MAX] {
            let text = format!("version = {v}\n");
            let err = EnvcrewConfig::from_toml_str(&text).expect_err("newer version");
            assert!(
                matches!(err, ConfigError::NewerVersion { found, supported: 1 } if found == v),
                "{err:?}"
            );
            let message = err.to_string();
            assert!(message.contains("needs a newer envcrew"), "{message}");
            assert!(message.contains(crate::UPGRADE_GUIDE_URL), "{message}");
        }
        let err = EnvcrewConfig::from_toml_str("version = 0\n").expect_err("version 0");
        assert!(matches!(
            err,
            ConfigError::UnsupportedVersion {
                found: 0,
                expected: 1
            }
        ));
        assert!(!err.to_string().contains("newer"));
    }

    #[test]
    fn zero_recipients_is_rejected() {
        let mut config = EnvcrewConfig::default();
        config.env.insert("dev".into(), EnvProfile::for_env("dev"));
        assert!(matches!(
            config.resolve_env_recipient_keys("dev"),
            Err(ConfigError::NoRecipientsConfigured(_))
        ));
    }

    #[test]
    fn dangling_alias_is_rejected() {
        let mut config = sample();
        config.recipients.remove("teammate");
        assert!(matches!(
            config.resolve_env_recipient_keys("dev"),
            Err(ConfigError::UnknownRecipientAlias { ref alias, .. }) if alias == "teammate"
        ));
    }

    #[test]
    fn unknown_env_is_rejected() {
        assert!(matches!(
            sample().resolve_env_recipient_keys("staging"),
            Err(ConfigError::EnvironmentNotFound(_))
        ));
    }

    #[test]
    fn malformed_toml_is_parse_error() {
        assert!(matches!(
            EnvcrewConfig::from_toml_str("version = "),
            Err(ConfigError::ParseError { .. })
        ));
    }

    #[test]
    fn parse_errors_do_not_echo_secret_values() {
        for text in [
            "DB_PASSWORD=hunter2secret\n",
            "version = \"hunter2secret\"\n",
            "version = 1\n[env.dev]\nfile = hunter2secret\n",
        ] {
            let msg = EnvcrewConfig::from_toml_str(text)
                .expect_err("must fail")
                .to_string();
            assert!(!msg.contains("hunter2secret"), "leaked: {msg}");
            assert!(msg.contains("line"), "{msg}");
        }
    }

    #[test]
    fn protected_and_colliding_paths_are_rejected() {
        let cases = [
            ("file", ".git/config"),
            ("file", ".GIT/hooks/pre-commit"),
            ("file", ".github/workflows/ci.yml"),
            ("file", ".envcrew.toml"),
            ("file", "./.EnvCrew.toml"),
            ("file", "."),
            ("file", "./"),
            ("file", "C:stream"),
            ("file", ".env.enc"), // collides with encrypted
        ];
        for (_, bad) in cases {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \"{bad}\"\nencrypted = \".env.enc\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "{bad} should be rejected"
            );
        }
    }

    #[test]
    fn two_envs_sharing_a_path_are_rejected() {
        let text = "version = 1\n\
            [env.dev]\nfile = \".env\"\nencrypted = \".env.enc\"\nrecipients = []\n\
            [env.prod]\nfile = \".ENV\"\nencrypted = \".env.prod.enc\"\nrecipients = []\n";
        assert!(matches!(
            EnvcrewConfig::from_toml_str(text),
            Err(ConfigError::InvalidPath { .. })
        ));
    }

    #[test]
    fn reserved_env_names_are_rejected() {
        let mut config = EnvcrewConfig::default();
        for bad in ["enc", "example"] {
            assert!(matches!(
                config.upsert_recipient(bad, "aman", "k"),
                Err(ConfigError::InvalidEnvName(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_refuses_symlink_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("victim.txt");
        fs::write(&target, "keep").expect("write victim");
        std::os::unix::fs::symlink(&target, EnvcrewConfig::path_in(dir.path())).expect("symlink");
        assert!(matches!(
            sample().save_to_dir(dir.path()),
            Err(ConfigError::Io(_))
        ));
        assert_eq!(fs::read_to_string(&target).expect("read"), "keep");

        let clean = tempfile::tempdir().expect("tempdir");
        sample().save_to_dir(clean.path()).expect("save");
        sample().save_to_dir(clean.path()).expect("overwrite");
        assert!(!clean.path().join(".envcrew.toml.tmp").exists());
    }

    // Security hardening: a hostile config must not point outside the repo.
    #[test]
    fn path_traversal_and_absolute_paths_are_rejected() {
        for bad in ["../outside", "/etc/passwd", "a/../../b"] {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \"{bad}\"\nencrypted = \".env.enc\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "{bad} should be rejected"
            );
        }
    }

    #[test]
    fn invalid_env_names_are_rejected() {
        let mut config = EnvcrewConfig::default();
        for bad in ["", "../x", "a/b", "pro d"] {
            assert!(matches!(
                config.upsert_recipient(bad, "aman", "k"),
                Err(ConfigError::InvalidEnvName(_))
            ));
        }
        let text = "version = 1\n[env.\"a/b\"]\nfile = \".env\"\nencrypted = \".env.enc\"\nrecipients = []\n";
        assert!(matches!(
            EnvcrewConfig::from_toml_str(text),
            Err(ConfigError::InvalidEnvName(_))
        ));
    }

    #[test]
    fn save_then_load_round_trips_on_disk_with_lf_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = sample();
        config.save_to_dir(dir.path()).expect("save");
        let bytes = fs::read(EnvcrewConfig::path_in(dir.path())).expect("read");
        assert!(!bytes.contains(&b'\r'));
        assert_eq!(bytes, BRD_TOML.as_bytes());
        assert_eq!(
            EnvcrewConfig::load_from_dir(dir.path()).expect("load"),
            config
        );
    }

    // TC-10-01: Strict file-role basename enforcement (Findings 2 & 3).
    #[test]
    fn tc_10_01_rejects_arbitrary_repo_files_and_swapped_roles() {
        let bad_plain_files = [
            "scripts/setup.sh",
            "Makefile",
            "package.json",
            ".envrc",
            ".husky/pre-commit",
            "config/secrets.env",
            ".env.",
            ".env.example",
            ".env.prod.example",
            ".env.enc",
            ".env.prod.enc",
            ".env.tmp",
            ".env.envcrew-tmp",
        ];
        for bad in bad_plain_files {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \"{bad}\"\nencrypted = \".env.enc\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "plaintext role must reject `{bad}`"
            );
        }

        let bad_encrypted_files = [
            "secrets.enc",
            "scripts/setup.sh",
            ".env",
            ".env.prod",
            ".env.example",
            ".env..enc",
            ".envenc",
        ];
        for bad in bad_encrypted_files {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \".env\"\nencrypted = \"{bad}\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "encrypted role must reject `{bad}`"
            );
        }

        let bad_example_files = [
            "Makefile",
            "README.md",
            "env.example",
            ".env",
            ".env.enc",
            ".env..example",
        ];
        for bad in bad_example_files {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \".env\"\nencrypted = \".env.enc\"\nexample = \"{bad}\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "example role must reject `{bad}`"
            );
        }

        // Valid `.env` / `.env.<name>` profiles (root and nested subdirectories) remain allowed.
        let valid_nested = r#"version = 1

[env.api_staging]
file = "apps/api/.env.staging"
encrypted = "apps/api/.env.staging.enc"
example = "apps/api/.env.staging.example"
recipients = []

[env.web_dev]
file = "apps/web/.env"
encrypted = "apps/web/.env.enc"
example = "apps/web/.env.example"
recipients = []
"#;
        assert!(
            EnvcrewConfig::from_toml_str(valid_nested).is_ok(),
            "nested .env* role filenames must be accepted"
        );
    }

    // TC-14-01: Strict single-token `.env.<suffix>` & web-root directory enforcement (Finding N1).
    #[test]
    fn tc_14_01_rejects_executable_multidot_and_webroot_role_paths() {
        let over_max = format!(".env.{}", "a".repeat(MAX_ENV_SUFFIX_LEN + 1));
        let bad_plain_files = [
            "public/.env.php",
            "public/.env",
            ".env.prod.php",
            ".env.php.prod",
            ".env.php8",
            ".env.PHP",
            ".env.phtml",
            ".env.js",
            ".env.html",
            ".env.sh",
            "www/.env",
            "htdocs/.env",
            "wwwroot/.env",
            "webroot/.env",
            "cgi-bin/.env",
            "static/.env.prod",
            "apps/Public/.env",
            ".env.a.b",
            over_max.as_str(),
        ];
        for bad in bad_plain_files {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \"{bad}\"\nencrypted = \".env.enc\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "plaintext role must reject `{bad}`"
            );
        }

        let bad_enc_files = [".env.php.enc", ".env.prod.php.enc", ".env.a.b.enc"];
        for bad in bad_enc_files {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \".env\"\nencrypted = \"{bad}\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "encrypted role must reject `{bad}`"
            );
        }

        let bad_example_files = [".env.php.example", ".env.js.example", ".env.a.b.example"];
        for bad in bad_example_files {
            let text = format!(
                "version = 1\n[env.dev]\nfile = \".env\"\nencrypted = \".env.enc\"\nexample = \"{bad}\"\nrecipients = []\n"
            );
            assert!(
                matches!(
                    EnvcrewConfig::from_toml_str(&text),
                    Err(ConfigError::InvalidPath { .. })
                ),
                "example role must reject `{bad}`"
            );
        }
    }

    #[test]
    fn tc_14_01_rejects_unsafe_env_names_in_validator_and_upsert() {
        let mut config = EnvcrewConfig::default();
        let too_long = "a".repeat(MAX_ENV_SUFFIX_LEN + 1);
        for bad in [
            "php",
            "PHP",
            "php8",
            "php-fpm",
            "js",
            "sh",
            "html",
            "enc",
            "example",
            "ENC",
            "a.b",
            too_long.as_str(),
        ] {
            assert!(
                !is_safe_env_suffix(bad),
                "is_safe_env_suffix must reject `{bad}`"
            );
            assert!(
                matches!(validate_env_name(bad), Err(ConfigError::InvalidEnvName(_))),
                "validate_env_name must reject `{bad}`"
            );
            assert!(
                matches!(
                    config.upsert_recipient(bad, "aman", "k"),
                    Err(ConfigError::InvalidEnvName(_))
                ),
                "upsert_recipient must reject `{bad}`"
            );
        }
    }

    #[test]
    fn tc_14_01_accepts_valid_suffixes_and_monorepo_folders() {
        let max_suffix = "a".repeat(MAX_ENV_SUFFIX_LEN);
        for good in [
            "dev",
            "prod",
            "staging",
            "api_v2",
            "us-east-1",
            max_suffix.as_str(),
        ] {
            assert!(
                is_safe_env_suffix(good),
                "is_safe_env_suffix must accept `{good}`"
            );
            assert!(
                validate_env_name(good).is_ok(),
                "validate_env_name must accept `{good}`"
            );
        }

        let valid_toml = format!(
            r#"version = 1

[env.dev]
file = ".env"
encrypted = ".env.enc"
example = ".env.example"
recipients = []

[env.prod]
file = ".env.prod"
encrypted = ".env.prod.enc"
recipients = []

[env.web_dev]
file = "apps/web/.env"
encrypted = "apps/web/.env.enc"
example = "apps/web/.env.example"
recipients = []

[env.api_staging]
file = "services/api/.env.staging"
encrypted = "services/api/.env.staging.enc"
example = "services/api/.env.staging.example"
recipients = []

[env.deploy_max]
file = "deploy/.env.{max_suffix}"
encrypted = "deploy/.env.{max_suffix}.enc"
recipients = []
"#
        );
        assert!(
            EnvcrewConfig::from_toml_str(&valid_toml).is_ok(),
            "valid profiles and monorepo folders must pass"
        );
    }

    fn config_with_local_keys(env: &str, local_keys: &str) -> Result<EnvcrewConfig, ConfigError> {
        EnvcrewConfig::from_toml_str(&format!(
            "version = 1\n\n[env.{env}]\nfile = \".env.x\"\nencrypted = \".env.x.enc\"\nlocal_keys = {local_keys}\n"
        ))
    }

    // TC-17-01: `local_keys` is refused on production names, not on lookalikes.
    #[test]
    fn tc_17_01_local_keys_refused_on_production_envs_only() {
        for env in [
            "prod",
            "PROD",
            "production",
            "prod-eu",
            "prod_eu",
            "eu-prod",
            "eu_prod",
            "eu-prod-1",
            "Production-eu",
        ] {
            let err = config_with_local_keys(env, "[\"DB_PASSWORD\"]").expect_err(env);
            assert!(
                matches!(err, ConfigError::InvalidLocalKey { .. }),
                "{env}: {err}"
            );
            config_with_local_keys(env, "[]").expect("empty list is fine on production");
        }
        for env in ["dev", "product", "product-demo", "my-products", "reprod"] {
            config_with_local_keys(env, "[\"DB_PASSWORD\"]").expect(env);
        }
    }

    // TC-17-01: the file names count as well as the environment name.
    #[test]
    fn tc_17_01_local_keys_refused_on_production_file_names() {
        let parse = |file: &str, encrypted: &str, local_keys: &str| {
            EnvcrewConfig::from_toml_str(&format!(
                "version = 1\n\n[env.app]\nfile = {file:?}\nencrypted = {encrypted:?}\nlocal_keys = {local_keys}\n"
            ))
        };
        for (file, encrypted, field) in [
            (".env.prod", ".env.prod.enc", "`file`"),
            ("apps/api/.env.EU-Production", ".env.app.enc", "`file`"),
            (".env.app", ".env.prod.enc", "`encrypted`"),
            (".env", "deploy/.env.prod_eu.enc", "`encrypted`"),
        ] {
            let err = parse(file, encrypted, "[\"DB_URL\"]").expect_err(file);
            assert!(
                matches!(&err, ConfigError::InvalidLocalKey { reason, .. } if reason.contains(field)),
                "{file}: {err}"
            );
            parse(file, encrypted, "[]").expect("empty list is fine on production");
        }
        for (file, encrypted) in [
            (".env", ".env.enc"),
            (".env.product-demo", ".env.product-demo.enc"),
        ] {
            parse(file, encrypted, "[\"DB_URL\"]").expect(file);
        }
    }

    #[test]
    fn invisible_characters_are_rejected_and_shown_escaped() {
        for c in [
            '\u{00AD}',
            '\u{061C}',
            '\u{200B}',
            '\u{2028}',
            '\u{2029}',
            '\u{202E}',
            '\u{2060}',
            '\u{2069}',
            '\u{3164}',
            '\u{FEFF}',
            '\u{FFA0}',
            '\u{E0041}',
        ] {
            let escape = format!("\\u{{{:x}}}", u32::from(c));
            let alias = format!("version = 1\n\n[recipients]\n\"bob{c}\" = \"age1x\"\n");
            let path = format!(
                "version = 1\n\n[env.dev]\nfile = \"a{c}b/.env\"\nencrypted = \".env.enc\"\n"
            );
            for text in [alias, path] {
                let err = EnvcrewConfig::from_toml_str(&text)
                    .expect_err(&escape)
                    .to_string();
                assert!(err.contains(&escape), "{err:?}");
                assert!(!err.contains(c), "{err:?}");
            }
        }
        for c in ['\u{00A0}', '\u{2800}', '\u{FE0F}', '\u{FFF9}'] {
            let text = format!("version = 1\n\n[recipients]\n\"bob{c}\" = \"age1x\"\n");
            let err = EnvcrewConfig::from_toml_str(&text)
                .expect_err("alias")
                .to_string();
            assert!(!err.contains(c), "{err:?}");
        }
        EnvcrewConfig::from_toml_str(
            "version = 1\n\n[env.dev]\nfile = \"a`; run `id/.env\"\nencrypted = \".env.enc\"\n",
        )
        .expect_err("backtick in a path");
        for name in ["José", "王芳", "বব", "a b"] {
            let text = format!("version = 1\n\n[recipients]\n\"{name}\" = \"age1x\"\n");
            EnvcrewConfig::from_toml_str(&text).expect(name);
        }
        EnvcrewConfig::from_toml_str(
            "version = 1\n\n[env.dev]\nfile = \"\u{2699}\u{FE0F}/.env\"\nencrypted = \".env.enc\"\n",
        )
        .expect("emoji directory");
    }

    #[test]
    fn local_keys_error_escapes_control_characters_in_the_path() {
        let err = EnvcrewConfig::from_toml_str(
            "version = 1\n\n[env.app]\nfile = \"a\\u001b]0;pwn\\u202e/.env.prod\"\nencrypted = \".env.app.enc\"\nlocal_keys = [\"X\"]\n",
        )
        .expect_err("production file")
        .to_string();
        assert!(!err.chars().any(is_display_unsafe), "{err:?}");
        assert!(err.contains("\\u{1b}]0;pwn"), "{err}");
    }

    // TC-17-01: names are validated without echoing a pasted secret (`INV-SEC-08`).
    #[test]
    fn tc_17_01_local_keys_names_duplicates_and_limit() {
        for bad in [
            "DB_PASSWORD=hunter2",
            "1hunter2",
            "",
            "hunter2-x",
            " hunter2",
        ] {
            let err = config_with_local_keys("dev", &format!("[\"OK\", \"{bad}\"]"))
                .expect_err("invalid name");
            assert!(err.to_string().contains("entry 2"), "{err}");
            assert!(!format!("{err} {err:?}").contains("hunter2"));
        }
        let err = config_with_local_keys("dev", "[\"A\", \"A\"]").expect_err("duplicate");
        assert!(err.to_string().contains("more than once"), "{err}");

        let list = |count: usize| {
            let keys: Vec<String> = (0..count).map(|n| format!("\"K{n}\"")).collect();
            format!("[{}]", keys.join(", "))
        };
        config_with_local_keys("dev", &list(MAX_LOCAL_KEYS)).expect("limit is allowed");
        config_with_local_keys("dev", &list(MAX_LOCAL_KEYS + 1)).expect_err("over the limit");
    }

    // A misspelled setting must not silently disable a protection.
    #[test]
    fn tc_17_01_unknown_env_settings_are_rejected() {
        for typo in ["local_key = [\"hunter2\"]", "signed = true"] {
            let err = EnvcrewConfig::from_toml_str(&format!(
                "version = 1\n[env.dev]\nfile = \".env\"\nencrypted = \".env.enc\"\n{typo}\n"
            ))
            .expect_err(typo);
            assert!(err.to_string().contains("line 5"), "{err}");
            assert!(!format!("{err:?}").contains("hunter2"));
        }
    }

    #[test]
    fn tc_02_04_unknown_top_level_settings_are_rejected() {
        for unknown in [
            "sign = true",
            "\"hunter2\" = 1",
            "[envs.prod]\nsign = true",
            "[recipient]\nalice = \"hunter2\"",
        ] {
            let text = format!("version = 1\n{unknown}\n");
            let err = EnvcrewConfig::from_toml_str(&text).expect_err(unknown);
            assert!(
                matches!(err, ConfigError::ParseError { line: 2, .. }),
                "{unknown}: {err:?}"
            );
            assert!(!format!("{err} {err:?}").contains("hunter2"));
        }

        // A newer schema may add settings, so its version is reported first.
        assert!(matches!(
            EnvcrewConfig::from_toml_str("version = 2\nnew_setting = true\n"),
            Err(ConfigError::NewerVersion { found: 2, .. })
        ));
    }

    #[test]
    fn tc_17_01_local_keys_and_strict_example_round_trip_and_stay_optional() {
        let mut config = EnvcrewConfig::default();
        config.env.insert("dev".into(), EnvProfile::for_env("dev"));
        let text = config.to_toml_string().expect("serialize defaults");
        assert!(!text.contains("local_keys") && !text.contains("strict_example"));

        let profile = config.env.get_mut("dev").expect("dev");
        profile.local_keys = vec!["DB_HOST".into(), "DB_PASSWORD".into()];
        profile.strict_example = true;
        let text = config.to_toml_string().expect("serialize");
        assert_eq!(EnvcrewConfig::from_toml_str(&text).expect("parse"), config);
    }

    #[cfg(unix)]
    #[test]
    fn load_refuses_a_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside");
        sample().save_to_dir(outside.path()).expect("save");
        let link = EnvcrewConfig::path_in(dir.path());
        std::os::unix::fs::symlink(EnvcrewConfig::path_in(outside.path()), &link).expect("symlink");
        let err = EnvcrewConfig::load_from_dir(dir.path()).expect_err("symlink");
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn upsert_refuses_unsafe_aliases_without_changing_anything() {
        for alias in ["a\nb", "\u{1b}[31mred", "bob\u{200b}", "al\u{202e}ice"] {
            let mut config = EnvcrewConfig::default();
            let err = config
                .upsert_recipient("dev", alias, "age1x")
                .expect_err("unsafe alias");
            assert!(matches!(err, ConfigError::InvalidAlias(_)), "{alias:?}");
            assert_eq!(config, EnvcrewConfig::default());
        }
    }

    // TC-14-01: Windows opens `public.` and `public ` as `public`.
    #[test]
    fn trailing_dots_and_spaces_do_not_bypass_folder_checks() {
        for folder in ["public.", "public ", "www. .", ".git.", ".github ", "apps."] {
            let mut config = EnvcrewConfig::default();
            let mut profile = EnvProfile::for_env("dev");
            profile.file = PathBuf::from(format!("{folder}/.env"));
            config.env.insert("dev".to_string(), profile);
            let err = config.validate().expect_err(folder);
            assert!(matches!(err, ConfigError::InvalidPath { .. }), "{folder:?}");
        }
    }

    // TC-14-01: old temporary files are deleted, so no environment may use such a name.
    #[test]
    fn temporary_file_names_are_not_environment_names() {
        for suffix in ["envcrew-tmp", "envcrew-tmp-1-2", "ENVCREW-TMP-1-2"] {
            assert!(!is_safe_env_suffix(suffix), "{suffix}");
        }
    }

    #[test]
    fn repo_id_generation_and_validation() {
        let mut seen = BTreeSet::new();
        for _ in 0..16 {
            let id = generate_repo_id();
            assert_eq!(id.len(), REPO_ID_LEN);
            assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'z')));
            assert!(validate_repo_id(&id).is_ok());
            assert!(seen.insert(id), "generated duplicate repo_id");
        }

        // Mixed-case ASCII alphanumeric of exact length 26 is accepted.
        assert!(validate_repo_id("AbCdEf0123456789GhIjKlMnOp").is_ok());

        for bad in [
            "",
            "short",
            "0123456789abcdef012345678",   // 25 chars
            "0123456789abcdef0123456789a", // 27 chars
            "abc:prod012345678901234567",  // contains ':'
            "abc-prod012345678901234567",  // contains '-'
            "abc_prod012345678901234567",  // contains '_'
            "abc prod012345678901234567",  // contains space
            "abc\nprod01234567890123456",  // control char
            "abc\u{202e}0123456789012345678901",
        ] {
            let err = validate_repo_id(bad).expect_err("invalid repo_id");
            assert!(matches!(err, ConfigError::InvalidRepoId(_)), "{bad:?}");

            let toml_text = toml::to_string(&EnvcrewConfig {
                repo_id: Some(bad.to_string()),
                ..EnvcrewConfig::default()
            })
            .expect("serialize bad repo_id");
            let parsed_err = EnvcrewConfig::from_toml_str(&toml_text).expect_err("toml invalid");
            assert!(
                matches!(parsed_err, ConfigError::InvalidRepoId(_)),
                "expected InvalidRepoId for {bad:?}, got {parsed_err:?}"
            );
        }

        let id = generate_repo_id();
        let cfg = EnvcrewConfig {
            repo_id: Some(id.clone()),
            ..EnvcrewConfig::default()
        };
        let toml_text = cfg.to_toml_string().expect("serialize");
        assert!(toml_text.contains(&format!("repo_id = \"{id}\"")));
        assert_eq!(
            EnvcrewConfig::from_toml_str(&toml_text).expect("parse"),
            cfg
        );
    }

    #[test]
    fn tc_105_is_production_profile_checks_env_name_and_filenames() {
        for prod_name in [
            "prod",
            "production",
            "PROD",
            "prod-eu",
            "eu_prod",
            "api-production",
        ] {
            let profile = EnvProfile::for_env(prod_name);
            assert!(is_production_env(prod_name), "{prod_name}");
            assert!(is_production_profile(prod_name, &profile), "{prod_name}");
            assert!(profile.is_production(prod_name), "{prod_name}");
        }

        for non_prod_name in ["dev", "staging", "product-demo"] {
            let profile = EnvProfile::for_env(non_prod_name);
            assert!(!is_production_env(non_prod_name), "{non_prod_name}");
            assert!(
                !is_production_profile(non_prod_name, &profile),
                "{non_prod_name}"
            );
            assert!(!profile.is_production(non_prod_name), "{non_prod_name}");
        }

        let mut custom_file = EnvProfile::for_env("app");
        custom_file.file = PathBuf::from(".env.prod");
        assert!(is_production_profile("app", &custom_file));
        assert!(custom_file.is_production("app"));

        let mut custom_enc = EnvProfile::for_env("app");
        custom_enc.encrypted = PathBuf::from(".env.production.enc");
        assert!(is_production_profile("app", &custom_enc));

        let mut custom_example = EnvProfile::for_env("app");
        custom_example.example = Some(PathBuf::from(".env.prod.example"));
        assert!(is_production_profile("app", &custom_example));

        let mut default_example = EnvProfile::for_env("dev");
        default_example.example = Some(PathBuf::from(".env.example"));
        assert!(!is_production_profile("dev", &default_example));
    }
}
