//! Read-only, warning-only hardcoded secret scanner (`FEAT-19`, `envcrew scan`).
//!
//! Scans tracked files in the Git index (`--staged` for staged paths only) or
//! non-ignored files outside Git using four detection methods:
//! 1. Known values from local plaintext `.env*` files (`aho-corasick`)
//! 2. Known variable names from `.env*.example` / `.env*` assigned a literal
//! 3. Suspicious variable names (`KEY`, `SECRET`, `TOKEN`, etc.) assigned a literal
//! 4. Built-in high-confidence secret formats (Stripe, AWS, GitHub, Slack, Google, PEM)
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-03` / `INV-SEC-07`: Zero network I/O and zero telemetry.
//! - `INV-SEC-04`: Zero shelling out (`git` index read in-process via `crate::git_index`).
//! - `INV-SEC-05`: Read-only execution; refuses symlinks and repository escapes.
//! - `INV-SEC-08`: Plaintext secret values live only inside `Zeroizing` buffers and are
//!   never stored in `Finding`, `ScanReport`, `ScanError`, `Display`, or `Debug` output.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::ops::Range;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use owo_colors::OwoColorize;
use regex::Regex;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::{
    self, escape_unsafe, ConfigError, EnvProfile, EnvcrewConfig, CONFIG_FILE_NAME,
    DEFAULT_ENV_NAME, LEGACY_CONFIG_FILE_NAME,
};
use crate::crypto::{self, CryptoError};
use crate::env_parser::{self, EnvParseError};
use crate::git_index;
use crate::gitignore::{self, evaluate, is_dir_ignored, GitBehavior, RuleSet, Verdict};

/// Maximum file size scanned or read as an ignore file (1 MiB).
const MAX_SCAN_FILE_BYTES: u64 = 1_048_576;
/// Number of leading bytes sniffed for NUL bytes to detect binary files (8 KiB).
const BINARY_SNIFF_BYTES: usize = 8192;
/// Repository-root ignore file specific to `envcrew scan`.
const SCANIGNORE_FILE_NAME: &str = ".envcrewscanignore";
/// Inline comment marker that suppresses all four detectors on a line.
const ALLOW_MARKER: &str = "envcrew:allow";

/// Detection method that produced a scan finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Method {
    /// Method 1: exact value of a variable from a local plaintext `.env*` file.
    KnownValue,
    /// Method 2: variable name from `.env*.example` (or `.env*`) assigned a literal.
    KnownName { source: String },
    /// Method 3a: suspicious variable name (`KEY`, `SECRET`, `TOKEN`, etc.) assigned a literal.
    SuspiciousName,
    /// Method 3b: built-in high-confidence secret format.
    KnownFormat,
}

impl Method {
    fn rank(&self) -> u8 {
        match self {
            Self::KnownValue => 0,
            Self::KnownName { .. } => 1,
            Self::SuspiciousName => 2,
            Self::KnownFormat => 3,
        }
    }

    fn tag(&self) -> &'static str {
        match self {
            Self::KnownValue => "(known value)",
            Self::KnownName { .. } => "(known name)",
            Self::SuspiciousName | Self::KnownFormat => "(possible)",
        }
    }
}

/// A single scan finding. Intentionally has NO value field (`INV-SEC-08`),
/// so neither `Display` nor `Debug` can leak plaintext secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub path: PathBuf,
    pub line: usize,
    pub name: String,
    pub method: Method,
    pub env: Option<String>,
}

/// Options controlling [`scan_repo`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanOptions {
    /// Environments whose `.env*` values and `.env*.example` names are loaded.
    /// Empty = every environment in `.envcrew.toml` (or Methods 3a/3b only if `.envcrew.toml` is absent).
    pub envs: Vec<String>,
    /// Scan only staged paths from the Git index.
    pub staged: bool,
}

/// Result of [`scan_repo`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
}

impl ScanReport {
    /// Returns `true` when no findings were reported.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Render the scan report for terminal or CI output (`INV-SEC-08`: never prints secret values).
    #[must_use]
    pub fn format_report(&self, use_color: bool, ci: bool) -> String {
        let color = use_color && !ci;
        if self.findings.is_empty() {
            let msg = "ok: no hardcoded secrets found";
            return if color {
                format!("{}", msg.green())
            } else {
                msg.to_string()
            };
        }

        let count = self.findings.len();
        let footer = "Move each value into the matching `.env` file and read it from the environment; mark a false alarm with `envcrew:allow`";

        if ci {
            let mut lines = Vec::with_capacity(count + 2);
            lines.push(format!(
                "warning: possible hardcoded secrets ({count}); values are not shown"
            ));
            for finding in &self.findings {
                let loc = format!(
                    "{}:{}",
                    escape_unsafe(&path_to_slash(&finding.path)),
                    finding.line
                );
                let name = escape_unsafe(&finding.name);
                let tag = finding.method.tag();
                let detail = format_detail(finding);
                lines.push(format!("{loc} {name} {tag} {detail}"));
            }
            lines.push(footer.to_string());
            return lines.join("\n");
        }

        struct Row {
            loc: String,
            name: String,
            detail: String,
            tag: &'static str,
        }

        let rows: Vec<Row> = self
            .findings
            .iter()
            .map(|finding| Row {
                loc: format!(
                    "{}:{}",
                    escape_unsafe(&path_to_slash(&finding.path)),
                    finding.line
                ),
                name: escape_unsafe(&finding.name),
                detail: format_detail(finding),
                tag: finding.method.tag(),
            })
            .collect();

        let w1 = rows
            .iter()
            .map(|r| r.loc.chars().count())
            .max()
            .unwrap_or(0);
        let w2 = rows
            .iter()
            .map(|r| r.name.chars().count())
            .max()
            .unwrap_or(0);
        let w3 = rows
            .iter()
            .map(|r| r.detail.chars().count())
            .max()
            .unwrap_or(0);

        let mut lines = Vec::with_capacity(count + 2);
        let header = if color {
            format!(
                "{} possible hardcoded secrets ({count}); values are not shown",
                "warning:".yellow().bold()
            )
        } else {
            format!("warning: possible hardcoded secrets ({count}); values are not shown")
        };
        lines.push(header);

        for row in rows {
            let pad1 = " ".repeat(w1 - row.loc.chars().count() + 2);
            let pad2 = " ".repeat(w2 - row.name.chars().count() + 2);
            let pad3 = " ".repeat(w3 - row.detail.chars().count() + 2);
            let tag_rendered = if color {
                format!("{}", row.tag.yellow())
            } else {
                row.tag.to_string()
            };
            lines.push(format!(
                "  {}{pad1}{}{pad2}{}{pad3}{tag_rendered}",
                row.loc, row.name, row.detail
            ));
        }
        lines.push(footer.to_string());
        lines.join("\n")
    }
}

fn format_detail(finding: &Finding) -> String {
    match &finding.method {
        Method::KnownValue => {
            let env = finding.env.as_deref().unwrap_or(DEFAULT_ENV_NAME);
            format!("value of `{}`", escape_unsafe(env))
        }
        Method::KnownName { source } => {
            if let Some(env) = finding
                .env
                .as_deref()
                .filter(|&e| e != DEFAULT_ENV_NAME && !source.contains(e))
            {
                format!(
                    "name from `{}` (`{}`)",
                    escape_unsafe(source),
                    escape_unsafe(env)
                )
            } else {
                format!("name from `{}`", escape_unsafe(source))
            }
        }
        Method::SuspiciousName => "suspicious name".to_string(),
        Method::KnownFormat => "known format".to_string(),
    }
}

/// Typed errors for `envcrew scan` (`INV-SEC-08`: never interpolates secret values).
#[derive(Debug, Error)]
pub enum ScanError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("failed to parse `{label}`: {source}")]
    EnvParse {
        label: String,
        #[source]
        source: EnvParseError,
    },
    #[error(
        "`{}` is not in a Git repository (`--staged` requires Git)",
        escape_unsafe(&.0.to_string_lossy())
    )]
    NotAGitRepository(PathBuf),
    #[error("failed to read Git index: {0}")]
    GitIndex(#[source] io::Error),
    #[error(
        "refusing to read symlinked ignore file `{}`",
        escape_unsafe(&.0.to_string_lossy())
    )]
    SymlinkNotAllowed(PathBuf),
    #[error(
        "ignore file `{}` is larger than 1 MiB",
        escape_unsafe(&.0.to_string_lossy())
    )]
    IgnoreFileTooLarge(PathBuf),
    #[error("I/O error on `{}`: {source}", escape_unsafe(&.path.to_string_lossy()))]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

struct KnownNameMeta {
    /// 0 = env-specific example, 1 = shared `.env.example`, 2 = plaintext `.env*`.
    priority: u8,
    env: String,
    source: String,
}

struct ScanKnowledge {
    known_values: Vec<(Zeroizing<String>, String, String)>,
    matcher: Option<AhoCorasick>,
    known_names: BTreeMap<String, KnownNameMeta>,
    skip_repo_paths: BTreeSet<String>,
}

/// Scan the repository or directory at `repo_root` with `options`.
/// 100% offline (`INV-SEC-03`), read-only (`INV-SEC-05`), no shelling out (`INV-SEC-04`).
pub fn scan_repo(repo_root: &Path, options: &ScanOptions) -> Result<ScanReport, ScanError> {
    let canonical_root = fs::canonicalize(repo_root).map_err(|source| ScanError::Io {
        path: repo_root.to_path_buf(),
        source,
    })?;

    let knowledge = load_scan_knowledge(&canonical_root, options)?;
    let candidates = collect_candidate_paths(&canonical_root, options.staged)?;

    let mut findings = Vec::new();
    let mut files_scanned = 0usize;

    for rel_path in candidates {
        if should_skip_rel_path(&rel_path, &knowledge.skip_repo_paths) {
            continue;
        }
        let full_path = canonical_root.join(&rel_path);
        let Some(bytes) = read_scannable_file(&canonical_root, &full_path)? else {
            continue;
        };
        files_scanned += 1;

        let text = normalize_newlines_lossy(&bytes);
        scan_file_text(&rel_path, &text, &knowledge, &mut findings);
    }

    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.method.rank().cmp(&b.method.rank()))
            .then_with(|| a.name.cmp(&b.name))
    });

    Ok(ScanReport {
        findings,
        files_scanned,
    })
}

fn load_scan_knowledge(
    repo_root: &Path,
    options: &ScanOptions,
) -> Result<ScanKnowledge, ScanError> {
    let mut selected_envs: Vec<(String, EnvProfile)> = Vec::new();
    let mut skip_repo_paths = BTreeSet::new();

    match EnvcrewConfig::load_from_dir(repo_root) {
        Ok(config) => {
            for profile in config.env.values() {
                record_profile_paths(profile, &mut skip_repo_paths);
            }
            if options.envs.is_empty() {
                if let Some(dev_profile) = config.env.get(DEFAULT_ENV_NAME) {
                    selected_envs.push((DEFAULT_ENV_NAME.to_string(), dev_profile.clone()));
                }
                for (env_name, profile) in &config.env {
                    if env_name != DEFAULT_ENV_NAME {
                        selected_envs.push((env_name.clone(), profile.clone()));
                    }
                }
            } else {
                let mut seen = BTreeSet::new();
                for env_name in &options.envs {
                    if !seen.insert(env_name.as_str()) {
                        continue;
                    }
                    let profile = config.profile(env_name)?;
                    selected_envs.push((env_name.clone(), profile.clone()));
                }
            }
        }
        Err(ConfigError::NotFound(_)) => {
            if !options.envs.is_empty() {
                let mut seen = BTreeSet::new();
                for env_name in &options.envs {
                    if !seen.insert(env_name.as_str()) {
                        continue;
                    }
                    config::validate_env_name(env_name)?;
                    let profile = EnvProfile::for_env(env_name);
                    record_profile_paths(&profile, &mut skip_repo_paths);
                    selected_envs.push((env_name.clone(), profile));
                }
            }
        }
        Err(err) => return Err(ScanError::Config(err)),
    }

    let mut known_values: Vec<(Zeroizing<String>, String, String)> = Vec::new();
    let mut known_names: BTreeMap<String, KnownNameMeta> = BTreeMap::new();

    for (env_name, profile) in &selected_envs {
        // Plaintext `.env*` file (Method 1 values + Method 2 fallback names).
        let plain_path = repo_root.join(&profile.file);
        let plain_label = path_to_slash(&profile.file);
        if let Some(text) = read_env_document_if_present(repo_root, &plain_path)? {
            let pairs =
                env_parser::extract_key_values(&text).map_err(|source| ScanError::EnvParse {
                    label: plain_label.clone(),
                    source,
                })?;
            for (key, value) in pairs {
                let is_local = profile.local_keys.iter().any(|local| local == &key);
                if !is_local
                    && is_eligible_known_value(&value)
                    && !known_values
                        .iter()
                        .any(|(existing, _, _)| existing.as_str() == value.as_str())
                {
                    known_values.push((value, env_name.clone(), key.clone()));
                }
                insert_known_name(
                    &mut known_names,
                    key,
                    KnownNameMeta {
                        priority: 2,
                        env: env_name.clone(),
                        source: plain_label.clone(),
                    },
                );
            }
        }

        // Example file (Method 2 names).
        let (example_path, example_label, is_shared_fallback) =
            resolve_example_target(repo_root, env_name, profile)?;
        if let Some(text) = read_env_document_if_present(repo_root, &example_path)? {
            let keys = env_parser::extract_keys(&text).map_err(|source| ScanError::EnvParse {
                label: example_label.clone(),
                source,
            })?;
            let priority = if is_shared_fallback { 1 } else { 0 };
            for key in keys {
                insert_known_name(
                    &mut known_names,
                    key,
                    KnownNameMeta {
                        priority,
                        env: env_name.clone(),
                        source: example_label.clone(),
                    },
                );
            }
        }
    }

    let matcher = if known_values.is_empty() {
        None
    } else {
        let ac = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(known_values.iter().map(|(val, _, _)| val.as_str()))
            .map_err(|err| ScanError::Io {
                path: repo_root.to_path_buf(),
                source: io::Error::other(err),
            })?;
        Some(ac)
    };

    Ok(ScanKnowledge {
        known_values,
        matcher,
        known_names,
        skip_repo_paths,
    })
}

fn record_profile_paths(profile: &EnvProfile, skip_repo_paths: &mut BTreeSet<String>) {
    skip_repo_paths.insert(normalized_skip_key(&profile.file));
    skip_repo_paths.insert(normalized_skip_key(&profile.encrypted));
    if let Some(ref ex) = profile.example {
        skip_repo_paths.insert(normalized_skip_key(ex));
    }
}

fn normalized_skip_key(path: &Path) -> String {
    path_to_slash(path)
        .trim_start_matches("./")
        .to_ascii_lowercase()
}

fn insert_known_name(
    known_names: &mut BTreeMap<String, KnownNameMeta>,
    key: String,
    candidate: KnownNameMeta,
) {
    match known_names.get_mut(&key) {
        Some(existing) if existing.priority <= candidate.priority => {}
        _ => {
            known_names.insert(key, candidate);
        }
    }
}

fn resolve_example_target(
    repo_root: &Path,
    env_name: &str,
    profile: &EnvProfile,
) -> Result<(PathBuf, String, bool), ScanError> {
    if let Some(ref rel) = profile.example {
        return Ok((repo_root.join(rel), path_to_slash(rel), false));
    }
    let named_rel = format!(".env.{env_name}.example");
    let named_path = repo_root.join(&named_rel);
    match fs::symlink_metadata(&named_path) {
        Ok(_) => Ok((named_path, named_rel, false)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok((
            repo_root.join(".env.example"),
            ".env.example".to_string(),
            true,
        )),
        Err(source) => Err(ScanError::Io {
            path: named_path,
            source,
        }),
    }
}

fn read_env_document_if_present(
    repo_root: &Path,
    path: &Path,
) -> Result<Option<Zeroizing<String>>, ScanError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ScanError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };
    crypto::ensure_path_within_repo(repo_root, path)?;
    if !meta.is_file() {
        return Err(ScanError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"),
        });
    }
    let bytes = Zeroizing::new(fs::read(path).map_err(|source| ScanError::Io {
        path: path.to_path_buf(),
        source,
    })?);
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| ScanError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidData, "file is not valid UTF-8"),
    })?;
    Ok(Some(Zeroizing::new(text)))
}

fn collect_candidate_paths(canonical_root: &Path, staged: bool) -> Result<Vec<PathBuf>, ScanError> {
    let index_opt = if staged {
        let Some(paths) =
            git_index::list_staged_paths(canonical_root).map_err(ScanError::GitIndex)?
        else {
            return Err(ScanError::NotAGitRepository(canonical_root.to_path_buf()));
        };
        Some(paths)
    } else {
        git_index::list_tracked_paths(canonical_root).map_err(ScanError::GitIndex)?
    };

    if let Some(index_paths) = index_opt {
        let scanignore = load_ignore_file(&index_paths.work_tree.join(SCANIGNORE_FILE_NAME), "")?;
        let mut candidates = Vec::new();
        for work_rel in index_paths.paths {
            let work_rel_slash = path_to_slash(&work_rel);
            if is_ignored_by_scanignore(scanignore.as_ref(), &work_rel_slash) {
                continue;
            }
            let full = index_paths.work_tree.join(&work_rel);
            if let Ok(repo_rel) = full.strip_prefix(canonical_root) {
                candidates.push(repo_rel.to_path_buf());
            }
        }
        candidates.sort();
        return Ok(candidates);
    }

    // Outside any Git repository (`!staged`): walk directory tree respecting `.gitignore` + `.envcrewscanignore`.
    let scanignore = load_ignore_file(&canonical_root.join(SCANIGNORE_FILE_NAME), "")?;
    let mut gitignore_stack = Vec::new();
    let mut candidates = Vec::new();
    walk_non_git_dir(
        canonical_root,
        Path::new(""),
        &mut gitignore_stack,
        scanignore.as_ref(),
        &mut candidates,
    )?;
    candidates.sort();
    Ok(candidates)
}

fn walk_non_git_dir(
    canonical_root: &Path,
    rel_dir: &Path,
    gitignore_stack: &mut Vec<RuleSet>,
    scanignore: Option<&RuleSet>,
    candidates: &mut Vec<PathBuf>,
) -> Result<(), ScanError> {
    let cur_dir = if rel_dir.as_os_str().is_empty() {
        canonical_root.to_path_buf()
    } else {
        canonical_root.join(rel_dir)
    };
    let rel_dir_slash = path_to_slash(rel_dir);

    let pushed_gitignore =
        if let Some(rules) = load_ignore_file(&cur_dir.join(".gitignore"), &rel_dir_slash)? {
            gitignore_stack.push(rules);
            true
        } else {
            false
        };

    let result = walk_non_git_entries(
        canonical_root,
        &cur_dir,
        rel_dir,
        gitignore_stack,
        scanignore,
        candidates,
    );

    if pushed_gitignore {
        gitignore_stack.pop();
    }
    result
}

fn walk_non_git_entries(
    canonical_root: &Path,
    cur_dir: &Path,
    rel_dir: &Path,
    gitignore_stack: &mut Vec<RuleSet>,
    scanignore: Option<&RuleSet>,
    candidates: &mut Vec<PathBuf>,
) -> Result<(), ScanError> {
    let read_dir = fs::read_dir(cur_dir).map_err(|source| ScanError::Io {
        path: cur_dir.to_path_buf(),
        source,
    })?;

    let mut entries = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|source| ScanError::Io {
            path: cur_dir.to_path_buf(),
            source,
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(|entry| entry.file_name());

    let git_behavior = GitBehavior {
        ignores_case: cfg!(any(target_os = "macos", target_os = "windows")),
        splits_prefix: false,
    };

    for entry in entries {
        let ft = entry.file_type().map_err(|source| ScanError::Io {
            path: entry.path(),
            source,
        })?;
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        let entry_rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let entry_rel_slash = path_to_slash(&entry_rel);

        if ft.is_dir() {
            let refs: Vec<&RuleSet> = gitignore_stack.iter().collect();
            if is_dir_ignored(&refs, &entry_rel_slash, git_behavior) {
                continue;
            }
            if let Some(si) = scanignore {
                if GitBehavior::ALL
                    .into_iter()
                    .any(|git| is_dir_ignored(&[si], &entry_rel_slash, git))
                {
                    continue;
                }
            }
            walk_non_git_dir(
                canonical_root,
                &entry_rel,
                gitignore_stack,
                scanignore,
                candidates,
            )?;
        } else if ft.is_file() {
            let refs: Vec<&RuleSet> = gitignore_stack.iter().collect();
            if evaluate(&refs, &entry_rel_slash, git_behavior) == Verdict::Ignored {
                continue;
            }
            if is_ignored_by_scanignore(scanignore, &entry_rel_slash) {
                continue;
            }
            candidates.push(entry_rel);
        }
    }
    Ok(())
}

fn is_ignored_by_scanignore(scanignore: Option<&RuleSet>, rel_slash: &str) -> bool {
    scanignore.is_some_and(|set| {
        GitBehavior::ALL
            .into_iter()
            .any(|git| gitignore::evaluate(&[set], rel_slash, git) == Verdict::Ignored)
    })
}

fn load_ignore_file(path: &Path, base: &str) -> Result<Option<RuleSet>, ScanError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ScanError::Io {
                path: path.to_path_buf(),
                source,
            })
        }
    };
    if meta.file_type().is_symlink() {
        return Err(ScanError::SymlinkNotAllowed(path.to_path_buf()));
    }
    if !meta.is_file() {
        return Err(ScanError::Io {
            path: path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::InvalidInput, "ignore path is not a file"),
        });
    }
    if meta.len() > MAX_SCAN_FILE_BYTES {
        return Err(ScanError::IgnoreFileTooLarge(path.to_path_buf()));
    }
    let file = fs::File::open(path).map_err(|source| ScanError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_SCAN_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| ScanError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > MAX_SCAN_FILE_BYTES {
        return Err(ScanError::IgnoreFileTooLarge(path.to_path_buf()));
    }
    Ok(Some(RuleSet::parse(base, &bytes)))
}

fn should_skip_rel_path(rel_path: &Path, skip_repo_paths: &BTreeSet<String>) -> bool {
    for component in rel_path.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return true;
        }
    }
    let Some(file_name) = rel_path.file_name() else {
        return true;
    };
    let lower_name = file_name.to_string_lossy().to_lowercase();
    if lower_name == ".env"
        || lower_name.starts_with(".env.")
        || lower_name == CONFIG_FILE_NAME
        || lower_name == LEGACY_CONFIG_FILE_NAME
        || lower_name == SCANIGNORE_FILE_NAME
    {
        return true;
    }
    skip_repo_paths.contains(&normalized_skip_key(rel_path))
}

fn read_scannable_file(
    canonical_root: &Path,
    full_path: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, ScanError> {
    let meta = match fs::symlink_metadata(full_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ScanError::Io {
                path: full_path.to_path_buf(),
                source,
            })
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    if crypto::ensure_path_within_repo(canonical_root, full_path).is_err() {
        return Ok(None);
    }
    if meta.len() > MAX_SCAN_FILE_BYTES {
        return Ok(None);
    }

    let file = match fs::File::open(full_path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(ScanError::Io {
                path: full_path.to_path_buf(),
                source,
            })
        }
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(MAX_SCAN_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| ScanError::Io {
            path: full_path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > MAX_SCAN_FILE_BYTES {
        return Ok(None);
    }
    let sniff_len = bytes.len().min(BINARY_SNIFF_BYTES);
    if bytes[..sniff_len].contains(&0) {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn normalize_newlines_lossy(bytes: &[u8]) -> Zeroizing<String> {
    let lossy = String::from_utf8_lossy(bytes);
    let mut out = Zeroizing::new(String::with_capacity(lossy.len()));
    for (idx, part) in lossy.split('\r').enumerate() {
        if idx > 0 {
            out.push('\n');
            out.push_str(part.strip_prefix('\n').unwrap_or(part));
        } else {
            out.push_str(part);
        }
    }
    out
}

#[derive(Clone)]
struct LineCandidate {
    line: usize,
    name: String,
    method: Method,
    env: Option<String>,
    line_span: Range<usize>,
}

fn scan_file_text(
    rel_path: &Path,
    text: &str,
    knowledge: &ScanKnowledge,
    out_findings: &mut Vec<Finding>,
) {
    if text.is_empty() {
        return;
    }

    let mut line_starts = vec![0usize];
    for (idx, byte) in text.bytes().enumerate() {
        if byte == b'\n' && idx + 1 < text.len() {
            line_starts.push(idx + 1);
        }
    }

    let mut lines: Vec<&str> = Vec::with_capacity(line_starts.len());
    let mut allowlisted: Vec<bool> = Vec::with_capacity(line_starts.len());
    for (idx, &start) in line_starts.iter().enumerate() {
        let next_start = line_starts.get(idx + 1).copied().unwrap_or(text.len());
        let line_slice = text[start..next_start]
            .strip_suffix('\n')
            .unwrap_or(&text[start..next_start]);
        allowlisted.push(line_slice.contains(ALLOW_MARKER));
        lines.push(line_slice);
    }

    let mut candidates: Vec<LineCandidate> = Vec::new();

    // Method 1: Known values across entire file text.
    if let Some(ref ac) = knowledge.matcher {
        for mat in ac.find_iter(text) {
            let line_idx = line_starts
                .partition_point(|&start| start <= mat.start())
                .saturating_sub(1);
            if allowlisted.get(line_idx).copied().unwrap_or(false) {
                continue;
            }
            let line_start = line_starts[line_idx];
            let line_end = line_start + lines[line_idx].len();
            let rel_start = mat.start().saturating_sub(line_start);
            let rel_end = mat.end().min(line_end).saturating_sub(line_start);
            let (_, ref env_name, ref key_name) = knowledge.known_values[mat.pattern().as_usize()];
            candidates.push(LineCandidate {
                line: line_idx + 1,
                name: key_name.clone(),
                method: Method::KnownValue,
                env: Some(env_name.clone()),
                line_span: rel_start..rel_end,
            });
        }
    }

    // Methods 2, 3a, and 3b per non-allowlisted line.
    for (line_idx, &line_str) in lines.iter().enumerate() {
        if allowlisted[line_idx] {
            continue;
        }
        let line_no = line_idx + 1;
        scan_line_assignments(line_no, line_str, &knowledge.known_names, &mut candidates);
        scan_line_known_formats(line_no, line_str, &mut candidates);
    }

    // Suppress lower-confidence overlaps on the same line:
    // 1) KnownValue span overlapping KnownName / SuspiciousName RHS span suppresses KnownName / SuspiciousName.
    // 2) KnownFormat span overlapping any KnownValue / KnownName / SuspiciousName span suppresses KnownFormat.
    let known_value_spans: Vec<(usize, Range<usize>)> = candidates
        .iter()
        .filter(|c| matches!(c.method, Method::KnownValue))
        .map(|c| (c.line, c.line_span.clone()))
        .collect();

    candidates.retain(|c| {
        if matches!(c.method, Method::KnownName { .. } | Method::SuspiciousName) {
            return !known_value_spans
                .iter()
                .any(|(line, span)| *line == c.line && spans_overlap(span, &c.line_span));
        }
        true
    });

    let non_format_spans: Vec<(usize, Range<usize>)> = candidates
        .iter()
        .filter(|c| !matches!(c.method, Method::KnownFormat))
        .map(|c| (c.line, c.line_span.clone()))
        .collect();

    candidates.retain(|c| {
        if matches!(c.method, Method::KnownFormat) {
            return !non_format_spans
                .iter()
                .any(|(line, span)| *line == c.line && spans_overlap(span, &c.line_span));
        }
        true
    });

    // Deduplicate by (line, name), keeping lowest rank (highest confidence).
    let mut best_by_line_name: BTreeMap<(usize, String), LineCandidate> = BTreeMap::new();
    for candidate in candidates {
        let key = (candidate.line, candidate.name.clone());
        match best_by_line_name.get(&key) {
            Some(existing) if existing.method.rank() <= candidate.method.rank() => {}
            _ => {
                best_by_line_name.insert(key, candidate);
            }
        }
    }

    for candidate in best_by_line_name.into_values() {
        out_findings.push(Finding {
            path: rel_path.to_path_buf(),
            line: candidate.line,
            name: candidate.name,
            method: candidate.method,
            env: candidate.env,
        });
    }
}

fn spans_overlap(a: &Range<usize>, b: &Range<usize>) -> bool {
    a.start < b.end && b.start < a.end
}

fn is_eligible_known_value(val: &str) -> bool {
    if val.chars().count() < 8 {
        return false;
    }
    if distinct_char_count(val) < 4 {
        return false;
    }
    if val.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let lower = val.trim().to_ascii_lowercase();
    if COMMON_NON_SECRET_VALUES.contains(&lower.as_str()) {
        return false;
    }
    !is_placeholder_pattern(&lower)
}

const COMMON_NON_SECRET_VALUES: &[&str] = &[
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "postgres",
    "postgresql",
    "mysql",
    "mariadb",
    "redis",
    "mongodb",
    "sqlite",
    "rabbitmq",
    "elasticsearch",
    "memcached",
    "development",
    "production",
    "staging",
    "testing",
    "changeme",
    "example",
    "password",
    "secret",
    "placeholder",
    "undefined",
    "default",
    "null",
    "true",
    "false",
];

const PLACEHOLDER_EXACT: &[&str] = &[
    "changeme",
    "change_me",
    "change-me",
    "replace_me",
    "replace-me",
    "replaceme",
    "todo",
    "fixme",
    "tbd",
    "placeholder",
    "dummy",
    "sample",
    "example",
    "test_only",
    "not_set",
    "unset",
    "none",
    "null",
    "undefined",
    "secret_here",
    "token_here",
    "password_here",
];

fn is_placeholder_pattern(lower_trimmed: &str) -> bool {
    (lower_trimmed.starts_with('<') && lower_trimmed.ends_with('>'))
        || (lower_trimmed.starts_with("${") && lower_trimmed.ends_with('}'))
        || (lower_trimmed.starts_with("{{") && lower_trimmed.ends_with("}}"))
        || lower_trimmed.starts_with("xxx")
        || (lower_trimmed.starts_with("your_") && lower_trimmed.ends_with("_here"))
        || (lower_trimmed.starts_with("your-") && lower_trimmed.ends_with("-here"))
}

fn is_literal_placeholder(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    PLACEHOLDER_EXACT.contains(&lower.as_str())
        || is_placeholder_pattern(&lower)
        || lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower.starts_with("example_")
        || lower.starts_with("example-")
        || lower.ends_with("_here")
        || lower.ends_with("-here")
        || lower.ends_with("_example")
        || lower.ends_with("-example")
}

fn distinct_char_count(s: &str) -> usize {
    let mut seen = Vec::with_capacity(8);
    for ch in s.chars() {
        if !seen.contains(&ch) {
            seen.push(ch);
            if seen.len() >= 4 {
                return seen.len();
            }
        }
    }
    seen.len()
}

fn assignment_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?:"([A-Za-z_][A-Za-z0-9_-]*)"|'([A-Za-z_][A-Za-z0-9_-]*)')[ \t]*(=>|:)|(?:(export|const|let|var|val|mut|final)[ \t]+|\$)?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*(:=|=|:)"#,
        )
        .ok()
    })
    .as_ref()
}

fn scan_line_assignments(
    line_no: usize,
    line_str: &str,
    known_names: &BTreeMap<String, KnownNameMeta>,
    candidates: &mut Vec<LineCandidate>,
) {
    let Some(re) = assignment_regex() else {
        return;
    };

    let mut cursor = 0usize;
    while cursor < line_str.len() {
        let Some(caps) = re.captures(&line_str[cursor..]) else {
            break;
        };
        let Some(whole) = caps.get(0) else {
            break;
        };
        let match_start = cursor + whole.start();
        let match_end = cursor + whole.end();

        let (ident, op, kw) = if let Some(q_double) = caps.get(1) {
            let op = caps.get(3).map_or("", |m| m.as_str());
            (q_double.as_str(), op, None)
        } else if let Some(q_single) = caps.get(2) {
            let op = caps.get(3).map_or("", |m| m.as_str());
            (q_single.as_str(), op, None)
        } else {
            // Ensure bare identifier starts on a non-identifier boundary.
            if match_start > 0 {
                let prev = line_str.as_bytes()[match_start - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' {
                    cursor = match_start + 1;
                    continue;
                }
            }
            let kw = caps.get(4).map(|m| m.as_str());
            let ident = caps.get(5).map_or("", |m| m.as_str());
            let op = caps.get(6).map_or("", |m| m.as_str());
            (ident, op, kw)
        };

        // Guard against `!=`, `<=`, `>=`, `==`, `=>`, `::`, `:=` mismatches.
        if op == "=" && match_start > 0 {
            // Verify operator itself wasn't preceded by `!`, `<`, `>`, etc. when no ws matched.
            let op_byte_offset = match_end - op.len();
            if op_byte_offset > 0 {
                let before_op = line_str.as_bytes()[op_byte_offset - 1];
                if matches!(
                    before_op,
                    b'!' | b'<'
                        | b'>'
                        | b'='
                        | b'+'
                        | b'-'
                        | b'*'
                        | b'/'
                        | b'&'
                        | b'|'
                        | b'^'
                        | b'~'
                        | b'?'
                ) {
                    cursor = match_end;
                    continue;
                }
            }
        }
        if op == "=" && line_str[match_end..].starts_with(['=', '>']) {
            cursor = match_end;
            continue;
        }
        if op == ":" {
            let op_byte_offset = match_end - 1;
            if op_byte_offset > 0 && line_str.as_bytes()[op_byte_offset - 1] == b':' {
                cursor = match_end;
                continue;
            }
            if line_str[match_end..].starts_with([':', '='])
                || line_str[match_end..].starts_with("//")
            {
                cursor = match_end;
                continue;
            }
        }

        let after_op = &line_str[match_end..];
        let Some(extracted) = extract_assignment_literal(ident, op, kw, after_op, match_end) else {
            cursor = match_end;
            continue;
        };

        cursor = extracted.next_cursor.max(match_end);

        if let Some(meta) = known_names.get(ident) {
            candidates.push(LineCandidate {
                line: line_no,
                name: ident.to_string(),
                method: Method::KnownName {
                    source: meta.source.clone(),
                },
                env: Some(meta.env.clone()),
                line_span: extracted.span,
            });
        } else if is_suspicious_name(ident) {
            candidates.push(LineCandidate {
                line: line_no,
                name: ident.to_string(),
                method: Method::SuspiciousName,
                env: None,
                line_span: extracted.span,
            });
        }
    }
}

struct ExtractedLiteral {
    span: Range<usize>,
    next_cursor: usize,
}

fn extract_assignment_literal(
    lhs_name: &str,
    op: &str,
    kw: Option<&str>,
    after_op: &str,
    rhs_base: usize,
) -> Option<ExtractedLiteral> {
    let ws = after_op
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let trimmed = &after_op[ws..];
    if trimmed.is_empty() {
        return None;
    }

    let first = trimmed.as_bytes()[0];
    if matches!(first, b'"' | b'\'' | b'`') {
        let quote = first as char;
        let close_rel = find_closing_quote_on_line(&trimmed[1..], quote)?;
        let inner = &trimmed[1..1 + close_rel];
        let span_start = rhs_base + ws;
        let span_end = span_start + 1 + close_rel + 1;
        if contains_template_or_shell_var(inner) || !passes_literal_content_filters(inner) {
            return None;
        }
        return Some(ExtractedLiteral {
            span: span_start..span_end,
            next_cursor: span_end,
        });
    }

    let without_comment = strip_bare_inline_comment(trimmed);
    let bare = without_comment
        .trim_end_matches([' ', '\t'])
        .trim_end_matches([',', ';'])
        .trim_end_matches([' ', '\t']);

    if bare.is_empty() {
        return None;
    }
    if bare.contains([' ', '\t']) {
        return None;
    }
    if bare.contains(['+', '<', '>', '(', ')', '[', ']', '{', '}'])
        || bare.contains("||")
        || bare.contains("&&")
        || bare.contains("??")
        || bare.contains("==")
        || bare.contains("!=")
        || (!bare.contains("://") && bare.contains('?'))
        || bare.starts_with('$')
        || bare.contains("::")
    {
        return None;
    }
    if bare == lhs_name {
        return None;
    }
    if is_boolean_null_or_number(bare) {
        return None;
    }
    if is_dotted_lookup(bare) && !bare.starts_with("eyJ") {
        return None;
    }
    if is_bare_identifier(bare) {
        if matches!(kw, Some("const" | "let" | "var" | "val" | "mut" | "final")) {
            return None;
        }
        if matches!(op, "=" | ":=")
            && kw != Some("export")
            && bare.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_')
        {
            return None;
        }
        if op == ":" && is_pascal_case_type(bare) {
            return None;
        }
    }
    if !passes_literal_content_filters(bare) {
        return None;
    }

    let span_start = rhs_base + ws;
    let span_end = span_start + bare.len();
    Some(ExtractedLiteral {
        span: span_start..span_end,
        next_cursor: span_end,
    })
}

fn find_closing_quote_on_line(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    for (idx, ch) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == quote {
            return Some(idx);
        }
    }
    None
}

fn strip_bare_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut ws_start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b' ' || b == b'\t' {
            if ws_start.is_none() {
                ws_start = Some(idx);
            }
        } else if b == b'#' || s[idx..].starts_with("//") {
            if let Some(start) = ws_start {
                return &s[..start];
            }
            ws_start = None;
        } else {
            ws_start = None;
        }
    }
    s
}

fn contains_template_or_shell_var(s: &str) -> bool {
    s.as_bytes()
        .windows(2)
        .any(|w| w[0] == b'$' && (w[1] == b'{' || w[1].is_ascii_alphabetic() || w[1] == b'_'))
}

fn is_boolean_null_or_number(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "true" | "false" | "null" | "none" | "nil" | "undefined" | "nan" | "inf" | "infinity"
    ) {
        return true;
    }
    let digits = s.strip_prefix(['-', '+']).unwrap_or(s);
    let mut saw_digit = false;
    let mut saw_dot = false;
    for b in digits.bytes() {
        if b.is_ascii_digit() {
            saw_digit = true;
        } else if b == b'.' && !saw_dot {
            saw_dot = true;
        } else if b == b'_' && saw_digit {
            continue;
        } else {
            return false;
        }
    }
    saw_digit
}

fn is_dotted_lookup(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split('.') {
        if !is_bare_identifier(part) {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn is_bare_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_pascal_case_type(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    let Some(second) = bytes.next() else {
        return false;
    };
    first.is_ascii_uppercase()
        && second.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_alphabetic())
}

fn passes_literal_content_filters(lit: &str) -> bool {
    let trimmed = lit.trim();
    if trimmed.is_empty() || trimmed.chars().count() < 8 {
        return false;
    }
    if distinct_char_count(trimmed) < 4 {
        return false;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if is_literal_placeholder(trimmed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(after_scheme) = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
    {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or_default();
        let has_credentials = authority
            .rsplit_once('@')
            .and_then(|(userinfo, _)| userinfo.split_once(':'))
            .is_some_and(|(_, password)| !password.is_empty());
        if !has_credentials {
            return false;
        }
    }
    true
}

fn is_suspicious_name(ident: &str) -> bool {
    let segments = split_identifier_segments(ident);
    if segments.is_empty() {
        return false;
    }
    let lower_segments: Vec<String> = segments.iter().map(|s| s.to_ascii_lowercase()).collect();

    let has_secret_word = lower_segments.iter().any(|seg| {
        matches!(
            seg.as_str(),
            "key"
                | "keys"
                | "secret"
                | "secrets"
                | "token"
                | "tokens"
                | "password"
                | "passwords"
                | "passwd"
                | "pwd"
                | "credential"
                | "credentials"
                | "private"
        )
    });
    if !has_secret_word {
        return false;
    }

    let has_public = lower_segments.iter().any(|seg| seg == "public");
    let has_private_or_secret = lower_segments
        .iter()
        .any(|seg| matches!(seg.as_str(), "private" | "secret" | "secrets"));
    if has_public && !has_private_or_secret {
        return false;
    }

    if let Some(last) = lower_segments.last() {
        if NON_SECRET_METADATA_SUFFIXES.contains(&last.as_str()) {
            return false;
        }
    }
    true
}

const NON_SECRET_METADATA_SUFFIXES: &[&str] = &[
    "url",
    "uri",
    "endpoint",
    "path",
    "dir",
    "file",
    "prefix",
    "suffix",
    "header",
    "length",
    "len",
    "size",
    "timeout",
    "ttl",
    "enabled",
    "disabled",
    "flag",
    "mode",
    "type",
    "format",
    "alg",
    "algorithm",
    "name",
    "field",
    "param",
    "query",
    "label",
    "pattern",
    "regex",
    "count",
    "index",
    "port",
    "host",
    "version",
];

fn split_identifier_segments(ident: &str) -> Vec<&str> {
    let mut segments = Vec::new();
    for part in ident.split(['_', '-']) {
        if part.is_empty() {
            continue;
        }
        let bytes = part.as_bytes();
        let mut start = 0usize;
        for i in 1..bytes.len() {
            let prev = bytes[i - 1];
            let curr = bytes[i];
            let next_is_lower = bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase);
            let split_here = (curr.is_ascii_uppercase()
                && (prev.is_ascii_lowercase() || prev.is_ascii_digit()))
                || (curr.is_ascii_uppercase() && prev.is_ascii_uppercase() && next_is_lower);
            if split_here {
                segments.push(&part[start..i]);
                start = i;
            }
        }
        segments.push(&part[start..]);
    }
    segments
}

fn known_format_matchers() -> &'static [(&'static str, Option<Regex>)] {
    static MATCHERS: OnceLock<Vec<(&'static str, Option<Regex>)>> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        [
            ("Stripe key", r"\b(?:sk_live|sk_test|rk_live)_[A-Za-z0-9_]{8,}\b"),
            ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            (
                "GitHub token",
                r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
            ),
            ("Slack token", r"\bxox[abpr]-[0-9A-Za-z-]{10,}\b"),
            ("Google API key", r"\bAIza[0-9A-Za-z_-]{20,}\b"),
            ("private key", r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        ]
        .into_iter()
        .map(|(label, pattern)| (label, Regex::new(pattern).ok()))
        .collect()
    })
}

fn scan_line_known_formats(line_no: usize, line_str: &str, candidates: &mut Vec<LineCandidate>) {
    for (label, maybe_re) in known_format_matchers() {
        let Some(re) = maybe_re else {
            continue;
        };
        for mat in re.find_iter(line_str) {
            candidates.push(LineCandidate {
                line: line_no,
                name: (*label).to_string(),
                method: Method::KnownFormat,
                env: None,
                line_span: mat.start()..mat.end(),
            });
        }
    }
}

fn path_to_slash(path: &Path) -> String {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const SECRET_DEV: &str = "dev_stripe_val_99887766";
    const SECRET_PROD: &str = "prod_stripe_val_11223344";
    const SECRET_CRLF: &str = "crlf_secret_val_55667788";
    const SECRET_LOCAL: &str = "local_only_secret_aabbcc";

    fn init_dev_prod_config(dir: &Path) {
        let toml = r#"version = 1

[recipients]
alice = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.dev]
file = ".env"
encrypted = ".env.enc"
example = ".env.example"
recipients = ["alice"]
local_keys = ["LOCAL_ONLY_TOKEN"]

[env.prod]
file = ".env.prod"
encrypted = ".env.prod.enc"
recipients = ["alice"]
"#;
        fs::write(dir.join(CONFIG_FILE_NAME), toml).expect("write config");
    }

    #[test]
    fn tc_19_01_known_values_across_languages_skips_and_zero_leakage() {
        let dir = TempDir::new().expect("tempdir");
        init_dev_prod_config(dir.path());

        let env_dev = format!(
            "STRIPE_KEY=\"{SECRET_DEV}\"\n\
             PORT=3000\n\
             HOST=localhost\n\
             ENABLED=true\n\
             DB_ENGINE=postgres\n\
             REPEATED=aaaaaaaaaaaa\n\
             DIGITS_ONLY=1234567890\n\
             LOCAL_ONLY_TOKEN={SECRET_LOCAL}\n"
        );
        let env_prod = format!(
            "PROD_STRIPE_KEY={SECRET_PROD}\r\n\
             CRLF_SECRET='{SECRET_CRLF}'\r\n"
        );
        fs::write(dir.path().join(".env"), env_dev).expect("write .env");
        fs::write(dir.path().join(".env.prod"), env_prod).expect("write .env.prod");
        fs::write(dir.path().join(".env.enc"), "ciphertext\n").expect("write .env.enc");
        fs::write(dir.path().join(".env.example"), "STRIPE_KEY=\n").expect("write .env.example");

        // Plant values across JS, Python, PHP, Go, YAML, JSON, Dockerfile, Markdown.
        fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
        fs::write(
            dir.path().join("src/pay.js"),
            format!("const s = '{SECRET_DEV}';\nconst p = 3000;\nconst h = 'localhost';\n"),
        )
        .expect("write js");
        fs::write(
            dir.path().join("src/app.py"),
            format!("token = \"{SECRET_PROD}\"\nflag = True\nlocal = \"{SECRET_LOCAL}\"\n"),
        )
        .expect("write py");
        fs::write(
            dir.path().join("src/mail.php"),
            format!("<?php\n$k = \"{SECRET_CRLF}\";\n"),
        )
        .expect("write php");
        fs::write(
            dir.path().join("src/main.go"),
            format!("package main\nvar db = \"postgres\"\nvar k = \"{SECRET_DEV}\"\n"),
        )
        .expect("write go");
        fs::write(
            dir.path().join("config.yml"),
            format!("stripe: {SECRET_PROD}\n"),
        )
        .expect("write yaml");
        fs::write(
            dir.path().join("data.json"),
            format!("{{\"host\": \"localhost\", \"secret\": \"{SECRET_CRLF}\"}}\n"),
        )
        .expect("write json");
        fs::write(
            dir.path().join("Dockerfile"),
            format!("ENV STRIPE={SECRET_DEV}\n"),
        )
        .expect("write Dockerfile");
        fs::write(
            dir.path().join("NOTES.md"),
            format!("Remember key {SECRET_PROD} is prod.\n"),
        )
        .expect("write md");

        // Binary file (NUL in first 8 KiB) -> skipped.
        let mut binary = format!("prefix {SECRET_DEV}").into_bytes();
        binary.push(0);
        binary.extend_from_slice(b"tail");
        fs::write(dir.path().join("blob.bin"), binary).expect("write bin");

        // Oversized > 1 MiB file -> skipped.
        let mut big = format!("{SECRET_DEV}\n");
        big.push_str(&"x".repeat(1_050_000));
        fs::write(dir.path().join("huge.txt"), big).expect("write huge");

        // Symlink -> skipped.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = TempDir::new().expect("outside");
            let ext_file = outside.path().join("ext.txt");
            fs::write(&ext_file, format!("x = \"{SECRET_DEV}\"\n")).expect("write ext");
            symlink(&ext_file, dir.path().join("link.txt")).expect("symlink");
        }

        let report = scan_repo(dir.path(), &ScanOptions::default()).expect("scan");
        assert_eq!(report.files_scanned, 8);

        let summary: Vec<(String, usize, String, Option<String>)> = report
            .findings
            .iter()
            .map(|f| {
                assert_eq!(f.method, Method::KnownValue);
                (
                    path_to_slash(&f.path),
                    f.line,
                    f.name.clone(),
                    f.env.clone(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    "Dockerfile".to_string(),
                    1,
                    "STRIPE_KEY".to_string(),
                    Some("dev".to_string())
                ),
                (
                    "NOTES.md".to_string(),
                    1,
                    "PROD_STRIPE_KEY".to_string(),
                    Some("prod".to_string())
                ),
                (
                    "config.yml".to_string(),
                    1,
                    "PROD_STRIPE_KEY".to_string(),
                    Some("prod".to_string())
                ),
                (
                    "data.json".to_string(),
                    1,
                    "CRLF_SECRET".to_string(),
                    Some("prod".to_string())
                ),
                (
                    "src/app.py".to_string(),
                    1,
                    "PROD_STRIPE_KEY".to_string(),
                    Some("prod".to_string())
                ),
                (
                    "src/mail.php".to_string(),
                    2,
                    "CRLF_SECRET".to_string(),
                    Some("prod".to_string())
                ),
                (
                    "src/main.go".to_string(),
                    3,
                    "STRIPE_KEY".to_string(),
                    Some("dev".to_string())
                ),
                (
                    "src/pay.js".to_string(),
                    1,
                    "STRIPE_KEY".to_string(),
                    Some("dev".to_string())
                ),
            ]
        );

        let dbg = format!("{report:?}");
        let rendered_plain = report.format_report(false, false);
        let rendered_ci = report.format_report(false, true);
        for secret in [SECRET_DEV, SECRET_PROD, SECRET_CRLF, SECRET_LOCAL] {
            assert!(!dbg.contains(secret), "Debug leaked {secret}");
            assert!(!rendered_plain.contains(secret), "plain leaked {secret}");
            assert!(!rendered_ci.contains(secret), "ci leaked {secret}");
        }
    }

    #[test]
    fn tc_19_02_known_names_without_plaintext_env_and_false_positive_skips() {
        let dir = TempDir::new().expect("tempdir");
        init_dev_prod_config(dir.path());
        fs::write(
            dir.path().join(".env.example"),
            "DB_PASSWORD=\nSTRIPE_KEY=\nAUTH_HEADER=\n",
        )
        .expect("write .env.example");

        let code = r#"
DB_PASSWORD = "real_db_password_123"
AUTH_HEADER: bare_yaml_token_123
const cfg = {"STRIPE_KEY": "st_test_real_9988"}
$arr = ['DB_PASSWORD' => 'php_secret_value_1']
export AUTH_HEADER=exported_bare_secret

// Must be skipped:
EMPTY = ""
SHORT = "abc123"
STRIPE_KEY = "changeme"
STRIPE_KEY = "<your_key>"
STRIPE_KEY = "${STRIPE_KEY}"
STRIPE_KEY = "your_key_here"
STRIPE_KEY = "xxxxxxxxxxxx"
DB_PASSWORD = process.env.DB_PASSWORD
DB_PASSWORD = os.environ["DB_PASSWORD"]
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_PASSWORD = getenv("DB_PASSWORD")
DB_PASSWORD = ENV["DB_PASSWORD"]
DB_PASSWORD = std::env::var("DB_PASSWORD")
MY_STRIPE_KEY = "not_exact_known_name_1"
"#;
        fs::write(dir.path().join("app.txt"), code).expect("write app.txt");

        let report = scan_repo(dir.path(), &ScanOptions::default()).expect("scan");
        let hits: Vec<(usize, &str, &Method)> = report
            .findings
            .iter()
            .map(|f| (f.line, f.name.as_str(), &f.method))
            .collect();

        let known_src = Method::KnownName {
            source: ".env.example".to_string(),
        };
        assert_eq!(
            hits,
            vec![
                (2, "DB_PASSWORD", &known_src),
                (3, "AUTH_HEADER", &known_src),
                (4, "STRIPE_KEY", &known_src),
                (5, "DB_PASSWORD", &known_src),
                (6, "AUTH_HEADER", &known_src),
                // Line 22: MY_STRIPE_KEY is not exact `STRIPE_KEY`, so it falls through to SuspiciousName.
                (22, "MY_STRIPE_KEY", &Method::SuspiciousName),
            ]
        );
    }

    #[test]
    fn tc_19_03_suspicious_names_known_formats_and_noise_suppression() {
        let dir = TempDir::new().expect("tempdir");

        // Build test tokens dynamically so static scanners don't treat test source as live creds.
        let stripe_live = format!("{}_{}", "sk_live", "abc1234567890");
        let stripe_test = format!("{}_{}", "sk_test", "abc1234567890");
        let stripe_rk = format!("{}_{}", "rk_live", "abc1234567890");
        let aws_akia = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let aws_asia = format!("{}{}", "ASIA", "IOSFODNN7EXAMPLE");
        let gh_pat_classic = format!("{}_{}", "ghp", "1234567890abcdef1234567890");
        let gh_oauth = format!("{}_{}", "gho", "1234567890abcdef1234567890");
        let gh_server = format!("{}_{}", "ghs", "1234567890abcdef1234567890");
        let gh_fine = format!("{}_{}", "github_pat", "1234567890abcdef1234567890");
        let slack_bot = format!("{}-{}", "xoxb", "1234567890-abcdef");
        let google_key = format!("{}{}", "AIza", "SyA1234567890abcdef123456");
        let pem_header = format!("{} {} {}", "-----BEGIN", "RSA PRIVATE", "KEY-----");

        let source = format!(
            "\
STRIPE_KEY = \"st_key_123456\"\n\
const stripeKey = \"camel_val_12345\"\n\
stripe-key: yaml_bare_12345\n\
innocent_a = \"{stripe_live}\"\n\
innocent_b = \"{stripe_test}\"\n\
innocent_c = \"{stripe_rk}\"\n\
innocent_d = \"{aws_akia}\"\n\
innocent_e = \"{aws_asia}\"\n\
innocent_f = \"{gh_pat_classic}\"\n\
innocent_g = \"{gh_oauth}\"\n\
innocent_h = \"{gh_server}\"\n\
innocent_i = \"{gh_fine}\"\n\
innocent_j = \"{slack_bot}\"\n\
innocent_k = \"{google_key}\"\n\
{pem_header}\n\
// Single finding when both suspicious name and known format match:\n\
API_KEY = \"{stripe_live}\"\n\
// Suppressed false alarms:\n\
TOKEN_URL = \"https://auth.example.com/oauth/token\"\n\
KEY_PREFIX = \"user:\"\n\
KEY_NAME = \"primary_key\"\n\
password = \"\"\n\
apiKey = \"changeme\"\n\
const apiKey = defaultApiKey\n\
password = user_password\n\
api_key: SecretString\n\
PUBLIC_KEY_ID = \"pk_1234567890\"\n\
"
        );
        fs::write(dir.path().join("code.txt"), source).expect("write code.txt");

        let report = scan_repo(dir.path(), &ScanOptions::default()).expect("scan");
        let results: Vec<(usize, &str, &Method)> = report
            .findings
            .iter()
            .map(|f| (f.line, f.name.as_str(), &f.method))
            .collect();

        assert_eq!(
            results,
            vec![
                (1, "STRIPE_KEY", &Method::SuspiciousName),
                (2, "stripeKey", &Method::SuspiciousName),
                (3, "stripe-key", &Method::SuspiciousName),
                (4, "Stripe key", &Method::KnownFormat),
                (5, "Stripe key", &Method::KnownFormat),
                (6, "Stripe key", &Method::KnownFormat),
                (7, "AWS access key", &Method::KnownFormat),
                (8, "AWS access key", &Method::KnownFormat),
                (9, "GitHub token", &Method::KnownFormat),
                (10, "GitHub token", &Method::KnownFormat),
                (11, "GitHub token", &Method::KnownFormat),
                (12, "GitHub token", &Method::KnownFormat),
                (13, "Slack token", &Method::KnownFormat),
                (14, "Google API key", &Method::KnownFormat),
                (15, "private key", &Method::KnownFormat),
                (17, "API_KEY", &Method::SuspiciousName),
            ]
        );

        let rendered = report.format_report(false, false);
        assert!(!rendered.contains("st_key_123456"));
        assert!(!rendered.contains(&stripe_live));
        assert!(!rendered.contains(&aws_akia));
        assert!(!rendered.contains(&gh_pat_classic));
    }

    #[test]
    fn allow_marker_scanignore_crlf_lone_cr_and_hostile_names() {
        let dir = TempDir::new().expect("tempdir");
        init_dev_prod_config(dir.path());
        fs::write(dir.path().join(".env"), format!("API_KEY={SECRET_DEV}\n")).expect("write .env");
        fs::write(
            dir.path().join(SCANIGNORE_FILE_NAME),
            "ignored_dir/\n*.fixture.js\n",
        )
        .expect("write scanignore");

        fs::create_dir_all(dir.path().join("ignored_dir")).expect("mkdir");
        fs::write(
            dir.path().join("ignored_dir/secret.js"),
            format!("const a = '{SECRET_DEV}';\n"),
        )
        .expect("write ignored");
        fs::write(
            dir.path().join("test.fixture.js"),
            format!("const b = '{SECRET_DEV}';\n"),
        )
        .expect("write fixture");

        // Lone CR + CRLF + envcrew:allow
        fs::write(
            dir.path().join("mixed.js"),
            format!(
                "const ok = '{SECRET_DEV}'; // envcrew:allow\r\n\
                 const bad = '{SECRET_DEV}';\r\
                 const third = '{SECRET_DEV}';\n"
            ),
        )
        .expect("write mixed");

        let report = scan_repo(dir.path(), &ScanOptions::default()).expect("scan");
        let hits: Vec<(usize, &str)> = report
            .findings
            .iter()
            .map(|f| (f.line, f.name.as_str()))
            .collect();
        assert_eq!(hits, vec![(2, "API_KEY"), (3, "API_KEY")]);

        // Hostile filename with ESC/tab is escaped in formatted output.
        let hostile_report = ScanReport {
            findings: vec![Finding {
                path: PathBuf::from("bad\x1b[31m\tfile.js"),
                line: 1,
                name: "KEY\u{202e}X".to_string(),
                method: Method::SuspiciousName,
                env: None,
            }],
            files_scanned: 1,
        };
        let plain = hostile_report.format_report(false, false);
        let ci = hostile_report.format_report(false, true);
        assert!(!plain.contains('\x1b'));
        assert!(!plain.contains('\t'));
        assert!(!plain.contains('\u{202e}'));
        assert!(!ci.contains('\x1b'));
        assert!(!ci.contains('\t'));
        assert!(!ci.contains('\u{202e}'));
    }

    #[test]
    fn staged_requires_git_and_respects_env_option_validation() {
        let dir = TempDir::new().expect("tempdir");
        let err = scan_repo(
            dir.path(),
            &ScanOptions {
                envs: vec![],
                staged: true,
            },
        )
        .expect_err("non-git --staged must fail");
        assert!(matches!(err, ScanError::NotAGitRepository(_)));

        init_dev_prod_config(dir.path());
        let err_env = scan_repo(
            dir.path(),
            &ScanOptions {
                envs: vec!["unknown".to_string()],
                staged: false,
            },
        )
        .expect_err("unknown env must fail");
        assert!(matches!(
            err_env,
            ScanError::Config(ConfigError::EnvironmentNotFound(_))
        ));
    }
}
