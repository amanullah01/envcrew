//! `envcrew add` command handler (`FEAT-06`, `TC-06-02`, `TC-06-03`).
//!
//! Supports `@github_user`, local `.pub` file paths, and inline `ssh-ed25519`,
//! `ssh-rsa`, or `age1...` public keys with interactive TOFU SHA-256
//! fingerprint confirmation (`--yes` to skip).

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::{self, EnvcrewConfig};
use crate::crypto::{self, CryptoError, ValidatedRecipient};
use crate::{github, trust};

#[derive(Debug, Clone)]
struct CandidateKey {
    key_type: String,
    raw_key: String,
    fingerprint: String,
    ssh_comment: Option<String>,
}

enum TargetOrigin {
    GitHub(String),
    File(PathBuf),
    Inline,
}

/// Entrypoint preserved for backward compatibility (`all_keys = false`).
pub fn run(target: String, env: String, name: Option<String>, yes: bool) -> Result<()> {
    run_with_options(target, env, name, yes, false)
}

/// Entrypoint called by CLI dispatch (`src/lib.rs`).
pub fn run_with_options(
    target: String,
    env: String,
    name: Option<String>,
    yes: bool,
    all_keys: bool,
) -> Result<()> {
    let repo_root =
        std::env::current_dir().context("failed to determine current working directory")?;
    run_in_with_options(&repo_root, &target, &env, name.as_deref(), yes, all_keys)
}

/// Execute `envcrew add` rooted at `repo_root` using process `stdin`/`stdout`/`stderr`.
pub fn run_in(
    repo_root: &Path,
    target: &str,
    env: &str,
    name: Option<&str>,
    yes: bool,
) -> Result<()> {
    run_in_with_options(repo_root, target, env, name, yes, false)
}

/// Execute `envcrew add` rooted at `repo_root` with explicit `all_keys` option.
pub fn run_in_with_options(
    repo_root: &Path,
    target: &str,
    env: &str,
    name: Option<&str>,
    yes: bool,
    all_keys: bool,
) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = anstream::stdout();
    let mut stderr = anstream::stderr();
    run_in_with_config_and_io_options(
        repo_root,
        None,
        target,
        env,
        name,
        yes,
        all_keys,
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
}

/// Deterministic, testable implementation of `envcrew add` accepting injected I/O streams.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    target: &str,
    env: &str,
    name: Option<&str>,
    yes: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_config_and_io_options(
        repo_root, None, target, env, name, yes, false, reader, stdout, stderr,
    )
}

/// Deterministic, testable implementation of `envcrew add` accepting an explicit
/// trust-store `config_dir` and injected I/O streams (`all_keys = false`).
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_config_and_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    target: &str,
    env: &str,
    name: Option<&str>,
    yes: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_config_and_io_options(
        repo_root, config_dir, target, env, name, yes, false, reader, stdout, stderr,
    )
}

/// Deterministic, testable implementation of `envcrew add` accepting an explicit
/// trust-store `config_dir`, `all_keys` option, and injected I/O streams.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_config_and_io_options<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    target: &str,
    env: &str,
    name: Option<&str>,
    yes: bool,
    all_keys: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    // 1. Validate inputs and load `.envcrew.toml` before any network call or prompt.
    // Checked now so that a missing or invalid config fails before any network
    // call; loaded again under the lock in step 5.
    EnvcrewConfig::load_from_dir(repo_root)?;
    crate::config::validate_env_name(env)?;

    let explicit_name = match name {
        Some(raw) => {
            super::init::validate_explicit_alias(raw)?;
            Some(raw.trim().to_string())
        }
        None => None,
    };

    let trimmed_target = target.trim();
    if trimmed_target.is_empty() {
        bail!("target cannot be empty; pass `@username`, a `.pub` file path, or a public key");
    }

    // 2. Classify target and resolve candidate keys.
    let (origin, mut candidates, skipped_notices) = resolve_target(repo_root, trimmed_target)?;
    for candidate in &mut candidates {
        candidate.raw_key = drop_unsafe_comment(&candidate.raw_key);
    }
    let repeated = drop_repeated_keys(&mut candidates);

    for notice in &skipped_notices {
        writeln!(stderr, "{} {notice}", "note:".yellow().bold())?;
    }
    if repeated > 0 {
        writeln!(
            stderr,
            "{} ignored {repeated} repeated key line(s)",
            "note:".yellow().bold()
        )?;
    }

    // 3. Display candidate keys + SHA-256 fingerprints.
    writeln!(
        stdout,
        "Candidate recipient key(s) for environment `{env}`:"
    )?;
    for (idx, candidate) in candidates.iter().enumerate() {
        let preview = key_preview(&candidate.raw_key);
        writeln!(
            stdout,
            "  [{}] {}  {}  ({})",
            idx + 1,
            candidate.key_type.cyan().bold(),
            preview,
            candidate.fingerprint.green()
        )?;
    }

    // 4. TOFU Confirmation / Selective Multi-Key Pinning.
    let selected = select_candidates(candidates, env, yes, all_keys, reader, stdout)?;

    // 5. Assign aliases and pin verbatim keys in `.envcrew.toml`, as it is now:
    // another command may have changed it while the prompt was open.
    let (_config_lock, fresh) = super::lock_and_reload_config(repo_root, config_dir)?;
    let Some(mut config) = fresh else {
        bail!("`.envcrew.toml` was deleted while `envcrew add` was running; nothing was changed");
    };
    let base_alias = determine_base_alias(explicit_name.as_deref(), &origin, &selected);
    let mut pinned = Vec::with_capacity(selected.len());
    let mut used_in_batch = Vec::with_capacity(selected.len());

    for (idx, candidate) in selected.iter().enumerate() {
        let alias = assign_alias(
            &config,
            &base_alias,
            idx,
            selected.len(),
            explicit_name.is_some(),
            &candidate.raw_key,
            &used_in_batch,
        );
        ensure_alias_keeps_its_key(&config, &alias, &candidate.fingerprint)?;
        used_in_batch.push(alias.clone());
        config.upsert_recipient(env, &alias, &candidate.raw_key)?;
        pinned.push((alias, candidate.fingerprint.clone()));
    }

    super::ensure_local_bindings_unchanged(repo_root, env, &pinned, config_dir)?;

    // 6. Save config atomically (LF-normalized) and record approved fingerprints in local trust store.
    config.save_to_dir(repo_root)?;
    let profile = config.profile(env)?;
    trust::upsert_trusted_env(
        repo_root,
        env,
        &pinned,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .with_context(|| super::unrecorded_message(env))?;

    if selected.iter().any(|c| c.key_type == "ssh-rsa") {
        writeln!(
            stderr,
            "{} pinned an `ssh-rsa` key (its predecessor `envlock` `0.2.x` and older decrypt `ssh-rsa` with a library affected by timing advisory `RUSTSEC-2023-0071`). Prefer `ssh-ed25519` or `age1...` keys; `ssh-rsa` support is planned for deprecation in `v1.0`.",
            "warning:".yellow().bold()
        )?;
    }

    for (alias, fingerprint) in &pinned {
        writeln!(
            stdout,
            "{} Pinned recipient `{}` ({}) in environment `{env}`.",
            "added:".green().bold(),
            alias,
            fingerprint
        )?;
    }

    // 7. Reminder to re-encrypt.
    if env == "dev" {
        writeln!(
            stdout,
            "Run 'envcrew lock' to re-encrypt secrets for the newly added recipient(s)."
        )?;
    } else {
        writeln!(
            stdout,
            "Run 'envcrew lock --env={env}' to re-encrypt secrets for the newly added recipient(s)."
        )?;
    }

    Ok(())
}

fn select_candidates<R: BufRead, W: Write>(
    candidates: Vec<CandidateKey>,
    env: &str,
    yes: bool,
    all_keys: bool,
    reader: &mut R,
    stdout: &mut W,
) -> Result<Vec<CandidateKey>> {
    if candidates.len() <= 1 {
        if !yes {
            write!(stdout, "Add recipient(s) to environment '{env}'? [y/N]: ")?;
            stdout.flush()?;

            let mut response = String::new();
            let bytes_read = reader
                .read_line(&mut response)
                .context("failed to read confirmation from stdin")?;
            let accepted = bytes_read > 0
                && matches!(response.trim().to_ascii_lowercase().as_str(), "y" | "yes");
            if !accepted {
                return Err(anyhow!("cancelled — `.envcrew.toml` was not modified"));
            }
        }
        return Ok(candidates);
    }

    let count = candidates.len();
    if yes && !all_keys {
        bail!(
            "target returned {count} compatible public keys; re-run interactively to select specific key(s) or pass --all-keys with --yes to pin all {count} keys"
        );
    }

    if yes && all_keys {
        return Ok(candidates);
    }

    if all_keys {
        write!(
            stdout,
            "Add all {count} recipient(s) to environment '{env}'? [y/N]: "
        )?;
        stdout.flush()?;

        let mut response = String::new();
        let bytes_read = reader
            .read_line(&mut response)
            .context("failed to read confirmation from stdin")?;
        let accepted =
            bytes_read > 0 && matches!(response.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !accepted {
            return Err(anyhow!("cancelled — `.envcrew.toml` was not modified"));
        }
        return Ok(candidates);
    }

    write!(
        stdout,
        "Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]: "
    )?;
    stdout.flush()?;

    let mut response = String::new();
    let bytes_read = reader
        .read_line(&mut response)
        .context("failed to read key selection from stdin")?;
    if bytes_read == 0 {
        return Err(anyhow!("cancelled — `.envcrew.toml` was not modified"));
    }

    let trimmed = response.trim();
    if matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "n" | "no" | "q" | "quit" | "cancel"
    ) {
        return Err(anyhow!("cancelled — `.envcrew.toml` was not modified"));
    }

    if trimmed.is_empty() {
        return Ok(candidates.into_iter().take(1).collect());
    }

    if matches!(trimmed.to_ascii_lowercase().as_str(), "all" | "*") {
        return Ok(candidates);
    }

    let mut selected_indices = Vec::new();
    for raw_token in trimmed.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            bail!(
                "invalid key selection `{trimmed}`; enter comma-separated key numbers (e.g. 1,2), `all`, or `n` to cancel"
            );
        }
        let idx: usize = token.parse().map_err(|_| {
            anyhow!(
                "invalid key selection `{token}`; enter comma-separated key numbers (e.g. 1,2), `all`, or `n` to cancel"
            )
        })?;
        if idx == 0 || idx > count {
            bail!("key index {idx} out of range (expected 1..={count})");
        }
        let zero_based = idx - 1;
        if !selected_indices.contains(&zero_based) {
            selected_indices.push(zero_based);
        }
    }

    let mut selected = Vec::with_capacity(selected_indices.len());
    for idx in selected_indices {
        let candidate = candidates
            .get(idx)
            .cloned()
            .ok_or_else(|| anyhow!("key index {} out of range (expected 1..={count})", idx + 1))?;
        selected.push(candidate);
    }
    Ok(selected)
}

fn resolve_target(
    repo_root: &Path,
    trimmed: &str,
) -> Result<(TargetOrigin, Vec<CandidateKey>, Vec<String>)> {
    if let Some(username) = trimmed.strip_prefix('@') {
        let report = github::fetch_github_keys(username)?;
        let candidates = report
            .keys
            .into_iter()
            .map(|k| CandidateKey {
                ssh_comment: extract_ssh_comment(&k.raw_key),
                key_type: k.key_type,
                raw_key: k.raw_key,
                fingerprint: k.fingerprint,
            })
            .collect();
        return Ok((
            TargetOrigin::GitHub(report.username),
            candidates,
            report.skipped_notices,
        ));
    }

    // Check existing file path first (handles filenames with spaces or `age1_ci.pub`).
    if !trimmed.contains('\n') && !trimmed.contains('\r') {
        if let Some(existing_path) = resolve_existing_file(repo_root, trimmed) {
            let (candidates, notices) = read_public_key_file(&existing_path)?;
            return Ok((TargetOrigin::File(existing_path), candidates, notices));
        }
    }

    // Inline key prefixes / whitespace.
    if looks_like_inline_key(trimmed) {
        let candidate = parse_single_candidate(trimmed)?;
        return Ok((TargetOrigin::Inline, vec![candidate], Vec::new()));
    }

    // Fallback to file path so missing paths (e.g. `missing.pub`) report an explicit file-not-found error.
    let path = resolve_candidate_path(repo_root, trimmed);
    let (candidates, notices) = read_public_key_file(&path)?;
    Ok((TargetOrigin::File(path), candidates, notices))
}

fn resolve_existing_file(repo_root: &Path, trimmed: &str) -> Option<PathBuf> {
    let direct = Path::new(trimmed);
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    if !direct.is_absolute() {
        let joined = repo_root.join(direct);
        if joined.is_file() {
            return Some(joined);
        }
    }
    None
}

fn resolve_candidate_path(repo_root: &Path, trimmed: &str) -> PathBuf {
    let direct = Path::new(trimmed);
    if direct.is_absolute() {
        direct.to_path_buf()
    } else {
        repo_root.join(direct)
    }
}

fn looks_like_inline_key(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("age1")
        || trimmed.starts_with("ssh-ed25519")
        || trimmed.starts_with("ssh-rsa")
        || trimmed.starts_with("ecdsa-")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("ssh-dss")
        || trimmed.chars().any(char::is_whitespace)
}

fn parse_single_candidate(raw_line: &str) -> Result<CandidateKey> {
    let line = raw_line.trim();
    let recipient = crypto::parse_recipient(line)?;
    let fingerprint = crypto::compute_fingerprint(line)?;
    let (key_type, ssh_comment) = match recipient {
        ValidatedRecipient::Age(_) => ("age".to_string(), None),
        ValidatedRecipient::Ssh(_) => (
            line.split_whitespace().next().unwrap_or("ssh").to_string(),
            extract_ssh_comment(line),
        ),
    };
    Ok(CandidateKey {
        key_type,
        raw_key: line.to_string(),
        fingerprint,
        ssh_comment,
    })
}

fn read_public_key_file(path: &Path) -> Result<(Vec<CandidateKey>, Vec<String>)> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read public key file `{}`", path.display()))?;
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");

    let lines: Vec<&str> = normalized
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();

    if lines.is_empty() {
        bail!(
            "public key file `{}` contains no public keys",
            path.display()
        );
    }

    if lines.len() == 1 {
        let candidate = parse_single_candidate(lines[0])
            .with_context(|| format!("invalid public key in `{}`", path.display()))?;
        return Ok((vec![candidate], Vec::new()));
    }

    let mut candidates = Vec::new();
    let mut notices = Vec::new();
    for line in lines {
        match crypto::parse_recipient(line) {
            Ok(ValidatedRecipient::Age(_)) => {
                let fingerprint = crypto::compute_fingerprint(line)?;
                candidates.push(CandidateKey {
                    key_type: "age".to_string(),
                    raw_key: line.to_string(),
                    fingerprint,
                    ssh_comment: None,
                });
            }
            Ok(ValidatedRecipient::Ssh(_)) => {
                let fingerprint = crypto::compute_fingerprint(line)?;
                candidates.push(CandidateKey {
                    key_type: line.split_whitespace().next().unwrap_or("ssh").to_string(),
                    raw_key: line.to_string(),
                    fingerprint,
                    ssh_comment: extract_ssh_comment(line),
                });
            }
            Err(err @ CryptoError::UnsupportedKeyType(_)) => {
                // Reject age1plugin* immediately (`INV-SEC-02`).
                return Err(err).with_context(|| format!("rejected key in `{}`", path.display()));
            }
            Err(CryptoError::UnsupportedSshKeyType(kind)) => {
                notices.push(format!(
                    "ignored unsupported SSH key `{kind}` in `{}` (only ssh-ed25519, ssh-rsa, and age1... are supported)",
                    path.display()
                ));
            }
            Err(err) => {
                notices.push(format!(
                    "ignored invalid key line in `{}`: {err}",
                    path.display()
                ));
            }
        }
    }

    if candidates.is_empty() {
        bail!(
            "no compatible public keys found in `{}` (only age1..., ssh-ed25519, and ssh-rsa are supported)",
            path.display()
        );
    }

    Ok((candidates, notices))
}

fn extract_ssh_comment(raw_key: &str) -> Option<String> {
    let mut parts = raw_key.split_whitespace();
    let _kind = parts.next()?;
    let _blob = parts.next()?;
    parts.next().map(str::to_string)
}

fn sanitize_alias_token(raw: &str) -> Option<String> {
    let head = raw.split('@').next().unwrap_or(raw);
    let cleaned: String = head
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '_' || c == '.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn determine_base_alias(
    explicit_name: Option<&str>,
    origin: &TargetOrigin,
    candidates: &[CandidateKey],
) -> String {
    if let Some(name) = explicit_name {
        return name.to_string();
    }

    match origin {
        TargetOrigin::GitHub(username) => return username.clone(),
        TargetOrigin::File(path) => {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                if let Some(alias) = sanitize_alias_token(stem) {
                    return alias;
                }
            }
        }
        TargetOrigin::Inline => {}
    }

    if let Some(first) = candidates.first() {
        if let Some(ref comment) = first.ssh_comment {
            if let Some(alias) = sanitize_alias_token(comment) {
                return alias;
            }
        }
        let fp_body = first
            .fingerprint
            .strip_prefix("SHA256:")
            .unwrap_or(&first.fingerprint);
        let short: String = fp_body
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(6)
            .collect();
        if !short.is_empty() {
            return format!("key-{}", short.to_ascii_lowercase());
        }
    }

    "recipient".to_string()
}

/// Refuse to point an existing alias at a different key: aliases are shared by
/// all environments, so this would silently replace the key in each of them.
fn ensure_alias_keeps_its_key(
    config: &EnvcrewConfig,
    alias: &str,
    fingerprint: &str,
) -> Result<()> {
    let Some(existing) = config.recipients.get(alias) else {
        return Ok(());
    };
    if crypto::compute_fingerprint(existing).is_ok_and(|fp| fp == fingerprint) {
        return Ok(());
    }
    bail!(
        "recipient alias `{alias}` already exists in `.envcrew.toml` with a different key; nothing was changed. Pass a different `--name`, or to replace the key run `{}` and add the new one to each environment",
        super::remove_command(alias, "--all")
    )
}

fn assign_alias(
    config: &EnvcrewConfig,
    base: &str,
    idx: usize,
    total: usize,
    explicit_name: bool,
    raw_key: &str,
    used_in_batch: &[String],
) -> String {
    if explicit_name && total == 1 {
        return base.to_string();
    }

    let mut suffix = if idx == 0 { 1 } else { idx + 1 };
    loop {
        let candidate = if suffix == 1 {
            base.to_string()
        } else {
            format!("{base}-{suffix}")
        };
        let taken_in_batch = used_in_batch.iter().any(|a| a == &candidate);
        let conflicts_existing = !explicit_name
            && config
                .recipients
                .get(&candidate)
                .is_some_and(|existing| existing != raw_key);

        if !taken_in_batch && !conflicts_existing {
            return candidate;
        }
        suffix += 1;
    }
}

/// Keep the first copy of each key, compared by fingerprint, and return how many
/// were dropped. Otherwise each copy would be pinned under its own alias, and
/// removing one alias would leave the key in place.
fn drop_repeated_keys(candidates: &mut Vec<CandidateKey>) -> usize {
    let before = candidates.len();
    let mut seen = BTreeSet::new();
    candidates.retain(|candidate| seen.insert(candidate.fingerprint.clone()));
    before - candidates.len()
}

/// `raw_key` without its comment if that contains characters that rewrite or
/// hide terminal output, so they never reach `.envcrew.toml`. The key itself
/// cannot contain any, because it was validated.
fn drop_unsafe_comment(raw_key: &str) -> String {
    if raw_key.chars().any(config::is_display_unsafe) {
        key_without_comment(raw_key)
    } else {
        raw_key.to_string()
    }
}

fn key_without_comment(raw_key: &str) -> String {
    raw_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

/// Shortened key for the confirmation prompt, always without the comment.
///
/// Whoever made the key chose its comment, which could otherwise imitate or
/// overwrite the fingerprint next to it.
fn key_preview(raw_key: &str) -> String {
    let key = key_without_comment(raw_key);
    let char_count = key.chars().count();
    if char_count <= 72 {
        return key;
    }
    let prefix: String = key.chars().take(40).collect();
    let suffix: String = key.chars().skip(char_count - 16).collect();
    format!("{prefix}...{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tempfile::TempDir;

    const SAMPLE_AGE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
    const SAMPLE_ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop";
    const SAMPLE_ECDSA: &str =
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@phone";

    fn init_repo() -> TempDir {
        let dir = TempDir::new().expect("tempdir");
        let cfg = EnvcrewConfig::default();
        cfg.save_to_dir(dir.path()).expect("save default config");
        dir
    }

    #[allow(deprecated)] // `age::x25519::Identity::generate`, as in `crypto.rs`.
    fn new_age_key() -> String {
        age::x25519::Identity::generate().to_public().to_string()
    }

    fn add_with(repo: &Path, cfg: &Path, key: &str, alias: &str, input: &mut impl BufRead) {
        run_in_with_config_and_io(
            repo,
            Some(cfg),
            key,
            "dev",
            Some(alias),
            false,
            input,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_or_else(|err| panic!("add {alias}: {err:#}"));
    }

    fn remove_all(repo: &Path, cfg: &Path, alias: &str) {
        crate::commands::remove::run_in_with_config_and_io(
            repo,
            Some(cfg),
            alias,
            "dev",
            true,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_or_else(|err| panic!("remove {alias}: {err:#}"));
    }

    /// Recipients of `dev` and of `[recipients]`, sorted.
    fn dev_and_pinned(repo: &Path) -> (Vec<String>, Vec<String>) {
        let config = EnvcrewConfig::load_from_dir(repo).expect("load");
        let mut dev = config.env["dev"].recipients.clone();
        dev.sort();
        (dev, config.recipients.keys().cloned().collect())
    }

    #[test]
    fn add_keeps_changes_made_while_its_prompt_was_open() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let (repo, cfg) = (dir.path(), cfg_dir.path());
        add_with(repo, cfg, &new_age_key(), "bob", &mut Cursor::new(b"y\n"));

        let carol = new_age_key();
        // While `add alice` waits for its answer, other commands run. If it held
        // the lock there, they would time out and panic.
        let mut prompt = crate::commands::ActAtPrompt::new("y\n", || {
            remove_all(repo, cfg, "bob");
            add_with(repo, cfg, &carol, "carol", &mut Cursor::new(b"y\n"));
        });
        add_with(repo, cfg, &new_age_key(), "alice", &mut prompt);

        let both = vec!["alice".to_string(), "carol".to_string()];
        assert_eq!(dev_and_pinned(repo), (both.clone(), both));
        let local = trust::load_local_records(repo, Some(cfg)).expect("trust");
        let aliases: Vec<&String> = local["dev"].recipients.keys().collect();
        assert_eq!(
            aliases,
            ["alice", "carol"],
            "trust store matches the config"
        );
    }

    #[test]
    fn concurrent_add_and_remove_keep_every_change() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let (repo, cfg) = (dir.path(), cfg_dir.path());
        let leaving: Vec<String> = (0..4).map(|i| format!("old{i}")).collect();
        for alias in &leaving {
            add_with(repo, cfg, &new_age_key(), alias, &mut Cursor::new(b"y\n"));
        }
        let joining: Vec<String> = (0..6).map(|i| format!("new{i}")).collect();

        let start = std::sync::Barrier::new(leaving.len() + joining.len());
        std::thread::scope(|scope| {
            for alias in &leaving {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    remove_all(repo, cfg, alias);
                });
            }
            for alias in &joining {
                let (start, key) = (&start, new_age_key());
                scope.spawn(move || {
                    start.wait();
                    add_with(repo, cfg, &key, alias, &mut Cursor::new(b"y\n"));
                });
            }
        });

        assert_eq!(dev_and_pinned(repo), (joining.clone(), joining.clone()));
        let local = trust::load_local_records(repo, Some(cfg)).expect("trust");
        let aliases: Vec<&String> = local["dev"].recipients.keys().collect();
        assert_eq!(aliases, joining.iter().collect::<Vec<_>>());
    }

    #[test]
    fn add_inline_age_key_with_yes_pins_config_and_prints_reminder() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let mut input = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();

        run_in_with_config_and_io(
            dir.path(),
            Some(cfg_dir.path()),
            SAMPLE_AGE,
            "prod",
            Some("prod-ci"),
            true,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("add should succeed");

        let loaded = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(
            loaded.recipients.get("prod-ci").map(String::as_str),
            Some(SAMPLE_AGE)
        );
        assert_eq!(loaded.env["prod"].recipients, vec!["prod-ci"]);

        let fp = crypto::compute_fingerprint(SAMPLE_AGE).expect("fp");
        let untrusted = trust::find_untrusted_recipients(
            dir.path(),
            "prod",
            &[("prod-ci".to_string(), fp)],
            Some(cfg_dir.path()),
        )
        .expect("check trust");
        assert!(untrusted.is_empty(), "added key must be trusted locally");

        let stdout_str = String::from_utf8(out).expect("utf8");
        assert!(stdout_str.contains("SHA256:"));
        assert!(stdout_str.contains("envcrew lock --env=prod"));
    }

    #[test]
    fn add_declined_confirmation_leaves_config_untouched() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let before = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read before");

        let mut input = Cursor::new(b"n\n");
        let mut out = Vec::new();
        let mut err = Vec::new();

        let err_res = run_in_with_config_and_io(
            dir.path(),
            Some(cfg_dir.path()),
            SAMPLE_ED25519,
            "dev",
            None,
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect_err("declined confirmation must fail");

        assert!(err_res.to_string().contains("cancelled"));
        let after = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read after");
        assert_eq!(before, after);
        assert!(!trust::trust_store_path(Some(cfg_dir.path()))
            .expect("path")
            .exists());
    }

    #[test]
    fn add_rejects_plugin_and_ecdsa_without_modifying_config() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let before = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read before");

        for bad in ["age1pluginyubikey1qqqqqq", SAMPLE_ECDSA] {
            let mut input = Cursor::new(b"");
            let mut out = Vec::new();
            let mut err = Vec::new();
            run_in_with_config_and_io(
                dir.path(),
                Some(cfg_dir.path()),
                bad,
                "dev",
                None,
                true,
                &mut input,
                &mut out,
                &mut err,
            )
            .expect_err("unsupported key must fail");
        }

        let after = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read after");
        assert_eq!(before, after);
    }

    #[test]
    fn add_multiline_pub_file_filters_unsupported_ssh_keys() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let pub_path = dir.path().join("team.pub");
        fs::write(&pub_path, format!("{SAMPLE_ECDSA}\r\n{SAMPLE_ED25519}\r\n"))
            .expect("write team.pub");

        let mut input = Cursor::new(b"y\n");
        let mut out = Vec::new();
        let mut err = Vec::new();

        run_in_with_config_and_io(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            None,
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("multiline pub file should succeed");

        let loaded = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(
            loaded.recipients.get("team").map(String::as_str),
            Some(SAMPLE_ED25519)
        );
        let stderr_str = String::from_utf8(err).expect("utf8");
        assert!(stderr_str.contains("ecdsa-sha2-nistp256"));
    }

    #[test]
    fn add_missing_pub_file_reports_file_error() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let mut input = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();

        let err_res = run_in_with_config_and_io(
            dir.path(),
            Some(cfg_dir.path()),
            "missing.pub",
            "dev",
            None,
            true,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect_err("missing file must fail");

        assert!(err_res
            .to_string()
            .contains("failed to read public key file"));
    }

    const SAMPLE_ED25519_SECOND: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea rfc8032-test1";
    const SAMPLE_AGE_THIRD: &str = SAMPLE_AGE;

    fn write_three_key_pub(dir: &Path) {
        let pub_path = dir.join("team.pub");
        fs::write(
            &pub_path,
            format!("{SAMPLE_ED25519}\n{SAMPLE_ED25519_SECOND}\n{SAMPLE_AGE_THIRD}\n"),
        )
        .expect("write team.pub");
    }

    #[test]
    fn tc_13_01_single_key_preserves_yn_prompt() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let mut input = Cursor::new(b"y\n");
        let mut out = Vec::new();
        let mut err = Vec::new();

        run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            SAMPLE_ED25519,
            "dev",
            None,
            false,
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("single key confirmation should succeed");

        let stdout_str = String::from_utf8(out).expect("utf8");
        assert!(stdout_str.contains("Add recipient(s) to environment 'dev'? [y/N]: "));
        assert!(!stdout_str.contains("Select key(s) to add"));
    }

    #[test]
    fn tc_13_01_multi_key_empty_enter_defaults_to_first_key_without_suffix() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        write_three_key_pub(dir.path());

        let mut input = Cursor::new(b"\n");
        let mut out = Vec::new();
        let mut err = Vec::new();

        run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            None,
            false,
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("empty enter should select key 1");

        let stdout_str = String::from_utf8(out).expect("utf8");
        assert!(
            stdout_str.contains("Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]: ")
        );

        let loaded = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(loaded.recipients.len(), 1);
        assert_eq!(
            loaded.recipients.get("team").map(String::as_str),
            Some(SAMPLE_ED25519)
        );
        assert_eq!(loaded.env["dev"].recipients, vec!["team"]);
    }

    #[test]
    fn tc_13_01_multi_key_comma_selection_and_deduplication() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        write_three_key_pub(dir.path());

        let mut input = Cursor::new(b"1, 3, 1\n");
        let mut out = Vec::new();
        let mut err = Vec::new();

        run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            Some("alice"),
            false,
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("comma selection should succeed");

        let loaded = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(loaded.recipients.len(), 2);
        assert_eq!(
            loaded.recipients.get("alice").map(String::as_str),
            Some(SAMPLE_ED25519)
        );
        assert_eq!(
            loaded.recipients.get("alice-2").map(String::as_str),
            Some(SAMPLE_AGE_THIRD)
        );
        assert_eq!(loaded.env["dev"].recipients, vec!["alice", "alice-2"]);
    }

    #[test]
    fn tc_13_01_multi_key_all_and_star_select_all_keys() {
        for reply in [b"all\n".as_slice(), b"*\n".as_slice()] {
            let dir = init_repo();
            let cfg_dir = TempDir::new().expect("cfg tempdir");
            write_three_key_pub(dir.path());

            let mut input = Cursor::new(reply);
            let mut out = Vec::new();
            let mut err = Vec::new();

            run_in_with_config_and_io_options(
                dir.path(),
                Some(cfg_dir.path()),
                "team.pub",
                "dev",
                None,
                false,
                false,
                &mut input,
                &mut out,
                &mut err,
            )
            .expect("all/* should select all keys");

            let loaded = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
            assert_eq!(loaded.recipients.len(), 3);
            assert_eq!(
                loaded.recipients.get("team").map(String::as_str),
                Some(SAMPLE_ED25519)
            );
            assert_eq!(
                loaded.recipients.get("team-2").map(String::as_str),
                Some(SAMPLE_ED25519_SECOND)
            );
            assert_eq!(
                loaded.recipients.get("team-3").map(String::as_str),
                Some(SAMPLE_AGE_THIRD)
            );
        }
    }

    #[test]
    fn tc_13_01_multi_key_cancel_and_eof_leave_config_untouched() {
        for reply in [
            b"n\n".as_slice(),
            b"NO\n".as_slice(),
            b"q\n".as_slice(),
            b"quit\n".as_slice(),
            b"cancel\n".as_slice(),
            b"".as_slice(),
        ] {
            let dir = init_repo();
            let cfg_dir = TempDir::new().expect("cfg tempdir");
            write_three_key_pub(dir.path());
            let before =
                fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read before");

            let mut input = Cursor::new(reply);
            let mut out = Vec::new();
            let mut err = Vec::new();

            let err_res = run_in_with_config_and_io_options(
                dir.path(),
                Some(cfg_dir.path()),
                "team.pub",
                "dev",
                None,
                false,
                false,
                &mut input,
                &mut out,
                &mut err,
            )
            .expect_err("cancel/EOF must fail");

            assert!(err_res
                .to_string()
                .contains("cancelled — `.envcrew.toml` was not modified"));
            let after = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read after");
            assert_eq!(before, after);
            assert!(!trust::trust_store_path(Some(cfg_dir.path()))
                .expect("trust path")
                .exists());
        }
    }

    #[test]
    fn tc_13_01_multi_key_invalid_and_out_of_range_selections_fail_cleanly() {
        for bad in [
            b"0\n".as_slice(),
            b"4\n".as_slice(),
            b"99\n".as_slice(),
            b"abc\n".as_slice(),
            b"1,,2\n".as_slice(),
            b",\n".as_slice(),
        ] {
            let dir = init_repo();
            let cfg_dir = TempDir::new().expect("cfg tempdir");
            write_three_key_pub(dir.path());
            let before =
                fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read before");

            let mut input = Cursor::new(bad);
            let mut out = Vec::new();
            let mut err = Vec::new();

            let err_res = run_in_with_config_and_io_options(
                dir.path(),
                Some(cfg_dir.path()),
                "team.pub",
                "dev",
                None,
                false,
                false,
                &mut input,
                &mut out,
                &mut err,
            )
            .expect_err("invalid selection must fail");

            let msg = err_res.to_string();
            assert!(
                msg.contains("out of range") || msg.contains("invalid key selection"),
                "unexpected error message: {msg}"
            );
            let after = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read after");
            assert_eq!(before, after);
            assert!(!trust::trust_store_path(Some(cfg_dir.path()))
                .expect("trust path")
                .exists());
        }
    }

    #[test]
    fn tc_13_01_yes_without_all_keys_errors_on_multi_key_without_modifying_config() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        write_three_key_pub(dir.path());
        let before = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read before");

        let mut input = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();

        let err_res = run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            None,
            true,
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect_err("--yes without --all-keys must fail on multi-key target");

        let msg = err_res.to_string();
        assert!(msg.contains("3"), "should mention candidate count: {msg}");
        assert!(
            msg.contains("--all-keys"),
            "should mention --all-keys: {msg}"
        );
        let after = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read after");
        assert_eq!(before, after);
        assert!(!trust::trust_store_path(Some(cfg_dir.path()))
            .expect("trust path")
            .exists());
    }

    #[test]
    fn tc_13_01_yes_with_all_keys_pins_all_without_prompt() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        write_three_key_pub(dir.path());

        let mut input = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();

        run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            None,
            true,
            true,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("--yes --all-keys should succeed");

        let loaded = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(loaded.recipients.len(), 3);
        let stdout_str = String::from_utf8(out).expect("utf8");
        assert!(!stdout_str.contains("Add all 3"));
        assert!(!stdout_str.contains("Select key(s)"));
    }

    #[test]
    fn tc_13_01_interactive_all_keys_prompts_confirmation_and_supports_cancel() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        write_three_key_pub(dir.path());

        // Cancel on 'n'
        let before = fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read before");
        let mut cancel_in = Cursor::new(b"n\n");
        let mut cancel_out = Vec::new();
        let mut cancel_err = Vec::new();
        let cancel_res = run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            None,
            false,
            true,
            &mut cancel_in,
            &mut cancel_out,
            &mut cancel_err,
        )
        .expect_err("declining all-keys prompt must cancel");
        assert!(cancel_res.to_string().contains("cancelled"));
        let cancel_stdout = String::from_utf8(cancel_out).expect("utf8");
        assert!(cancel_stdout.contains("Add all 3 recipient(s) to environment 'dev'? [y/N]: "));
        let after_cancel =
            fs::read_to_string(EnvcrewConfig::path_in(dir.path())).expect("read after");
        assert_eq!(before, after_cancel);

        // Confirm on 'y'
        let mut accept_in = Cursor::new(b"y\n");
        let mut accept_out = Vec::new();
        let mut accept_err = Vec::new();
        run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            None,
            false,
            true,
            &mut accept_in,
            &mut accept_out,
            &mut accept_err,
        )
        .expect("accepting all-keys prompt should pin all");
        let loaded = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(loaded.recipients.len(), 3);
    }

    #[test]
    fn add_warns_on_selected_ssh_rsa_only() {
        const SAMPLE_RSA: &str =
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCWB53803clZItTkHr2BQs9DfNsBRsfl2FuYBGKRN/Mj7Ec6E1blVDX992YK+/zKSafYrxJvQZC+N32j25GnWmhBIicakmTr+U+a7OiX7JRg6vb5LjmxBQKaT/7jG5d2h50WZ8qJizi7A61WI5cu4MVwf/blVA95mT4p6ssi6GW5Nc5kblIVVFtozMWy0jzvOVsD4/8XXi5cU78Kdf033MaDaaUcmhnC33h95DxaTEl9f0gNTNEL2hP/cIXRXGkqOfasT0DXJNHKw0BJWbgKElaxntBG+cVODWq2ZYUrHOXFe7UzZ5qA6tFUqEqWN7PMV54/n/3XQW+zez8ugyHdh3X alice@workstation";

        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");

        let pub_path = dir.path().join("team.pub");
        fs::write(&pub_path, format!("{SAMPLE_ED25519}\n{SAMPLE_RSA}\n")).expect("write team.pub");

        // Selecting only key 1 (ssh-ed25519) must NOT emit ssh-rsa warning.
        let mut out1 = Vec::new();
        let mut err1 = Vec::new();
        run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            None,
            false,
            false,
            &mut Cursor::new(b"1\n"),
            &mut out1,
            &mut err1,
        )
        .expect("select ed25519 only");
        let err1_str = String::from_utf8(err1).expect("utf8");
        assert!(!err1_str.contains("RUSTSEC-2023-0071"));

        // Selecting key 2 (ssh-rsa) MUST emit ssh-rsa warning.
        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        run_in_with_config_and_io_options(
            dir.path(),
            Some(cfg_dir.path()),
            "team.pub",
            "dev",
            Some("rsa-user"),
            false,
            false,
            &mut Cursor::new(b"2\n"),
            &mut out2,
            &mut err2,
        )
        .expect("select rsa");
        let err2_str = String::from_utf8(err2).expect("utf8");
        assert!(err2_str.contains("ssh-rsa"));
        assert!(err2_str.contains("RUSTSEC-2023-0071"));
        assert!(err2_str.contains("v1.0"));
    }

    /// Add `target` with `input` typed at the prompt; returns stdout and stderr.
    fn add_and_capture(dir: &Path, target: &str, input: &str) -> String {
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        run_in_with_config_and_io(
            dir,
            Some(cfg_dir.path()),
            target,
            "dev",
            Some("alice"),
            false,
            &mut Cursor::new(input.as_bytes()),
            &mut out,
            &mut err,
        )
        .expect("add should succeed");
        out.extend(err);
        String::from_utf8(out).expect("utf8")
    }

    // TC-06-02
    #[test]
    fn key_comments_cannot_reach_the_prompt_or_the_config() {
        let key = key_without_comment(SAMPLE_ED25519);
        // Cursor movement, C1 control, bidi override, zero-width space.
        for unsafe_text in [
            "\u{1b}M\u{1b}[77GFAKE",
            "\u{9b}2KFAKE",
            "\u{202e}FAKE",
            "\u{200b}FAKE",
        ] {
            let dir = init_repo();
            let line = format!("{key} x {unsafe_text}");
            let pub_path = dir.path().join("alice.pub");
            // Two keys, to cover the multi-key prompt as well.
            fs::write(&pub_path, format!("{line}\n{SAMPLE_AGE}\n")).expect("write pub");

            for (target, input) in [(line.as_str(), "y\n"), ("alice.pub", "1\n")] {
                let shown = add_and_capture(dir.path(), target, input);
                assert!(!shown.contains("FAKE"), "{shown:?}");
                assert!(
                    !shown.contains(unsafe_text.chars().next().expect("char"))
                        || unsafe_text.starts_with('\u{1b}'),
                    "{shown:?}"
                );
                let config = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
                assert_eq!(config.recipients.get("alice"), Some(&key));
            }
        }
    }

    // TC-06-02
    #[test]
    fn printable_comments_are_pinned_but_not_shown() {
        let key = key_without_comment(SAMPLE_ED25519);
        let dir = init_repo();
        let line = format!("{key} Zoë's laptop (SHA256:FAKE)");
        let shown = add_and_capture(dir.path(), &line, "y\n");
        assert!(!shown.contains("FAKE"), "{shown}");
        assert!(shown.contains(&key[key.len() - 16..]), "{shown}");
        let config = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(config.recipients.get("alice"), Some(&line));
    }

    // TC-13-01
    #[test]
    fn repeated_keys_are_offered_and_pinned_once() {
        let key = key_without_comment(SAMPLE_ED25519);
        let age_upper = SAMPLE_AGE.to_ascii_uppercase();

        // One distinct key left: the plain `[y/N]` prompt is used.
        let dir = init_repo();
        let pub_path = dir.path().join("alice.pub");
        fs::write(&pub_path, format!("{SAMPLE_ED25519}\n{key} other\n{key}\n")).expect("write");
        let shown = add_and_capture(dir.path(), "alice.pub", "y\n");
        assert!(shown.contains("ignored 2 repeated key line(s)"), "{shown}");
        assert!(!shown.contains("[2]"), "{shown}");
        let config = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(config.recipients.len(), 1);
        assert_eq!(config.recipients["alice"], SAMPLE_ED25519);

        // Distinct keys are all kept, in order.
        let dir = init_repo();
        let pub_path = dir.path().join("alice.pub");
        fs::write(
            &pub_path,
            format!("{key}\n{SAMPLE_AGE}\n{key} again\n{age_upper}\n"),
        )
        .expect("write");
        let shown = add_and_capture(dir.path(), "alice.pub", "all\n");
        assert!(shown.contains("ignored 2 repeated key line(s)"), "{shown}");
        let config = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert_eq!(config.recipients.len(), 2);
        assert_eq!(config.recipients["alice"], key);
        assert_eq!(config.recipients["alice-2"], SAMPLE_AGE);
    }
}
