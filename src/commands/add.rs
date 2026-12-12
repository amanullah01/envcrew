//! `envlock add` command handler (`FEAT-06`, `TC-06-02`, `TC-06-03`).
//!
//! Supports `@github_user`, local `.pub` file paths, and inline `ssh-ed25519`,
//! `ssh-rsa`, or `age1...` public keys with interactive TOFU SHA-256
//! fingerprint confirmation (`--yes` to skip).

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::{ConfigError, EnvlockConfig};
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

/// Entrypoint called by CLI dispatch (`src/lib.rs`).
pub fn run(target: String, env: String, name: Option<String>, yes: bool) -> Result<()> {
    let repo_root =
        std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&repo_root, &target, &env, name.as_deref(), yes)
}

/// Execute `envlock add` rooted at `repo_root` using process `stdin`/`stdout`/`stderr`.
pub fn run_in(
    repo_root: &Path,
    target: &str,
    env: &str,
    name: Option<&str>,
    yes: bool,
) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_in_with_io(
        repo_root,
        target,
        env,
        name,
        yes,
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
}

/// Deterministic, testable implementation of `envlock add` accepting injected I/O streams.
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
    run_in_with_config_and_io(
        repo_root, None, target, env, name, yes, reader, stdout, stderr,
    )
}

/// Deterministic, testable implementation of `envlock add` accepting an explicit
/// trust-store `config_dir` and injected I/O streams.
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
    // 1. Validate inputs and load `.envlock.toml` before any network call or prompt.
    let mut config = EnvlockConfig::load_from_dir(repo_root)?;
    validate_env_name_early(env)?;

    let explicit_name = match name {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("recipient alias `--name` cannot be empty");
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let trimmed_target = target.trim();
    if trimmed_target.is_empty() {
        bail!("target cannot be empty; pass `@username`, a `.pub` file path, or a public key");
    }

    // 2. Classify target and resolve candidate keys.
    let (origin, candidates, skipped_notices) = resolve_target(repo_root, trimmed_target)?;

    for notice in &skipped_notices {
        writeln!(stderr, "{} {notice}", "note:".yellow().bold())?;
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

    // 4. TOFU Confirmation.
    if !yes {
        write!(stdout, "Add recipient(s) to environment '{env}'? [y/N]: ")?;
        stdout.flush()?;

        let mut response = String::new();
        let bytes_read = reader
            .read_line(&mut response)
            .context("failed to read confirmation from stdin")?;
        let accepted =
            bytes_read > 0 && matches!(response.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !accepted {
            return Err(anyhow!("cancelled — `.envlock.toml` was not modified"));
        }
    }

    // 5. Assign aliases and pin verbatim keys in `.envlock.toml`.
    let base_alias = determine_base_alias(explicit_name.as_deref(), &origin, &candidates);
    let mut pinned = Vec::with_capacity(candidates.len());
    let mut used_in_batch = Vec::with_capacity(candidates.len());

    for (idx, candidate) in candidates.iter().enumerate() {
        let alias = assign_alias(
            &config,
            &base_alias,
            idx,
            candidates.len(),
            explicit_name.is_some(),
            &candidate.raw_key,
            &used_in_batch,
        );
        used_in_batch.push(alias.clone());
        config.upsert_recipient(env, &alias, &candidate.raw_key)?;
        pinned.push((alias, candidate.fingerprint.clone()));
    }

    // 6. Save config atomically (LF-normalized) and record approved fingerprints in local trust store.
    config.save_to_dir(repo_root)?;
    let fingerprints: Vec<String> = pinned.iter().map(|(_, fp)| fp.clone()).collect();
    trust::record_trusted_recipients(repo_root, env, &fingerprints, config_dir)
        .context("failed to record recipient(s) in local trust store")?;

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
            "Run 'envlock lock' to re-encrypt secrets for the newly added recipient(s)."
        )?;
    } else {
        writeln!(
            stdout,
            "Run 'envlock lock --env {env}' to re-encrypt secrets for the newly added recipient(s)."
        )?;
    }

    Ok(())
}

fn validate_env_name_early(env: &str) -> Result<()> {
    let ok = !env.is_empty()
        && env != "enc"
        && env != "example"
        && env
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(ConfigError::InvalidEnvName(env.to_string()).into())
    }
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

fn assign_alias(
    config: &EnvlockConfig,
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

fn key_preview(raw_key: &str) -> String {
    let char_count = raw_key.chars().count();
    if char_count <= 72 {
        raw_key.to_string()
    } else {
        let prefix: String = raw_key.chars().take(40).collect();
        let suffix: String = raw_key
            .chars()
            .rev()
            .take(16)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("{prefix}...{suffix}")
    }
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
        let cfg = EnvlockConfig::default();
        cfg.save_to_dir(dir.path()).expect("save default config");
        dir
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

        let loaded = EnvlockConfig::load_from_dir(dir.path()).expect("load");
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
        assert!(stdout_str.contains("envlock lock --env prod"));
    }

    #[test]
    fn add_declined_confirmation_leaves_config_untouched() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let before = fs::read_to_string(EnvlockConfig::path_in(dir.path())).expect("read before");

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
        let after = fs::read_to_string(EnvlockConfig::path_in(dir.path())).expect("read after");
        assert_eq!(before, after);
        assert!(!trust::trust_store_path(Some(cfg_dir.path()))
            .expect("path")
            .exists());
    }

    #[test]
    fn add_rejects_plugin_and_ecdsa_without_modifying_config() {
        let dir = init_repo();
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let before = fs::read_to_string(EnvlockConfig::path_in(dir.path())).expect("read before");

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

        let after = fs::read_to_string(EnvlockConfig::path_in(dir.path())).expect("read after");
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

        let loaded = EnvlockConfig::load_from_dir(dir.path()).expect("load");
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
}
