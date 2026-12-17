//! `envlock trust` command handler (`FEAT-15` / `N9`).
//!
//! 100% offline subcommand (`INV-SEC-03`) to inspect, seed/approve, or revoke
//! out-of-repo alias-bound recipient and path trust in `<config_dir>/envlock/trusted.toml`.

use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::EnvlockConfig;
use crate::trust::RecipientTrustDiff;
use crate::{crypto, trust};

/// Execute `envlock trust` in the current working directory.
pub fn run(env: &str, status: bool, revoke: Option<&str>, yes: bool) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&cwd, env, status, revoke, yes)
}

/// Execute `envlock trust` relative to `repo_root` using process `stdin`/`stdout`/`stderr`.
pub fn run_in(
    repo_root: &Path,
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_in_with_io(
        repo_root,
        None,
        env,
        status,
        revoke,
        yes,
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
}

/// Deterministic, testable implementation of `envlock trust` accepting an explicit
/// trust-store `config_dir` and injected I/O streams.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    crate::config::validate_env_name(env)?;

    if status && revoke.is_some() {
        bail!("cannot combine `--status` and `--revoke`");
    }

    if let Some(alias) = revoke {
        let trimmed = alias.trim();
        if trimmed.is_empty() {
            bail!("recipient alias for `--revoke` cannot be empty");
        }
        let fp = EnvlockConfig::load_from_dir(repo_root)
            .ok()
            .and_then(|cfg| {
                cfg.recipients
                    .get(trimmed)
                    .and_then(|key| crypto::compute_fingerprint(key).ok())
            });
        let revoked = trust::revoke_trusted_recipient_with_fingerprint(
            repo_root,
            trimmed,
            fp.as_deref(),
            Some(env),
            config_dir,
        )
        .context("failed to update local trust store")?;
        if !revoked {
            bail!("recipient alias `{trimmed}` is not trusted for environment `{env}`");
        }
        writeln!(
            stdout,
            "{} Revoked local trust for `{trimmed}` in environment `{env}`.",
            "revoked:".green().bold()
        )?;
        return Ok(());
    }

    let config = EnvlockConfig::load_from_dir(repo_root)?;
    let profile = config.profile(env)?;

    if status {
        let alias_fingerprints = if profile.recipients.is_empty() {
            Vec::new()
        } else {
            resolve_alias_fingerprints(&config, env)?
        };
        let report = trust::audit_env_trust(
            repo_root,
            env,
            &alias_fingerprints,
            (&profile.file, &profile.encrypted),
            config_dir,
        )
        .context("failed to audit local trust store")?;

        writeln!(stdout, "Trust status for environment `{env}`:")?;
        writeln!(stdout, "  file:      {}", profile.file.display())?;
        writeln!(stdout, "  encrypted: {}", profile.encrypted.display())?;
        for pc in &report.path_changes {
            writeln!(stdout, "  {}: {pc}", "PATH CHANGED".red().bold())?;
        }
        if report.diffs.is_empty() {
            writeln!(stdout, "  (no recipients)")?;
        } else {
            for diff in &report.diffs {
                match diff {
                    RecipientTrustDiff::Unchanged { alias, fingerprint } => {
                        writeln!(
                            stdout,
                            "  [{}] {alias} ({fingerprint})",
                            "TRUSTED".green().bold()
                        )?;
                    }
                    RecipientTrustDiff::New { alias, fingerprint } => {
                        writeln!(
                            stdout,
                            "  [{}] {alias} ({fingerprint})",
                            "NEW".yellow().bold()
                        )?;
                    }
                    RecipientTrustDiff::KeyChanged {
                        alias,
                        old_fingerprint,
                        new_fingerprint,
                    } => {
                        writeln!(
                            stdout,
                            "  [{}] {alias} (was: {old_fingerprint}, now: {new_fingerprint})",
                            "KEY CHANGED".red().bold()
                        )?;
                    }
                    RecipientTrustDiff::Removed {
                        alias,
                        old_fingerprint,
                    } => {
                        writeln!(
                            stdout,
                            "  [{}] {alias} ({old_fingerprint})",
                            "REMOVED".yellow().bold()
                        )?;
                    }
                }
            }
        }

        if report.has_unapproved_changes() {
            bail!(
                "local trust store for environment `{env}` has unapproved changes (run `envlock trust --env {env}` to review and approve)"
            );
        }
        return Ok(());
    }

    let alias_fingerprints = resolve_alias_fingerprints(&config, env)?;
    let report = trust::audit_env_trust(
        repo_root,
        env,
        &alias_fingerprints,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .context("failed to audit local trust store")?;

    writeln!(stdout, "Environment `{env}` configuration:")?;
    writeln!(stdout, "  file:      {}", profile.file.display())?;
    writeln!(stdout, "  encrypted: {}", profile.encrypted.display())?;
    writeln!(stdout, "  recipients ({}):", alias_fingerprints.len())?;
    for (alias, fp) in &alias_fingerprints {
        writeln!(stdout, "    - {alias} ({fp})")?;
    }

    if !report.has_unapproved_changes()
        && report.had_prior_record
        && report.pinned_file.is_some()
        && report.pinned_encrypted.is_some()
        && !report.has_legacy_fingerprints
    {
        writeln!(
            stdout,
            "Trust store for environment `{env}` is already up to date."
        )?;
        return Ok(());
    }

    let new_diffs: Vec<(&str, &str)> = report
        .diffs
        .iter()
        .filter_map(|d| match d {
            RecipientTrustDiff::New { alias, fingerprint } => {
                Some((alias.as_str(), fingerprint.as_str()))
            }
            _ => None,
        })
        .collect();
    if !new_diffs.is_empty() {
        writeln!(
            stderr,
            "{} new/untrusted recipient(s) in `.envlock.toml` for environment `{env}`:",
            "warning:".yellow().bold()
        )?;
        for (alias, fp) in &new_diffs {
            writeln!(stderr, "  - {alias} ({fp})")?;
        }
    }

    let removed_diffs: Vec<(&str, &str)> = report
        .diffs
        .iter()
        .filter_map(|d| match d {
            RecipientTrustDiff::Removed {
                alias,
                old_fingerprint,
            } => Some((alias.as_str(), old_fingerprint.as_str())),
            _ => None,
        })
        .collect();
    if !removed_diffs.is_empty() {
        writeln!(
            stderr,
            "{} recipient(s) previously trusted for `{env}` were removed from `.envlock.toml` (check for external removal / potential self-lockout):",
            "warning:".yellow().bold()
        )?;
        for (alias, fp) in &removed_diffs {
            writeln!(stderr, "  - {alias} ({fp})")?;
        }
    }

    if !report.path_changes.is_empty() {
        writeln!(
            stderr,
            "{} `.envlock.toml` paths for `{env}` differ from locally pinned paths:",
            "warning:".yellow().bold()
        )?;
        for pc in &report.path_changes {
            writeln!(stderr, "  - {pc}")?;
        }
    }

    for diff in &report.diffs {
        if let RecipientTrustDiff::KeyChanged {
            alias,
            old_fingerprint,
            new_fingerprint,
        } = diff
        {
            writeln!(
                stderr,
                "{} for recipient `{alias}` in environment `{env}`:\n  was: {old_fingerprint}\n  now: {new_fingerprint}",
                "KEY CHANGED".red().bold()
            )?;
            write!(
                stdout,
                "Type alias '{alias}' to confirm key change (anything else aborts): "
            )?;
            stdout.flush()?;

            let mut answer = String::new();
            let bytes_read = reader
                .read_line(&mut answer)
                .context("failed to read confirmation from stdin")?;
            if bytes_read == 0 || answer.trim() != alias {
                bail!("aborted — key change for `{alias}` was not confirmed");
            }
        }
    }

    let has_remaining_non_key_changed_changes = !new_diffs.is_empty()
        || !removed_diffs.is_empty()
        || !report.path_changes.is_empty()
        || !report.had_prior_record
        || report.pinned_file.is_none()
        || report.pinned_encrypted.is_none()
        || report.has_legacy_fingerprints;

    if !yes && has_remaining_non_key_changed_changes {
        write!(
            stdout,
            "Trust these recipients and paths for environment '{env}'? [y/N]: "
        )?;
        stdout.flush()?;

        let mut answer = String::new();
        let bytes_read = reader
            .read_line(&mut answer)
            .context("failed to read confirmation from stdin")?;
        let approved =
            bytes_read > 0 && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !approved {
            bail!("aborted — local trust store was not updated");
        }
    }

    trust::record_trusted_env(
        repo_root,
        env,
        &alias_fingerprints,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .context("failed to record trusted environment in local trust store")?;

    writeln!(
        stdout,
        "{} Updated local trust store for environment `{env}` ({} recipient(s)).",
        "trusted:".green().bold(),
        alias_fingerprints.len()
    )?;
    Ok(())
}

fn resolve_alias_fingerprints(config: &EnvlockConfig, env: &str) -> Result<Vec<(String, String)>> {
    let recipient_pairs = config.resolve_env_recipient_keys(env)?;
    let mut alias_fingerprints = Vec::with_capacity(recipient_pairs.len());
    for (alias, key) in recipient_pairs {
        crypto::parse_recipient(&key).with_context(|| {
            format!("invalid pinned recipient key for `{alias}` in `.envlock.toml`")
        })?;
        let fingerprint = crypto::compute_fingerprint(&key).with_context(|| {
            format!("failed to compute fingerprint for recipient `{alias}` in `.envlock.toml`")
        })?;
        alias_fingerprints.push((alias, fingerprint));
    }
    Ok(alias_fingerprints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use tempfile::TempDir;

    fn setup_repo_with_alice() -> (TempDir, TempDir, String, String) {
        let repo = TempDir::new().expect("repo");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let id = age::x25519::Identity::generate();
        let pub_key = id.to_public().to_string();
        let fp = crypto::compute_fingerprint(&pub_key).expect("fp");

        let mut cfg = EnvlockConfig::default();
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(repo.path()).expect("save");
        (repo, cfg_dir, pub_key, fp)
    }

    #[test]
    fn trust_rejects_invalid_env_and_status_plus_revoke() {
        let (repo, cfg_dir, _, _) = setup_repo_with_alice();
        let mut out = Vec::new();
        let mut err = Vec::new();

        let err_env = run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "bad.env",
            false,
            None,
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("invalid env must fail");
        assert!(err_env.to_string().contains("invalid environment name"));

        let err_combo = run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            true,
            Some("alice"),
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("--status + --revoke must fail");
        assert!(err_combo.to_string().contains("cannot combine"));
    }

    #[test]
    fn trust_status_and_seed_and_revoke_lifecycle() {
        let (repo, cfg_dir, _, fp) = setup_repo_with_alice();

        // Status fails before trust is seeded.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            true,
            None,
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("status must fail when NEW recipient exists");
        let status_out = String::from_utf8(out).expect("utf8");
        assert!(status_out.contains("NEW"));
        assert!(status_out.contains("alice"));
        assert!(status_out.contains(&fp));

        // Seed with --yes.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            true,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect("trust --yes seeds fresh clone");

        // Status now passes.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            true,
            None,
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect("status passes after seeding");
        let status_ok = String::from_utf8(out).expect("utf8");
        assert!(status_ok.contains("TRUSTED"));

        // Re-running trust reports already up to date.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect("up to date succeeds");
        assert!(String::from_utf8(out)
            .expect("utf8")
            .contains("already up to date"));

        // Revoke alice.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            Some("alice"),
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect("revoke succeeds");

        // Revoking again fails.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let err_rev = run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            Some("alice"),
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("revoking absent alias must fail");
        assert!(err_rev.to_string().contains("not trusted"));
    }

    #[test]
    fn trust_requires_typed_alias_on_key_changed_even_with_yes() {
        let (repo, cfg_dir, _, _) = setup_repo_with_alice();
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            true,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect("initial trust");

        // Rotate alice's key in .envlock.toml.
        let new_pub = age::x25519::Identity::generate().to_public().to_string();
        let mut cfg = EnvlockConfig::load_from_dir(repo.path()).expect("load");
        cfg.upsert_recipient("dev", "alice", &new_pub)
            .expect("upsert");
        cfg.save_to_dir(repo.path()).expect("save");

        // Even with yes = true, "y\n" or EOF must abort!
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            true,
            &mut Cursor::new(b"y\n"),
            &mut out,
            &mut err,
        )
        .expect_err("'y' must NOT confirm KEY CHANGED even with --yes");
        let err_str = String::from_utf8(err).expect("utf8");
        assert!(err_str.contains("KEY CHANGED"));

        // Typing "alice\n" confirms KeyChanged without a secondary [y/N] prompt.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            false,
            &mut Cursor::new(b"alice\n"),
            &mut out,
            &mut err,
        )
        .expect("typing alias confirms KEY CHANGED");
        let out_str = String::from_utf8(out).expect("utf8");
        assert!(!out_str.contains("[y/N]"));
        assert!(out_str.contains("Updated local trust store"));
    }
}
