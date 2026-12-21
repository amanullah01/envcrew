//! `envcrew trust` command handler (`FEAT-15` / `N9`).
//!
//! 100% offline subcommand (`INV-SEC-03`) to inspect, seed/approve, or revoke
//! out-of-repo alias-bound recipient and path trust in `<config_dir>/envcrew/trusted.toml`.

use std::collections::BTreeSet;
use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::EnvcrewConfig;
use crate::trust::RecipientTrustDiff;
use crate::{crypto, signing, trust};

/// `--require-signature` / `--allow-signer` changes for `envcrew trust` (`FEAT-16`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SignerPolicyUpdate<'a> {
    pub require_signature: bool,
    /// Recipient aliases of the environment or `SHA256:...` fingerprints.
    pub allow_signers: &'a [String],
    /// Turn the local signature policy off.
    pub allow_unsigned: bool,
}

impl SignerPolicyUpdate<'_> {
    fn is_empty(&self) -> bool {
        !self.require_signature && self.allow_signers.is_empty() && !self.allow_unsigned
    }
}

/// Execute `envcrew trust` in the current working directory.
pub fn run(env: &str, status: bool, revoke: Option<&str>, yes: bool) -> Result<()> {
    run_with_signer_policy(env, status, revoke, yes, SignerPolicyUpdate::default())
}

/// Execute `envcrew trust`, optionally tightening the local signature policy,
/// in the current working directory.
pub fn run_with_signer_policy(
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
    update: SignerPolicyUpdate<'_>,
) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let stdin = io::stdin();
    run_in_with_signer_policy_and_io(
        &cwd,
        None,
        env,
        status,
        revoke,
        yes,
        update,
        &mut stdin.lock(),
        &mut anstream::stdout(),
        &mut anstream::stderr(),
    )
}

/// Execute `envcrew trust` relative to `repo_root` using process `stdin`/`stdout`/`stderr`.
pub fn run_in(
    repo_root: &Path,
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = anstream::stdout();
    let mut stderr = anstream::stderr();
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

/// Run `envcrew trust` and then apply `update` to the local signature policy.
///
/// Signers are resolved up front so bad input changes nothing, but recorded only
/// after recipient approval (including any typed `KEY CHANGED` confirmation), so
/// an alias can never smuggle in an unapproved key.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_signer_policy_and_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
    update: SignerPolicyUpdate<'_>,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    if update.is_empty() {
        return run_in_with_io(
            repo_root, config_dir, env, status, revoke, yes, reader, stdout, stderr,
        );
    }
    if status || revoke.is_some() {
        bail!(
            "cannot combine `--require-signature`, `--allow-signer` or `--allow-unsigned` with `--status` or `--revoke`"
        );
    }
    crate::config::validate_env_name(env)?;
    if update.allow_unsigned {
        if update.require_signature || !update.allow_signers.is_empty() {
            bail!(
                "cannot combine `--allow-unsigned` with `--require-signature` or `--allow-signer`"
            );
        }
        let was_active = trust::clear_signer_policy(repo_root, env, config_dir)
            .context("failed to update local trust store")?;
        report_forgotten_policies(repo_root, env, config_dir, stderr)?;
        if was_active {
            writeln!(
                stdout,
                "Signatures are no longer required for `{env}` on this machine."
            )?;
        } else {
            writeln!(
                stdout,
                "No signature policy was set for `{env}`; unsigned files are accepted here."
            )?;
        }
        return Ok(());
    }

    // If this folder replaced a signed one, its `.envcrew.toml` is untrusted, so
    // neither its aliases nor its recipients may choose the new signers.
    if let Some(original) = trust::redirected_signer_policy(repo_root, env, config_dir)
        .context("failed to check local trust store for moved projects")?
    {
        let only_fingerprints = !update.allow_signers.is_empty()
            && update
                .allow_signers
                .iter()
                .all(|value| value.trim().starts_with("SHA256:"));
        if !only_fingerprints {
            bail!(
                "`{original}` requires signatures for `{env}` and now links to this directory; if you made this change, name each signer by fingerprint: `--allow-signer <SHA256:...>`"
            );
        }
    }

    let mut signers = resolve_signers(repo_root, env, update.allow_signers)?;
    if signers.is_empty() {
        let policy = trust::load_signer_policy(repo_root, env, config_dir)
            .context("failed to read local trust store")?;
        if policy.require_signature && policy.allowed_signers.is_empty() {
            bail!(
                "every allowed signer of `{env}` was revoked; name the new one with `--allow-signer <ALIAS_OR_FP>`"
            );
        }
        // First policy: freeze today's recipients as the signers, so approving a
        // recipient later does not quietly let them sign.
        if !policy.is_active() {
            let config = EnvcrewConfig::load_from_dir(repo_root)?;
            signers = signing::signing_capable(&config.resolve_env_recipient_keys(env)?)?;
            if signers.is_empty() {
                bail!(
                    "no recipient of `{env}` can sign (an `ssh-ed25519` key is needed); pass `--allow-signer <SHA256:...>`"
                );
            }
        }
    }
    run_in_with_io(
        repo_root, config_dir, env, false, None, yes, reader, stdout, stderr,
    )?;
    trust::tighten_signer_policy(
        repo_root,
        env,
        update.require_signature,
        &signers,
        config_dir,
    )
    .context("failed to record signer policy in local trust store")?;
    report_forgotten_policies(repo_root, env, config_dir, stderr)?;

    writeln!(
        stdout,
        "{} `envcrew unlock --env={env}` now requires a valid signature in this repository.",
        "trusted:".green().bold()
    )?;
    for signer in &signers {
        writeln!(stdout, "  allowed signer: {signer}")?;
    }
    Ok(())
}

/// The operator just set the policy for this directory, so it replaces the one
/// of any recorded directory that now links here.
fn report_forgotten_policies<E: Write>(
    repo_root: &Path,
    env: &str,
    config_dir: Option<&Path>,
    stderr: &mut E,
) -> Result<()> {
    let forgotten = trust::forget_redirected_policies(repo_root, env, config_dir)
        .context("failed to update local trust store")?;
    for path in forgotten {
        writeln!(
            stderr,
            "{} `{path}` now links here, so its own signer policy for `{env}` was replaced",
            "warning:".yellow().bold()
        )?;
    }
    Ok(())
}

/// Resolve `--allow-signer` values to fingerprints. Aliases must name an
/// `ssh-ed25519` recipient of `env`, the only key type that can sign.
fn resolve_signers(repo_root: &Path, env: &str, values: &[String]) -> Result<BTreeSet<String>> {
    let config = EnvcrewConfig::load_from_dir(repo_root)?;
    let recipients = config.resolve_env_recipient_keys(env)?;
    values
        .iter()
        .map(|value| {
            let value = value.trim();
            if value.starts_with("SHA256:") {
                return Ok(signing::parse_fingerprint(value)?);
            }
            let Some((_, key)) = recipients.iter().find(|(alias, _)| alias == value) else {
                bail!(
                    "signer `{value}` is not a recipient of environment `{env}` (pass a recipient alias or a `SHA256:...` fingerprint)"
                );
            };
            if !signing::is_signing_key(key) {
                bail!("recipient `{value}` cannot sign: only `ssh-ed25519` keys are supported");
            }
            Ok(crypto::compute_fingerprint(key)?)
        })
        .collect()
}

/// Deterministic, testable implementation of `envcrew trust` accepting an explicit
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
        let local = trust::load_local_records(repo_root, config_dir)
            .context("failed to read local trust store")?;
        let had_allowed_signers = local
            .get(env)
            .is_some_and(|record| !record.allowed_signers.is_empty());
        // Untrusted: only a hint for `v1` records and for the warnings below.
        let config = EnvcrewConfig::load_from_dir(repo_root).ok();
        let keys = super::AliasKeys::collect(config.as_ref(), &local, trimmed);
        let by_fingerprint = trimmed.starts_with("SHA256:");
        let revoked = if by_fingerprint {
            trust::revoke_fingerprint(repo_root, env, trimmed, config_dir)
                .context("failed to update local trust store")?
        } else {
            let (revoked, local_after) = trust::revoke_alias(
                repo_root,
                trimmed,
                keys.own_config_key().map(String::as_str),
                Some(env),
                config_dir,
            )
            .context("failed to update local trust store")?;
            super::warn_remaining_trust(&local_after, env, trimmed, &keys, &[], stderr)?;
            revoked
        };
        if !revoked {
            bail!("recipient alias `{trimmed}` is not trusted for environment `{env}`");
        }
        writeln!(
            stdout,
            "{} Revoked local trust for `{trimmed}` in environment `{env}`.",
            "revoked:".green().bold()
        )?;
        let policy = trust::load_signer_policy(repo_root, env, config_dir)
            .context("failed to read local trust store")?;
        if had_allowed_signers && policy.allowed_signers.is_empty() {
            writeln!(
                stderr,
                "{} no allowed signer remains for `{env}`, so `envcrew unlock` will refuse it until you run `envcrew trust --env={env} --allow-signer <ALIAS_OR_FP>`",
                "warning:".yellow().bold()
            )?;
        }
        return Ok(());
    }

    let (config, config_text) = EnvcrewConfig::load_from_dir_with_text(repo_root)?;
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
        let removed_local_keys = report.removed_local_keys(&profile.local_keys);
        for key in &removed_local_keys {
            writeln!(
                stdout,
                "  [{}] {key} (the next lock would share your own value)",
                "LOCAL KEY REMOVED".red().bold()
            )?;
        }
        let strict_example_removed = report.pinned_strict_example && !profile.strict_example;
        if strict_example_removed {
            writeln!(
                stdout,
                "  [{}] the next lock would write your comments to the example file",
                "STRICT EXAMPLE REMOVED".red().bold()
            )?;
        }
        if report.diffs.is_empty() {
            writeln!(stdout, "  (no recipients)")?;
        } else {
            for diff in &report.diffs {
                match diff {
                    RecipientTrustDiff::Unchanged { alias, fingerprint } => {
                        writeln!(
                            stdout,
                            "  [{}] {} ({fingerprint})",
                            "TRUSTED".green().bold(),
                            super::listed_alias(alias)
                        )?;
                    }
                    RecipientTrustDiff::New { alias, fingerprint } => {
                        writeln!(
                            stdout,
                            "  [{}] {} ({fingerprint})",
                            "NEW".yellow().bold(),
                            super::listed_alias(alias)
                        )?;
                    }
                    RecipientTrustDiff::KeyChanged {
                        alias,
                        old_fingerprint,
                        new_fingerprint,
                    } => {
                        writeln!(
                            stdout,
                            "  [{}] {} (was: {old_fingerprint}, now: {new_fingerprint})",
                            "KEY CHANGED".red().bold(),
                            super::listed_alias(alias)
                        )?;
                    }
                    RecipientTrustDiff::Removed {
                        alias,
                        old_fingerprint,
                    } => {
                        writeln!(
                            stdout,
                            "  [{}] {} ({old_fingerprint})",
                            "REMOVED".yellow().bold(),
                            super::listed_alias(alias)
                        )?;
                    }
                }
            }
        }

        if report.require_signature || !report.allowed_signers.is_empty() {
            writeln!(stdout, "  signature: required")?;
            if report.allowed_signers.is_empty() {
                writeln!(stdout, "    - no signer allowed (unlock is refused)")?;
            }
            for signer in &report.allowed_signers {
                let alias = alias_fingerprints
                    .iter()
                    .find(|(_, fp)| fp == signer)
                    .map_or_else(
                        || "not a current recipient".to_string(),
                        |(alias, _)| super::listed_alias(alias),
                    );
                writeln!(stdout, "    - {signer} ({alias})")?;
            }
        }

        if report.has_unapproved_changes()
            || !removed_local_keys.is_empty()
            || strict_example_removed
        {
            bail!(
                "local trust store for environment `{env}` has unapproved changes (run `envcrew trust --env={env}` to review and approve)"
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
        writeln!(stdout, "    - {} ({fp})", super::listed_alias(alias))?;
    }

    let removed_local_keys = report.removed_local_keys(&profile.local_keys);
    let strict_example_removed = report.pinned_strict_example && !profile.strict_example;
    if !report.has_unapproved_changes()
        && removed_local_keys.is_empty()
        && !strict_example_removed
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
            "{} new/untrusted recipient(s) in `.envcrew.toml` for environment `{env}`:",
            "warning:".yellow().bold()
        )?;
        for (alias, fp) in &new_diffs {
            writeln!(stderr, "  - {} ({fp})", super::listed_alias(alias))?;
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
            "{} recipient(s) previously trusted for `{env}` were removed from `.envcrew.toml` (check for external removal / potential self-lockout):",
            "warning:".yellow().bold()
        )?;
        for (alias, fp) in &removed_diffs {
            writeln!(stderr, "  - {} ({fp})", super::listed_alias(alias))?;
        }
    }

    if !report.path_changes.is_empty() {
        writeln!(
            stderr,
            "{} `.envcrew.toml` paths for `{env}` differ from locally pinned paths:",
            "warning:".yellow().bold()
        )?;
        for pc in &report.path_changes {
            writeln!(stderr, "  - {pc}")?;
        }
    }

    if !removed_local_keys.is_empty() {
        writeln!(
            stderr,
            "{} no longer in `local_keys` for `{env}`: {}\n  after approval, `envcrew lock` encrypts your own values for every recipient",
            "warning:".yellow().bold(),
            removed_local_keys.join(", ")
        )?;
    }
    if strict_example_removed {
        writeln!(
            stderr,
            "{} `strict_example` is no longer set for `{env}`\n  after approval, `envcrew lock` writes your comments to the unencrypted example file",
            "warning:".yellow().bold()
        )?;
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
                "{} for {} in environment `{env}`:\n  was: {old_fingerprint}\n  now: {new_fingerprint}",
                "KEY CHANGED".red().bold(),
                super::shown_alias(alias)
            )?;
            super::confirm_key_change(alias, reader, stdout)?;
        }
    }

    let has_remaining_non_key_changed_changes = !new_diffs.is_empty()
        || !removed_diffs.is_empty()
        || !report.path_changes.is_empty()
        || !removed_local_keys.is_empty()
        || strict_example_removed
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

    let _config_lock = super::lock_unchanged_config(
        repo_root,
        config_dir,
        &config_text,
        &format!("trust --env={env}"),
    )?;
    trust::record_trusted_env(
        repo_root,
        env,
        &alias_fingerprints,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .context("failed to record trusted environment in local trust store")?;
    trust::remember_local_keys(
        repo_root,
        env,
        &profile.local_keys,
        &removed_local_keys,
        config_dir,
    )
    .context("failed to record `local_keys` in local trust store")?;
    trust::remember_strict_example(
        repo_root,
        env,
        profile.strict_example,
        strict_example_removed,
        config_dir,
    )
    .context("failed to record `strict_example` in local trust store")?;

    writeln!(
        stdout,
        "{} Updated local trust store for environment `{env}` ({} recipient(s)).",
        "trusted:".green().bold(),
        alias_fingerprints.len()
    )?;
    let remaining = trust::load_signer_policy(repo_root, env, config_dir)
        .context("failed to read local trust store")?
        .allowed_signers;
    for signer in report.allowed_signers.difference(&remaining) {
        writeln!(
            stderr,
            "{} {signer} is no longer a recipient of `{env}` and may no longer sign (use `--allow-signer` to allow its replacement)",
            "warning:".yellow().bold()
        )?;
    }
    Ok(())
}

fn resolve_alias_fingerprints(config: &EnvcrewConfig, env: &str) -> Result<Vec<(String, String)>> {
    let recipient_pairs = config.resolve_env_recipient_keys(env)?;
    let mut alias_fingerprints = Vec::with_capacity(recipient_pairs.len());
    for (alias, key) in recipient_pairs {
        crypto::parse_recipient(&key).with_context(|| {
            format!(
                "invalid pinned recipient key for {} in `.envcrew.toml`",
                super::shown_alias(&alias)
            )
        })?;
        let fingerprint = crypto::compute_fingerprint(&key).with_context(|| {
            format!(
                "failed to compute the fingerprint of {} in `.envcrew.toml`",
                super::shown_alias(&alias)
            )
        })?;
        alias_fingerprints.push((alias, fingerprint));
    }
    Ok(alias_fingerprints)
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // `age::x25519::Identity::generate`

    use super::*;
    use std::io::Cursor;
    use tempfile::TempDir;

    fn setup_repo_with_alice() -> (TempDir, TempDir, String, String) {
        let repo = TempDir::new().expect("repo");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let id = age::x25519::Identity::generate();
        let pub_key = id.to_public().to_string();
        let fp = crypto::compute_fingerprint(&pub_key).expect("fp");

        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(repo.path()).expect("save");
        (repo, cfg_dir, pub_key, fp)
    }

    /// Issue #110: `remove bob` finishes while `trust` asks to trust bob.
    #[test]
    fn trust_refuses_answers_about_a_config_that_changed_meanwhile() {
        let (dir, cfg_dir, _, _) = setup_repo_with_alice();
        let (repo, cfg) = (dir.path(), cfg_dir.path());
        let mut config = EnvcrewConfig::load_from_dir(repo).expect("load");
        let bob = age::x25519::Identity::generate().to_public().to_string();
        config
            .upsert_recipient("dev", "bob", &bob)
            .expect("add bob");
        config.save_to_dir(repo).expect("save");

        let mut prompt = crate::commands::ActAtPrompt::new("y\n", || {
            crate::commands::remove::run_in_with_config_and_io(
                repo,
                Some(cfg),
                "bob",
                "dev",
                true,
                &mut Vec::new(),
                &mut Vec::new(),
            )
            .expect("remove bob while the prompt is open");
        });
        let err = run_in_with_io(
            repo,
            Some(cfg),
            "dev",
            false,
            None,
            false,
            &mut prompt,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("answers about the old recipients must not be used");
        assert!(
            err.to_string()
                .contains("changed while `envcrew trust --env=dev`"),
            "{err:#}"
        );
        let local = trust::load_local_records(repo, Some(cfg)).expect("trust");
        assert!(
            !local
                .get("dev")
                .is_some_and(|record| record.recipients.contains_key("bob")),
            "{local:?}"
        );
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

        // Rotate alice's key in .envcrew.toml.
        let new_pub = age::x25519::Identity::generate().to_public().to_string();
        let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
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
