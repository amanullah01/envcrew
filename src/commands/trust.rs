//! `envcrew trust` command handler (`FEAT-15` / `N9`).
//!
//! 100% offline subcommand (`INV-SEC-03`) to inspect, seed/approve, or revoke
//! out-of-repo alias-bound recipient and path trust in `<config_dir>/envcrew/trusted.toml`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, IsTerminal as _, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::EnvcrewConfig;
use crate::trust::{RecipientTrustDiff, RepoIdTrustStatus};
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
    run_with_options(env, status, revoke, yes, false, update)
}

/// Execute `envcrew trust` with all CLI options in the current working directory.
pub fn run_with_options(
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
    reset_version: bool,
    update: SignerPolicyUpdate<'_>,
) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let stdin = io::stdin();
    let interactive = stdin.is_terminal();
    let in_ci = super::is_ci_env();
    run_in_with_ci_and_io(
        &cwd,
        None,
        env,
        status,
        revoke,
        yes,
        reset_version,
        interactive,
        in_ci,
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
    run_in_with_options_and_io(
        repo_root, config_dir, env, status, revoke, yes, false, false, update, reader, stdout,
        stderr,
    )
}

/// Deterministic, testable implementation of `envcrew trust` accepting all CLI
/// flags, an explicit `interactive` flag (for `--reset-version`), an explicit
/// trust-store `config_dir`, and injected I/O streams. Ignores the process `CI`
/// environment variable so callers stay deterministic under CI test runners.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_options_and_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
    reset_version: bool,
    interactive: bool,
    update: SignerPolicyUpdate<'_>,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_ci_and_io(
        repo_root,
        config_dir,
        env,
        status,
        revoke,
        yes,
        reset_version,
        interactive,
        false,
        update,
        reader,
        stdout,
        stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_in_with_ci_and_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
    reset_version: bool,
    interactive: bool,
    in_ci: bool,
    update: SignerPolicyUpdate<'_>,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    if reset_version {
        if status || revoke.is_some() || !update.is_empty() {
            bail!(
                "cannot combine `--reset-version` with `--status`, `--revoke`, `--require-signature`, `--allow-signer`, or `--allow-unsigned`"
            );
        }
        if yes {
            bail!("`--reset-version` requires interactive confirmation; `--yes` is not allowed");
        }
        if in_ci {
            bail!("`--reset-version` cannot be used in CI");
        }
        if !interactive {
            bail!("`--reset-version` requires an interactive terminal");
        }
        crate::config::validate_env_name(env)?;
        return run_reset_version_in_with_io(repo_root, config_dir, env, reader, stdout);
    }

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
    run_in_with_io_inner(
        repo_root, config_dir, env, false, None, yes, false, reader, stdout, stderr,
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
    let forgotten = trust::forget_redirected_repo_policies(repo_root, env, config_dir)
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
    run_in_with_io_inner(
        repo_root, config_dir, env, status, revoke, yes, true, reader, stdout, stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_in_with_io_inner<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    status: bool,
    revoke: Option<&str>,
    yes: bool,
    forget_redirected: bool,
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
        let report = trust::audit_env_trust_with_repo_id(
            repo_root,
            env,
            config.repo_id.as_deref(),
            &alias_fingerprints,
            (&profile.file, &profile.encrypted),
            config_dir,
        )
        .context("failed to audit local trust store")?;

        writeln!(stdout, "Trust status for environment `{env}`:")?;
        writeln!(stdout, "  file:      {}", profile.file.display())?;
        writeln!(stdout, "  encrypted: {}", profile.encrypted.display())?;
        match &report.repo_id_status {
            RepoIdTrustStatus::None => {}
            RepoIdTrustStatus::Matched(id) => {
                writeln!(stdout, "  repo_id:   [{}] {id}", "TRUSTED".green().bold())?;
            }
            RepoIdTrustStatus::New(id) => {
                writeln!(stdout, "  repo_id:   [{}] {id}", "NEW".yellow().bold())?;
            }
            RepoIdTrustStatus::Changed { trusted, current } => {
                writeln!(
                    stdout,
                    "  repo_id:   [{}] (was: {trusted}, now: {current})",
                    "REPO ID CHANGED".red().bold()
                )?;
            }
            RepoIdTrustStatus::Removed { trusted } => {
                writeln!(
                    stdout,
                    "  repo_id:   [{}] (was: {trusted}, now: none)",
                    "REPO ID REMOVED".red().bold()
                )?;
            }
        }
        if let Some(version) = report.last_verified_version {
            writeln!(stdout, "  last verified version: {version}")?;
        }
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

        if report.has_any_unapproved_changes()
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
    let report = trust::audit_env_trust_with_repo_id(
        repo_root,
        env,
        config.repo_id.as_deref(),
        &alias_fingerprints,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .context("failed to audit local trust store")?;
    let redirected_policy = if forget_redirected {
        trust::redirected_repo_policy(repo_root, env, config_dir)
            .context("failed to check local trust store for moved projects")?
    } else {
        None
    };

    writeln!(stdout, "Environment `{env}` configuration:")?;
    writeln!(stdout, "  file:      {}", profile.file.display())?;
    writeln!(stdout, "  encrypted: {}", profile.encrypted.display())?;
    if let RepoIdTrustStatus::New(ref id) = report.repo_id_status {
        writeln!(stdout, "  repo_id:   {id} (new)")?;
    } else if let Some(ref id) = config.repo_id {
        writeln!(stdout, "  repo_id:   {id}")?;
    }
    writeln!(stdout, "  recipients ({}):", alias_fingerprints.len())?;
    for (alias, fp) in &alias_fingerprints {
        writeln!(stdout, "    - {} ({fp})", super::listed_alias(alias))?;
    }

    let removed_local_keys = report.removed_local_keys(&profile.local_keys);
    let strict_example_removed = report.pinned_strict_example && !profile.strict_example;
    if !report.has_any_unapproved_changes()
        && redirected_policy.is_none()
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

    if let Some(ref original) = redirected_policy {
        writeln!(
            stderr,
            "{} `{original}` has local trust state for `{env}` and now links to this directory",
            "warning:".yellow().bold()
        )?;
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

    match &report.repo_id_status {
        RepoIdTrustStatus::Changed { trusted, current } => {
            writeln!(
                stderr,
                "{} for repository:\n  was: {trusted}\n  now: {current}",
                "REPO ID CHANGED".red().bold()
            )?;
            confirm_repo_id_change(current, reader, stdout)?;
        }
        RepoIdTrustStatus::Removed { trusted } => {
            writeln!(
                stderr,
                "{} from `.envcrew.toml`:\n  was: {trusted}\n  now: none (disables repository binding and rollback protection)",
                "REPO ID REMOVED".red().bold()
            )?;
            confirm_repo_id_removal(trusted, reader, stdout)?;
        }
        RepoIdTrustStatus::None | RepoIdTrustStatus::Matched(_) | RepoIdTrustStatus::New(_) => {}
    }

    let has_remaining_non_key_changed_changes = !new_diffs.is_empty()
        || !removed_diffs.is_empty()
        || !report.path_changes.is_empty()
        || !removed_local_keys.is_empty()
        || strict_example_removed
        || !report.had_prior_record
        || report.pinned_file.is_none()
        || report.pinned_encrypted.is_none()
        || report.has_legacy_fingerprints
        || matches!(report.repo_id_status, RepoIdTrustStatus::New(_))
        || redirected_policy.is_some();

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

    match &report.repo_id_status {
        RepoIdTrustStatus::New(id) | RepoIdTrustStatus::Changed { current: id, .. } => {
            trust::record_trusted_repo_id(repo_root, id, config_dir)
                .context("failed to record trusted `repo_id` in local trust store")?;
        }
        RepoIdTrustStatus::Removed { .. } => {
            trust::clear_trusted_repo_id(repo_root, config_dir)
                .context("failed to clear trusted `repo_id` in local trust store")?;
        }
        RepoIdTrustStatus::None | RepoIdTrustStatus::Matched(_) => {}
    }
    if forget_redirected {
        report_forgotten_policies(repo_root, env, config_dir, stderr)?;
    }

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

fn confirm_repo_id_change<R: BufRead, W: Write>(
    current: &str,
    reader: &mut R,
    stdout: &mut W,
) -> Result<()> {
    write!(
        stdout,
        "Type new repo_id '{current}' to confirm repo ID change (anything else aborts): "
    )?;
    stdout.flush()?;

    let mut answer = String::new();
    let bytes_read = reader
        .read_line(&mut answer)
        .context("failed to read confirmation from stdin")?;
    if bytes_read == 0 || answer.trim() != current {
        bail!("aborted — `repo_id` change was not confirmed");
    }
    Ok(())
}

fn confirm_repo_id_removal<R: BufRead, W: Write>(
    trusted: &str,
    reader: &mut R,
    stdout: &mut W,
) -> Result<()> {
    write!(
        stdout,
        "Type previous repo_id '{trusted}' to confirm removing repo ID (anything else aborts): "
    )?;
    stdout.flush()?;

    let mut answer = String::new();
    let bytes_read = reader
        .read_line(&mut answer)
        .context("failed to read confirmation from stdin")?;
    if bytes_read == 0 || answer.trim() != trusted {
        bail!("aborted — `repo_id` removal was not confirmed");
    }
    Ok(())
}

fn run_reset_version_in_with_io<R: BufRead, W: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    reader: &mut R,
    stdout: &mut W,
) -> Result<()> {
    let (config, config_text) = EnvcrewConfig::load_from_dir_with_text(repo_root)?;
    let profile = config.profile(env)?;
    let paths = config.resolve_env_profile(repo_root, env)?;
    let signature_path = signing::signature_path(&paths.encrypted);

    crypto::ensure_path_within_repo(repo_root, &paths.encrypted)?;
    crypto::ensure_path_within_repo(repo_root, &signature_path)?;

    let path_changes = trust::check_pinned_paths(
        repo_root,
        env,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .context("failed to check locally pinned paths")?;
    if !path_changes.is_empty() {
        bail!(
            "refusing `--reset-version` for `{env}`: `.envcrew.toml` paths diverge from locally pinned paths; run `envcrew trust --env={env}` first"
        );
    }

    if let Some(original) = trust::redirected_repo_policy(repo_root, env, config_dir)
        .context("failed to check local trust store for moved projects")?
    {
        bail!(
            "refusing `--reset-version` for `{env}`: `{original}` has local trust state and now links to this directory; inspect and run `envcrew trust --env={env}` first"
        );
    }

    let trusted_repo_id = trust::load_trusted_repo_id(repo_root, config_dir)
        .context("failed to read trusted `repo_id` from local trust store")?;
    let Some(ref trusted_id) = trusted_repo_id else {
        bail!(
            "refusing `--reset-version` for `{env}`: no trusted `repo_id` is recorded locally (run `envcrew trust --env={env}` first)"
        );
    };
    if config.repo_id.as_deref() != Some(trusted_id.as_str()) {
        bail!(
            "refusing `--reset-version` for `{env}`: `.envcrew.toml` `repo_id` does not match locally trusted `{trusted_id}` (run `envcrew trust --env={env}` first)"
        );
    }

    let policy = trust::load_signer_policy(repo_root, env, config_dir)
        .context("failed to load signer policy from local trust store")?;
    let allowed_signers: BTreeSet<String> = if !policy.allowed_signers.is_empty() {
        policy.allowed_signers
    } else if policy.require_signature {
        bail!(
            "refusing `--reset-version` for `{env}`: no allowed signer is configured in `trusted.toml` (run `envcrew trust --env={env} --allow-signer <ALIAS_OR_FP>` first)"
        );
    } else {
        let fallback: BTreeSet<String> = policy
            .trusted_recipients
            .iter()
            .filter_map(|fp| signing::parse_fingerprint(fp).ok())
            .collect();
        if fallback.is_empty() {
            bail!(
                "refusing `--reset-version` for `{env}`: no locally trusted signer or recipient fingerprint found in `trusted.toml` (run `envcrew trust --env={env}` first)"
            );
        }
        fallback
    };

    let ciphertext = fs::read(&paths.encrypted).with_context(|| {
        format!(
            "failed to read encrypted environment file `{}`",
            paths.encrypted.display()
        )
    })?;
    let signature = fs::read(&signature_path).with_context(|| {
        format!(
            "failed to read signature file `{}`",
            signature_path.display()
        )
    })?;
    let canonical = signing::canonical_ciphertext(&ciphertext);
    let verified = signing::verify_detached_with_repo(
        &signature,
        &canonical,
        env,
        &allowed_signers,
        Some(trusted_id),
        config.repo_id.as_deref(),
    )
    .with_context(|| {
        format!(
            "refusing `--reset-version` for `{env}`: signature verification failed for `{}`",
            paths.encrypted.display()
        )
    })?;
    let Some(sig_v) = verified.version else {
        bail!(
            "refusing `--reset-version` for `{env}`: `{}` is not an `envcrew-v2` signature",
            signature_path.display()
        );
    };
    let ct_sha256 = signing::ciphertext_sha256_hex(&canonical);
    let current_remembered = trust::load_verified_version(repo_root, env, config_dir)
        .context("failed to read remembered version from local trust store")?;

    match current_remembered {
        Some(ref rec) => writeln!(
            stdout,
            "Current remembered version for `{env}`: {} (verified file version: {sig_v})",
            rec.version
        )?,
        None => writeln!(
            stdout,
            "No version currently remembered for `{env}` (verified file version: {sig_v})"
        )?,
    }
    write!(
        stdout,
        "Reset remembered version for environment '{env}' to {sig_v}? [y/N]: "
    )?;
    stdout.flush()?;

    let mut answer = String::new();
    let bytes_read = reader
        .read_line(&mut answer)
        .context("failed to read confirmation from stdin")?;
    let approved =
        bytes_read > 0 && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
    if !approved {
        bail!("aborted — remembered version for `{env}` was not changed");
    }

    let _config_lock = super::lock_unchanged_config(
        repo_root,
        config_dir,
        &config_text,
        &format!("trust --reset-version --env={env}"),
    )?;
    trust::reset_verified_version(repo_root, env, sig_v, &ct_sha256, config_dir)
        .context("failed to reset remembered version in local trust store")?;
    writeln!(
        stdout,
        "{} Reset remembered version for `{env}` to {sig_v}.",
        "trusted:".green().bold()
    )?;
    Ok(())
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

    #[test]
    fn trust_repo_id_status_typed_confirmation_and_reset_version() {
        let repo = TempDir::new().expect("repo");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[11u8; 32]);
        let priv_key = ssh_key::PrivateKey::from(kp);
        let pub_key = priv_key.public_key().to_openssh().expect("openssh pub");
        let key_path = repo.path().join(".signing_key_outside");
        let key_dir = TempDir::new().expect("key_dir");
        let priv_path = key_dir.path().join("id_ed25519");
        fs::write(
            &priv_path,
            priv_key
                .to_openssh(ssh_key::LineEnding::LF)
                .expect("pem")
                .as_str(),
        )
        .expect("write priv");
        let _ = key_path;

        let id1 = crate::config::generate_repo_id();
        let id2 = crate::config::generate_repo_id();
        let mut cfg = EnvcrewConfig {
            repo_id: Some(id1.clone()),
            ..EnvcrewConfig::default()
        };
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(repo.path()).expect("save");

        // `--status` reports NEW repo_id and fails.
        let mut out = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            true,
            None,
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut Vec::new(),
        )
        .expect_err("NEW repo_id must fail status");
        assert!(String::from_utf8(out).expect("utf8").contains("NEW"));

        // `trust --yes` seeds NEW repo_id.
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            true,
            &mut Cursor::new(b""),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect("seed new repo_id");
        assert_eq!(
            trust::load_trusted_repo_id(repo.path(), Some(cfg_dir.path())).expect("load"),
            Some(id1.clone())
        );

        // Create a valid v2 signed ciphertext at version 5, and record remembered version 9.
        let ct =
            crypto::encrypt_armored(b"KEY=val\n", std::slice::from_ref(&pub_key)).expect("enc");
        fs::write(repo.path().join(".env.enc"), &ct).expect("write enc");
        let fp = crypto::compute_fingerprint(&pub_key).expect("fp");
        let signer =
            signing::CiphertextSigner::load(&priv_path, &[fp].into_iter().collect(), |_| {
                Err(io::Error::other("no pass"))
            })
            .expect("load signer");
        let sig5 = signer
            .sign_v2(&id1, "dev", 5, ct.as_bytes())
            .expect("sign v2");
        fs::write(repo.path().join(".env.enc.sig"), &sig5).expect("write sig");
        let sha_high = signing::ciphertext_sha256_hex(b"other");
        trust::record_verified_version(repo.path(), "dev", 9, &sha_high, Some(cfg_dir.path()))
            .expect("record v9");

        // `--reset-version` rejects `--yes`, `--status`, and non-interactive.
        run_in_with_options_and_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            true,
            true,
            true,
            SignerPolicyUpdate::default(),
            &mut Cursor::new(b"y\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("--reset-version must reject --yes");
        run_in_with_options_and_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            false,
            true,
            false,
            SignerPolicyUpdate::default(),
            &mut Cursor::new(b"y\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("--reset-version must reject non-interactive");

        // Interactive decline leaves version 9 intact.
        run_in_with_options_and_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            false,
            true,
            true,
            SignerPolicyUpdate::default(),
            &mut Cursor::new(b"n\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("declining reset must abort");
        assert_eq!(
            trust::load_verified_version(repo.path(), "dev", Some(cfg_dir.path()))
                .expect("load")
                .expect("present")
                .version,
            9
        );

        // Interactive confirm resets version to 5.
        run_in_with_options_and_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            false,
            true,
            true,
            SignerPolicyUpdate::default(),
            &mut Cursor::new(b"y\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect("confirming reset succeeds");
        assert_eq!(
            trust::load_verified_version(repo.path(), "dev", Some(cfg_dir.path()))
                .expect("load")
                .expect("present")
                .version,
            5
        );

        // Rotate repo_id to id2: `--yes` with "y\n" must fail; typing id2 confirms without [y/N] and clears last_verified.
        cfg.repo_id = Some(id2.clone());
        cfg.save_to_dir(repo.path()).expect("save id2");
        let mut err_buf = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            true,
            &mut Cursor::new(b"y\n"),
            &mut Vec::new(),
            &mut err_buf,
        )
        .expect_err("--yes must NOT approve REPO ID CHANGED");
        assert!(String::from_utf8(err_buf)
            .expect("utf8")
            .contains("REPO ID CHANGED"));

        let mut out_buf = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            false,
            &mut Cursor::new(format!("{id2}\n").into_bytes()),
            &mut out_buf,
            &mut Vec::new(),
        )
        .expect("typing new repo_id confirms");
        let out_str = String::from_utf8(out_buf).expect("utf8");
        assert!(!out_str.contains("[y/N]"));
        assert_eq!(
            trust::load_trusted_repo_id(repo.path(), Some(cfg_dir.path())).expect("load"),
            Some(id2.clone())
        );
        assert_eq!(
            trust::load_verified_version(repo.path(), "dev", Some(cfg_dir.path())).expect("load"),
            None
        );

        // Remove repo_id: typing id2 confirms removal without [y/N].
        cfg.repo_id = None;
        cfg.save_to_dir(repo.path()).expect("save none");
        let mut out_buf = Vec::new();
        run_in_with_io(
            repo.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            None,
            false,
            &mut Cursor::new(format!("{id2}\n").into_bytes()),
            &mut out_buf,
            &mut Vec::new(),
        )
        .expect("typing previous repo_id confirms removal");
        assert!(!String::from_utf8(out_buf).expect("utf8").contains("[y/N]"));
        assert_eq!(
            trust::load_trusted_repo_id(repo.path(), Some(cfg_dir.path())).expect("load"),
            None
        );
    }
}
