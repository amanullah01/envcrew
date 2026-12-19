//! CLI subcommand orchestration handlers (`FEAT-05`..`FEAT-08`).

pub mod add;
pub mod check;
pub mod init;
pub mod lock;
pub mod remove;
pub mod trust;
pub mod unlock;

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::EnvProfile;
use crate::git_index;
use crate::trust::{self as trust_store, normalize_rel_path, EnvTrustRecord};

/// Check `file` from `.envcrew.toml` against `--file`, or against the default
/// path of `env` when the operator gave none.
///
/// Signatures do not cover this path. Without a locally pinned one, a push could
/// make `lock` sign, or `unlock` write, a file the operator did not mean.
fn ensure_expected_file(
    action: &str,
    env: &str,
    file: &Path,
    expected: Option<&Path>,
) -> Result<()> {
    let file = normalize_rel_path(file);
    let expected = expected.map_or_else(|| EnvProfile::for_env(env).file, normalize_rel_path);
    if file != expected {
        bail!(
            "refusing to {action} `{env}`: `.envcrew.toml` uses `{}`, not the expected `{}` (if that is correct, pass `--file {}`)",
            file.display(),
            expected.display(),
            file.display()
        );
    }
    Ok(())
}

/// Warn when the plaintext file is tracked by Git: its secrets are probably in
/// the history already, and a pull can replace it with someone else's values.
fn warn_if_tracked(path: &Path, file: &Path, stderr: &mut dyn Write) -> Result<()> {
    // Advisory only, so an unreadable index does not get in the way here.
    if git_index::is_tracked(path).unwrap_or(false) {
        writeln!(
            stderr,
            "{} plaintext `{}` is tracked by Git, so its secrets may already be in the history; run `git rm --cached {}`, commit, and rotate them",
            "warning:".yellow().bold(),
            file.display(),
            file.display()
        )?;
    }
    Ok(())
}

/// Warn when the key `.envcrew.toml` lists for a revoked `alias` can still sign
/// `env` according to the local trust `records`. That file is untrusted, so the
/// key is reported instead of being revoked.
fn warn_if_still_signer(
    records: &BTreeMap<String, EnvTrustRecord>,
    env: &str,
    alias: &str,
    config_fingerprint: &str,
    stderr: &mut dyn Write,
) -> Result<()> {
    let can_sign = records
        .get(env)
        .is_some_and(|record| record.allowed_signers.contains(config_fingerprint));
    if can_sign {
        writeln!(
            stderr,
            "{} `.envcrew.toml` lists {config_fingerprint} for `{alias}`, but your local trust store does not, so that key can still sign `{env}`; if it should not, run `envcrew trust --env {env} --revoke {config_fingerprint}`",
            "warning:".yellow().bold()
        )?;
    }
    Ok(())
}

/// Refuse to bind an alias to a different key than the one this machine trusts
/// for `env`. `.envcrew.toml` alone cannot show the change, since a push may have
/// dropped the alias or already swapped its key. Call before any write.
fn ensure_local_bindings_unchanged(
    repo_root: &Path,
    env: &str,
    recipients: &[(String, String)],
    config_dir: Option<&Path>,
) -> Result<()> {
    let records = trust_store::load_local_records(repo_root, config_dir)
        .context("failed to read local trust store; nothing was changed")?;
    let Some(record) = records.get(env) else {
        return Ok(());
    };
    for (alias, fingerprint) in recipients {
        if let Some(trusted) = record.recipients.get(alias).filter(|fp| *fp != fingerprint) {
            bail!(
                "KEY CHANGED: this machine trusts `{alias}` in `{env}` with {trusted}, but the new key is {fingerprint}; nothing was changed. If the new key is correct, run `envcrew trust --env {env} --revoke {alias}` and try again. Otherwise pass a different `--name`"
            );
        }
    }
    Ok(())
}
