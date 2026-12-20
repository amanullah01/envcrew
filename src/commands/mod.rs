//! CLI subcommand orchestration handlers (`FEAT-05`..`FEAT-08`).

pub mod add;
pub mod check;
pub mod init;
pub mod lock;
pub mod remove;
pub mod trust;
pub mod unlock;

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::{EnvProfile, EnvcrewConfig};
use crate::crypto;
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

/// Whether `alias` can be pasted into any shell as is, and cannot be read as a
/// fingerprint by `--revoke`.
fn is_plain_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Command that revokes the key `fingerprint`, which this machine binds to
/// `alias`. Names the fingerprint when the alias is not safe to paste.
fn revoke_command(env: &str, alias: &str, fingerprint: &str) -> String {
    let target = if is_plain_alias(alias) {
        alias
    } else {
        fingerprint
    };
    format!("envcrew trust --env={env} --revoke={target}")
}

/// Command that removes `alias` from `scope` (`--all` or `--env=<name>`), with a
/// placeholder when the alias is not safe to paste.
fn remove_command(alias: &str, scope: &str) -> String {
    if !is_plain_alias(alias) {
        format!("envcrew remove {scope} <ALIAS>")
    } else if alias.starts_with('-') {
        format!("envcrew remove {scope} -- {alias}")
    } else {
        format!("envcrew remove {alias} {scope}")
    }
}

/// Keys known for an alias that is being removed or revoked. Collect them before
/// the change.
struct AliasKeys {
    /// Bound to the alias in any environment by the local trust store.
    trusted: BTreeSet<String>,
    /// Listed for the alias in the untrusted `.envcrew.toml`.
    config: Option<String>,
    /// Fingerprint to aliases, for the other recipients in `.envcrew.toml`.
    others: BTreeMap<String, Vec<String>>,
}

impl AliasKeys {
    fn collect(
        config: Option<&EnvcrewConfig>,
        records: &BTreeMap<String, EnvTrustRecord>,
        alias: &str,
    ) -> Self {
        let mut keys = Self {
            trusted: records
                .values()
                .filter_map(|record| record.recipients.get(alias).cloned())
                .collect(),
            config: None,
            others: BTreeMap::new(),
        };
        for (name, key) in config.iter().flat_map(|config| &config.recipients) {
            let Ok(fingerprint) = crypto::compute_fingerprint(key) else {
                continue;
            };
            if name == alias {
                keys.config = Some(fingerprint);
            } else {
                keys.others
                    .entry(fingerprint)
                    .or_default()
                    .push(name.clone());
            }
        }
        keys
    }

    fn all(&self) -> BTreeSet<&String> {
        self.trusted.iter().chain(&self.config).collect()
    }
}

/// Report what the local trust `records` still allow in `env` after `alias` was
/// removed or revoked: its known keys, and signers that no local recipient
/// explains. `.envcrew.toml` is untrusted, so a key only it names is reported
/// instead of being revoked, and it never hides a signer.
fn warn_remaining_trust(
    records: &BTreeMap<String, EnvTrustRecord>,
    env: &str,
    alias: &str,
    keys: &AliasKeys,
    stderr: &mut dyn Write,
) -> Result<()> {
    let Some(record) = records.get(env) else {
        return Ok(());
    };
    let known = keys.all();
    for fingerprint in &known {
        let rights = match (
            record.allowed_signers.contains(*fingerprint),
            record.legacy_fingerprints.contains(*fingerprint),
        ) {
            (true, true) => "can still sign and is still a trusted recipient of",
            (true, false) => "can still sign",
            (false, true) => "is still a trusted recipient of",
            (false, false) => continue,
        };
        let source = if keys.trusted.contains(*fingerprint) {
            format!("{fingerprint}, a key of `{alias}`,")
        } else {
            format!("`.envcrew.toml` lists {fingerprint} for `{alias}`, but your local trust store does not; that key")
        };
        writeln!(
            stderr,
            "{} {source} {rights} `{env}`; if it should not, run `envcrew trust --env={env} --revoke={fingerprint}`",
            "warning:".yellow().bold()
        )?;
    }

    let unexplained: Vec<&String> = record
        .allowed_signers
        .iter()
        .filter(|fp| !known.contains(fp) && !record.recipients.values().any(|bound| bound == *fp))
        .collect();
    if unexplained.is_empty() {
        return Ok(());
    }
    writeln!(
        stderr,
        "{} these keys can still sign `{env}`, but your local trust store has no recipient for them:",
        "warning:".yellow().bold()
    )?;
    for fingerprint in unexplained {
        match keys.others.get(fingerprint) {
            Some(names) => writeln!(
                stderr,
                "  - {fingerprint} (listed as `{}` in `.envcrew.toml`)",
                names.join("`, `")
            )?,
            None => writeln!(stderr, "  - {fingerprint}")?,
        }
    }
    writeln!(
        stderr,
        "  if one belongs to `{alias}`, run `envcrew trust --env={env} --revoke=<SHA256:...>`"
    )?;
    Ok(())
}

/// Error text for when `.envcrew.toml` was saved but the trust store was not.
fn unrecorded_message(env: &str) -> String {
    format!("`.envcrew.toml` was already changed, but the local trust store could not be updated; fix the cause, then run `envcrew trust --env={env}` to review and approve the recipients of `{env}`")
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
                "KEY CHANGED: this machine trusts `{alias}` in `{env}` with {trusted}, but the new key is {fingerprint}; nothing was changed. If the new key is correct, run `{}` and try again. Otherwise pass a different `--name`",
                revoke_command(env, alias, trusted)
            );
        }
    }
    Ok(())
}
