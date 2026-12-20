//! `envcrew remove` command handler (`FEAT-06`, `TC-06-04`).
//!
//! Removes a recipient alias from one environment (or `--all` environments) in
//! `.envcrew.toml`, prints confirmation to `stdout`, and always prints the
//! mandatory high-visibility security warning to `stderr` covering both
//! immediate re-encryption (`envcrew lock`) and secret rotation (`RSK-01`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use super::AliasKeys;
use crate::config::{ConfigError, EnvcrewConfig};
use crate::crypto;
use crate::trust::{self, EnvTrustRecord};

/// Entrypoint called by CLI dispatch (`src/lib.rs`).
pub fn run(alias: String, env: String, all: bool) -> Result<()> {
    let repo_root =
        std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&repo_root, &alias, &env, all)
}

/// Execute `envcrew remove` rooted at `repo_root` using process `stdout` and `stderr`.
pub fn run_in(repo_root: &Path, alias: &str, env: &str, all: bool) -> Result<()> {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_in_with_io(repo_root, alias, env, all, &mut stdout, &mut stderr)
}

/// Deterministic, testable implementation of `envcrew remove` accepting injected output writers.
pub fn run_in_with_io<W: Write, E: Write>(
    repo_root: &Path,
    alias: &str,
    env: &str,
    all: bool,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_config_and_io(repo_root, None, alias, env, all, stdout, stderr)
}

/// Deterministic, testable implementation of `envcrew remove` accepting an explicit
/// trust-store `config_dir` and injected output writers.
pub fn run_in_with_config_and_io<W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    alias: &str,
    env: &str,
    all: bool,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    let mut config = EnvcrewConfig::load_from_dir(repo_root)?;
    if let Some(Err(err)) = config
        .recipients
        .get(alias)
        .map(|key| crypto::compute_fingerprint(key))
    {
        writeln!(
            stderr,
            "{} could not read the key of `{alias}` in `.envcrew.toml` ({err}); run `envcrew trust --status --env <ENV>` to check that no trust for it remains",
            "warning:".yellow().bold()
        )?;
    }
    let local = trust::load_local_records(repo_root, config_dir)
        .context("failed to read local trust store; nothing was changed")?;
    let keys = super::AliasKeys::collect(Some(&config), &local, alias);
    let revocations = revoke_commands(&local, &keys, alias, (!all).then_some(env));
    let affected = affected_envs(&config, &local, alias, env, all);
    // `.envcrew.toml` is untrusted and may omit environments, so also check the local ones.
    let signer_envs: BTreeSet<String> = if all {
        config.env.keys().chain(local.keys()).cloned().collect()
    } else {
        BTreeSet::from([env.to_string()])
    };
    let missing_envs: Vec<&String> = local
        .iter()
        .filter(|(name, record)| {
            all && record.recipients.contains_key(alias) && !config.env.contains_key(*name)
        })
        .map(|(name, _)| name)
        .collect();
    match config.remove_recipient(alias, env, all) {
        Err(ConfigError::UnknownRecipientAlias { .. }) if !revocations.is_empty() => bail!(
            "`{alias}` is not a recipient in `.envcrew.toml`, but this machine still trusts it; nothing was changed. To revoke that trust, run {}, then re-encrypt with {}",
            quoted(&revocations),
            quoted(&affected.iter().map(|name| lock_command(name)).collect::<Vec<_>>())
        ),
        Err(ConfigError::UnknownRecipientAlias { .. }) if all => {
            bail!("recipient alias {alias:?} is not in `.envcrew.toml`")
        }
        result => result?,
    }
    config.save_to_dir(repo_root)?;
    trust::revoke_trusted_recipient_with_fingerprint(
        repo_root,
        alias,
        keys.config.as_deref(),
        if all { None } else { Some(env) },
        config_dir,
    )
    .with_context(|| {
        format!(
            "`{alias}` was removed from `.envcrew.toml`, but revoking it in the local trust store failed; fix the cause, run {}, then re-encrypt with {}",
            quoted(&revocations),
            quoted(&affected.iter().map(|name| lock_command(name)).collect::<Vec<_>>())
        )
    })?;
    // Re-read after the revocation, once for all environments.
    let local_after = trust::load_local_records(repo_root, config_dir)
        .context("failed to read local trust store")?;
    for name in &signer_envs {
        // `warn_if_still_recipient` covers these: `envcrew remove` also revokes them.
        let reported = config
            .env
            .get(name)
            .map_or(&[][..], |profile| &profile.recipients);
        super::warn_remaining_trust(&local_after, name, alias, &keys, reported, stderr)?;
    }
    for (name, profile) in &config.env {
        if all || name == env {
            warn_if_still_recipient(name, &profile.recipients, alias, &keys, stderr)?;
        }
    }

    for name in missing_envs {
        writeln!(
            stderr,
            "{} `{alias}` was a trusted recipient of `{name}`, which is no longer in `.envcrew.toml`; if its encrypted file is still in the repository, `{alias}` can still decrypt it",
            "warning:".yellow().bold()
        )?;
    }

    if all {
        writeln!(
            stdout,
            "{} Removed recipient `{alias}` from all environments and `[recipients]`.",
            "removed:".green().bold()
        )?;
    } else {
        writeln!(
            stdout,
            "{} Removed recipient `{alias}` from environment `{env}`.",
            "removed:".green().bold()
        )?;
    }

    writeln!(stderr)?;
    writeln!(
        stderr,
        "{} {}",
        "SECURITY WARNING:".red().bold(),
        format!("`{alias}` was removed from `.envcrew.toml`, but existing encrypted files and Git history still contain prior secrets.")
            .yellow()
            .bold()
    )?;
    if let [only] = affected.as_slice() {
        writeln!(
            stderr,
            "  {} Run `{}` immediately to re-encrypt without `{alias}`.",
            "1.".red().bold(),
            lock_command(only).yellow().bold()
        )?;
    } else {
        writeln!(
            stderr,
            "  {} Run all of these immediately to re-encrypt every environment without `{alias}`:",
            "1.".red().bold()
        )?;
        for name in &affected {
            writeln!(stderr, "       {}", lock_command(name).yellow().bold())?;
        }
    }
    writeln!(
        stderr,
        "  {} Rotate all sensitive credentials `{alias}` previously had access to (historical `.env.enc` commits remain in Git history).",
        "2.".red().bold(),
        alias = alias
    )?;

    Ok(())
}

/// Environments whose encrypted file must be rewritten. Call before removal.
///
/// An alias can be dropped from a recipient list without re-encrypting, so this
/// includes environments where only the local trust store still binds it. If
/// neither source names one, every environment is returned.
fn affected_envs(
    config: &EnvcrewConfig,
    local: &BTreeMap<String, EnvTrustRecord>,
    alias: &str,
    env: &str,
    all: bool,
) -> Vec<String> {
    if !all {
        return vec![env.to_string()];
    }
    let listed: Vec<String> = config
        .env
        .iter()
        .filter(|(name, profile)| {
            profile.recipients.iter().any(|a| a == alias)
                || local
                    .get(*name)
                    .is_some_and(|record| record.recipients.contains_key(alias))
        })
        .map(|(name, _)| name.clone())
        .collect();
    if !listed.is_empty() {
        listed
    } else if config.env.is_empty() {
        vec![env.to_string()]
    } else {
        config.env.keys().cloned().collect()
    }
}

/// Commands that revoke every local trust entry that removing `alias` from `env`,
/// or from all environments, would revoke.
fn revoke_commands(
    local: &BTreeMap<String, EnvTrustRecord>,
    keys: &AliasKeys,
    alias: &str,
    env: Option<&str>,
) -> Vec<String> {
    local
        .iter()
        .filter(|(name, _)| env.is_none_or(|env| env == *name))
        .filter_map(|(name, record)| {
            if let Some(fingerprint) = record.recipients.get(alias) {
                return Some(super::revoke_command(name, alias, fingerprint));
            }
            // A `v1` entry has no alias, so only its fingerprint can find it.
            let fingerprint = keys.config.as_ref()?;
            record
                .legacy_fingerprints
                .contains(fingerprint)
                .then(|| format!("envcrew trust --env={name} --revoke={fingerprint}"))
        })
        .collect()
}

/// Warn when a key of the removed `alias` is still listed for `env` under another
/// alias. `recipients` are the aliases left after the removal.
fn warn_if_still_recipient(
    env: &str,
    recipients: &[String],
    alias: &str,
    keys: &AliasKeys,
    stderr: &mut dyn Write,
) -> Result<()> {
    for fingerprint in keys.all() {
        let others = keys.others.get(fingerprint).into_iter().flatten();
        for other in others.filter(|other| recipients.contains(other)) {
            writeln!(
                stderr,
                "{} {fingerprint}, a key listed for `{alias}`, is still a recipient of `{env}` as {}, so it can still decrypt future versions; if it should not, run `{}`",
                "warning:".yellow().bold(),
                super::shown_alias(other),
                super::remove_command(other, &format!("--env={env}"))
            )?;
        }
    }
    Ok(())
}

/// `commands` in backticks, separated by commas.
fn quoted(commands: &[String]) -> String {
    commands
        .iter()
        .map(|command| format!("`{command}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn lock_command(env: &str) -> String {
    if env == "dev" {
        "envcrew lock".to_string()
    } else {
        format!("envcrew lock --env={env}")
    }
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // `age::x25519::Identity::generate`

    use super::*;
    use tempfile::TempDir;

    #[test]
    fn remove_updates_config_and_emits_mandatory_warnings() {
        let dir = TempDir::new().expect("tempdir");
        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "alice", "age1alice")
            .expect("upsert");
        cfg.upsert_recipient("dev", "bob", "age1bob")
            .expect("upsert");
        cfg.upsert_recipient("prod", "bob", "age1bob")
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");

        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(dir.path(), "bob", "dev", false, &mut out, &mut err)
            .expect("remove single env");

        let after_single = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert!(!after_single.env["dev"]
            .recipients
            .contains(&"bob".to_string()));
        assert!(after_single.recipients.contains_key("bob"));

        let stdout_str = String::from_utf8(out).expect("utf8");
        let stderr_str = String::from_utf8(err).expect("utf8");
        assert!(stdout_str.contains("bob"));
        assert!(stderr_str.contains("envcrew lock"));
        assert!(stderr_str.to_ascii_lowercase().contains("rotate"));
        assert!(stderr_str.contains("Git history"));

        let mut out_all = Vec::new();
        let mut err_all = Vec::new();
        run_in_with_io(dir.path(), "bob", "dev", true, &mut out_all, &mut err_all)
            .expect("remove --all");

        let after_all = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        assert!(!after_all.recipients.contains_key("bob"));
        assert!(!after_all.env["prod"]
            .recipients
            .contains(&"bob".to_string()));
    }

    #[test]
    fn remove_revokes_local_trust_for_single_env_and_all() {
        let dir = TempDir::new().expect("tempdir");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let alice = age::x25519::Identity::generate().to_public().to_string();
        let bob = age::x25519::Identity::generate().to_public().to_string();
        let alice_fp = crypto::compute_fingerprint(&alice).expect("fp");
        let bob_fp = crypto::compute_fingerprint(&bob).expect("fp");

        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "alice", &alice)
            .expect("upsert");
        cfg.upsert_recipient("dev", "bob", &bob).expect("upsert");
        cfg.upsert_recipient("prod", "bob", &bob).expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");

        trust::record_trusted_env(
            dir.path(),
            "dev",
            &[
                ("alice".to_string(), alice_fp.clone()),
                ("bob".to_string(), bob_fp.clone()),
            ],
            (Path::new(".env"), Path::new(".env.enc")),
            Some(cfg_dir.path()),
        )
        .expect("seed dev");
        trust::record_trusted_env(
            dir.path(),
            "prod",
            &[("bob".to_string(), bob_fp.clone())],
            (Path::new(".env.prod"), Path::new(".env.prod.enc")),
            Some(cfg_dir.path()),
        )
        .expect("seed prod");

        run_in_with_config_and_io(
            dir.path(),
            Some(cfg_dir.path()),
            "bob",
            "dev",
            false,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect("remove bob from dev");

        let store = trust::load_trust_store(Some(cfg_dir.path())).expect("load trust");
        let key = trust::canonical_repo_key(dir.path()).expect("repo key");
        assert!(!store.repos[&key]["dev"].recipients.contains_key("bob"));
        assert!(store.repos[&key]["dev"].recipients.contains_key("alice"));
        assert!(store.repos[&key]["prod"].recipients.contains_key("bob"));

        run_in_with_config_and_io(
            dir.path(),
            Some(cfg_dir.path()),
            "bob",
            "dev",
            true,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect("remove bob --all");

        let store_after = trust::load_trust_store(Some(cfg_dir.path())).expect("load trust");
        assert!(!store_after.repos[&key]["prod"]
            .recipients
            .contains_key("bob"));
    }
}
