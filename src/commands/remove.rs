//! `envcrew remove` command handler (`FEAT-06`, `TC-06-04`).
//!
//! Removes a recipient alias from one environment (or `--all` environments) in
//! `.envcrew.toml`, prints confirmation to `stdout`, and always prints the
//! mandatory high-visibility security warning to `stderr` covering both
//! immediate re-encryption (`envcrew lock`) and secret rotation (`RSK-01`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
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
    let mut stdout = anstream::stdout();
    let mut stderr = anstream::stderr();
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
    // A missing or invalid config is reported as such, not as a lock problem.
    EnvcrewConfig::load_from_dir(repo_root)?;
    // No prompt and no network call follow, so the lock is held to the end.
    let (_config_lock, fresh) = super::lock_and_reload_config(repo_root, config_dir)?;
    let Some(mut config) = fresh else {
        bail!(
            "`.envcrew.toml` was deleted while `envcrew remove` was running; nothing was changed"
        );
    };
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
    let affected = affected_envs(&config, &local, &keys, alias, env, all);
    // `.envcrew.toml` is untrusted and may omit environments, so also check the local ones.
    let signer_envs: BTreeSet<String> = if all {
        config.env.keys().chain(local.keys()).cloned().collect()
    } else {
        BTreeSet::from([env.to_string()])
    };
    let missing_envs: Vec<&String> = local
        .iter()
        .filter(|(name, record)| {
            all && keys.may_be_trusted_in(record, alias) && !config.env.contains_key(*name)
        })
        .map(|(name, _)| name)
        .collect();
    let removal = config.remove_recipient(alias, env, all);
    if removal.is_err() && keys.config.is_some() && keys.own_config_key().is_none() {
        // The key was not used to find trust to revoke, so report what it still has.
        super::warn_remaining_trust(&local, env, alias, &keys, &[], stderr)?;
    }
    if let Err(err) = &removal {
        warn_if_listed_elsewhere(err, &config, env, alias, all, &keys, &local, stderr)?;
    }
    match removal {
        Err(ConfigError::UnknownRecipientAlias { .. }) if !revocations.is_empty() => bail!(
            "`{alias}` is not a recipient in `.envcrew.toml`, but this machine still trusts {}; nothing was changed. To revoke that trust, run {}, then re-encrypt with {}",
            trusted_as(&local, env, alias, all),
            quoted(&revocations),
            quoted(&affected.iter().map(|name| lock_command(name)).collect::<Vec<_>>())
        ),
        Err(ConfigError::EnvironmentNotFound(_)) if !revocations.is_empty() => bail!(
            "environment `{env}` is not in `.envcrew.toml`, but this machine still trusts {0} for it; nothing was changed. To revoke that trust, run {1}. If the encrypted file of `{env}` is still in the repository, {0} can still decrypt it",
            trusted_as(&local, env, alias, all),
            quoted(&revocations)
        ),
        Err(ConfigError::UnknownRecipientAlias { .. }) if all => {
            bail!("recipient alias {alias:?} is not in `.envcrew.toml`")
        }
        result => result?,
    }
    config.save_to_dir(repo_root)?;
    // Use the returned records, because reading the store again could fail and hide
    // the instructions below.
    let (_, local_after) = trust::revoke_alias(
        repo_root,
        alias,
        keys.own_config_key().map(String::as_str),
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
            warn_if_still_recipient(name, &profile.recipients, alias, &keys, &local, stderr)?;
        }
    }

    for name in missing_envs {
        writeln!(
            stderr,
            "{0} {1} was a trusted recipient of `{name}`, which is no longer in `.envcrew.toml`; if its encrypted file is still in the repository, {1} can still decrypt it",
            "warning:".yellow().bold(),
            trusted_as(&local, name, alias, false)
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
    write_names_to_change(repo_root, &config, &affected, stderr)?;

    Ok(())
}

/// Lists, for each environment in `envs`, the variable names whose values the
/// removed recipient could read. Names only, never values (`INV-SEC-08`). A
/// missing or unreadable file is reported, never an error: the removal is done.
fn write_names_to_change<E: Write>(
    repo_root: &Path,
    config: &EnvcrewConfig,
    envs: &[String],
    stderr: &mut E,
) -> Result<()> {
    for env in envs {
        let Some(profile) = config.env.get(env) else {
            continue;
        };
        let sources: Vec<&Path> = std::iter::once(profile.file.as_path())
            .chain(profile.example.as_deref())
            .collect();
        match sources
            .iter()
            .find_map(|source| shared_names(repo_root, source, &profile.local_keys))
        {
            Some((source, names)) if names.is_empty() => writeln!(
                stderr,
                "     `{env}`: {} has no variables",
                super::shown_path(source)
            )?,
            Some((source, names)) => writeln!(
                stderr,
                "     `{env}` (from {}): {}",
                super::shown_path(source),
                names.join(", ").yellow().bold()
            )?,
            None => writeln!(
                stderr,
                "     `{env}`: cannot list its variables, because {} cannot be read here; check them yourself",
                sources
                    .iter()
                    .map(|source| super::shown_path(source))
                    .collect::<Vec<_>>()
                    .join(" or ")
            )?,
        }
    }
    writeln!(
        stderr,
        "     These are the current names. Older versions in Git history may contain others."
    )?;
    Ok(())
}

/// Shared variable names in `source`, or `None` if it is missing, outside the
/// repository, a symlink, or not a valid `.env` file. `local_keys` are left out,
/// because they are never encrypted for others.
fn shared_names<'p>(
    repo_root: &Path,
    source: &'p Path,
    local_keys: &[String],
) -> Option<(&'p Path, Vec<String>)> {
    let path = repo_root.join(source);
    crypto::ensure_path_within_repo(repo_root, &path).ok()?;
    // The plaintext file holds secret values, so its buffer is wiped on drop.
    let bytes = zeroize::Zeroizing::new(std::fs::read(&path).ok()?);
    let text = std::str::from_utf8(&bytes).ok()?;
    let names = crate::env_parser::extract_keys(text)
        .ok()?
        .into_iter()
        .filter(|name| !local_keys.contains(name))
        .collect();
    Some((source, names))
}

/// Environments whose encrypted file must be rewritten. Call before removal.
///
/// An alias can be dropped from a recipient list without re-encrypting, so this
/// includes environments where only the local trust store still trusts it. If
/// neither source names one, every environment is returned.
fn affected_envs(
    config: &EnvcrewConfig,
    local: &BTreeMap<String, EnvTrustRecord>,
    keys: &AliasKeys,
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
                    .is_some_and(|record| keys.may_be_trusted_in(record, alias))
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

/// Who the local trust store trusts in `env` (or anywhere, for `all`) when `alias`
/// is removed. A `v1` entry does not prove that its key belongs to the alias.
fn trusted_as(
    local: &BTreeMap<String, EnvTrustRecord>,
    env: &str,
    alias: &str,
    all: bool,
) -> String {
    let is_bound = local
        .iter()
        .any(|(name, record)| (all || name == env) && record.recipients.contains_key(alias));
    if is_bound {
        format!("`{alias}`")
    } else {
        format!("a key that `.envcrew.toml` lists for `{alias}`")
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
            let fingerprint = keys.own_config_key()?;
            record
                .legacy_fingerprints
                .contains(fingerprint)
                .then(|| format!("envcrew trust --env={name} --revoke={fingerprint}"))
        })
        .collect()
}

/// Warn when `.envcrew.toml` still lists `alias` or one of its keys although the
/// removal failed. A push may have renamed the alias or the environment, and then
/// revoking local trust and locking again would not stop the key.
#[allow(clippy::too_many_arguments)]
fn warn_if_listed_elsewhere(
    removal_error: &ConfigError,
    config: &EnvcrewConfig,
    env: &str,
    alias: &str,
    all: bool,
    keys: &AliasKeys,
    local: &BTreeMap<String, EnvTrustRecord>,
    stderr: &mut dyn Write,
) -> Result<()> {
    let is_env_missing = matches!(removal_error, ConfigError::EnvironmentNotFound(_));
    // A push can also add a new environment under the old name.
    let may_be_renamed = is_env_missing
        || local
            .get(env)
            .is_some_and(|record| keys.is_trusted_in(record, alias));
    if may_be_renamed {
        let listing: Vec<String> = config
            .env
            .iter()
            .filter(|(_, profile)| profile.recipients.iter().any(|name| name == alias))
            .map(|(name, _)| format!("`{name}`"))
            .collect();
        if !listing.is_empty() {
            // With a swapped key, the command would remove a teammate's key.
            let advice = if keys.config.is_some() && keys.own_config_key().is_none() {
                format!(", but with a key that your local trust store does not bind to `{alias}`; check whose key it is before you remove it (`git log -p .envcrew.toml` shows who changed it)")
            } else {
                format!(
                    "; if `{env}` was renamed to one of these, run `{}` with the new name",
                    super::remove_command(alias, "--env=<ENV>")
                )
            };
            writeln!(
                stderr,
                "{} `.envcrew.toml` still lists `{alias}` as a recipient of {}{advice}",
                "warning:".yellow().bold(),
                listing.join(", ")
            )?;
        }
    }
    for (name, profile) in &config.env {
        if all || may_be_renamed || name == env {
            warn_if_still_recipient(name, &profile.recipients, alias, keys, local, stderr)?;
        }
    }
    Ok(())
}

/// Warn when a key of the removed `alias` is still listed for `env` under another
/// alias. `recipients` are the aliases left after the removal.
///
/// `.envcrew.toml` is untrusted: a push may have listed a teammate's key for `alias`,
/// or the key of `alias` for a teammate. If the `local` trust store shows that,
/// removing the other alias would lock the teammate out, so no command is suggested.
fn warn_if_still_recipient(
    env: &str,
    recipients: &[String],
    alias: &str,
    keys: &AliasKeys,
    local: &BTreeMap<String, EnvTrustRecord>,
    stderr: &mut dyn Write,
) -> Result<()> {
    for fingerprint in keys.all() {
        let is_own = keys.trusted.contains(fingerprint);
        let bindings = || local.values().flat_map(|record| &record.recipients);
        let owners: BTreeSet<String> = bindings()
            .filter(|(_, bound)| *bound == fingerprint)
            .map(|(owner, _)| super::shown_alias(owner))
            .collect();
        let others = keys.others.get(fingerprint).into_iter().flatten();
        for other in others.filter(|other| recipients.contains(other)) {
            let shown = super::shown_alias(other);
            let mut other_keys = bindings()
                .filter(|(name, _)| *name == other)
                .map(|(_, bound)| bound)
                .peekable();
            let problem = if !is_own && !owners.is_empty() {
                let owners = Vec::from_iter(owners.iter().map(String::as_str)).join(", ");
                Some(format!(
                    "`.envcrew.toml` listed {fingerprint} for `{alias}`, but your local trust store binds that key to {owners}, not to `{alias}`"
                ))
            } else if !is_own && !keys.trusted.is_empty() {
                Some(format!(
                    "`.envcrew.toml` listed {fingerprint} for `{alias}`, but your local trust store binds `{alias}` to a different key"
                ))
            } else if other_keys.peek().is_some() && other_keys.all(|key| key != fingerprint) {
                Some(format!(
                    "`.envcrew.toml` lists {fingerprint}, a key of `{alias}`, for {shown}, but your local trust store binds that alias to a different key"
                ))
            } else {
                None
            };
            if let Some(problem) = problem {
                writeln!(
                    stderr,
                    "{} {problem}. The key is still a recipient of `{env}` as {shown}, so it can still decrypt future versions. Do not remove that alias before you know whose key it is; check `git log -p .envcrew.toml` for who changed it, and correct the key if it is wrong",
                    "warning:".yellow().bold()
                )?;
                continue;
            }
            writeln!(
                stderr,
                "{} {fingerprint}, a key listed for `{alias}`, is still a recipient of `{env}` as {}, so it can still decrypt future versions; if it should not, run `{}`",
                "warning:".yellow().bold(),
                shown,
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
    use std::fs;
    use tempfile::TempDir;

    /// Output without ANSI color codes.
    fn plain(bytes: Vec<u8>) -> String {
        let text = String::from_utf8(bytes).expect("utf8");
        let mut out = String::new();
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c == '\u{1b}' {
                chars.by_ref().find(|c| c.is_ascii_alphabetic());
            } else {
                out.push(c);
            }
        }
        out
    }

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
    fn remove_lists_the_names_to_change_without_values() {
        let dir = TempDir::new().expect("tempdir");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let root = dir.path();
        let mut cfg = EnvcrewConfig::default();
        for env in ["dev", "staging", "prod", "qa"] {
            cfg.upsert_recipient(env, "alice", "age1alice")
                .expect("upsert");
            cfg.upsert_recipient(env, "bob", "age1bob").expect("upsert");
        }
        cfg.env.get_mut("dev").expect("dev").local_keys = vec!["MY_DB_PASSWORD".into()];
        cfg.env.get_mut("staging").expect("staging").example = Some(".env.staging.example".into());
        cfg.save_to_dir(root).expect("save");

        // dev: plaintext with a `local_keys` entry; staging: example only;
        // qa: plaintext that is not UTF-8; prod: nothing to read.
        fs::write(
            root.join(".env"),
            "# comment\r\nDB_URL=postgres://hunter2@db\r\nexport API_KEY=sk_live_hunter2\r\nMY_DB_PASSWORD=hunter2-local\r\n",
        )
        .expect("write .env");
        fs::write(root.join(".env.staging.example"), "STAGING_TOKEN=\n").expect("write example");
        fs::write(root.join(".env.qa"), b"QA=\xff\xfe\n").expect("write .env.qa");

        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_config_and_io(
            root,
            Some(cfg_dir.path()),
            "bob",
            "dev",
            true,
            &mut out,
            &mut err,
        )
        .expect("an unreadable file does not stop the removal");
        let stderr = plain(err);

        assert!(
            stderr.contains("`dev` (from `.env`): DB_URL, API_KEY"),
            "{stderr}"
        );
        assert!(
            stderr.contains("`staging` (from `.env.staging.example`): STAGING_TOKEN"),
            "{stderr}"
        );
        assert!(
            stderr.contains(
                "`prod`: cannot list its variables, because `.env.prod` cannot be read here"
            ),
            "{stderr}"
        );
        assert!(
            stderr
                .contains("`qa`: cannot list its variables, because `.env.qa` cannot be read here"),
            "{stderr}"
        );
        assert!(
            stderr.contains("Older versions in Git history may contain others"),
            "{stderr}"
        );
        assert!(
            !stderr.contains("MY_DB_PASSWORD"),
            "local_keys are never shared: {stderr}"
        );
        assert!(!stderr.contains("hunter2"), "INV-SEC-08: {stderr}");
        let after = EnvcrewConfig::load_from_dir(root).expect("load");
        assert!(!after.recipients.contains_key("bob"));

        // A single environment lists only that one; an empty file says so.
        fs::write(root.join(".env.prod"), "# no variables yet\n").expect("write .env.prod");
        let mut cfg = after;
        cfg.upsert_recipient("prod", "carol", "age1carol")
            .expect("upsert");
        cfg.save_to_dir(root).expect("save");
        let mut err = Vec::new();
        run_in_with_config_and_io(
            root,
            Some(cfg_dir.path()),
            "carol",
            "prod",
            false,
            &mut Vec::new(),
            &mut err,
        )
        .expect("remove carol");
        let stderr = plain(err);
        assert!(
            stderr.contains("`prod`: `.env.prod` has no variables"),
            "{stderr}"
        );
        assert!(!stderr.contains("`dev`"), "{stderr}");
    }

    #[cfg(unix)]
    #[test]
    fn remove_does_not_read_names_through_a_symlink() {
        let dir = TempDir::new().expect("tempdir");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let outside = TempDir::new().expect("outside");
        let root = dir.path();
        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "alice", "age1alice")
            .expect("upsert");
        cfg.upsert_recipient("dev", "bob", "age1bob")
            .expect("upsert");
        cfg.save_to_dir(root).expect("save");
        fs::write(outside.path().join("other"), "OUTSIDE_NAME=x\n").expect("write outside");
        std::os::unix::fs::symlink(outside.path().join("other"), root.join(".env"))
            .expect("symlink");

        let mut err = Vec::new();
        run_in_with_config_and_io(
            root,
            Some(cfg_dir.path()),
            "bob",
            "dev",
            false,
            &mut Vec::new(),
            &mut err,
        )
        .expect("remove bob");
        let stderr = plain(err);
        assert!(!stderr.contains("OUTSIDE_NAME"), "{stderr}");
        assert!(stderr.contains("`dev`: cannot list its variables, because `.env` or `.env.example` cannot be read here"), "{stderr}");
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
