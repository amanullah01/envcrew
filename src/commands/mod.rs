//! CLI subcommand orchestration handlers (`FEAT-05`..`FEAT-08`).

pub mod add;
pub mod check;
pub mod init;
pub mod lock;
pub mod remove;
pub mod scan;
pub mod trust;
pub mod unlock;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};
use std::path::Path;

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::{escaped_debug, is_display_unsafe, EnvProfile, EnvcrewConfig};
use crate::crypto;
use crate::git_index;
use crate::trust::{self as trust_store, normalize_rel_path, EnvTrustRecord};

/// Lock `.envcrew.toml` against the other `init`, `add` and `remove` runs that
/// use the same config folder, then load it again, so a change is applied to what is on disk
/// now and not to a copy read before a prompt. Keep the lock until the config
/// and the trust store are saved. `None` when the file does not exist.
fn lock_and_reload_config(
    repo_root: &Path,
    config_dir: Option<&Path>,
) -> Result<(trust_store::ConfigLock, Option<EnvcrewConfig>)> {
    let lock = trust_store::ConfigLock::acquire(repo_root, config_dir)?;
    let config = match EnvcrewConfig::load_from_dir(repo_root) {
        Ok(config) => Some(config),
        Err(crate::config::ConfigError::NotFound(_)) => None,
        Err(err) => return Err(err.into()),
    };
    Ok((lock, config))
}

/// For `lock` and `trust`, which only read `.envcrew.toml`: call after the last
/// question and before the first write. Locks the file against `init`, `add`
/// and `remove`, then checks that it still has the content `answered` that the
/// user's answers were about, so a recipient removed meanwhile is not trusted or
/// encrypted for again (issue #110). Keep the lock until the trust store is saved.
///
/// Without a writable config folder these commands worked before, so they go on
/// without the lock; the content check still runs.
fn lock_unchanged_config(
    repo_root: &Path,
    config_dir: Option<&Path>,
    answered: &str,
    command: &str,
) -> Result<Option<trust_store::ConfigLock>> {
    let lock = match trust_store::ConfigLock::acquire(repo_root, config_dir) {
        Ok(lock) => Some(lock),
        Err(trust_store::TrustError::ConfigLockUnavailable { .. }) => None,
        Err(err) => return Err(err.into()),
    };
    let now = match std::fs::read_to_string(EnvcrewConfig::path_in(repo_root)) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err).context("failed to read `.envcrew.toml` again"),
    };
    if now.as_deref() != Some(answered) {
        bail!(
            "`.envcrew.toml` changed while `envcrew {command}` was running, so your answers may be about recipients that changed; nothing was changed. Run `envcrew {command}` again"
        );
    }
    Ok(lock)
}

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
            "refusing to {action} `{env}`: `.envcrew.toml` uses {}, not the expected {} (if that is correct, pass `--file {}`)",
            shown_path(&file),
            shown_path(&expected),
            path_argument(&file)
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
            "{} plaintext {} is tracked by Git, so its secrets may already be in the history; run `git rm --cached {}`, commit, and rotate them",
            "warning:".yellow().bold(),
            shown_path(file),
            path_argument(file)
        )?;
    }
    Ok(())
}

/// Whether `c` is visible and has no special meaning in any shell.
fn is_plain_char(c: char) -> bool {
    // Some invisible characters count as letters.
    (c.is_alphanumeric() && !is_display_unsafe(c)) || matches!(c, '-' | '_' | '.')
}

/// Whether `alias` can be pasted into any shell as is, and cannot be read as a
/// fingerprint by `--revoke`.
fn is_plain_alias(alias: &str) -> bool {
    !alias.is_empty() && alias.chars().all(is_plain_char)
}

/// `path` from `.envcrew.toml` with `/` separators, if it can be pasted into any
/// shell as is and cannot be read as an option.
fn plain_path(path: &Path) -> Option<String> {
    // The config refuses `\` in names, so here it is only the Windows separator.
    let text = path.to_string_lossy().replace('\\', "/");
    let is_plain = !text.is_empty()
        && !text.starts_with('-')
        && text.chars().all(|c| c == '/' || is_plain_char(c));
    is_plain.then_some(text)
}

/// `path` as an argument of a suggested command, with a placeholder when it is
/// not safe to paste. No quoting style works in every shell.
fn path_argument(path: &Path) -> String {
    plain_path(path).unwrap_or_else(|| "<PATH>".to_string())
}

/// `path` for a message. One that is not plain is quoted and escaped, so that its
/// text cannot pass for a part of the message.
fn shown_path(path: &Path) -> String {
    plain_path(path).map_or_else(|| escaped_debug(path), |text| format!("`{text}`"))
}

/// `alias` for a message. One that is not plain is quoted and escaped, so that its
/// text cannot pass for a part of the message.
fn shown_alias(alias: &str) -> String {
    if is_plain_alias(alias) {
        format!("`{alias}`")
    } else {
        format!("the alias {}", escaped_debug(alias))
    }
}

/// Like [`shown_alias`], for a list entry or another place where a plain alias
/// needs no backticks.
fn listed_alias(alias: &str) -> String {
    if is_plain_alias(alias) {
        alias.to_string()
    } else {
        escaped_debug(alias)
    }
}

/// Whether the `CI` environment variable is set and non-empty.
fn is_ci_env() -> bool {
    std::env::var_os("CI").is_some_and(|v| !v.is_empty())
}

/// Ask the operator to type `alias` to approve its changed key. The quoted form
/// that the prompt shows for an unusual alias is accepted too.
fn confirm_key_change<R: BufRead, W: Write>(
    alias: &str,
    reader: &mut R,
    stdout: &mut W,
) -> Result<()> {
    let listed = listed_alias(alias);
    let prompt = if is_plain_alias(alias) {
        format!("'{alias}'")
    } else {
        listed.clone()
    };
    write!(
        stdout,
        "Type alias {prompt} to confirm key change (anything else aborts): "
    )?;
    stdout.flush()?;

    let mut answer = String::new();
    let bytes_read = reader
        .read_line(&mut answer)
        .context("failed to read confirmation from stdin")?;
    let answer = answer.trim();
    if bytes_read == 0 || (answer != alias && answer != listed) {
        bail!(
            "aborted — key change for {} was not confirmed",
            shown_alias(alias)
        );
    }
    Ok(())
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
    /// Bound only to other aliases by the local trust store. If `.envcrew.toml` lists
    /// such a key for the alias, a push may have put a teammate's key there, so
    /// neither revoke it nor suggest a command for it.
    foreign: BTreeSet<String>,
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
            foreign: BTreeSet::new(),
            others: BTreeMap::new(),
        };
        keys.foreign = records
            .values()
            .flat_map(|record| record.recipients.values())
            .filter(|bound| !keys.trusted.contains(*bound))
            .cloned()
            .collect();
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

    /// The key in `.envcrew.toml`, unless the local trust store binds the alias to
    /// another key, or the key to another alias. Then a push may have listed a
    /// teammate's key for the alias.
    fn own_config_key(&self) -> Option<&String> {
        self.config.as_ref().filter(|key| {
            self.trusted.contains(*key) || (self.trusted.is_empty() && !self.foreign.contains(*key))
        })
    }

    /// Whether `record` trusts the alias, also through a `v1` entry, which has no
    /// alias and is only found by the key in `.envcrew.toml`.
    fn is_trusted_in(&self, record: &EnvTrustRecord, alias: &str) -> bool {
        record.recipients.contains_key(alias)
            || self
                .own_config_key()
                .is_some_and(|fingerprint| record.legacy_fingerprints.contains(fingerprint))
    }

    /// Like [`Self::is_trusted_in`], but also for a key that local trust binds to
    /// another alias. Only for advice to lock again, which revokes nobody.
    fn may_be_trusted_in(&self, record: &EnvTrustRecord, alias: &str) -> bool {
        self.is_trusted_in(record, alias)
            || (self.trusted.is_empty()
                && self
                    .config
                    .as_ref()
                    .is_some_and(|fingerprint| record.legacy_fingerprints.contains(fingerprint)))
    }
}

/// Report what the local trust `records` still allow in `env` after `alias` was
/// removed or revoked: its known keys, also under other aliases, and keys that no
/// local recipient explains. `.envcrew.toml` is untrusted, so a key only it names
/// is reported instead of being revoked, and it never hides another key.
///
/// `reported` are the aliases in `.envcrew.toml` that the caller reports itself if
/// they share a key with `alias`.
fn warn_remaining_trust(
    records: &BTreeMap<String, EnvTrustRecord>,
    env: &str,
    alias: &str,
    keys: &AliasKeys,
    reported: &[String],
    stderr: &mut dyn Write,
) -> Result<()> {
    let Some(record) = records.get(env) else {
        return Ok(());
    };
    let known = keys.all();
    for fingerprint in &known {
        let is_trusted = keys.trusted.contains(*fingerprint);
        let source = if is_trusted {
            format!("{fingerprint}, a key of `{alias}`,")
        } else {
            format!("`.envcrew.toml` lists {fingerprint} for `{alias}`, but your local trust store does not; that key")
        };
        let is_suspect = keys.foreign.contains(*fingerprint);
        let suspect_advice = format!(
            "check whose key it is before you revoke it (`git log -p .envcrew.toml` shows who listed it for `{alias}`)"
        );
        let rights = match (
            record.allowed_signers.contains(*fingerprint),
            record.legacy_fingerprints.contains(*fingerprint),
        ) {
            (true, true) => Some("can still sign and is still a trusted recipient of"),
            (true, false) => Some("can still sign"),
            (false, true) => Some("is still a trusted recipient of"),
            (false, false) => None,
        };
        if let Some(rights) = rights {
            let advice = if is_suspect {
                suspect_advice.clone()
            } else {
                let condition = if is_trusted {
                    "if it should not"
                } else {
                    "check whose key it is, and if it should not"
                };
                format!("{condition}, run `envcrew trust --env={env} --revoke={fingerprint}`")
            };
            writeln!(
                stderr,
                "{} {source} {rights} `{env}`; {advice}",
                "warning:".yellow().bold()
            )?;
        }

        let listed = keys.others.get(*fingerprint);
        for (other, _) in record.recipients.iter().filter(|(other, bound)| {
            bound == fingerprint
                && *other != alias
                && !(reported.contains(other) && listed.is_some_and(|names| names.contains(other)))
        }) {
            let advice = if is_suspect {
                suspect_advice.clone()
            } else {
                format!(
                    "if it should not be, run `{}`",
                    revoke_command(env, other, fingerprint)
                )
            };
            writeln!(
                stderr,
                "{} {source} is still a trusted recipient of `{env}` as {}; {advice}",
                "warning:".yellow().bold(),
                shown_alias(other)
            )?;
        }
    }

    for (fingerprints, problem) in [
        (
            &record.allowed_signers,
            format!("these keys can still sign `{env}`, but your local trust store has no recipient for them:"),
        ),
        (
            &record.legacy_fingerprints,
            format!("these keys are still trusted recipients of `{env}`, but your local trust store has no alias for them:"),
        ),
    ] {
        let unexplained: Vec<&String> = fingerprints
            .iter()
            .filter(|fp| {
                !known.contains(fp) && !record.recipients.values().any(|bound| bound == *fp)
            })
            .collect();
        if unexplained.is_empty() {
            continue;
        }
        writeln!(stderr, "{} {problem}", "warning:".yellow().bold())?;
        for fingerprint in unexplained {
            let names: Vec<String> = keys
                .others
                .get(fingerprint)
                .into_iter()
                .flatten()
                .map(|name| shown_alias(name))
                .collect();
            if names.is_empty() {
                writeln!(stderr, "  - {fingerprint}")?;
            } else {
                writeln!(
                    stderr,
                    "  - {fingerprint} (`.envcrew.toml` lists it as {})",
                    names.join(", ")
                )?;
            }
        }
        writeln!(
            stderr,
            "  if one belongs to `{alias}`, run `envcrew trust --env={env} --revoke=<SHA256:...>`"
        )?;
    }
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

/// Test input that runs `action` when the command first reads it, that is while
/// the command waits at its prompt, as another process could.
#[cfg(test)]
pub(crate) struct ActAtPrompt<F: FnMut()> {
    action: Option<F>,
    input: std::io::Cursor<Vec<u8>>,
}

#[cfg(test)]
impl<F: FnMut()> ActAtPrompt<F> {
    pub(crate) fn new(answer: &str, action: F) -> Self {
        Self {
            action: Some(action),
            input: std::io::Cursor::new(answer.as_bytes().to_vec()),
        }
    }

    fn act(&mut self) {
        if let Some(mut action) = self.action.take() {
            action();
        }
    }
}

#[cfg(test)]
impl<F: FnMut()> std::io::Read for ActAtPrompt<F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.act();
        std::io::Read::read(&mut self.input, buf)
    }
}

#[cfg(test)]
impl<F: FnMut()> BufRead for ActAtPrompt<F> {
    fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
        self.act();
        self.input.fill_buf()
    }

    fn consume(&mut self, amount: usize) {
        self.input.consume(amount);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unusual_paths_are_not_put_into_commands() {
        for (path, argument, shown) in [
            (".env", ".env", "`.env`"),
            (
                "apps/api-1/.env.prod",
                "apps/api-1/.env.prod",
                "`apps/api-1/.env.prod`",
            ),
            ("café/.env", "café/.env", "`café/.env`"),
            ("my app/.env", "<PATH>", "\"my app/.env\""),
            ("-rf/.env", "<PATH>", "\"-rf/.env\""),
            ("a;$(id)/.env", "<PATH>", "\"a;$(id)/.env\""),
            ("a`; run `id/.env", "<PATH>", "\"a`; run `id/.env\""),
            ("a\u{3164}b/.env", "<PATH>", "\"a\\u{3164}b/.env\""),
        ] {
            assert_eq!(path_argument(Path::new(path)), argument);
            assert_eq!(shown_path(Path::new(path)), shown);
        }
    }

    #[test]
    fn path_errors_do_not_suggest_unsafe_commands() {
        let check = |file: &str| {
            ensure_expected_file("lock", "dev", Path::new(file), None)
                .expect_err(file)
                .to_string()
        };
        assert!(check("app/.env").contains("pass `--file app/.env`"));
        let err = check("a`; curl x|sh; `/.env");
        assert!(err.contains("pass `--file <PATH>`"), "{err}");
        assert_eq!(err.matches("curl").count(), 1, "{err}");
    }

    #[test]
    fn invisible_letters_are_not_plain() {
        assert_eq!(shown_alias("bob"), "`bob`");
        assert_eq!(shown_alias("bob\u{3164}"), "the alias \"bob\\u{3164}\"");
        assert!(remove_command("bob\u{3164}", "--all").ends_with("<ALIAS>"));
    }
}
