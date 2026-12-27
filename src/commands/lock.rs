//! `envcrew lock` — strictly offline multi-recipient encryption, recipient
//! fingerprint audit display, local TOFU trust-store verification (`FEAT-11`),
//! and lossless `.env.example` synchronization (`FEAT-07` / `TASK-07-01`).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use owo_colors::OwoColorize;
use zeroize::Zeroizing;

use crate::config::EnvcrewConfig;
use crate::env_parser::SharedContent;
use crate::fs_util::{self, Access, TempFile};
use crate::signing::{self, CiphertextSigner};
use crate::trust::RecipientTrustDiff;
use crate::{crypto, env_parser, git, git_index, trust};

/// Comment handling for the generated example file.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExampleOptions {
    /// `--keep-inline-comments`: retain `# comments` after assignments.
    pub keep_inline_comments: bool,
    /// `--strip-comments`; also enabled by `strict_example = true` on the environment.
    pub strip_comments: bool,
}

impl ExampleOptions {
    fn keeping_inline(keep_inline_comments: bool) -> Self {
        Self {
            keep_inline_comments,
            strip_comments: false,
        }
    }
}

/// Detached `SSHSIG` signing options for `envcrew lock` (`FEAT-16`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SigningOptions<'a> {
    /// `--sign`; signing is also enabled by `sign = true` on the environment.
    pub sign: bool,
    /// `--identity`: explicit `ssh-ed25519` private signing key.
    pub identity: Option<&'a Path>,
    /// `--file`: plaintext path `.envcrew.toml` must use.
    pub expected_file: Option<&'a Path>,
}

/// Execute `envcrew lock [--env <ENV>] [--yes]` in the current working directory.
pub fn run(env: &str, yes: bool) -> Result<()> {
    run_with_options(env, yes, false)
}

/// Execute `envcrew lock [--env <ENV>] [--yes] [--keep-inline-comments]` in the current working directory.
pub fn run_with_options(env: &str, yes: bool, keep_inline_comments: bool) -> Result<()> {
    run_with_trust_options(env, yes, &[], keep_inline_comments)
}

/// Execute `envcrew lock [--env <ENV>] [--yes] [--trust-fingerprint <FP>...] [--keep-inline-comments]`
/// in the current working directory.
pub fn run_with_trust_options(
    env: &str,
    yes: bool,
    trust_fingerprints: &[String],
    keep_inline_comments: bool,
) -> Result<()> {
    run_with_signing_options(
        env,
        yes,
        trust_fingerprints,
        ExampleOptions::keeping_inline(keep_inline_comments),
        SigningOptions::default(),
    )
}

/// Execute `envcrew lock` with all options, including `--sign` / `--identity`,
/// in the current working directory.
pub fn run_with_signing_options(
    env: &str,
    yes: bool,
    trust_fingerprints: &[String],
    example_options: ExampleOptions,
    signing_options: SigningOptions<'_>,
) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = anstream::stdout();
    let mut stderr = anstream::stderr();
    run_in_with_io_and_signing_options(
        &cwd,
        None,
        env,
        yes,
        trust_fingerprints,
        example_options,
        signing_options,
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
}

/// Execute `envcrew lock` relative to `repo_root` with default interactive
/// untrusted-recipient confirmation (`yes = false`, 100% offline, `INV-SEC-03`).
pub fn run_in(repo_root: &Path, env: &str) -> Result<()> {
    run_in_with_options(repo_root, None, env, false)
}

/// Execute `envcrew lock` relative to `repo_root` with an optional explicit
/// trust-store `config_dir` and `--yes` non-interactive approval flag.
pub fn run_in_with_options(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    yes: bool,
) -> Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = anstream::stdout();
    let mut stderr = anstream::stderr();
    run_in_with_io_and_options(
        repo_root,
        config_dir,
        env,
        yes,
        false,
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
}

/// Deterministic, testable implementation of `envcrew lock` accepting an explicit
/// trust-store `config_dir` and injected I/O streams (omitting inline comments by default).
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    yes: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_io_and_options(
        repo_root, config_dir, env, yes, false, reader, stdout, stderr,
    )
}

/// Deterministic, testable implementation of `envcrew lock` accepting an explicit
/// trust-store `config_dir`, `--keep-inline-comments` option, and injected I/O streams.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_io_and_options<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    yes: bool,
    keep_inline_comments: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_io_and_trust_options(
        repo_root,
        config_dir,
        env,
        yes,
        &[],
        keep_inline_comments,
        reader,
        stdout,
        stderr,
    )
}

/// Deterministic, testable implementation of `envcrew lock` accepting an explicit
/// trust-store `config_dir`, `--trust-fingerprint` allowlist, `--keep-inline-comments`
/// option, and injected I/O streams.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_io_and_trust_options<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    yes: bool,
    trust_fingerprints: &[String],
    keep_inline_comments: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_io_and_signing_options(
        repo_root,
        config_dir,
        env,
        yes,
        trust_fingerprints,
        ExampleOptions::keeping_inline(keep_inline_comments),
        SigningOptions::default(),
        reader,
        stdout,
        stderr,
    )
}

/// Deterministic, testable implementation of `envcrew lock` accepting every
/// option, including detached `SSHSIG` signing (`FEAT-16`).
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_io_and_signing_options<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env: &str,
    yes: bool,
    trust_fingerprints: &[String],
    example_options: ExampleOptions,
    signing_options: SigningOptions<'_>,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    let env_repo_id = std::env::var_os(signing::ENVCREW_REPO_ID_VAR);
    run_in_with_io_and_all_options(
        repo_root,
        config_dir,
        env_repo_id.as_deref(),
        env,
        yes,
        trust_fingerprints,
        example_options,
        signing_options,
        reader,
        stdout,
        stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_in_with_io_and_all_options<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    env_repo_id_os: Option<&OsStr>,
    env: &str,
    yes: bool,
    trust_fingerprints: &[String],
    example_options: ExampleOptions,
    signing_options: SigningOptions<'_>,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    let env_repo_id = signing::parse_repo_id_env(env_repo_id_os)?;
    let (config, config_text) = EnvcrewConfig::load_from_dir_with_text(repo_root)?;
    let profile = config.profile(env)?;
    let paths = config.resolve_env_profile(repo_root, env)?;
    let recipient_pairs = config.resolve_env_recipient_keys(env)?;
    let signature_path = signing::signature_path(&paths.encrypted);
    let should_sign = signing_options.sign || profile.sign;
    if signing_options.identity.is_some() && !should_sign {
        bail!(
            "`--identity` selects the signing key; pass `--sign` (or set `sign = true` on `[env.{env}]`) to sign"
        );
    }

    let mut recipient_keys = Vec::with_capacity(recipient_pairs.len());
    let mut alias_fingerprints = Vec::with_capacity(recipient_pairs.len());
    for (alias, key) in recipient_pairs.iter().cloned() {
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
        recipient_keys.push(key);
        alias_fingerprints.push((alias, fingerprint));
    }

    // Refuse symlinks and paths escaping the repository boundary.
    crypto::ensure_path_within_repo(repo_root, &paths.file)?;
    crypto::ensure_path_within_repo(repo_root, &paths.encrypted)?;
    crypto::ensure_path_within_repo(repo_root, &signature_path)?;
    if let Some(ref example_path) = paths.example {
        crypto::ensure_path_within_repo(repo_root, example_path)?;
    }
    // Refuse reading/locking plaintext secrets in a Git repo with an unsafe `.gitignore` (`INV-SEC-06`).
    git::verify_gitignore_protects_file(repo_root, &profile.file)?;
    if should_sign {
        // `git pull` overwrites an ignored file that someone force-added, so a
        // tracked plaintext file may hold values the signer never wrote.
        let tracked = git_index::is_tracked(&paths.file)
            .with_context(|| format!("cannot sign `{env}`: failed to read the Git index"))?;
        if tracked {
            // Untracking alone keeps the suspect values on disk, so point to the
            // last locked copy instead of suggesting to lock again right away.
            let recovery = if paths.encrypted.is_file() {
                format!("run `envcrew unlock --env={env}` to restore the last locked values, redo your edits")
            } else {
                "check every value in it".to_string()
            };
            bail!(
                "refusing to sign `{env}`: plaintext {} is tracked by Git, so a pull may have replaced your values with someone else's; run `git rm --cached {}` and commit, then {recovery}, and only then lock again",
                super::shown_path(&profile.file),
                super::path_argument(&profile.file)
            );
        }
    } else {
        super::warn_if_tracked(&paths.file, &profile.file, stderr)?;
    }

    let local_repo_id = if should_sign {
        trust::load_trusted_repo_id(repo_root, config_dir)
            .context("failed to read trusted `repo_id` from local trust store")?
    } else {
        None
    };
    let trusted_repo_id = env_repo_id.as_deref().or(local_repo_id.as_deref());
    let use_local_version_state =
        env_repo_id.is_none() || local_repo_id.as_deref() == env_repo_id.as_deref();
    let mut needs_repo_id_approval = false;
    if should_sign {
        match (trusted_repo_id, config.repo_id.as_deref()) {
            (Some(trusted), None) => {
                bail!(
                    "refusing to sign `{env}`: `.envcrew.toml` has no `repo_id`, but trusted ID is `{trusted}`"
                );
            }
            (Some(trusted), Some(cfg_id)) if cfg_id != trusted => {
                bail!(
                    "refusing to sign `{env}`: `.envcrew.toml` `repo_id` `{cfg_id}` differs from trusted `{trusted}`; run `envcrew trust --env={env}` if this change is intended"
                );
            }
            (None, Some(cfg_id)) => {
                if yes {
                    bail!(
                        "aborted — untrusted `repo_id` `{cfg_id}` in `.envcrew.toml`; `--yes` never auto-trusts a new `repo_id` (run `envcrew trust --env={env}` first)"
                    );
                }
                needs_repo_id_approval = true;
            }
            (None, None) => {
                writeln!(
                    stderr,
                    "{} `.envcrew.toml` has no `repo_id`; signing with legacy `envcrew-v1:{env}` without repository binding or rollback protection (run `envcrew init --new-repo-id` to upgrade to `envcrew-v2`)",
                    "warning:".yellow().bold()
                )?;
            }
            (Some(_), Some(_)) => {}
        }
    }

    let plaintext = match fs::read(&paths.file) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow!(
                "plaintext environment file `{}` not found — create it or run `envcrew unlock` first",
                paths.file.display()
            ));
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to read plaintext environment file `{}`",
                    paths.file.display()
                )
            });
        }
    };

    // An `unlock` that crashed may have left a copy of the secrets.
    fs_util::remove_stale_temp_files(&paths.file);

    // Remove per-developer values and generate `.env.example` before prompting or
    // writing `.env.enc` so syntax errors abort cleanly.
    let local_keys: BTreeSet<&str> = profile.local_keys.iter().map(String::as_str).collect();
    let shared = strip_local_keys(&plaintext, &local_keys, &profile.file)?;
    if let Some(shared) = &shared {
        if !shared.omitted_comment_lines.is_empty() {
            writeln!(
                stderr,
                "note: comment(s) on line(s) {} of `{}` name a `local_keys` variable, so they are not shared",
                join_lines(&shared.omitted_comment_lines),
                profile.file.display()
            )?;
        }
    }
    // Whether the example file gets comments that `strict_example` would drop.
    let mut writes_prose = false;
    let strip_comments = example_options.strip_comments || profile.strict_example;
    // Inline comments are prose too, so strict mode wins.
    let keep_inline_comments = example_options.keep_inline_comments && !strip_comments;
    let example_text = if let Some(ref example_path) = paths.example {
        let utf8 = std::str::from_utf8(&plaintext).map_err(|_| {
            anyhow!(
                "plaintext file `{}` is not valid UTF-8 (cannot generate `.env.example`)",
                paths.file.display()
            )
        })?;
        let parsed = env_parser::parse_env_for_example(utf8, &local_keys).with_context(|| {
            format!(
                "failed to parse `{}` for `.env.example` synchronization",
                paths.file.display()
            )
        })?;
        let suspicious_lines =
            parsed.scan_suspicious_comment_lines_with_mode(keep_inline_comments, strip_comments);
        if !suspicious_lines.is_empty() {
            let line_list = join_lines(&suspicious_lines);
            let example_name = example_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(".env.example");
            writeln!(
                stderr,
                "{} `{example_name}` kept comment(s) on line(s) {line_list} matching a potential credential pattern; review before committing",
                "warning:".yellow().bold()
            )?;
        }
        let mut example = parsed.to_example_string_with_mode(keep_inline_comments, strip_comments);
        writes_prose = example != parsed.to_example_string_with_mode(false, true);
        // `unlock` creates every local key, so list even those unset here.
        let keys = parsed.keys();
        let unset: Vec<&str> = profile
            .local_keys
            .iter()
            .filter(|key| !keys.contains(key))
            .map(String::as_str)
            .collect();
        if !unset.is_empty() {
            if !example.is_empty() && !example.ends_with('\n') {
                example.push('\n');
            }
            for key in &unset {
                example.push_str(key);
                example.push_str("=\n");
            }
            writeln!(
                stderr,
                "note: `local_keys` not set in `{}`, listed as empty in the example file: {}",
                profile.file.display(),
                unset.join(", ")
            )?;
        }
        Some(example)
    } else {
        None
    };

    let recipient_count = recipient_keys.len();
    let noun = if recipient_count == 1 {
        "recipient"
    } else {
        "recipients"
    };
    writeln!(stdout, "Encrypting `{env}` for {recipient_count} {noun}:")?;
    for (alias, fingerprint) in &alias_fingerprints {
        writeln!(stdout, "  - {} ({fingerprint})", super::listed_alias(alias))?;
    }
    if !profile.local_keys.is_empty() {
        writeln!(
            stdout,
            "Excluding local-only keys (`local_keys`): {}",
            profile.local_keys.join(", ")
        )?;
    }

    let report = trust::audit_env_trust_with_repo_id(
        repo_root,
        env,
        config.repo_id.as_deref(),
        &alias_fingerprints,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .context("failed to verify recipients against local trust store")?;

    let trusted_fp_set: BTreeSet<&str> = trust_fingerprints
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();

    // Gate 1: KeyChanged (`N3`, `N4`)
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
            if trusted_fp_set.contains(new_fingerprint.as_str()) {
                continue;
            }
            if yes {
                bail!(
                    "aborted — key changed for {} in environment `{env}`; `--yes` never auto-approves key changes (pass `--trust-fingerprint {new_fingerprint}` or run `envcrew trust --env={env}`)",
                    super::shown_alias(alias)
                );
            }
            super::confirm_key_change(alias, reader, stdout)?;
        }
    }

    // Gate 2: New (`N4`)
    let unapproved_new: Vec<(&str, &str)> = report
        .diffs
        .iter()
        .filter_map(|diff| match diff {
            RecipientTrustDiff::New { alias, fingerprint }
                if !trusted_fp_set.contains(fingerprint.as_str()) =>
            {
                Some((alias.as_str(), fingerprint.as_str()))
            }
            _ => None,
        })
        .collect();
    if !unapproved_new.is_empty() {
        writeln!(
            stderr,
            "{} untrusted/new recipient(s) in `.envcrew.toml` for environment `{env}`:",
            "warning:".yellow().bold()
        )?;
        for (alias, fingerprint) in &unapproved_new {
            writeln!(stderr, "  - {} ({fingerprint})", super::listed_alias(alias))?;
        }
        if yes {
            bail!(
                "aborted — untrusted/new recipient(s) in `.envcrew.toml` for environment `{env}`; `--yes` never auto-approves new fingerprints (pass `--trust-fingerprint <SHA256:...>` or run `envcrew trust --env={env}`)"
            );
        }
        write!(
            stdout,
            "Trust and encrypt to {} new recipient(s) for environment '{env}'? [y/N]: ",
            unapproved_new.len()
        )?;
        stdout.flush()?;

        let mut answer = String::new();
        let bytes_read = reader
            .read_line(&mut answer)
            .context("failed to read confirmation from stdin")?;
        let approved =
            bytes_read > 0 && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !approved {
            bail!("aborted — new recipient(s) in `.envcrew.toml` were not approved");
        }
    }

    // Gate 3: Removed (`N5`)
    let removed_entries: Vec<(&str, &str)> = report
        .diffs
        .iter()
        .filter_map(|diff| match diff {
            RecipientTrustDiff::Removed {
                alias,
                old_fingerprint,
            } => Some((alias.as_str(), old_fingerprint.as_str())),
            _ => None,
        })
        .collect();
    if !removed_entries.is_empty() {
        writeln!(
            stderr,
            "{} recipient(s) previously trusted for `{env}` were externally removed from `.envcrew.toml` (check for potential self-lockout):",
            "warning:".yellow().bold()
        )?;
        for (alias, old_fingerprint) in &removed_entries {
            writeln!(
                stderr,
                "  - {} ({old_fingerprint})",
                super::listed_alias(alias)
            )?;
        }
        if !yes {
            write!(
                stdout,
                "Proceed encrypting without these {} removed recipient(s)? [y/N]: ",
                removed_entries.len()
            )?;
            stdout.flush()?;

            let mut answer = String::new();
            let bytes_read = reader
                .read_line(&mut answer)
                .context("failed to read confirmation from stdin")?;
            let approved = bytes_read > 0
                && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
            if !approved {
                bail!(
                    "aborted — external recipient removal in `.envcrew.toml` was not confirmed (pass `--yes` to acknowledge)"
                );
            }
        }
    }

    // Gate 4: PathChange (`N1`)
    if !report.path_changes.is_empty() {
        writeln!(
            stderr,
            "{} `.envcrew.toml` paths for environment `{env}` differ from locally pinned paths:",
            "warning:".yellow().bold()
        )?;
        for change in &report.path_changes {
            writeln!(stderr, "  - {change}")?;
        }
        // A signature vouches for the content, so a script must not be able to
        // sign whatever file a push points `.envcrew.toml` at.
        if yes && should_sign {
            bail!(
                "aborted — `--yes` never signs after a path change in `.envcrew.toml`; review it and run `envcrew trust --env={env}` first"
            );
        }
        if !yes {
            write!(
                stdout,
                "Accept changed paths in `.envcrew.toml` for environment '{env}' and continue lock? [y/N]: "
            )?;
            stdout.flush()?;

            let mut answer = String::new();
            let bytes_read = reader
                .read_line(&mut answer)
                .context("failed to read confirmation from stdin")?;
            let approved = bytes_read > 0
                && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
            if !approved {
                bail!(
                    "aborted — changed paths in `.envcrew.toml` were not confirmed (pass `--yes` to acknowledge)"
                );
            }
        }
    }

    // Gate 5: a key left `local_keys`, so the developer's own value would be shared (`FEAT-17`)
    let removed_local_keys = report.removed_local_keys(&profile.local_keys);
    let exposed_local_keys = std::str::from_utf8(&plaintext)
        .ok()
        .and_then(|text| env_parser::mentioned_keys(text, &removed_local_keys).ok())
        // Unparseable content cannot be checked, so assume every key is in it.
        .unwrap_or(removed_local_keys);
    if !exposed_local_keys.is_empty() {
        let names = exposed_local_keys.join(", ");
        writeln!(
            stderr,
            "{} no longer in `local_keys` for `{env}`: {names}\n  this lock would encrypt your own values from `{}` for {recipient_count} {noun}",
            "warning:".yellow().bold(),
            profile.file.display()
        )?;
        if yes {
            bail!(
                "aborted — `--yes` never shares values that were local; check `git log -p .envcrew.toml`, then run `envcrew trust --env={env}` to approve"
            );
        }
        write!(stdout, "Share these values with every recipient? [y/N]: ")?;
        stdout.flush()?;

        let mut answer = String::new();
        let bytes_read = reader
            .read_line(&mut answer)
            .context("failed to read confirmation from stdin")?;
        let approved =
            bytes_read > 0 && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !approved {
            bail!(
                "aborted — nothing was encrypted; restore {names} in `local_keys`, or replace your own values before locking"
            );
        }
    }

    // Gate 6: `strict_example` was turned off, so comments would be published (`FEAT-17`)
    let publishes_comments =
        report.pinned_strict_example && !profile.strict_example && writes_prose;
    if publishes_comments {
        writeln!(
            stderr,
            "{} `strict_example` is no longer set for `{env}`\n  this lock would write comments from `{}` to the unencrypted example file",
            "warning:".yellow().bold(),
            profile.file.display()
        )?;
        if yes {
            bail!(
                "aborted — `--yes` never publishes comments that `strict_example` kept out; pass `--strip-comments`, or check `git log -p .envcrew.toml` and run `envcrew trust --env={env}` to approve"
            );
        }
        write!(stdout, "Write these comments to the example file? [y/N]: ")?;
        stdout.flush()?;

        let mut answer = String::new();
        let bytes_read = reader
            .read_line(&mut answer)
            .context("failed to read confirmation from stdin")?;
        let approved =
            bytes_read > 0 && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
        if !approved {
            bail!(
                "aborted — nothing was written; restore `strict_example = true`, or pass `--strip-comments`"
            );
        }
    }

    let newly_approved_repo_id = if needs_repo_id_approval {
        if let Some(cfg_id) = config.repo_id.as_deref() {
            write!(
                stdout,
                "Trust repo_id `{cfg_id}` for this repository? [y/N]: "
            )?;
            stdout.flush()?;

            let mut answer = String::new();
            let bytes_read = reader
                .read_line(&mut answer)
                .context("failed to read confirmation from stdin")?;
            let approved = bytes_read > 0
                && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes");
            if !approved {
                bail!("aborted — `repo_id` `{cfg_id}` in `.envcrew.toml` was not approved");
            }
            Some(cfg_id)
        } else {
            None
        }
    } else {
        None
    };

    if signing_options.expected_file.is_some() || (should_sign && report.pinned_file.is_none()) {
        super::ensure_expected_file("lock", env, &profile.file, signing_options.expected_file)?;
    }

    let next_v_to_sign = if should_sign {
        if let Some(cfg_id) = config.repo_id.as_deref() {
            let local_v = if use_local_version_state {
                report.last_verified_version
            } else {
                None
            };
            let sig_v = match fs::symlink_metadata(&signature_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        bail!(
                            "refusing to read signature through symlink `{}`",
                            signature_path.display()
                        );
                    }
                    let sig_bytes = fs::read(&signature_path).with_context(|| {
                        format!(
                            "failed to read existing signature `{}`",
                            signature_path.display()
                        )
                    })?;
                    signing::read_v2_signature_version(&sig_bytes, cfg_id, env).with_context(
                        || {
                            format!(
                                "cannot inspect existing signature `{}` before signing",
                                signature_path.display()
                            )
                        },
                    )?
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!(
                            "failed to inspect existing signature `{}`",
                            signature_path.display()
                        )
                    });
                }
            };
            let base = local_v.unwrap_or(0).max(sig_v.unwrap_or(0));
            if base >= signing::MAX_SIGNATURE_VERSION {
                bail!(
                    "refusing to sign `{env}`: signature version would reach `u64::MAX`; run `envcrew trust --reset-version --env={env}` if the local record is invalid"
                );
            }
            Some(base + 1)
        } else {
            None
        }
    } else {
        None
    };

    // Only a signed lock ever touches a private key. Load it after every trust
    // gate and before any write, so failures leave the repository unchanged.
    let signer = if should_sign {
        let recipients: BTreeSet<String> = alias_fingerprints
            .iter()
            .map(|(_, fp)| fp.clone())
            .collect();
        let key_path = signing::resolve_signing_key_path(
            signing_options.identity,
            std::env::var_os(crypto::ENVCREW_IDENTITY_VAR).as_deref(),
            dirs::home_dir().as_deref(),
        )?;
        let signer = CiphertextSigner::load(&key_path, &recipients, crypto::prompt_passphrase_tty)
            .with_context(|| format!("cannot sign `{env}` with key `{}`", key_path.display()))?;
        Some(signer)
    } else {
        None
    };

    let payload = shared
        .as_ref()
        .map_or(plaintext.as_slice(), |shared| shared.text.as_bytes());
    let armored = crypto::encrypt_armored(payload, &recipient_keys)
        .context("failed to encrypt environment secrets")?;
    drop(shared);
    drop(plaintext);
    if armored.as_bytes().contains(&b'\r') {
        return Err(anyhow!(
            "internal error: encrypted output for `{}` contained carriage returns",
            paths.encrypted.display()
        ));
    }

    let signature_required = report.require_signature || !report.allowed_signers.is_empty();
    let signature = signer
        .as_ref()
        .map(|signer| match (config.repo_id.as_deref(), next_v_to_sign) {
            (Some(cfg_id), Some(next_v)) => signer.sign_v2(cfg_id, env, next_v, armored.as_bytes()),
            _ => signer.sign(env, armored.as_bytes()),
        })
        .transpose()?;

    let example = match (&paths.example, &example_text) {
        (Some(path), Some(text)) if text.as_bytes().contains(&b'\r') => {
            return Err(anyhow!(
                "internal error: generated example for `{}` contained carriage returns",
                path.display()
            ));
        }
        (Some(path), Some(text)) => Some((path, text)),
        _ => None,
    };

    // Every question was answered about `config`; make sure it is still what is on
    // disk, and keep `add` and `remove` out until the trust store is saved.
    let lock_command = if env == "dev" {
        "lock".to_string()
    } else {
        format!("lock --env={env}")
    };
    let _config_lock =
        super::lock_unchanged_config(repo_root, config_dir, &config_text, &lock_command)?;

    // Write everything to temporary files first, so that a full disk or an
    // unwritable path fails while the old files still match each other.
    let staged_encrypted = StagedFile::new(&paths.encrypted, armored.as_bytes(), "encrypted")?;
    let staged_signature = signature
        .as_ref()
        .map(|text| StagedFile::new(&signature_path, text.as_bytes(), "signature"))
        .transpose()?;
    let staged_example = example
        .map(|(path, text)| StagedFile::new(path, text.as_bytes(), "example"))
        .transpose()?;

    // Two locks at once could otherwise mix one's encrypted file with the other's
    // signature. The files are already staged, so this is held only for the
    // renames. Without a writable config folder, go on as before.
    let commit_lock = trust::StoreLock::acquire(config_dir).ok();
    staged_encrypted.commit()?;
    replace_companions(staged_signature, staged_example, &signature_path, stderr).with_context(
        || {
            format!(
                "`{}` was already replaced, so it may not match its signature or example file; fix the cause and run `envcrew lock --env={env}{}` again",
                paths.encrypted.display(),
                if signer.is_some() { " --sign" } else { "" }
            )
        },
    )?;
    // The trust store functions below take the same lock.
    drop(commit_lock);
    if signature.is_none() && signature_required {
        writeln!(
            stderr,
            "{} `{env}` was locked without a signature, but your local trust policy requires one; `envcrew unlock` will refuse it (re-run with `--sign`)",
            "warning:".yellow().bold()
        )?;
    } else if signature.is_none()
        && !report.allow_unsigned
        && crate::config::is_production_profile(env, profile)
    {
        writeln!(
            stderr,
            "{} production environment `{env}` was locked without a signature, so anyone with push access can replace {}; run `envcrew lock --env={env} --sign` (or set `sign = true` in `.envcrew.toml`) to sign, or `envcrew trust --env={env} --allow-unsigned` to silence this warning on this machine",
            "warning:".yellow().bold(),
            super::shown_path(&profile.encrypted)
        )?;
    }

    if report.has_unapproved_changes()
        || !report.had_prior_record
        || report.pinned_file.is_none()
        || report.pinned_encrypted.is_none()
        || report.has_legacy_fingerprints
    {
        trust::record_trusted_env(
            repo_root,
            env,
            &alias_fingerprints,
            (&profile.file, &profile.encrypted),
            config_dir,
        )
        .context("failed to persist approved recipient(s) in local trust store")?;
    }
    trust::remember_local_keys(
        repo_root,
        env,
        &profile.local_keys,
        &exposed_local_keys,
        config_dir,
    )
    .context("failed to record `local_keys` in local trust store")?;
    trust::remember_strict_example(
        repo_root,
        env,
        profile.strict_example,
        publishes_comments,
        config_dir,
    )
    .context("failed to record `strict_example` in local trust store")?;
    // Remember that this environment is signed, so a push that strips the
    // signature is refused here instead of being silently accepted.
    if signer.is_some() && !signature_required {
        let signers = signing::signing_capable(&recipient_pairs)?;
        trust::tighten_signer_policy(repo_root, env, true, &signers, config_dir)
            .context("failed to record signer policy in local trust store")?;
    }
    if let Some(cfg_id) = newly_approved_repo_id {
        trust::record_trusted_repo_id(repo_root, cfg_id, config_dir)
            .context("failed to record approved `repo_id` in local trust store")?;
    }
    if let (Some(_), Some(next_v)) = (&signer, next_v_to_sign) {
        if use_local_version_state {
            let ct_sha256 = signing::ciphertext_sha256_hex(armored.as_bytes());
            trust::record_verified_version(repo_root, env, next_v, &ct_sha256, config_dir)
                .context("failed to record signed version in local trust store")?;
        }
    }

    writeln!(
        stdout,
        "Locked `{env}` -> `{}` ({recipient_count} {noun})",
        paths.encrypted.display()
    )?;
    if let Some(ref signer) = signer {
        let fingerprint = signer.fingerprint();
        let alias = alias_fingerprints
            .iter()
            .find(|(_, fp)| fp == fingerprint)
            .map_or("unknown", |(alias, _)| alias.as_str());
        if let Some(next_v) = next_v_to_sign {
            writeln!(
                stdout,
                "Signed `{env}` -> `{}` (v2, #{next_v}) by {} ({fingerprint})",
                signature_path.display(),
                super::listed_alias(alias)
            )?;
        } else {
            writeln!(
                stdout,
                "Signed `{env}` -> `{}` by {} ({fingerprint})",
                signature_path.display(),
                super::listed_alias(alias)
            )?;
        }
        let policy = trust::load_signer_policy(repo_root, env, config_dir)
            .context("failed to read local trust store")?;
        if !policy.allowed_signers.contains(fingerprint) {
            writeln!(
                stderr,
                "{} {} is not an allowed signer in your local trust store, so `envcrew unlock` will refuse this file here (run `envcrew trust --env={env} --allow-signer {fingerprint}`)",
                "warning:".yellow().bold(),
                super::shown_alias(alias)
            )?;
        }
        let rel_signature = signing::signature_path(&profile.encrypted);
        // Everything is written by now, so a failed check is only a warning.
        match git::is_ignored(repo_root, &rel_signature) {
            Ok(false) => {}
            Ok(true) => writeln!(
                stderr,
                "{} `{}` is ignored by `.gitignore` and will not be committed; add `!.env.enc.sig` and `!.env.*.enc.sig` or run `envcrew init --env={env}`",
                "warning:".yellow().bold(),
                rel_signature.display()
            )?,
            Err(err) => writeln!(
                stderr,
                "{} could not check whether Git ignores `{}`: {err}",
                "warning:".yellow().bold(),
                rel_signature.display()
            )?,
        }
    }
    if let Some(ref example_path) = paths.example {
        writeln!(stdout, "Synced example -> `{}`", example_path.display())?;
    }

    Ok(())
}

/// Comma-separated line numbers for a message.
fn join_lines(lines: &[usize]) -> String {
    let lines: Vec<String> = lines.iter().map(usize::to_string).collect();
    lines.join(", ")
}

/// Shared content to encrypt without the `local_keys` assignments, or `None`
/// when the environment has no `local_keys` and the file is encrypted as is.
fn strip_local_keys(
    plaintext: &[u8],
    local_keys: &BTreeSet<&str>,
    file: &Path,
) -> Result<Option<SharedContent>> {
    if local_keys.is_empty() {
        return Ok(None);
    }
    let text = std::str::from_utf8(plaintext).map_err(|_| {
        anyhow!(
            "plaintext file `{}` is not valid UTF-8 (required by `local_keys`)",
            file.display()
        )
    })?;
    env_parser::strip_local_keys_for_encryption(text, local_keys)
        .map(Some)
        .with_context(|| format!("failed to exclude `local_keys` from `{}`", file.display()))
}

/// Delete a `<encrypted>.sig` left by an earlier signed lock: it no longer
/// matches the new ciphertext, so `unlock` would reject the pair.
fn remove_stale_signature<E: Write>(signature_path: &Path, stderr: &mut E) -> Result<()> {
    match fs::remove_file(signature_path) {
        Ok(()) => {
            writeln!(
                stderr,
                "{} removed outdated signature `{}` (this lock is unsigned; pass `--sign` to sign)",
                "warning:".yellow().bold(),
                signature_path.display()
            )?;
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!(
                "failed to remove outdated signature `{}`",
                signature_path.display()
            )
        }),
    }
}

/// Put the signature and example in place once the encrypted file is replaced.
/// Without a new signature, the old one is deleted.
fn replace_companions<E: Write>(
    signature: Option<StagedFile>,
    example: Option<StagedFile>,
    signature_path: &Path,
    stderr: &mut E,
) -> Result<()> {
    match signature {
        Some(signature) => signature.commit()?,
        None => remove_stale_signature(signature_path, stderr)?,
    }
    example.map_or(Ok(()), StagedFile::commit)
}

/// New content for `target`, synced to a temporary file next to it. `commit`
/// renames it into place; dropping it without a commit deletes it.
struct StagedFile {
    target: PathBuf,
    temp: TempFile,
    kind: &'static str,
}

impl StagedFile {
    fn new(target: &Path, contents: &[u8], kind: &'static str) -> Result<Self> {
        Self::write(target, contents, kind)
            .with_context(|| format!("failed to write {kind} file `{}`", target.display()))
    }

    fn write(target: &Path, contents: &[u8], kind: &'static str) -> Result<Self> {
        reject_unless_replaceable(target)?;
        remove_legacy_temp_file(target)?;
        Ok(Self {
            target: target.to_path_buf(),
            temp: TempFile::write(target, contents, Access::Default)?,
            kind,
        })
    }

    fn commit(self) -> Result<()> {
        let Self { target, temp, kind } = self;
        // The target may have been swapped since it was staged.
        reject_unless_replaceable(&target)
            .and_then(|()| temp.commit().map_err(Into::into))
            .with_context(|| format!("failed to write {kind} file `{}`", target.display()))
    }
}

/// Remove the `<target>.tmp` that a crash of version 0.5.2 or older left behind.
fn remove_legacy_temp_file(target: &Path) -> Result<()> {
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let legacy = target.with_file_name(name);
    reject_unless_replaceable(&legacy)?;
    match fs::remove_file(&legacy) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
        _ => Ok(()),
    }
}

/// Refuse to replace a symlink or anything else that is not a regular file.
fn reject_unless_replaceable(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!("refusing to write through symlink `{}`", path.display())
        }
        Ok(meta) if !meta.is_file() => {
            bail!("`{}` exists and is not a regular file", path.display())
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // `age::x25519::Identity::generate`

    use super::*;
    use crate::config::ConfigError;
    use std::io::Cursor;
    use tempfile::TempDir;

    #[test]
    fn staged_file_changes_nothing_until_commit_and_cleans_up() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join(".env.enc");
        let tmp = dir.path().join(".env.enc.tmp");
        fs::write(&target, "old").expect("write");
        fs::write(&tmp, "left by a crash").expect("write");

        let staged = StagedFile::new(&target, b"new", "encrypted").expect("stage");
        assert_eq!(fs::read_to_string(&target).expect("read"), "old");
        drop(staged);
        assert!(!tmp.exists());
        assert_eq!(fs::read_to_string(&target).expect("read"), "old");

        let staged = StagedFile::new(&target, b"new", "encrypted").expect("stage");
        staged.commit().expect("commit");
        assert!(!tmp.exists());
        assert_eq!(fs::read_to_string(&target).expect("read"), "new");
    }

    #[cfg(unix)]
    #[test]
    fn staged_file_refuses_a_target_swapped_for_a_symlink() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join(".env.enc.sig");
        let outside = dir.path().join("outside");
        fs::write(&outside, "keep").expect("write");
        let staged = StagedFile::new(&target, b"new", "signature").expect("stage");
        std::os::unix::fs::symlink(&outside, &target).expect("symlink");

        let err = staged.commit().expect_err("must refuse");
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert!(fs::symlink_metadata(&target).expect("meta").is_symlink());
        assert_eq!(fs::read_to_string(&outside).expect("read"), "keep");
        assert!(!dir.path().join(".env.enc.sig.tmp").exists());
    }

    // TC-16-02
    #[test]
    fn files_are_replaced_only_while_no_other_lock_is_replacing_them() {
        let (dir, cfg_dir, _identity) = setup_age_repo();
        fs::write(dir.path().join(".env"), "KEY=val\n").expect("write .env");
        let encrypted = dir.path().join(".env.enc");
        let lock = || run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", true);
        lock().expect("first lock");
        let before = fs::read(&encrypted).expect("read");

        let other = trust::StoreLock::acquire(Some(cfg_dir.path())).expect("hold");
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| lock().map_err(|err| format!("{err:#}")));
            std::thread::sleep(std::time::Duration::from_millis(500));
            assert_eq!(fs::read(&encrypted).expect("read"), before);
            drop(other);
            waiting.join().expect("join").expect("lock");
        });
        assert_ne!(fs::read(&encrypted).expect("read"), before);
    }

    fn setup_age_repo() -> (TempDir, TempDir, age::x25519::Identity) {
        let dir = TempDir::new().expect("tempdir");
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let id = age::x25519::Identity::generate();
        let pub_key = id.to_public().to_string();
        let fp = crypto::compute_fingerprint(&pub_key).expect("fp");

        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");
        trust::record_trusted_recipients(dir.path(), "dev", &[fp], Some(cfg_dir.path()))
            .expect("seed trust");
        (dir, cfg_dir, id)
    }

    #[test]
    fn lock_fails_when_config_missing() {
        let dir = TempDir::new().expect("tempdir");
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let err = run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", false)
            .expect_err("missing config must fail");
        assert!(err.downcast_ref::<ConfigError>().is_some());
        assert!(matches!(
            err.downcast_ref::<ConfigError>(),
            Some(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn lock_fails_when_zero_recipients_configured() {
        let dir = TempDir::new().expect("tempdir");
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        let mut cfg = EnvcrewConfig::default();
        cfg.env
            .insert("dev".to_string(), crate::config::EnvProfile::for_env("dev"));
        cfg.save_to_dir(dir.path()).expect("save");
        fs::write(dir.path().join(".env"), "KEY=val\n").expect("write .env");

        let err = run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", false)
            .expect_err("0 recipients must fail");
        assert!(matches!(
            err.downcast_ref::<ConfigError>(),
            Some(ConfigError::NoRecipientsConfigured(ref e)) if e == "dev"
        ));
        assert!(!dir.path().join(".env.enc").exists());
    }

    #[test]
    fn lock_encrypts_crlf_env_and_writes_lf_enc_and_example() {
        let (dir, cfg_dir, id) = setup_age_repo();
        let raw_env = b"# App config\r\nexport DATABASE_URL=postgres://user:super_secret_pw@db/app\r\nAPI_KEY=\"my_secret_123\" # prod token\r\n";
        fs::write(dir.path().join(".env"), raw_env).expect("write crlf .env");

        let mut input = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("lock succeeds");

        let stdout_str = String::from_utf8(out).expect("utf8");
        assert!(stdout_str.contains("alice (SHA256:"));
        assert!(err.is_empty(), "no untrusted warning when already trusted");

        let enc_bytes = fs::read(dir.path().join(".env.enc")).expect("read .env.enc");
        assert!(!enc_bytes.contains(&b'\r'), ".env.enc must be strictly LF");

        let example = fs::read_to_string(dir.path().join(".env.example")).expect("read example");
        assert!(!example.contains('\r'), ".env.example must be strictly LF");
        assert!(!example.contains("super_secret_pw"));
        assert!(!example.contains("my_secret_123"));
        assert_eq!(example, "# App config\nexport DATABASE_URL=\nAPI_KEY=\n");

        let decrypted = crypto::decrypt_bytes(&enc_bytes, &id).expect("decrypt");
        assert_eq!(decrypted.as_slice(), raw_env);
    }

    /// Issue #110: `remove bob` finishes while `lock` asks whether to trust bob.
    #[test]
    fn lock_refuses_answers_about_a_config_that_changed_meanwhile() {
        let (dir, cfg_dir, _alice) = setup_age_repo();
        let (repo, cfg) = (dir.path(), cfg_dir.path());
        fs::write(repo.join(".env"), "API_KEY=secret\n").expect("write .env");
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
            &mut prompt,
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("answers about the old recipients must not be used");
        assert!(
            err.to_string().contains("changed while `envcrew lock`"),
            "{err:#}"
        );
        assert!(
            !repo.join(".env.enc").exists(),
            "nothing was encrypted for bob"
        );
        let local = trust::load_local_records(repo, Some(cfg)).expect("trust");
        assert!(!local["dev"].recipients.contains_key("bob"), "{local:?}");

        // Run again: the config no longer lists bob, so it locks for alice only.
        run_in_with_io(
            repo,
            Some(cfg),
            "dev",
            false,
            &mut Cursor::new(b""),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect("lock again");
        assert!(repo.join(".env.enc").exists());
    }

    #[test]
    fn lock_blocks_untrusted_recipient_until_approved_or_yes() {
        let (dir, cfg_dir, _alice_id) = setup_age_repo();
        fs::write(dir.path().join(".env"), "API_KEY=secret\n").expect("write .env");

        let attacker_id = age::x25519::Identity::generate();
        let attacker_pub = attacker_id.to_public().to_string();
        let attacker_fp = crypto::compute_fingerprint(&attacker_pub).expect("fp");

        let mut cfg = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        cfg.upsert_recipient("dev", "lead-laptop", &attacker_pub)
            .expect("inject recipient");
        cfg.save_to_dir(dir.path()).expect("save");

        // 1. Non-TTY EOF aborts without writing .env.enc
        let mut eof_in = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();
        let eof_err = run_in_with_io(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &mut eof_in,
            &mut out,
            &mut err,
        )
        .expect_err("EOF must abort untrusted lock");
        assert!(eof_err.to_string().contains("aborted"));
        let stderr_str = String::from_utf8(err).expect("utf8");
        assert!(stderr_str.contains("lead-laptop"));
        assert!(stderr_str.contains(&attacker_fp));
        assert!(!dir.path().join(".env.enc").exists());

        // 2. Explicit 'n' aborts without writing .env.enc
        let mut no_in = Cursor::new(b"n\n");
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &mut no_in,
            &mut out,
            &mut err,
        )
        .expect_err("declined confirmation must abort");
        assert!(!dir.path().join(".env.enc").exists());

        // 3. Explicit 'y' approves, encrypts, and persists trust for subsequent runs
        let mut yes_in = Cursor::new(b"y\n");
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &mut yes_in,
            &mut out,
            &mut err,
        )
        .expect("confirmed untrusted recipient succeeds");
        assert!(dir.path().join(".env.enc").exists());

        // 4. Subsequent non-interactive run succeeds without warning or prompting
        let mut next_in = Cursor::new(b"");
        let mut next_out = Vec::new();
        let mut next_err = Vec::new();
        run_in_with_io(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &mut next_in,
            &mut next_out,
            &mut next_err,
        )
        .expect("subsequent lock trusts previously approved fingerprint");
        assert!(next_err.is_empty());
    }

    #[test]
    fn lock_non_utf8_env_fails_without_leaking_bytes_when_example_enabled() {
        let (dir, cfg_dir, _id) = setup_age_repo();
        fs::write(dir.path().join(".env"), b"SECRET=\xff\xfe\xfd\n").expect("write binary .env");

        let err = run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", false)
            .expect_err("non-utf8 must fail");
        assert!(err.to_string().contains("UTF-8"));
        assert!(!dir.path().join(".env.enc").exists());
    }

    #[cfg(unix)]
    #[test]
    fn lock_refuses_symlinked_env_and_example_files() {
        use std::os::unix::fs::symlink;

        let (dir, cfg_dir, _id) = setup_age_repo();
        let outside = TempDir::new().expect("outside");
        let outside_env = outside.path().join("secret.env");
        fs::write(&outside_env, "KEY=secret\n").expect("write outside");

        symlink(&outside_env, dir.path().join(".env")).expect("symlink .env");
        let err = run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", false)
            .expect_err("symlinked .env must fail");
        assert!(err.to_string().contains("symlink"));
    }

    #[test]
    fn lock_keep_inline_comments_opt_in_and_scrubs_commented_assignments() {
        let (dir, cfg_dir, _id) = setup_age_repo();
        let raw_env =
            "# App config\n# OLD_SECRET=sk_live_old_val\nAPI_KEY=\"my_secret\" # prod token\n";
        fs::write(dir.path().join(".env"), raw_env).expect("write .env");

        let mut input = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io_and_options(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            true,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("lock with keep_inline_comments succeeds");

        assert!(err.is_empty());
        let example = fs::read_to_string(dir.path().join(".env.example")).expect("read example");
        assert!(!example.contains("sk_live_old_val"));
        assert!(!example.contains("my_secret"));
        assert_eq!(
            example,
            "# App config\n# OLD_SECRET=\nAPI_KEY= # prod token\n"
        );
    }

    #[test]
    fn lock_warns_line_number_only_for_suspicious_kept_comment() {
        let (dir, cfg_dir, _id) = setup_age_repo();
        let raw_env = "# safe header\nAPI_KEY=real_val\n# rotate token sk_live_123456789 soon\n";
        fs::write(dir.path().join(".env"), raw_env).expect("write .env");

        let mut input = Cursor::new(b"");
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io_and_options(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            false,
            &mut input,
            &mut out,
            &mut err,
        )
        .expect("lock warns and succeeds");

        let stderr_str = String::from_utf8(err).expect("utf8");
        assert!(
            stderr_str.contains("line(s) 3"),
            "expected line number in stderr: {stderr_str}"
        );
        assert!(
            !stderr_str.contains("sk_live_123456789"),
            "stderr must never leak secret token: {stderr_str}"
        );
        assert!(
            !stderr_str.contains("sk_live_"),
            "stderr must never leak matched prefix: {stderr_str}"
        );
        assert!(
            !stderr_str.contains("rotate token"),
            "stderr must never echo raw comment text: {stderr_str}"
        );
    }

    #[test]
    fn lock_yes_refuses_new_and_key_changed_until_trust_fingerprint_or_alias_confirm() {
        let (dir, cfg_dir, _alice_id) = setup_age_repo();
        fs::write(dir.path().join(".env"), "API_KEY=secret\n").expect("write .env");

        // Promote alice to v2 trust store first.
        run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", false).expect("initial lock");

        // Inject new recipient bob.
        let bob_pub = age::x25519::Identity::generate().to_public().to_string();
        let bob_fp = crypto::compute_fingerprint(&bob_pub).expect("fp");
        let mut cfg = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        cfg.upsert_recipient("dev", "bob", &bob_pub)
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");

        // --yes without --trust-fingerprint refuses New recipient.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io_and_trust_options(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            true,
            &[],
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("--yes must refuse New recipient");

        // --trust-fingerprint approves New recipient.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io_and_trust_options(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            true,
            std::slice::from_ref(&bob_fp),
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect("--trust-fingerprint approves New recipient");

        // Swap bob's key under the same alias -> KeyChanged.
        let bob2_pub = age::x25519::Identity::generate().to_public().to_string();
        let bob2_fp = crypto::compute_fingerprint(&bob2_pub).expect("fp");
        let mut cfg = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        cfg.upsert_recipient("dev", "bob", &bob2_pub)
            .expect("rotate");
        cfg.save_to_dir(dir.path()).expect("save");

        // --yes refuses KeyChanged, prints KEY CHANGED was/now.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io_and_trust_options(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            true,
            &[],
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("--yes must refuse KeyChanged");
        let err_str = String::from_utf8(err).expect("utf8");
        assert!(err_str.contains("KEY CHANGED"));
        assert!(err_str.contains(&bob_fp));
        assert!(err_str.contains(&bob2_fp));

        // Interactive 'y' is rejected for KeyChanged.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io_and_trust_options(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &[],
            false,
            &mut Cursor::new(b"y\n"),
            &mut out,
            &mut err,
        )
        .expect_err("'y' must NOT approve KeyChanged");

        // Typing alias 'bob' confirms KeyChanged.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io_and_trust_options(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &[],
            false,
            &mut Cursor::new(b"bob\n"),
            &mut out,
            &mut err,
        )
        .expect("typing alias confirms KeyChanged");
    }

    #[test]
    fn lock_warns_on_external_removed_recipient_and_path_change() {
        let (dir, cfg_dir, _alice_id) = setup_age_repo();
        fs::write(dir.path().join(".env"), "API_KEY=secret\n").expect("write .env");

        let bob_pub = age::x25519::Identity::generate().to_public().to_string();
        let mut cfg = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        cfg.upsert_recipient("dev", "bob", &bob_pub)
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");
        run_in_with_io(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &mut Cursor::new(b"y\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect("seed alice + bob");

        // Externally remove bob from .envcrew.toml without revoking trust.
        let mut cfg = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        cfg.remove_recipient("bob", "dev", false).expect("remove");
        cfg.save_to_dir(dir.path()).expect("save");

        // Interactive EOF aborts on Removed warning.
        let mut out = Vec::new();
        let mut err = Vec::new();
        run_in_with_io(
            dir.path(),
            Some(cfg_dir.path()),
            "dev",
            false,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("Removed must prompt and abort on EOF");
        let err_str = String::from_utf8(err).expect("utf8");
        assert!(err_str.contains("bob"));
        assert!(err_str.contains("self-lockout"));

        // --yes acknowledges Removed.
        run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", true)
            .expect("--yes acknowledges Removed");
    }

    #[test]
    fn lock_sign_v2_monotonic_and_repo_id_mismatch_refused() {
        let dir = TempDir::new().expect("repo");
        let cfg_dir = TempDir::new().expect("cfg");
        let key_dir = TempDir::new().expect("keys");

        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[22u8; 32]);
        let priv_key = ssh_key::PrivateKey::from(kp);
        let pub_key = priv_key.public_key().to_openssh().expect("pub");
        let fp = crypto::compute_fingerprint(&pub_key).expect("fp");
        let priv_path = key_dir.path().join("id_ed25519");
        fs::write(
            &priv_path,
            priv_key
                .to_openssh(ssh_key::LineEnding::LF)
                .expect("pem")
                .as_str(),
        )
        .expect("write priv");

        let repo_id = crate::config::generate_repo_id();
        let other_id = crate::config::generate_repo_id();
        let mut cfg = EnvcrewConfig {
            repo_id: Some(repo_id.clone()),
            ..EnvcrewConfig::default()
        };
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");
        fs::write(dir.path().join(".env"), "API=one\n").expect("write .env");

        trust::record_trusted_env(
            dir.path(),
            "dev",
            &[("alice".to_string(), fp)],
            (Path::new(".env"), Path::new(".env.enc")),
            Some(cfg_dir.path()),
        )
        .expect("seed env");

        // `--yes` refuses untrusted repo_id when signing.
        let err_untrusted = run_in_with_io_and_all_options(
            dir.path(),
            Some(cfg_dir.path()),
            None,
            "dev",
            true,
            &[],
            ExampleOptions::default(),
            SigningOptions {
                sign: true,
                identity: Some(&priv_path),
                expected_file: None,
            },
            &mut Cursor::new(b""),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("--yes must refuse untrusted repo_id");
        assert!(err_untrusted.to_string().contains("untrusted `repo_id`"));

        // Interactive approval trusts repo_id and signs v2 #1.
        let mut out = Vec::new();
        run_in_with_io_and_all_options(
            dir.path(),
            Some(cfg_dir.path()),
            None,
            "dev",
            false,
            &[],
            ExampleOptions::default(),
            SigningOptions {
                sign: true,
                identity: Some(&priv_path),
                expected_file: None,
            },
            &mut Cursor::new(b"y\n"),
            &mut out,
            &mut Vec::new(),
        )
        .expect("interactive approval + lock --sign succeeds");
        let out_str = String::from_utf8(out).expect("utf8");
        assert!(out_str.contains("(v2, #1)"), "{out_str}");
        assert_eq!(
            trust::load_trusted_repo_id(dir.path(), Some(cfg_dir.path())).expect("load"),
            Some(repo_id.clone())
        );
        assert_eq!(
            trust::load_verified_version(dir.path(), "dev", Some(cfg_dir.path()))
                .expect("load")
                .expect("lv")
                .version,
            1
        );

        // Next lock signs v2 #2.
        let mut out = Vec::new();
        run_in_with_io_and_all_options(
            dir.path(),
            Some(cfg_dir.path()),
            None,
            "dev",
            true,
            &[],
            ExampleOptions::default(),
            SigningOptions {
                sign: true,
                identity: Some(&priv_path),
                expected_file: None,
            },
            &mut Cursor::new(b""),
            &mut out,
            &mut Vec::new(),
        )
        .expect("second lock --sign succeeds");
        assert!(String::from_utf8(out).expect("utf8").contains("(v2, #2)"));

        // Tampering repo_id in `.envcrew.toml` refuses lock --sign.
        cfg.repo_id = Some(other_id.clone());
        cfg.save_to_dir(dir.path()).expect("save tampered");
        let err_mismatch = run_in_with_io_and_all_options(
            dir.path(),
            Some(cfg_dir.path()),
            None,
            "dev",
            false,
            &[],
            ExampleOptions::default(),
            SigningOptions {
                sign: true,
                identity: Some(&priv_path),
                expected_file: None,
            },
            &mut Cursor::new(b"y\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("mismatched repo_id must refuse lock --sign");
        assert!(err_mismatch.to_string().contains("differs from trusted"));
    }
}
