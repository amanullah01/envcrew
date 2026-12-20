//! `envcrew unlock` — offline decryption via the 5-step private identity chain,
//! overwrite guard, and restrictive `0o600` secret file output (`FEAT-07` / `TASK-07-02`).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::{EnvProfile, EnvcrewConfig};
use crate::env_parser::{self, MergeError};
use crate::{crypto, git, signing, trust};
use zeroize::Zeroizing;

/// Sender checks supplied by the caller rather than the local trust store.
#[derive(Debug, Clone, Copy, Default)]
struct ExplicitPolicy<'a> {
    signers: Option<&'a BTreeSet<String>>,
    expected_file: Option<&'a Path>,
}

/// Signers accepted for one unlock, and whether to remember them locally.
struct EffectiveSigners {
    allowed: BTreeSet<String>,
    pin: bool,
}

/// Execute `envcrew unlock [--env <ENV>] [--identity <PATH>] [--force]` in the
/// current working directory.
pub fn run(env: &str, identity: Option<&Path>, force: bool) -> Result<()> {
    run_with_signers(env, identity, force, &[], None)
}

/// Execute `envcrew unlock` with repeatable `--verify-signer <SHA256:...>`
/// fingerprints and an optional `--file` in the current working directory (`FEAT-16`).
pub fn run_with_signers(
    env: &str,
    identity: Option<&Path>,
    force: bool,
    verify_signers: &[String],
    expected_file: Option<&Path>,
) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    run_in_with_signers(&cwd, env, identity, force, verify_signers, expected_file)
}

/// Execute `envcrew unlock` relative to `repo_root` using the OS home and config
/// directories and `ENVCREW_IDENTITY` for fallback identity discovery.
pub fn run_in(repo_root: &Path, env: &str, identity: Option<&Path>, force: bool) -> Result<()> {
    run_in_with_signers(repo_root, env, identity, force, &[], None)
}

/// Execute `envcrew unlock` relative to `repo_root`, enforcing the signers from
/// `verify_signers`, else `ENVCREW_ALLOWED_SIGNERS`, else the local trust store.
pub fn run_in_with_signers(
    repo_root: &Path,
    env: &str,
    identity: Option<&Path>,
    force: bool,
    verify_signers: &[String],
    expected_file: Option<&Path>,
) -> Result<()> {
    let home_dir = dirs::home_dir();
    let config_dir = dirs::config_dir();

    // Distinguish `clap` populating `Unlock::identity` from `ENVCREW_IDENTITY`
    // versus an explicit `--identity` flag (including `--identity ""`).
    let env_identity_os = std::env::var_os(crypto::ENVCREW_IDENTITY_VAR);
    let env_identity = env_identity_os.as_deref().and_then(|s| s.to_str());
    let cli_identity = match identity {
        Some(p) if env_identity_os.as_deref() == Some(p.as_os_str()) && env_identity.is_some() => {
            None
        }
        other => other,
    };

    let env_signers = std::env::var_os(signing::ENVCREW_ALLOWED_SIGNERS_VAR);

    let stdin = io::stdin();
    let stdout = anstream::stdout();
    let stderr = anstream::stderr();
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    let mut stderr_lock = stderr.lock();
    let explicit_signers = parse_explicit_signers(verify_signers, env_signers.as_deref())?;
    run_in_with_env(
        repo_root,
        home_dir.as_deref(),
        config_dir.as_deref(),
        None,
        env_identity,
        env,
        cli_identity,
        force,
        ExplicitPolicy {
            signers: explicit_signers.as_ref(),
            expected_file,
        },
        &mut stdin_lock,
        &mut stdout_lock,
        &mut stderr_lock,
    )
}

/// Deterministic, dependency-injected `unlock` handler accepting explicit
/// `home_dir` and `config_dir` paths (ignoring process `ENVCREW_IDENTITY`)
/// so tests run isolated across platforms.
pub fn run_in_with_home(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    env: &str,
    identity: Option<&Path>,
    force: bool,
) -> Result<()> {
    let stdin = io::stdin();
    let stdout = anstream::stdout();
    let stderr = anstream::stderr();
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    let mut stderr_lock = stderr.lock();
    run_in_with_env(
        repo_root,
        home_dir,
        config_dir,
        config_dir,
        None,
        env,
        identity,
        force,
        ExplicitPolicy::default(),
        &mut stdin_lock,
        &mut stdout_lock,
        &mut stderr_lock,
    )
}

/// Deterministic, testable implementation of `envcrew unlock` accepting explicit
/// `home_dir`, `config_dir` (used for both identity discovery and trust-store path
/// checks), and injected I/O streams.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_config_and_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    env: &str,
    identity: Option<&Path>,
    force: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    run_in_with_env(
        repo_root,
        home_dir,
        config_dir,
        config_dir,
        None,
        env,
        identity,
        force,
        ExplicitPolicy::default(),
        reader,
        stdout,
        stderr,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn run_in_with_io(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    env: &str,
    identity: Option<&Path>,
    force: bool,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<()> {
    let mut stderr = Vec::new();
    run_in_with_env(
        repo_root,
        home_dir,
        config_dir,
        config_dir,
        None,
        env,
        identity,
        force,
        ExplicitPolicy::default(),
        reader,
        writer,
        &mut stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_in_with_env(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    trust_config_dir: Option<&Path>,
    env_identity: Option<&str>,
    env: &str,
    cli_identity: Option<&Path>,
    force: bool,
    explicit: ExplicitPolicy<'_>,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<()> {
    let config = EnvcrewConfig::load_from_dir(repo_root)?;
    let profile = config.profile(env)?;
    let paths = config.resolve_env_profile(repo_root, env)?;

    // Refuse symlinks and paths escaping the repository boundary.
    let signature_path = signing::signature_path(&paths.encrypted);
    crypto::ensure_path_within_repo(repo_root, &paths.encrypted)?;
    crypto::ensure_path_within_repo(repo_root, &signature_path)?;
    crypto::ensure_path_within_repo(repo_root, &paths.file)?;
    // Refuse writing decrypted plaintext secrets in a Git repo with an unsafe `.gitignore` (`INV-SEC-06`).
    git::verify_gitignore_protects_file(repo_root, &profile.file)?;
    super::warn_if_tracked(&paths.file, &profile.file, stderr)?;

    // Verify locally pinned `(file, encrypted)` paths before reading ciphertext or touching `paths.file` (`FEAT-15` / `N1`).
    let path_changes = trust::check_pinned_paths(
        repo_root,
        env,
        (&profile.file, &profile.encrypted),
        trust_config_dir,
    )
    .context("failed to verify pinned paths in local trust store")?;
    if !path_changes.is_empty() {
        writeln!(
            stderr,
            "{} `.envcrew.toml` paths for environment `{env}` diverge from locally pinned paths:",
            "warning:".yellow().bold()
        )?;
        for change in &path_changes {
            writeln!(stderr, "  - {change}")?;
        }
        if force {
            bail!(
                "refusing to unlock `{env}` with `--force` because `.envcrew.toml` paths diverged from locally pinned paths; inspect `.envcrew.toml` and run `envcrew trust --env={env}`"
            );
        }
        write!(
            writer,
            "Accept changed paths in `.envcrew.toml` for environment '{env}' and continue unlock? [y/N]: "
        )?;
        writer.flush()?;

        let mut answer = String::new();
        let read_bytes = reader.read_line(&mut answer)?;
        let normalized = answer.trim().to_ascii_lowercase();
        if read_bytes == 0 || (normalized != "y" && normalized != "yes") {
            bail!(
                "aborted — `.envcrew.toml` paths for environment `{env}` diverged from pinned paths (inspect `.envcrew.toml` and run `envcrew trust --env={env}`)"
            );
        }
    }

    let file_is_pinned = trust::load_signer_policy(repo_root, env, trust_config_dir)
        .context("failed to load local trust store")?
        .has_pinned_file;
    if explicit.expected_file.is_some() || (explicit.signers.is_some() && !file_is_pinned) {
        super::ensure_expected_file("unlock", env, &profile.file, explicit.expected_file)?;
    }

    let ciphertext = match fs::read(&paths.encrypted) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(anyhow!(
                "encrypted environment file `{}` not found — run `envcrew lock` first",
                paths.encrypted.display()
            ));
        }
        Err(err) => {
            return Err(err).with_context(|| {
                format!(
                    "failed to read encrypted environment file `{}`",
                    paths.encrypted.display()
                )
            });
        }
    };

    // Authenticate the sender BEFORE loading a private key or decrypting (`FEAT-16` / `N2`).
    let mut signature_verified = false;
    let ciphertext = match effective_signers(
        repo_root,
        &config,
        env,
        &signature_path,
        explicit.signers,
        trust_config_dir,
        stderr,
    )? {
        Some(signers) => {
            let signature = match fs::read(&signature_path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::NotFound => bail!(
                    "refusing to unlock `{env}`: a signature is required but `{}` is missing (ask an allowed signer to run `envcrew lock --env={env} --sign`; only if your team stopped signing on purpose, run `envcrew trust --env={env} --allow-unsigned`)",
                    signature_path.display()
                ),
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to read signature `{}`", signature_path.display())
                    });
                }
            };
            let ciphertext = signing::canonical_ciphertext(&ciphertext);
            let signer = signing::verify_detached(&signature, &ciphertext, env, &signers.allowed)
                .with_context(|| {
                    format!(
                        "refusing to unlock `{env}`: signature verification failed for `{}` (to accept a new signer, run `envcrew trust --env={env} --allow-signer <ALIAS_OR_FP>`)",
                        paths.encrypted.display()
                    )
                })?;
            signature_verified = true;
            writeln!(writer, "Verified signature for `{env}` by {signer}")?;
            if signers.pin {
                pin_signers(
                    repo_root,
                    &config,
                    env,
                    &signers.allowed,
                    &signer,
                    trust_config_dir,
                )
                .context("failed to record signer policy in local trust store")?;
                writeln!(
                    writer,
                    "Signatures are now required for `{env}` on this machine."
                )?;
            }
            ciphertext
        }
        None => ciphertext,
    };

    let source =
        crypto::resolve_identity_source_with(cli_identity, env_identity, home_dir, config_dir)?;
    let identities = crypto::load_identities(&source)?;

    // Decrypt completely in memory BEFORE inspecting or modifying `paths.file`.
    let decrypted =
        crypto::decrypt_bytes_with_identities(&ciphertext, identities.iter().map(|i| i.as_ref()))
            .context("failed to decrypt environment secrets")?;

    if !profile.local_keys.is_empty() {
        reject_hidden_shared_values(
            &decrypted,
            &profile.local_keys,
            env,
            signature_verified,
            stderr,
        )?;
    }

    let existing = read_existing_file(&paths.file)?;
    let (output, missing_local_keys) = if profile.local_keys.is_empty() {
        (decrypted, Vec::new())
    } else {
        merge_local_keys(
            &decrypted,
            existing.as_ref().map(|bytes| bytes.as_slice()),
            &profile.local_keys,
            &profile.file,
        )?
    };

    if let Some(existing) = existing {
        let up_to_date = existing.as_slice() == output.as_slice()
            || (!profile.local_keys.is_empty() && is_same_document(&existing, &output));
        if up_to_date {
            // Re-apply restrictive permissions (`0o600` on Unix) even when content matches.
            crypto::write_secret_file(&paths.file, &existing).with_context(|| {
                format!(
                    "failed to tighten permissions on `{}`",
                    paths.file.display()
                )
            })?;
            writeln!(
                writer,
                "`{}` is already up to date ({env})",
                paths.file.display()
            )?;
            remember_settings(repo_root, env, profile, trust_config_dir, stderr)?;
            return Ok(());
        }

        // Adding empty entries for unset local keys changes no existing line.
        let only_adds_local_keys = !missing_local_keys.is_empty()
            && only_appends_placeholders(&existing, &output, &missing_local_keys);
        if !force && !only_adds_local_keys {
            let kept = if profile.local_keys.is_empty() {
                ""
            } else {
                " (your `local_keys` values are kept)"
            };
            writeln!(
                stderr,
                "warning: local `{}` has differing contents and will be overwritten{kept}",
                paths.file.display()
            )?;
            write!(writer, "Overwrite {}? [y/N]: ", paths.file.display())?;
            writer.flush()?;

            let mut answer = String::new();
            let read_bytes = reader.read_line(&mut answer)?;
            let normalized = answer.trim().to_ascii_lowercase();
            if read_bytes == 0 || (normalized != "y" && normalized != "yes") {
                return Err(anyhow!(
                    "aborted — existing `{}` was not overwritten (pass `--force` to overwrite)",
                    paths.file.display()
                ));
            }
        }
    }

    crypto::write_secret_file(&paths.file, &output).with_context(|| {
        format!(
            "failed to write decrypted secrets to `{}`",
            paths.file.display()
        )
    })?;

    writeln!(writer, "Unlocked `{env}` -> `{}`", paths.file.display())?;
    if !missing_local_keys.is_empty() {
        writeln!(
            stderr,
            "note: set your own values in `{}` for: {}",
            profile.file.display(),
            missing_local_keys.join(", ")
        )?;
    }
    remember_settings(repo_root, env, profile, trust_config_dir, stderr)
}

/// Remember `local_keys` and `strict_example` so a later `lock` notices when a
/// push drops one. The secrets are already written, so a read-only config
/// directory only warns.
fn remember_settings(
    repo_root: &Path,
    env: &str,
    profile: &EnvProfile,
    trust_config_dir: Option<&Path>,
    stderr: &mut dyn Write,
) -> Result<()> {
    let recorded =
        trust::remember_local_keys(repo_root, env, &profile.local_keys, &[], trust_config_dir)
            .and_then(|()| {
                trust::remember_strict_example(
                    repo_root,
                    env,
                    profile.strict_example,
                    false,
                    trust_config_dir,
                )
            });
    if let Err(err) = recorded {
        writeln!(
            stderr,
            "{} could not record `local_keys` and `strict_example` in the local trust store: {err}",
            "warning:".yellow().bold()
        )?;
    }
    Ok(())
}

/// Read the current plaintext file, refusing symlinks and directories. Returns
/// `None` when it does not exist.
fn read_existing_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(None);
    };
    if meta.file_type().is_symlink() {
        return Err(crypto::CryptoError::SymlinkNotAllowed(path.to_path_buf()).into());
    }
    if meta.is_dir() {
        return Err(anyhow!(
            "target path `{}` is a directory, not a file",
            path.display()
        ));
    }
    let bytes = fs::read(path).with_context(|| {
        format!(
            "failed to read existing plaintext file `{}`",
            path.display()
        )
    })?;
    Ok(Some(Zeroizing::new(bytes)))
}

/// Combine decrypted shared values with the developer's own `local_keys` from
/// the existing plaintext file, returning the content to write and the names of
/// keys that have no local assignment yet.
///
/// An unreadable existing file is an error even with `--force`: overwriting it
/// would destroy local values that exist nowhere else.
fn merge_local_keys(
    decrypted: &[u8],
    existing: Option<&[u8]>,
    local_keys: &[String],
    file: &Path,
) -> Result<(Zeroizing<Vec<u8>>, Vec<String>)> {
    let decrypted = std::str::from_utf8(decrypted)
        .map_err(|_| anyhow!("decrypted content is not valid UTF-8 (required by `local_keys`)"))?;
    let existing = existing.map(std::str::from_utf8).transpose().map_err(|_| {
        anyhow!(
            "cannot keep your `local_keys` values: `{0}` is not valid UTF-8; fix or move `{0}` and retry",
            file.display()
        )
    })?;
    let (merged, missing) = env_parser::merge_decrypted_with_local_keys(
        decrypted, existing, local_keys,
    )
    .map_err(|err| match err {
        MergeError::Decrypted(_) => anyhow!(err),
        MergeError::ExistingLocal(_) => anyhow!(err).context(format!(
            "cannot keep your `local_keys` values; fix or move `{}` and retry",
            file.display()
        )),
    })?;
    Ok((Zeroizing::new(merged.as_bytes().to_vec()), missing))
}

/// Handle ciphertext that still carries values for `local_keys`.
///
/// `lock` never writes those, so either a key became local after the last lock,
/// or someone edited the unsigned `.envcrew.toml` to hide a shared value (for
/// example to block a rotation). With a verified signature this is an error:
/// unsigned settings must not override signed content.
fn reject_hidden_shared_values(
    decrypted: &[u8],
    local_keys: &[String],
    env: &str,
    signature_verified: bool,
    stderr: &mut dyn Write,
) -> Result<()> {
    let text = std::str::from_utf8(decrypted)
        .map_err(|_| anyhow!("decrypted content is not valid UTF-8 (required by `local_keys`)"))?;
    let keys = env_parser::extract_keys(text)
        .context("decrypted content is not a valid `.env` document")?;
    let hidden: Vec<&str> = local_keys
        .iter()
        .filter(|key| keys.contains(key))
        .map(String::as_str)
        .collect();
    if hidden.is_empty() {
        return Ok(());
    }
    let names = hidden.join(", ");
    if signature_verified {
        bail!(
            "refusing to unlock `{env}`: the signed file has shared values for {names}, but `.envcrew.toml` lists them in `local_keys`; check `git log -p .envcrew.toml`, and if the change is intended, ask an allowed signer to lock again"
        );
    }
    writeln!(
        stderr,
        "{} ignoring shared values for {names}, which `.envcrew.toml` lists in `local_keys`; if that is intended, run `envcrew lock --env={env}` again",
        "warning:".yellow().bold()
    )?;
    Ok(())
}

/// Whether `merged` is `existing` plus one empty `KEY=` line per missing key.
fn only_appends_placeholders(existing: &[u8], merged: &[u8], missing: &[String]) -> bool {
    let placeholders: String = missing.iter().map(|key| format!("{key}=\n")).collect();
    merged
        .strip_suffix(placeholders.as_bytes())
        .is_some_and(|before| is_same_document(existing, before))
}

/// Whether `existing` equals the merged output apart from line endings, a BOM,
/// or a missing final newline.
fn is_same_document(existing: &[u8], merged: &[u8]) -> bool {
    std::str::from_utf8(existing)
        .is_ok_and(|text| env_parser::canonicalize(text).as_bytes() == merged)
}

/// Parse `--verify-signer` flags, else the comma-separated
/// `ENVCREW_ALLOWED_SIGNERS` value, into an explicit allowlist. Any malformed
/// entry is an error so a typo can never weaken verification.
fn parse_explicit_signers(
    cli_signers: &[String],
    env_signers: Option<&OsStr>,
) -> Result<Option<BTreeSet<String>>> {
    if !cli_signers.is_empty() {
        return cli_signers
            .iter()
            .map(|raw| signing::parse_fingerprint(raw))
            .collect::<Result<_, _>>()
            .map(Some)
            .context("invalid `--verify-signer` value");
    }

    let Some(raw) = env_signers else {
        return Ok(None);
    };
    let var = signing::ENVCREW_ALLOWED_SIGNERS_VAR;
    let text = raw
        .to_str()
        .ok_or_else(|| anyhow!("`{var}` is not valid UTF-8"))?;
    if text.trim().is_empty() {
        bail!("`{var}` is set but empty; set it to a `SHA256:...` fingerprint or unset it");
    }
    let signers = text
        .split(',')
        .filter(|entry| !entry.trim().is_empty())
        .map(signing::parse_fingerprint)
        .collect::<Result<BTreeSet<_>, _>>()
        .with_context(|| format!("invalid `{var}` value"))?;
    if signers.is_empty() {
        bail!("`{var}` contains no signer fingerprints");
    }
    Ok(Some(signers))
}

/// Decide whether a signature is required and by whom (`None` = not required).
///
/// Out-of-repo sources always win. Keys from `.envcrew.toml` are consulted only
/// when nothing outside the repository demands a signature, because an attacker
/// with push access controls that file.
fn effective_signers(
    repo_root: &Path,
    config: &EnvcrewConfig,
    env: &str,
    signature_path: &Path,
    explicit_signers: Option<&BTreeSet<String>>,
    trust_config_dir: Option<&Path>,
    stderr: &mut dyn Write,
) -> Result<Option<EffectiveSigners>> {
    let enforced = |allowed| {
        Ok(Some(EffectiveSigners {
            allowed,
            pin: false,
        }))
    };
    if let Some(signers) = explicit_signers {
        return enforced(signers.clone());
    }

    // Before any policy lookup: a swapped folder must not borrow another's policy.
    if let Some(original) = trust::redirected_signer_policy(repo_root, env, trust_config_dir)
        .context("failed to check local trust store for moved projects")?
    {
        bail!(
            "refusing to unlock `{env}`: `{original}` requires signatures, but that directory is now a link to this one; check `git log` for who changed it, and only if it was you, run `envcrew trust --env={env} --require-signature --allow-signer <SHA256:...>` here"
        );
    }

    let policy = trust::load_signer_policy(repo_root, env, trust_config_dir)
        .context("failed to load signer policy from local trust store")?;
    if policy.is_active() {
        if policy.allowed_signers.is_empty() {
            bail!(
                "refusing to unlock `{env}`: a signature is required but no signer is allowed (run `envcrew trust --env={env} --allow-signer <ALIAS_OR_FP>`)"
            );
        }
        return enforced(policy.allowed_signers);
    }

    let signed = config.profile(env)?.sign || fs::symlink_metadata(signature_path).is_ok();
    if signed && !policy.trusted_recipients.is_empty() {
        return Ok(Some(EffectiveSigners {
            allowed: policy.trusted_recipients,
            pin: true,
        }));
    }
    if !policy.allow_unsigned {
        if let Some(other) = trust::work_tree_signer_policy(repo_root, env, trust_config_dir)
            .context("failed to check local trust store for related projects")?
        {
            bail!(
                "refusing to unlock `{env}`: `{other}` in the same Git repository requires signatures, but this directory has no signer policy; run `envcrew trust --env={env} --require-signature --allow-signer <ALIAS_OR_FP>` here, or `--allow-unsigned` if this project is unsigned on purpose"
            );
        }
    }
    if !signed {
        return Ok(None);
    }

    writeln!(
        stderr,
        "{} no local signer policy for `{env}`; checking the signature against recipients in `.envcrew.toml` only (pass `--verify-signer` or run `envcrew trust --env={env} --allow-signer <ALIAS_OR_FP>`)",
        "warning:".yellow().bold()
    )?;
    let recipients = config.resolve_env_recipient_keys(env)?;
    enforced(
        signing::signing_capable(&recipients)
            .context("invalid recipient key in `.envcrew.toml`")?,
    )
}

/// Remember that `env` is signed, allowing the locally trusted recipients that
/// can sign, so a later push cannot strip the signature unnoticed.
fn pin_signers(
    repo_root: &Path,
    config: &EnvcrewConfig,
    env: &str,
    trusted: &BTreeSet<String>,
    signer: &str,
    trust_config_dir: Option<&Path>,
) -> Result<()> {
    let mut signers = signing::signing_capable(&config.resolve_env_recipient_keys(env)?)?;
    signers.retain(|fp| trusted.contains(fp));
    signers.insert(signer.to_string());
    trust::tighten_signer_policy(repo_root, env, true, &signers, trust_config_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // `age::x25519::Identity::generate`

    use super::*;
    use crate::commands::lock;
    use age::secrecy::ExposeSecret;
    use std::io::Cursor;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn setup_locked_repo() -> (TempDir, age::x25519::Identity, Vec<u8>) {
        let dir = TempDir::new().expect("tempdir");
        let id = age::x25519::Identity::generate();
        let pub_key = id.to_public().to_string();
        let fp = crypto::compute_fingerprint(&pub_key).expect("fp");

        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");

        let raw_env = b"# Local secrets\nAPI_KEY=secret_value_abc\n".to_vec();
        fs::write(dir.path().join(".env"), &raw_env).expect("write .env");
        let cfg_dir = TempDir::new().expect("cfg tempdir");
        trust::record_trusted_env(
            dir.path(),
            "dev",
            &[("alice".to_string(), fp)],
            (Path::new(".env"), Path::new(".env.enc")),
            Some(cfg_dir.path()),
        )
        .expect("seed trust");
        lock::run_in_with_options(dir.path(), Some(cfg_dir.path()), "dev", true).expect("lock");
        fs::remove_file(dir.path().join(".env")).expect("remove .env");

        (dir, id, raw_env)
    }

    #[test]
    fn unlock_restores_exact_bytes_via_explicit_identity_and_home_config() {
        let (dir, id, raw_env) = setup_locked_repo();

        let key_dir = TempDir::new().expect("key_dir");
        let key_path = key_dir.path().join("age_key.txt");
        fs::write(&key_path, id.to_string().expose_secret()).expect("write key");

        let mut out = Vec::new();
        run_in_with_io(
            dir.path(),
            None,
            None,
            "dev",
            Some(&key_path),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .expect("unlock via explicit --identity");

        assert_eq!(fs::read(dir.path().join(".env")).expect("read"), raw_env);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(".env"))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Also test Step 5 (<config_dir>/envcrew/key.txt) via run_in_with_home
        fs::remove_file(dir.path().join(".env")).expect("remove .env");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let envcrew_cfg = cfg_dir.path().join("envcrew");
        fs::create_dir_all(&envcrew_cfg).expect("mkdir");
        fs::write(envcrew_cfg.join("key.txt"), id.to_string().expose_secret())
            .expect("write config key");

        run_in_with_home(dir.path(), None, Some(cfg_dir.path()), "dev", None, false)
            .expect("unlock via config_dir/envcrew/key.txt");
        assert_eq!(fs::read(dir.path().join(".env")).expect("read"), raw_env);
    }

    #[test]
    fn unlock_unauthorized_key_preserves_existing_env_file() {
        let (dir, _id, _raw_env) = setup_locked_repo();
        let existing_local = b"LOCAL_MODIFIED=keep_me\n";
        fs::write(dir.path().join(".env"), existing_local).expect("write local .env");

        let wrong_id = age::x25519::Identity::generate();
        let key_dir = TempDir::new().expect("key_dir");
        let wrong_path = key_dir.path().join("wrong.txt");
        fs::write(&wrong_path, wrong_id.to_string().expose_secret()).expect("write wrong key");

        let err = run_in_with_home(dir.path(), None, None, "dev", Some(&wrong_path), true)
            .expect_err("unauthorized key must fail");
        assert!(err.to_string().contains("decrypt"));
        assert_eq!(
            fs::read(dir.path().join(".env")).expect("read"),
            existing_local
        );
    }

    #[test]
    fn unlock_overwrite_guard_prompts_and_respects_force() {
        let (dir, id, raw_env) = setup_locked_repo();
        let key_dir = TempDir::new().expect("key_dir");
        let key_path = key_dir.path().join("key.txt");
        fs::write(&key_path, id.to_string().expose_secret()).expect("write key");

        let modified = b"API_KEY=modified_locally\n";
        fs::write(dir.path().join(".env"), modified).expect("write modified");

        // Declined ('n') -> aborts and preserves local changes
        let mut out = Vec::new();
        let err = run_in_with_io(
            dir.path(),
            None,
            None,
            "dev",
            Some(&key_path),
            false,
            &mut Cursor::new(b"n\n".to_vec()),
            &mut out,
        )
        .expect_err("declined overwrite must abort");
        assert!(err.to_string().contains("aborted"));
        assert_eq!(fs::read(dir.path().join(".env")).expect("read"), modified);

        // EOF (non-TTY) -> aborts and preserves local changes
        let err = run_in_with_io(
            dir.path(),
            None,
            None,
            "dev",
            Some(&key_path),
            false,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .expect_err("EOF must abort");
        assert!(err.to_string().contains("aborted"));
        assert_eq!(fs::read(dir.path().join(".env")).expect("read"), modified);

        // Accepted ('y') -> overwrites
        run_in_with_io(
            dir.path(),
            None,
            None,
            "dev",
            Some(&key_path),
            false,
            &mut Cursor::new(b"y\n".to_vec()),
            &mut out,
        )
        .expect("accepted overwrite succeeds");
        assert_eq!(fs::read(dir.path().join(".env")).expect("read"), raw_env);

        // `--force` -> overwrites without prompting
        fs::write(dir.path().join(".env"), modified).expect("write modified again");
        run_in_with_io(
            dir.path(),
            None,
            None,
            "dev",
            Some(&key_path),
            true,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut out,
        )
        .expect("--force overwrite succeeds");
        assert_eq!(fs::read(dir.path().join(".env")).expect("read"), raw_env);
    }

    #[test]
    fn unlock_explicit_empty_identity_does_not_fall_back() {
        let (dir, _id, _raw_env) = setup_locked_repo();
        let err = run_in_with_home(dir.path(), None, None, "dev", Some(Path::new("")), false)
            .expect_err("explicit empty --identity must fail");
        assert!(matches!(
            err.downcast_ref::<crypto::CryptoError>(),
            Some(crypto::CryptoError::ExplicitIdentityUnavailable(_, _))
        ));
    }

    #[test]
    fn unlock_checks_pinned_paths_and_refuses_force_on_tampered_paths() {
        let (dir, id, raw_env) = setup_locked_repo();
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let fp = crypto::compute_fingerprint(&id.to_public().to_string()).expect("fp");
        trust::record_trusted_env(
            dir.path(),
            "dev",
            &[("alice".to_string(), fp)],
            (Path::new(".env"), Path::new(".env.enc")),
            Some(cfg_dir.path()),
        )
        .expect("pin paths");

        let key_dir = TempDir::new().expect("key_dir");
        let key_path = key_dir.path().join("key.txt");
        fs::write(&key_path, id.to_string().expose_secret()).expect("write key");

        // Mutate profile.file in .envcrew.toml from `.env` to `.env.hijacked`.
        let mut cfg = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
        cfg.env.get_mut("dev").expect("dev").file = PathBuf::from(".env.hijacked");
        cfg.save_to_dir(dir.path()).expect("save");

        // --force must refuse before touching `.env.hijacked`.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let err_force = run_in_with_config_and_io(
            dir.path(),
            None,
            Some(cfg_dir.path()),
            "dev",
            Some(&key_path),
            true,
            &mut Cursor::new(b""),
            &mut out,
            &mut err,
        )
        .expect_err("--force must refuse mutated pinned paths");
        assert!(err_force.to_string().contains("envcrew trust"));
        assert!(!dir.path().join(".env.hijacked").exists());

        // Interactive EOF must also abort.
        run_in_with_config_and_io(
            dir.path(),
            None,
            Some(cfg_dir.path()),
            "dev",
            Some(&key_path),
            false,
            &mut Cursor::new(b""),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect_err("EOF must abort on mutated pinned paths");
        assert!(!dir.path().join(".env.hijacked").exists());

        // Interactive 'y' proceeds.
        run_in_with_config_and_io(
            dir.path(),
            None,
            Some(cfg_dir.path()),
            "dev",
            Some(&key_path),
            false,
            &mut Cursor::new(b"y\n"),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .expect("y approves mutated paths");
        assert_eq!(
            fs::read(dir.path().join(".env.hijacked")).expect("read"),
            raw_env
        );
    }
}
