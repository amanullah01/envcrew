//! `envlock unlock` — offline decryption via the 5-step private identity chain,
//! overwrite guard, and restrictive `0o600` secret file output (`FEAT-07` / `TASK-07-02`).

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::EnvlockConfig;
use crate::{crypto, git, signing, trust};
use zeroize::Zeroizing;

/// Execute `envlock unlock [--env <ENV>] [--identity <PATH>] [--force]` in the
/// current working directory.
pub fn run(env: &str, identity: Option<&Path>, force: bool) -> Result<()> {
    run_with_signers(env, identity, force, &[])
}

/// Execute `envlock unlock` with repeatable `--verify-signer <SHA256:...>`
/// fingerprints in the current working directory (`FEAT-16`).
pub fn run_with_signers(
    env: &str,
    identity: Option<&Path>,
    force: bool,
    verify_signers: &[String],
) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    run_in_with_signers(&cwd, env, identity, force, verify_signers)
}

/// Execute `envlock unlock` relative to `repo_root` using the OS home and config
/// directories and `ENVLOCK_IDENTITY` for fallback identity discovery.
pub fn run_in(repo_root: &Path, env: &str, identity: Option<&Path>, force: bool) -> Result<()> {
    run_in_with_signers(repo_root, env, identity, force, &[])
}

/// Execute `envlock unlock` relative to `repo_root`, enforcing the signers from
/// `verify_signers`, else `ENVLOCK_ALLOWED_SIGNERS`, else the local trust store.
pub fn run_in_with_signers(
    repo_root: &Path,
    env: &str,
    identity: Option<&Path>,
    force: bool,
    verify_signers: &[String],
) -> Result<()> {
    let home_dir = dirs::home_dir();
    let config_dir = dirs::config_dir();

    // Distinguish `clap` populating `Unlock::identity` from `ENVLOCK_IDENTITY`
    // versus an explicit `--identity` flag (including `--identity ""`).
    let env_identity_os = std::env::var_os(crypto::ENVLOCK_IDENTITY_VAR);
    let env_identity = env_identity_os.as_deref().and_then(|s| s.to_str());
    let cli_identity = match identity {
        Some(p) if env_identity_os.as_deref() == Some(p.as_os_str()) && env_identity.is_some() => {
            None
        }
        other => other,
    };

    let env_signers = std::env::var_os(signing::ENVLOCK_ALLOWED_SIGNERS_VAR);

    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    let mut stderr_lock = stderr.lock();
    let explicit_signers =
        parse_explicit_signers(verify_signers, env_signers.as_deref(), &mut stderr_lock)?;
    run_in_with_env(
        repo_root,
        home_dir.as_deref(),
        config_dir.as_deref(),
        None,
        env_identity,
        env,
        cli_identity,
        force,
        explicit_signers.as_ref(),
        &mut stdin_lock,
        &mut stdout_lock,
        &mut stderr_lock,
    )
}

/// Deterministic, dependency-injected `unlock` handler accepting explicit
/// `home_dir` and `config_dir` paths (ignoring process `ENVLOCK_IDENTITY`)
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
    let stdout = io::stdout();
    let stderr = io::stderr();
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
        None,
        &mut stdin_lock,
        &mut stdout_lock,
        &mut stderr_lock,
    )
}

/// Deterministic, testable implementation of `envlock unlock` accepting explicit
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
        repo_root, home_dir, config_dir, config_dir, None, env, identity, force, None, reader,
        stdout, stderr,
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
        None,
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
    explicit_signers: Option<&BTreeSet<String>>,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<()> {
    let config = EnvlockConfig::load_from_dir(repo_root)?;
    let profile = config.profile(env)?;
    let paths = config.resolve_env_profile(repo_root, env)?;

    // Refuse symlinks and paths escaping the repository boundary.
    let signature_path = signing::signature_path(&paths.encrypted);
    crypto::ensure_path_within_repo(repo_root, &paths.encrypted)?;
    crypto::ensure_path_within_repo(repo_root, &signature_path)?;
    crypto::ensure_path_within_repo(repo_root, &paths.file)?;
    // Refuse writing decrypted plaintext secrets in a Git repo with an unsafe `.gitignore` (`INV-SEC-06`).
    git::verify_gitignore_protects_file(repo_root, &profile.file)?;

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
            "{} `.envlock.toml` paths for environment `{env}` diverge from locally pinned paths:",
            "warning:".yellow().bold()
        )?;
        for change in &path_changes {
            writeln!(stderr, "  - {change}")?;
        }
        if force {
            bail!(
                "refusing to unlock `{env}` with `--force` because `.envlock.toml` paths diverged from locally pinned paths; inspect `.envlock.toml` and run `envlock trust --env {env}`"
            );
        }
        write!(
            writer,
            "Accept changed paths in `.envlock.toml` for environment '{env}' and continue unlock? [y/N]: "
        )?;
        writer.flush()?;

        let mut answer = String::new();
        let read_bytes = reader.read_line(&mut answer)?;
        let normalized = answer.trim().to_ascii_lowercase();
        if read_bytes == 0 || (normalized != "y" && normalized != "yes") {
            bail!(
                "aborted — `.envlock.toml` paths for environment `{env}` diverged from pinned paths (inspect `.envlock.toml` and run `envlock trust --env {env}`)"
            );
        }
    }

    let ciphertext = match fs::read(&paths.encrypted) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(anyhow!(
                "encrypted environment file `{}` not found — run `envlock lock` first",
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
    let ciphertext = match effective_signers(
        repo_root,
        &config,
        env,
        &signature_path,
        explicit_signers,
        trust_config_dir,
        stderr,
    )? {
        Some(allowed) => {
            let signature = match fs::read(&signature_path) {
                Ok(bytes) => bytes,
                Err(err) if err.kind() == io::ErrorKind::NotFound => bail!(
                    "refusing to unlock `{env}`: a signature is required but `{}` is missing (ask an allowed signer to run `envlock lock --env {env} --sign`)",
                    signature_path.display()
                ),
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to read signature `{}`", signature_path.display())
                    });
                }
            };
            let ciphertext = signing::canonical_ciphertext(&ciphertext);
            let signer = signing::verify_detached(&signature, &ciphertext, env, &allowed)
                .with_context(|| {
                    format!(
                        "refusing to unlock `{env}`: signature verification failed for `{}`",
                        paths.encrypted.display()
                    )
                })?;
            writeln!(writer, "Verified signature for `{env}` by {signer}")?;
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

    if let Ok(meta) = fs::symlink_metadata(&paths.file) {
        if meta.file_type().is_symlink() {
            return Err(crypto::CryptoError::SymlinkNotAllowed(paths.file).into());
        }
        if meta.is_dir() {
            return Err(anyhow!(
                "target path `{}` is a directory, not a file",
                paths.file.display()
            ));
        }
        let existing = Zeroizing::new(fs::read(&paths.file).with_context(|| {
            format!(
                "failed to read existing plaintext file `{}`",
                paths.file.display()
            )
        })?);
        if existing.as_slice() == decrypted.as_slice() {
            // Re-apply restrictive permissions (`0o600` on Unix) even when content matches.
            crypto::write_secret_file(&paths.file, &decrypted).with_context(|| {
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
            return Ok(());
        }

        if !force {
            writeln!(
                stderr,
                "warning: local `{}` has differing contents and will be overwritten",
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

    crypto::write_secret_file(&paths.file, &decrypted).with_context(|| {
        format!(
            "failed to write decrypted secrets to `{}`",
            paths.file.display()
        )
    })?;

    writeln!(writer, "Unlocked `{env}` -> `{}`", paths.file.display())?;
    Ok(())
}

/// Parse `--verify-signer` flags, else the comma-separated
/// `ENVLOCK_ALLOWED_SIGNERS` value, into an explicit allowlist. Any malformed
/// entry is an error so a typo can never weaken verification.
fn parse_explicit_signers(
    cli_signers: &[String],
    env_signers: Option<&OsStr>,
    stderr: &mut dyn Write,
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
    let var = signing::ENVLOCK_ALLOWED_SIGNERS_VAR;
    let text = raw
        .to_str()
        .ok_or_else(|| anyhow!("`{var}` is not valid UTF-8"))?;
    if text.trim().is_empty() {
        writeln!(
            stderr,
            "{} `{var}` is set but empty, so it enforces no signer",
            "warning:".yellow().bold()
        )?;
        return Ok(None);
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
/// Out-of-repo sources always win. Keys from `.envlock.toml` are consulted only
/// when nothing outside the repository demands a signature, because an attacker
/// with push access controls that file.
fn effective_signers(
    repo_root: &Path,
    config: &EnvlockConfig,
    env: &str,
    signature_path: &Path,
    explicit_signers: Option<&BTreeSet<String>>,
    trust_config_dir: Option<&Path>,
    stderr: &mut dyn Write,
) -> Result<Option<BTreeSet<String>>> {
    if let Some(signers) = explicit_signers {
        return Ok(Some(signers.clone()));
    }

    let policy = trust::load_signer_policy(repo_root, env, trust_config_dir)
        .context("failed to load signer policy from local trust store")?;
    if !policy.allowed_signers.is_empty() {
        return Ok(Some(policy.allowed_signers));
    }
    if policy.require_signature {
        if policy.trusted_recipients.is_empty() {
            bail!(
                "refusing to unlock `{env}`: a signature is required but no signer is trusted locally (run `envlock trust --env {env} --allow-signer <ALIAS_OR_FP>`)"
            );
        }
        return Ok(Some(policy.trusted_recipients));
    }

    let signature_present = fs::symlink_metadata(signature_path).is_ok();
    if !config.profile(env)?.sign && !signature_present {
        return Ok(None);
    }
    if !policy.trusted_recipients.is_empty() {
        return Ok(Some(policy.trusted_recipients));
    }

    writeln!(
        stderr,
        "{} no local signer policy for `{env}`; checking the signature against recipients in `.envlock.toml` only (pass `--verify-signer` or run `envlock trust --env {env} --allow-signer <ALIAS_OR_FP>`)",
        "warning:".yellow().bold()
    )?;
    let signers = config
        .resolve_env_recipient_keys(env)?
        .iter()
        .map(|(_, key)| crypto::compute_fingerprint(key))
        .collect::<Result<_, _>>()
        .context("invalid recipient key in `.envlock.toml`")?;
    Ok(Some(signers))
}

#[cfg(test)]
mod tests {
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

        let mut cfg = EnvlockConfig::default();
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

        // Also test Step 5 (<config_dir>/envlock/key.txt) via run_in_with_home
        fs::remove_file(dir.path().join(".env")).expect("remove .env");
        let cfg_dir = TempDir::new().expect("cfg_dir");
        let envlock_cfg = cfg_dir.path().join("envlock");
        fs::create_dir_all(&envlock_cfg).expect("mkdir");
        fs::write(envlock_cfg.join("key.txt"), id.to_string().expose_secret())
            .expect("write config key");

        run_in_with_home(dir.path(), None, Some(cfg_dir.path()), "dev", None, false)
            .expect("unlock via config_dir/envlock/key.txt");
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

        // Mutate profile.file in .envlock.toml from `.env` to `.env.hijacked`.
        let mut cfg = EnvlockConfig::load_from_dir(dir.path()).expect("load");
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
        assert!(err_force.to_string().contains("envlock trust"));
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
