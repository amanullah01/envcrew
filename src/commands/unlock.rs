//! `envlock unlock` — offline decryption via the 5-step private identity chain,
//! overwrite guard, and restrictive `0o600` secret file output (`FEAT-07` / `TASK-07-02`).

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::{anyhow, Context, Result};

use crate::config::EnvlockConfig;
use crate::crypto;
use crate::git;
use zeroize::Zeroizing;

/// Execute `envlock unlock [--env <ENV>] [--identity <PATH>] [--force]` in the
/// current working directory.
pub fn run(env: &str, identity: Option<&Path>, force: bool) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&cwd, env, identity, force)
}

/// Execute `envlock unlock` relative to `repo_root` using the OS home and config
/// directories and `ENVLOCK_IDENTITY` for fallback identity discovery.
pub fn run_in(repo_root: &Path, env: &str, identity: Option<&Path>, force: bool) -> Result<()> {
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

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    run_in_with_env(
        repo_root,
        home_dir.as_deref(),
        config_dir.as_deref(),
        env_identity,
        env,
        cli_identity,
        force,
        &mut stdin_lock,
        &mut stdout_lock,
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
    let mut stdin_lock = stdin.lock();
    let mut stdout_lock = stdout.lock();
    run_in_with_env(
        repo_root,
        home_dir,
        config_dir,
        None,
        env,
        identity,
        force,
        &mut stdin_lock,
        &mut stdout_lock,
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
    run_in_with_env(
        repo_root, home_dir, config_dir, None, env, identity, force, reader, writer,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_in_with_env(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    env_identity: Option<&str>,
    env: &str,
    cli_identity: Option<&Path>,
    force: bool,
    reader: &mut dyn BufRead,
    writer: &mut dyn Write,
) -> Result<()> {
    let config = EnvlockConfig::load_from_dir(repo_root)?;
    let profile = config.profile(env)?;
    let paths = config.resolve_env_profile(repo_root, env)?;

    // Refuse symlinks and paths escaping the repository boundary.
    crypto::ensure_path_within_repo(repo_root, &paths.encrypted)?;
    crypto::ensure_path_within_repo(repo_root, &paths.file)?;
    // Refuse writing decrypted plaintext secrets in a Git repo with an unsafe `.gitignore` (`INV-SEC-06`).
    git::verify_gitignore_protects_file(repo_root, &profile.file)?;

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
            eprintln!(
                "warning: local `{}` has differing contents and will be overwritten",
                paths.file.display()
            );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::lock;
    use age::secrecy::ExposeSecret;
    use std::io::Cursor;
    use tempfile::TempDir;

    fn setup_locked_repo() -> (TempDir, age::x25519::Identity, Vec<u8>) {
        let dir = TempDir::new().expect("tempdir");
        let id = age::x25519::Identity::generate();
        let pub_key = id.to_public().to_string();

        let mut cfg = EnvlockConfig::default();
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");

        let raw_env = b"# Local secrets\nAPI_KEY=secret_value_abc\n".to_vec();
        fs::write(dir.path().join(".env"), &raw_env).expect("write .env");
        let cfg_dir = TempDir::new().expect("cfg tempdir");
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
}
