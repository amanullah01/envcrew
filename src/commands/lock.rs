//! `envlock lock` — strictly offline multi-recipient encryption and lossless
//! `.env.example` synchronization (`FEAT-07` / `TASK-07-01`).

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{anyhow, Context, Result};

use crate::config::EnvlockConfig;
use crate::crypto;
use crate::env_parser;
use crate::git;

/// Execute `envlock lock [--env <ENV>]` in the current working directory.
pub fn run(env: &str) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&cwd, env)
}

/// Execute `envlock lock` relative to `repo_root` (100% offline, `INV-SEC-03`).
pub fn run_in(repo_root: &Path, env: &str) -> Result<()> {
    let config = EnvlockConfig::load_from_dir(repo_root)?;
    let paths = config.resolve_env_profile(repo_root, env)?;
    let recipient_pairs = config.resolve_env_recipient_keys(env)?;

    let mut recipient_keys = Vec::with_capacity(recipient_pairs.len());
    for (alias, key) in recipient_pairs {
        crypto::parse_recipient(&key).with_context(|| {
            format!("invalid pinned recipient key for `{alias}` in `.envlock.toml`")
        })?;
        recipient_keys.push(key);
    }

    // Refuse symlinks and paths escaping the repository boundary.
    crypto::ensure_path_within_repo(repo_root, &paths.file)?;
    crypto::ensure_path_within_repo(repo_root, &paths.encrypted)?;
    if let Some(ref example_path) = paths.example {
        crypto::ensure_path_within_repo(repo_root, example_path)?;
    }
    // Refuse reading/locking plaintext secrets in a Git repo with an unsafe `.gitignore` (`INV-SEC-06`).
    git::verify_gitignore_protects_secrets(repo_root)?;

    let plaintext = match fs::read(&paths.file) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(anyhow!(
                "plaintext environment file `{}` not found — create it or run `envlock unlock` first",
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

    // Generate `.env.example` before writing `.env.enc` so syntax errors abort cleanly.
    let example_text = if paths.example.is_some() {
        let utf8 = std::str::from_utf8(&plaintext).map_err(|_| {
            anyhow!(
                "plaintext file `{}` is not valid UTF-8 (cannot generate `.env.example`)",
                paths.file.display()
            )
        })?;
        let generated = env_parser::generate_example(utf8).with_context(|| {
            format!(
                "failed to parse `{}` for `.env.example` synchronization",
                paths.file.display()
            )
        })?;
        Some(generated)
    } else {
        None
    };

    let armored = crypto::encrypt_armored(&plaintext, &recipient_keys)
        .context("failed to encrypt environment secrets")?;
    if armored.as_bytes().contains(&b'\r') {
        return Err(anyhow!(
            "internal error: encrypted output for `{}` contained carriage returns",
            paths.encrypted.display()
        ));
    }

    write_lf_atomic(&paths.encrypted, armored.as_bytes()).with_context(|| {
        format!(
            "failed to write encrypted file `{}`",
            paths.encrypted.display()
        )
    })?;

    if let (Some(ref example_path), Some(ref example)) = (&paths.example, &example_text) {
        if example.as_bytes().contains(&b'\r') {
            return Err(anyhow!(
                "internal error: generated example for `{}` contained carriage returns",
                example_path.display()
            ));
        }
        write_lf_atomic(example_path, example.as_bytes()).with_context(|| {
            format!("failed to write example file `{}`", example_path.display())
        })?;
    }

    let recipient_count = recipient_keys.len();
    let noun = if recipient_count == 1 {
        "recipient"
    } else {
        "recipients"
    };
    println!(
        "Locked `{env}` -> `{}` ({recipient_count} {noun})",
        paths.encrypted.display()
    );
    if let Some(ref example_path) = paths.example {
        println!("Synced example -> `{}`", example_path.display());
    }

    Ok(())
}

/// Atomically write `contents` to `target` via a sibling `.tmp` file + `sync_all` + `rename`,
/// refusing symlinks on both the target and temporary file.
fn write_lf_atomic(target: &Path, contents: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!(
                "refusing to write through symlink `{}`",
                target.display()
            ));
        }
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow!("invalid target filename `{}`", target.display()))?;
    let tmp = target.with_file_name(format!("{file_name}.tmp"));

    if let Ok(meta) = fs::symlink_metadata(&tmp) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!(
                "refusing to write through symlinked temp file `{}`",
                tmp.display()
            ));
        }
        fs::remove_file(&tmp)?;
    }

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    if let Err(err) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(file);

    if let Err(err) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigError;
    use tempfile::TempDir;

    fn setup_age_repo() -> (TempDir, age::x25519::Identity) {
        let dir = TempDir::new().expect("tempdir");
        let id = age::x25519::Identity::generate();
        let pub_key = id.to_public().to_string();

        let mut cfg = EnvlockConfig::default();
        cfg.upsert_recipient("dev", "alice", &pub_key)
            .expect("upsert");
        cfg.save_to_dir(dir.path()).expect("save");
        (dir, id)
    }

    #[test]
    fn lock_fails_when_config_missing() {
        let dir = TempDir::new().expect("tempdir");
        let err = run_in(dir.path(), "dev").expect_err("missing config must fail");
        assert!(err.downcast_ref::<ConfigError>().is_some());
        assert!(matches!(
            err.downcast_ref::<ConfigError>(),
            Some(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn lock_fails_when_zero_recipients_configured() {
        let dir = TempDir::new().expect("tempdir");
        let mut cfg = EnvlockConfig::default();
        cfg.env
            .insert("dev".to_string(), crate::config::EnvProfile::for_env("dev"));
        cfg.save_to_dir(dir.path()).expect("save");
        fs::write(dir.path().join(".env"), "KEY=val\n").expect("write .env");

        let err = run_in(dir.path(), "dev").expect_err("0 recipients must fail");
        assert!(matches!(
            err.downcast_ref::<ConfigError>(),
            Some(ConfigError::NoRecipientsConfigured(ref e)) if e == "dev"
        ));
        assert!(!dir.path().join(".env.enc").exists());
    }

    #[test]
    fn lock_encrypts_crlf_env_and_writes_lf_enc_and_example() {
        let (dir, id) = setup_age_repo();
        let raw_env = b"# App config\r\nexport DATABASE_URL=postgres://user:super_secret_pw@db/app\r\nAPI_KEY=\"my_secret_123\" # prod token\r\n";
        fs::write(dir.path().join(".env"), raw_env).expect("write crlf .env");

        run_in(dir.path(), "dev").expect("lock succeeds");

        let enc_bytes = fs::read(dir.path().join(".env.enc")).expect("read .env.enc");
        assert!(!enc_bytes.contains(&b'\r'), ".env.enc must be strictly LF");

        let example = fs::read_to_string(dir.path().join(".env.example")).expect("read example");
        assert!(!example.contains('\r'), ".env.example must be strictly LF");
        assert!(!example.contains("super_secret_pw"));
        assert!(!example.contains("my_secret_123"));
        assert_eq!(
            example,
            "# App config\nexport DATABASE_URL=\nAPI_KEY= # prod token\n"
        );

        let decrypted = crypto::decrypt_bytes(&enc_bytes, &id).expect("decrypt");
        assert_eq!(decrypted, raw_env);
    }

    #[test]
    fn lock_non_utf8_env_fails_without_leaking_bytes_when_example_enabled() {
        let (dir, _id) = setup_age_repo();
        fs::write(dir.path().join(".env"), b"SECRET=\xff\xfe\xfd\n").expect("write binary .env");

        let err = run_in(dir.path(), "dev").expect_err("non-utf8 must fail");
        assert!(err.to_string().contains("UTF-8"));
        assert!(!dir.path().join(".env.enc").exists());
    }

    #[cfg(unix)]
    #[test]
    fn lock_refuses_symlinked_env_and_example_files() {
        use std::os::unix::fs::symlink;

        let (dir, _id) = setup_age_repo();
        let outside = TempDir::new().expect("outside");
        let outside_env = outside.path().join("secret.env");
        fs::write(&outside_env, "KEY=secret\n").expect("write outside");

        symlink(&outside_env, dir.path().join(".env")).expect("symlink .env");
        let err = run_in(dir.path(), "dev").expect_err("symlinked .env must fail");
        assert!(err.to_string().contains("symlink"));
    }
}
