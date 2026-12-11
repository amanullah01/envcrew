//! Handler for `envlock check [--env <ENV>] [--ci]` (`FEAT-08`).
//!
//! Compares keys between `.env.example` and `.env` (or the target environment's
//! configured/default files) 100% offline (`INV-SEC-03`), never printing
//! secret values (`INV-SEC-08`).

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};

use crate::config::{ConfigError, EnvProfile, EnvlockConfig};
use crate::crypto;
use crate::diff;

/// Reserved env names whose default suffixes collide with `.env.enc` / `.env.example`.
const RESERVED_ENV_NAMES: [&str; 2] = ["enc", "example"];

/// Execute `envlock check` against the current working directory.
pub fn run(env: String, ci: bool) -> Result<()> {
    let repo_root =
        std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&repo_root, &env, ci)
}

/// Execute `envlock check` inside `repo_root`, writing output to `stdout`.
pub fn run_in(repo_root: &Path, env: &str, ci: bool) -> Result<()> {
    let use_color = !ci && std::env::var_os("NO_COLOR").is_none() && io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    run_in_with_writer(repo_root, env, use_color, &mut stdout)
}

/// Execute `envlock check` inside `repo_root` with explicit color gating and writer.
pub fn run_in_with_writer<W: Write>(
    repo_root: &Path,
    env: &str,
    use_color: bool,
    out: &mut W,
) -> Result<()> {
    let config_path = EnvlockConfig::path_in(repo_root);
    crypto::ensure_path_within_repo(repo_root, &config_path)
        .context("unsafe `.envlock.toml` path")?;

    let (env_path, example_path) = resolve_check_paths(repo_root, env)?;

    let example_label = display_rel(repo_root, &example_path);
    let env_label = display_rel(repo_root, &env_path);

    crypto::ensure_path_within_repo(repo_root, &example_path)
        .with_context(|| format!("unsafe example file path `{example_label}`"))?;
    crypto::ensure_path_within_repo(repo_root, &env_path)
        .with_context(|| format!("unsafe env file path `{env_label}`"))?;

    let example_content = read_utf8_file(&example_path, &example_label)?;
    let env_content = read_utf8_file(&env_path, &env_label)?;

    let report = diff::compute_drift_with_labels(
        &example_label,
        &example_content,
        &env_label,
        &env_content,
    )?;

    writeln!(
        out,
        "{}",
        report.format_report(&example_label, &env_label, use_color)
    )
    .context("failed to write drift report")?;

    if report.is_clean() {
        Ok(())
    } else {
        bail!(
            "environment `{env}` has key drift ({} missing, {} extra)",
            report.missing_keys.len(),
            report.extra_keys.len()
        );
    }
}

fn resolve_check_paths(repo_root: &Path, env: &str) -> Result<(PathBuf, PathBuf)> {
    match EnvlockConfig::load_from_dir(repo_root) {
        Ok(config) => {
            let paths = config
                .resolve_env_profile(repo_root, env)
                .with_context(|| {
                    format!("failed to resolve environment `{env}` from `.envlock.toml`")
                })?;
            let example_path = resolve_example_path(repo_root, env, paths.example);
            Ok((paths.file, example_path))
        }
        Err(ConfigError::NotFound(_)) => {
            validate_env_name(env)?;
            let profile = EnvProfile::for_env(env);
            let env_path = repo_root.join(&profile.file);
            let example_path =
                resolve_example_path(repo_root, env, profile.example.map(|p| repo_root.join(p)));
            Ok((env_path, example_path))
        }
        Err(err) => Err(err).context("failed to load `.envlock.toml`"),
    }
}

fn resolve_example_path(repo_root: &Path, env: &str, configured: Option<PathBuf>) -> PathBuf {
    match configured {
        Some(path) => path,
        None => {
            let named = repo_root.join(format!(".env.{env}.example"));
            if fs::symlink_metadata(&named).is_ok() {
                named
            } else {
                repo_root.join(".env.example")
            }
        }
    }
}

fn validate_env_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && !RESERVED_ENV_NAMES.contains(&name)
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(ConfigError::InvalidEnvName(name.to_string()).into())
    }
}

fn display_rel(repo_root: &Path, path: &Path) -> String {
    path.strip_prefix(repo_root)
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn read_utf8_file(path: &Path, label: &str) -> Result<String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            bail!("required file `{label}` not found");
        }
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read `{label}`"));
        }
    };

    String::from_utf8(bytes).map_err(|_| anyhow!("`{label}` is not valid UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn tc_08_01_clean_check_without_config_and_crlf_env() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join(".env.example"), "DB_URL=\nAPI_KEY=\n").expect("write example");
        fs::write(
            dir.path().join(".env"),
            "DB_URL=postgres://user:pw@localhost/db\r\nAPI_KEY=secret_123\r\n",
        )
        .expect("write env");

        let mut out = Vec::new();
        run_in_with_writer(dir.path(), "dev", false, &mut out).expect("clean check succeeds");
        let rendered = String::from_utf8(out).expect("utf8");
        assert!(rendered.contains("in sync"));
        assert!(!rendered.contains("secret_123"));
        assert!(!rendered.contains("\x1b["));
    }

    #[test]
    fn tc_08_02_drift_returns_error_and_reports_keys_without_secrets() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join(".env.example"),
            "DATABASE_URL=\nSTRIPE_KEY=\n",
        )
        .expect("write example");
        fs::write(
            dir.path().join(".env"),
            "DATABASE_URL=secret_db\nLOCAL_DEBUG=top_secret_val\n",
        )
        .expect("write env");

        let mut out = Vec::new();
        let err = run_in_with_writer(dir.path(), "dev", true, &mut out)
            .expect_err("drift must fail with error");
        assert!(err.to_string().contains("1 missing, 1 extra"));

        let rendered = String::from_utf8(out).expect("utf8");
        assert!(rendered.contains("\x1b[31m"));
        assert!(rendered.contains("\x1b[33m"));
        assert!(rendered.contains("- STRIPE_KEY"));
        assert!(rendered.contains("+ LOCAL_DEBUG"));
        assert!(!rendered.contains("top_secret_val"));
        assert!(!rendered.contains("secret_db"));
    }

    #[test]
    fn tc_08_03_named_env_falls_back_from_env_specific_example_to_default_example() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join(".env.example"), "SHARED_KEY=\n").expect("write .env.example");
        fs::write(dir.path().join(".env.prod"), "SHARED_KEY=prod_secret\n")
            .expect("write .env.prod");

        let mut out = Vec::new();
        run_in_with_writer(dir.path(), "prod", false, &mut out)
            .expect("prod should fall back to .env.example");
        let rendered = String::from_utf8(out).expect("utf8");
        assert!(rendered.contains(".env.prod"));
        assert!(rendered.contains(".env.example"));

        // If .env.prod.example exists, it takes precedence over .env.example.
        fs::write(
            dir.path().join(".env.prod.example"),
            "SHARED_KEY=\nPROD_ONLY=\n",
        )
        .expect("write .env.prod.example");
        let mut out2 = Vec::new();
        let err = run_in_with_writer(dir.path(), "prod", false, &mut out2)
            .expect_err("missing PROD_ONLY should fail");
        assert!(err.to_string().contains("1 missing, 0 extra"));
        let rendered2 = String::from_utf8(out2).expect("utf8");
        assert!(rendered2.contains("- PROD_ONLY"));
        assert!(rendered2.contains(".env.prod.example"));
    }

    #[test]
    fn respects_envlock_toml_profiles_and_rejects_unknown_env() {
        let dir = TempDir::new().expect("tempdir");
        let config_toml = r#"version = 1

[recipients]
alice = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.staging]
file = ".env.staging"
encrypted = ".env.staging.enc"
example = ".env.staging.example"
recipients = ["alice"]
"#;
        fs::write(dir.path().join(".envlock.toml"), config_toml).expect("write config");
        fs::write(dir.path().join(".env.staging.example"), "API_URL=\n").expect("write example");
        fs::write(
            dir.path().join(".env.staging"),
            "API_URL=https://staging.example.com\n",
        )
        .expect("write env");

        let mut out = Vec::new();
        run_in_with_writer(dir.path(), "staging", false, &mut out)
            .expect("configured staging env should pass");

        let mut out_err = Vec::new();
        let err = run_in_with_writer(dir.path(), "prod", false, &mut out_err)
            .expect_err("undefined env in .envlock.toml must fail");
        assert!(err.to_string().contains("failed to resolve environment"));
    }

    #[test]
    fn rejects_invalid_env_name_and_missing_files() {
        let dir = TempDir::new().expect("tempdir");
        let mut out = Vec::new();

        let err_env = run_in_with_writer(dir.path(), "../evil", false, &mut out)
            .expect_err("invalid env name must fail");
        assert!(err_env.to_string().contains("invalid environment name"));

        let err_missing = run_in_with_writer(dir.path(), "dev", false, &mut out)
            .expect_err("missing .env.example must fail");
        assert!(err_missing.to_string().contains("not found"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_env_or_example_files() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().expect("tempdir");
        let outside = TempDir::new().expect("outside");
        let secret_target = outside.path().join("outside.env");
        fs::write(&secret_target, "KEY=secret\n").expect("write outside");
        fs::write(dir.path().join(".env.example"), "KEY=\n").expect("write example");
        symlink(&secret_target, dir.path().join(".env")).expect("symlink");

        let mut out = Vec::new();
        let err = run_in_with_writer(dir.path(), "dev", false, &mut out)
            .expect_err("symlinked .env must be rejected");
        assert!(err.to_string().contains("unsafe env file path"));
    }
}
