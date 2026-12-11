//! `envlock remove` command handler (`FEAT-06`, `TC-06-04`).
//!
//! Removes a recipient alias from one environment (or `--all` environments) in
//! `.envlock.toml`, prints confirmation to `stdout`, and always prints the
//! mandatory high-visibility security warning to `stderr` covering both
//! immediate re-encryption (`envlock lock`) and secret rotation (`RSK-01`).

use std::io::{self, Write};
use std::path::Path;

use anyhow::{Context, Result};
use owo_colors::OwoColorize;

use crate::config::EnvlockConfig;

/// Entrypoint called by CLI dispatch (`src/lib.rs`).
pub fn run(alias: String, env: String, all: bool) -> Result<()> {
    let repo_root =
        std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&repo_root, &alias, &env, all)
}

/// Execute `envlock remove` rooted at `repo_root` using process `stdout` and `stderr`.
pub fn run_in(repo_root: &Path, alias: &str, env: &str, all: bool) -> Result<()> {
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    run_in_with_io(repo_root, alias, env, all, &mut stdout, &mut stderr)
}

/// Deterministic, testable implementation of `envlock remove` accepting injected output writers.
pub fn run_in_with_io<W: Write, E: Write>(
    repo_root: &Path,
    alias: &str,
    env: &str,
    all: bool,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    let mut config = EnvlockConfig::load_from_dir(repo_root)?;
    config.remove_recipient(alias, env, all)?;
    config.save_to_dir(repo_root)?;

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

    let lock_cmd = if all || env == "dev" {
        "envlock lock".to_string()
    } else {
        format!("envlock lock --env {env}")
    };

    writeln!(stderr)?;
    writeln!(
        stderr,
        "{} {}",
        "SECURITY WARNING:".red().bold(),
        format!("`{alias}` was removed from `.envlock.toml`, but existing encrypted files and Git history still contain prior secrets.")
            .yellow()
            .bold()
    )?;
    writeln!(
        stderr,
        "  {} Run `{}` immediately to re-encrypt without `{alias}`.",
        "1.".red().bold(),
        lock_cmd.yellow().bold()
    )?;
    writeln!(
        stderr,
        "  {} Rotate all sensitive credentials `{alias}` previously had access to (historical `.env.enc` commits remain in Git history).",
        "2.".red().bold(),
        alias = alias
    )?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn remove_updates_config_and_emits_mandatory_warnings() {
        let dir = TempDir::new().expect("tempdir");
        let mut cfg = EnvlockConfig::default();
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

        let after_single = EnvlockConfig::load_from_dir(dir.path()).expect("load");
        assert!(!after_single.env["dev"]
            .recipients
            .contains(&"bob".to_string()));
        assert!(after_single.recipients.contains_key("bob"));

        let stdout_str = String::from_utf8(out).expect("utf8");
        let stderr_str = String::from_utf8(err).expect("utf8");
        assert!(stdout_str.contains("bob"));
        assert!(stderr_str.contains("envlock lock"));
        assert!(stderr_str.to_ascii_lowercase().contains("rotate"));
        assert!(stderr_str.contains("Git history"));

        let mut out_all = Vec::new();
        let mut err_all = Vec::new();
        run_in_with_io(dir.path(), "bob", "dev", true, &mut out_all, &mut err_all)
            .expect("remove --all");

        let after_all = EnvlockConfig::load_from_dir(dir.path()).expect("load");
        assert!(!after_all.recipients.contains_key("bob"));
        assert!(!after_all.env["prod"]
            .recipients
            .contains(&"bob".to_string()));
    }
}
