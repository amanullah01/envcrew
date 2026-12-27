//! Handler for `envcrew scan [--env <ENV>...] [--staged] [--ci]` (`FEAT-19`).
//!
//! Scans tracked or non-ignored files in-process for hardcoded secrets (`INV-SEC-03`,
//! `INV-SEC-04`, `INV-SEC-05`), printing warnings without secret values (`INV-SEC-08`)
//! and always exiting `0` when scanning succeeds (even when findings exist).

use std::io::{self, IsTerminal, Write};
use std::path::Path;

use anyhow::{Context, Result};

use crate::scan::{scan_repo, ScanOptions};

/// Execute `envcrew scan` against the current working directory.
pub fn run(envs: Vec<String>, staged: bool, ci: bool) -> Result<()> {
    let repo_root =
        std::env::current_dir().context("failed to determine current working directory")?;
    run_in(&repo_root, &envs, staged, ci)
}

/// Execute `envcrew scan` inside `repo_root`, writing output to `stdout`.
pub fn run_in(repo_root: &Path, envs: &[String], staged: bool, ci: bool) -> Result<()> {
    let use_color = !ci && std::env::var_os("NO_COLOR").is_none() && io::stdout().is_terminal();
    let mut stdout = io::stdout().lock();
    run_in_with_writer(repo_root, envs, staged, use_color, ci, &mut stdout)
}

/// Execute `envcrew scan` inside `repo_root` with explicit color gating, CI flag, and writer.
pub fn run_in_with_writer<W: Write>(
    repo_root: &Path,
    envs: &[String],
    staged: bool,
    use_color: bool,
    ci: bool,
    out: &mut W,
) -> Result<()> {
    let options = ScanOptions {
        envs: envs.to_vec(),
        staged,
    };
    let report = scan_repo(repo_root, &options)?;
    writeln!(out, "{}", report.format_report(use_color, ci))
        .context("failed to write scan report")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::ScanError;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn clean_directory_writes_ok_and_succeeds() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join("main.rs"), "fn main() {}\n").expect("write");

        let mut out = Vec::new();
        run_in_with_writer(dir.path(), &[], false, false, false, &mut out).expect("scan succeeds");
        let rendered = String::from_utf8(out).expect("utf8");
        assert_eq!(rendered, "ok: no hardcoded secrets found\n");
    }

    #[test]
    fn findings_still_return_ok_and_never_leak_secret_values() {
        let dir = TempDir::new().expect("tempdir");
        fs::write(
            dir.path().join(".env"),
            "STRIPE_KEY=sk_live_canary_value_999\n",
        )
        .expect("write env");
        fs::write(
            dir.path().join("app.js"),
            "const s = \"sk_live_canary_value_999\";\n",
        )
        .expect("write js");

        let envs = vec!["dev".to_string()];
        let mut out = Vec::new();
        run_in_with_writer(dir.path(), &envs, false, true, false, &mut out)
            .expect("warning-only scan must exit Ok even with findings");
        let rendered = String::from_utf8(out).expect("utf8");
        assert!(rendered.contains("warning:"));
        assert!(rendered.contains("app.js:1"));
        assert!(rendered.contains("STRIPE_KEY"));
        assert!(rendered.contains("(known value)"));
        assert!(!rendered.contains("sk_live_canary_value_999"));
        assert!(rendered.contains("\x1b["));

        let mut ci_out = Vec::new();
        run_in_with_writer(dir.path(), &envs, false, true, true, &mut ci_out)
            .expect("ci mode returns Ok with findings");
        let ci_rendered = String::from_utf8(ci_out).expect("utf8");
        assert!(ci_rendered.contains("app.js:1 STRIPE_KEY (known value)"));
        assert!(!ci_rendered.contains("\x1b["));
        assert!(!ci_rendered.contains("sk_live_canary_value_999"));
    }

    #[test]
    fn staged_outside_git_returns_scan_error() {
        let dir = TempDir::new().expect("tempdir");
        let mut out = Vec::new();
        let err = run_in_with_writer(dir.path(), &[], true, false, false, &mut out)
            .expect_err("--staged outside git must fail");
        assert!(matches!(
            err.downcast_ref::<ScanError>(),
            Some(ScanError::NotAGitRepository(_))
        ));
    }
}
