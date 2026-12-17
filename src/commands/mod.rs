//! CLI subcommand orchestration handlers (`FEAT-05`..`FEAT-08`).

pub mod add;
pub mod check;
pub mod init;
pub mod lock;
pub mod remove;
pub mod trust;
pub mod unlock;

use std::path::Path;

use anyhow::{bail, Result};

use crate::config::EnvProfile;
use crate::trust::normalize_rel_path;

/// Check `file` from `.envlock.toml` against `--file`, or against the default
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
            "refusing to {action} `{env}`: `.envlock.toml` uses `{}`, not the expected `{}` (if that is correct, pass `--file {}`)",
            file.display(),
            expected.display(),
            file.display()
        );
    }
    Ok(())
}
