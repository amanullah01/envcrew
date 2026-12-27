//! `envcrew` — commit encrypted `.env` secrets to Git using your team's
//! GitHub SSH keys. Zero cloud, zero config.
//!
//! This crate is the library behind the `envcrew` command-line tool. For
//! installation, CLI usage, the `.envcrew.toml` reference and the security
//! model, see the [GitHub repository](https://github.com/amanullah01/envcrew)
//! and its [README](https://github.com/amanullah01/envcrew#readme).
//!
//! Install the CLI with `cargo install envcrew`.

pub mod cli;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod diff;
pub mod env_parser;
mod fs_util;
pub mod git;
pub mod git_config;
pub mod git_index;
pub mod github;
pub mod gitignore;
pub mod scan;
pub mod signing;
pub mod trust;

use anyhow::Result;

/// Upgrade steps, named in errors about files made by a newer `envcrew`.
pub const UPGRADE_GUIDE_URL: &str =
    "https://github.com/amanullah01/envcrew/blob/main/docs/GUIDE.md#12-upgrading-to-a-new-version";

use crate::cli::{Cli, Commands};

/// Dispatch a parsed CLI invocation to its command handler.
pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Init {
            env,
            hook,
            name,
            key,
            yes,
            new_repo_id,
        } => commands::init::run_with_new_repo_id(env, hook, name, key, yes, new_repo_id),
        Commands::Add {
            target,
            env,
            name,
            yes,
            all_keys,
        } => commands::add::run_with_options(target, env, name, yes, all_keys),
        Commands::Remove { alias, env, all } => commands::remove::run(alias, env, all),
        Commands::Lock {
            env,
            yes,
            trust_fingerprints,
            keep_inline_comments,
            strip_comments,
            sign,
            identity,
            file,
        } => commands::lock::run_with_signing_options(
            &env,
            yes,
            &trust_fingerprints,
            commands::lock::ExampleOptions {
                keep_inline_comments,
                strip_comments,
            },
            commands::lock::SigningOptions {
                sign,
                identity: identity.as_deref(),
                expected_file: file.as_deref(),
            },
        ),
        Commands::Trust {
            env,
            status,
            revoke,
            require_signature,
            allow_signers,
            allow_unsigned,
            yes,
            reset_version,
        } => commands::trust::run_with_options(
            &env,
            status,
            revoke.as_deref(),
            yes,
            reset_version,
            commands::trust::SignerPolicyUpdate {
                require_signature,
                allow_signers: &allow_signers,
                allow_unsigned,
            },
        ),
        Commands::Unlock {
            env,
            identity,
            force,
            verify_signers,
            file,
            allow_older,
        } => commands::unlock::run_with_options(
            &env,
            identity.as_deref(),
            force,
            allow_older,
            &verify_signers,
            file.as_deref(),
        ),
        Commands::Check { env, ci } => commands::check::run(env, ci),
        Commands::Scan { env, staged, ci } => commands::scan::run(env, staged, ci),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigError;
    use tempfile::TempDir;

    #[test]
    fn unimplemented_commands_return_error() {
        let dir = TempDir::new().expect("tempdir");
        let err = commands::lock::run_in(dir.path(), "dev").expect_err("missing config");
        assert!(matches!(
            err.downcast_ref::<ConfigError>(),
            Some(ConfigError::NotFound(_))
        ));
    }
}
