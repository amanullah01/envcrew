//! `envlock` — commit encrypted `.env` secrets to Git using your team's
//! GitHub SSH keys. Zero cloud, zero config.

pub mod cli;
pub mod commands;
pub mod config;
pub mod crypto;
pub mod diff;
pub mod env_parser;
pub mod git;
pub mod github;
pub mod trust;

use anyhow::Result;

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
        } => commands::init::run(env, hook, name, key, yes),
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
        } => commands::lock::run_with_trust_options(
            &env,
            yes,
            &trust_fingerprints,
            keep_inline_comments,
        ),
        Commands::Trust {
            env,
            status,
            revoke,
            yes,
        } => commands::trust::run(&env, status, revoke.as_deref(), yes),
        Commands::Unlock {
            env,
            identity,
            force,
        } => commands::unlock::run(&env, identity.as_deref(), force),
        Commands::Check { env, ci } => commands::check::run(env, ci),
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
