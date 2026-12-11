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

use anyhow::{bail, Result};

use crate::cli::{Cli, Commands};

/// Dispatch a parsed CLI invocation to its command handler.
///
/// Command handlers are implemented incrementally by later features
/// (`FEAT-05`..`FEAT-08`); until then each reports a clear error.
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
        } => commands::add::run(target, env, name, yes),
        Commands::Remove { alias, env, all } => commands::remove::run(alias, env, all),
        Commands::Lock { .. } => not_implemented("lock"),
        Commands::Unlock { .. } => not_implemented("unlock"),
        Commands::Check { .. } => not_implemented("check"),
    }
}

#[allow(dead_code)]
fn not_implemented(name: &str) -> Result<()> {
    bail!("the `{name}` command is not implemented yet")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unimplemented_commands_return_error() {
        let cli = Cli::try_parse_from_args(["envlock", "lock"]).expect("parse");
        let err = run(cli).expect_err("should not be implemented yet");
        assert!(err.to_string().contains("lock"));
    }
}
