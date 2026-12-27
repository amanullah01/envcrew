//! `clap` command-line definitions for `envcrew`.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "envcrew",
    version,
    about = "Commit encrypted .env secrets to Git using your team's GitHub SSH keys — zero cloud, zero config."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

impl Cli {
    /// Parse from an explicit argument iterator (used by tests).
    pub fn try_parse_from_args<I, T>(args: I) -> Result<Self, clap::Error>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        <Self as Parser>::try_parse_from(args)
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize envcrew in the current repository
    Init {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Install a Git pre-commit hook blocking plaintext .env commits
        #[arg(long)]
        hook: bool,
        /// Optional alias for the initial recipient
        #[arg(long)]
        name: Option<String>,
        /// Optional local public key (.pub file path or public key string)
        #[arg(long)]
        key: Option<String>,
        /// Skip interactive confirmation prompts
        #[arg(short, long)]
        yes: bool,
        /// Generate a new random repository ID in `.envcrew.toml` (for forks and template copies)
        #[arg(long)]
        new_repo_id: bool,
    },
    /// Add a recipient's public key (@github_user, .pub path, or raw key)
    Add {
        /// @username, path to .pub file, or public key string
        target: String,
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Custom alias for this recipient in .envcrew.toml
        #[arg(long)]
        name: Option<String>,
        /// Skip interactive fingerprint confirmation
        #[arg(short, long)]
        yes: bool,
        /// Pin all compatible keys when a target returns multiple keys
        #[arg(long)]
        all_keys: bool,
    },
    /// Remove a recipient's access from an environment (or all environments)
    Remove {
        /// Recipient alias in .envcrew.toml
        alias: String,
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Remove recipient across all environments and global `[recipients]` in `.envcrew.toml`
        #[arg(long)]
        all: bool,
    },
    /// Encrypt local .env into .env.enc and sync .env.example
    Lock {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Acknowledge non-key-injection prompts (e.g. external recipient removal); never auto-trusts unknown/changed fingerprints
        #[arg(short, long)]
        yes: bool,
        /// Explicitly trust specific new or rotated recipient SHA-256 fingerprint(s) non-interactively
        #[arg(long = "trust-fingerprint", value_name = "SHA256:...")]
        trust_fingerprints: Vec<String>,
        /// Retain inline `# comments` on variable assignments in `.env.example`
        #[arg(long)]
        keep_inline_comments: bool,
        /// Drop prose comments from `.env.example`, keeping only `# ---` / `## ` section headers; overrides `--keep-inline-comments` (also enabled by `strict_example = true` in `.envcrew.toml`)
        #[arg(long)]
        strip_comments: bool,
        /// Write a detached OpenSSH `SSHSIG` signature `<encrypted>.sig` (also enabled by `sign = true` in `.envcrew.toml`)
        #[arg(long)]
        sign: bool,
        /// `ssh-ed25519` private key used for signing (default: ENVCREW_IDENTITY, then ~/.ssh/id_ed25519)
        #[arg(short, long)]
        identity: Option<PathBuf>,
        /// Plaintext path `.envcrew.toml` must use (needed to sign a non-default path that is not pinned locally)
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
    },
    /// Inspect, approve, or revoke out-of-repo local recipient and path trust
    Trust {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Print current `.envcrew.toml` vs `trusted.toml` audit table (exit 1 if unapproved changes exist)
        #[arg(long)]
        status: bool,
        /// Revoke a recipient alias from local `trusted.toml` for `--env`
        ///
        /// Also accepts a `SHA256:...` fingerprint to revoke an allowed signer.
        #[arg(long, value_name = "ALIAS")]
        revoke: Option<String>,
        /// Make `unlock` on this machine require a valid `<encrypted>.sig` for `--env`
        #[arg(long)]
        require_signature: bool,
        /// Allow ciphertext signed by this recipient alias or `SHA256:...` fingerprint (repeatable)
        #[arg(long = "allow-signer", value_name = "ALIAS_OR_FP")]
        allow_signers: Vec<String>,
        /// Stop requiring signatures for `--env` on this machine
        #[arg(long)]
        allow_unsigned: bool,
        /// Approve non-`KeyChanged` fresh-clone seeding non-interactively
        #[arg(short, long)]
        yes: bool,
        /// Reset the remembered rollback version for `--env` to the current signed file's version (interactive only)
        #[arg(long)]
        reset_version: bool,
    },
    /// Decrypt .env.enc into local .env
    Unlock {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Explicit path to SSH or age private key
        #[arg(short, long, env = "ENVCREW_IDENTITY", hide_env_values = true, value_parser = IdentityPathParser)]
        identity: Option<PathBuf>,
        /// Overwrite existing .env without prompting even if modified
        #[arg(short, long)]
        force: bool,
        /// Require `<encrypted>.sig` from one of these signers (repeatable; overrides the comma-separated ENVCREW_ALLOWED_SIGNERS)
        #[arg(long = "verify-signer", value_name = "SHA256:...")]
        verify_signers: Vec<String>,
        /// Plaintext path `.envcrew.toml` must use (needed with explicit signers when it is not the default `.env` / `.env.<ENV>`)
        #[arg(long, value_name = "PATH")]
        file: Option<PathBuf>,
        /// Allow unlocking a signed file older than the remembered version (interactive only; never lowers the remembered version)
        #[arg(long)]
        allow_older: bool,
    },
    /// Detect missing or extra keys between .env and .env.example
    Check {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Run in non-interactive CI mode
        #[arg(long)]
        ci: bool,
    },
    /// Scan tracked or non-ignored files for hardcoded secrets (warning only)
    Scan {
        /// Target environment(s) to check (default: all in .envcrew.toml)
        #[arg(short, long)]
        env: Vec<String>,
        /// Scan only staged files from the Git index
        #[arg(long)]
        staged: bool,
        /// Plain output without ANSI colors, one finding per line
        #[arg(long)]
        ci: bool,
    },
}

#[derive(Clone, Debug)]
struct IdentityPathParser;

impl clap::builder::TypedValueParser for IdentityPathParser {
    type Value = PathBuf;

    fn parse_ref(
        &self,
        _cmd: &clap::Command,
        _arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> std::result::Result<Self::Value, clap::Error> {
        Ok(PathBuf::from(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse(args: &[&str]) -> Commands {
        Cli::try_parse_from_args(args).expect("valid args").command
    }

    #[test]
    fn clap_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn init_defaults_and_flags() {
        match parse(&["envcrew", "init"]) {
            Commands::Init {
                env,
                hook,
                name,
                key,
                yes,
                new_repo_id,
            } => {
                assert_eq!(env, "dev");
                assert!(!hook && !yes && !new_repo_id);
                assert!(name.is_none() && key.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&[
            "envcrew", "init", "-e", "prod", "--hook", "--name", "me", "--key", "@me", "--yes",
        ]) {
            Commands::Init {
                env,
                hook,
                name,
                key,
                yes,
                new_repo_id,
            } => {
                assert_eq!(env, "prod");
                assert!(hook && yes && !new_repo_id);
                assert_eq!(name.as_deref(), Some("me"));
                assert_eq!(key.as_deref(), Some("@me"));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&["envcrew", "init", "--new-repo-id"]) {
            Commands::Init { new_repo_id, .. } => assert!(new_repo_id),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn add_parses_target_and_flags() {
        match parse(&["envcrew", "add", "@alice"]) {
            Commands::Add {
                target,
                env,
                name,
                yes,
                all_keys,
            } => {
                assert_eq!(target, "@alice");
                assert_eq!(env, "dev");
                assert!(name.is_none() && !yes && !all_keys);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&[
            "envcrew",
            "add",
            "age1abc",
            "--env",
            "prod",
            "--name",
            "prod-ci",
            "-y",
            "--all-keys",
        ]) {
            Commands::Add {
                env,
                name,
                yes,
                all_keys,
                ..
            } => {
                assert_eq!(env, "prod");
                assert_eq!(name.as_deref(), Some("prod-ci"));
                assert!(yes);
                assert!(all_keys);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn remove_parses_alias_and_all() {
        match parse(&["envcrew", "remove", "bob"]) {
            Commands::Remove { alias, env, all } => {
                assert_eq!(alias, "bob");
                assert_eq!(env, "dev");
                assert!(!all);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&["envcrew", "remove", "bob", "--all"]) {
            Commands::Remove { all, .. } => assert!(all),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn lock_and_check_default_env() {
        match parse(&["envcrew", "lock"]) {
            Commands::Lock {
                env,
                yes,
                trust_fingerprints,
                keep_inline_comments,
                strip_comments,
                sign,
                identity,
                file,
            } => {
                assert_eq!(env, "dev");
                assert!(!yes);
                assert!(trust_fingerprints.is_empty());
                assert!(!keep_inline_comments && !strip_comments);
                assert!(!sign && identity.is_none() && file.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&[
            "envcrew",
            "lock",
            "-e",
            "prod",
            "--yes",
            "--trust-fingerprint",
            "SHA256:abc",
            "--trust-fingerprint",
            "SHA256:def",
            "--keep-inline-comments",
            "--strip-comments",
            "--sign",
            "-i",
            "/tmp/key",
        ]) {
            Commands::Lock {
                env,
                yes,
                trust_fingerprints,
                keep_inline_comments,
                strip_comments,
                sign,
                identity,
                file,
            } => {
                assert_eq!(env, "prod");
                assert!(yes);
                assert_eq!(trust_fingerprints, vec!["SHA256:abc", "SHA256:def"]);
                assert!(keep_inline_comments && strip_comments);
                assert!(sign && file.is_none());
                assert_eq!(identity, Some(PathBuf::from("/tmp/key")));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&["envcrew", "lock", "-y"]) {
            Commands::Lock {
                env,
                yes,
                trust_fingerprints,
                keep_inline_comments,
                strip_comments,
                sign,
                identity,
                file,
            } => {
                assert_eq!(env, "dev");
                assert!(yes);
                assert!(trust_fingerprints.is_empty());
                assert!(!keep_inline_comments && !strip_comments);
                assert!(!sign && identity.is_none() && file.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&["envcrew", "check", "-e", "prod", "--ci"]) {
            Commands::Check { env, ci } => {
                assert_eq!(env, "prod");
                assert!(ci);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn trust_parses_flags() {
        match parse(&["envcrew", "trust"]) {
            Commands::Trust {
                env,
                status,
                revoke,
                require_signature,
                allow_signers,
                allow_unsigned,
                yes,
                reset_version,
            } => {
                assert_eq!(env, "dev");
                assert!(!status);
                assert!(revoke.is_none());
                assert!(!require_signature && allow_signers.is_empty() && !allow_unsigned);
                assert!(!yes && !reset_version);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&[
            "envcrew",
            "trust",
            "-e",
            "prod",
            "--status",
            "--revoke",
            "alice",
            "-y",
            "--require-signature",
            "--allow-signer",
            "aman",
            "--allow-signer",
            "bob",
            "--reset-version",
        ]) {
            Commands::Trust {
                env,
                status,
                revoke,
                require_signature,
                allow_signers,
                allow_unsigned,
                yes,
                reset_version,
            } => {
                assert_eq!(env, "prod");
                assert!(status);
                assert_eq!(revoke.as_deref(), Some("alice"));
                assert!(require_signature && !allow_unsigned);
                assert_eq!(allow_signers, vec!["aman", "bob"]);
                assert!(yes && reset_version);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unlock_parses_identity_and_force() {
        match parse(&[
            "envcrew",
            "unlock",
            "-i",
            "/tmp/key",
            "--force",
            "--verify-signer",
            "SHA256:a",
            "--allow-older",
        ]) {
            Commands::Unlock {
                env,
                identity,
                force,
                verify_signers,
                file,
                allow_older,
            } => {
                assert_eq!(env, "dev");
                assert_eq!(identity, Some(PathBuf::from("/tmp/key")));
                assert!(force);
                assert_eq!(verify_signers, vec!["SHA256:a"]);
                assert!(file.is_none());
                assert!(allow_older);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unlock_allows_empty_identity_string_at_parse_time() {
        match parse(&["envcrew", "unlock", "--identity", ""]) {
            Commands::Unlock { identity, .. } => {
                assert_eq!(identity, Some(PathBuf::from("")));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn scan_defaults_and_flags() {
        match parse(&["envcrew", "scan"]) {
            Commands::Scan { env, staged, ci } => {
                assert!(env.is_empty());
                assert!(!staged && !ci);
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse(&[
            "envcrew", "scan", "-e", "dev", "--env", "prod", "--staged", "--ci",
        ]) {
            Commands::Scan { env, staged, ci } => {
                assert_eq!(env, vec!["dev", "prod"]);
                assert!(staged && ci);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn invalid_subcommand_is_rejected() {
        assert!(Cli::try_parse_from_args(["envcrew", "bogus"]).is_err());
        assert!(Cli::try_parse_from_args(["envcrew"]).is_err());
    }
}
