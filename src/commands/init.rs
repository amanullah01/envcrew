//! `envcrew init` command handler (`FEAT-05`).
//!
//! Initializes `.envcrew.toml` (100% offline, `INV-SEC-03`), updates
//! `.gitignore` with secret-protection patterns (`INV-SEC-06`), and optionally
//! installs an LF-normalized `.git/hooks/pre-commit` guard (`--hook`).

use std::fs;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use owo_colors::OwoColorize;

use crate::config::{self, escape_unsafe, EnvProfile, EnvcrewConfig};
use crate::{crypto, git, signing, trust};

/// Execute `envcrew init` in the current working directory.
pub fn run(
    env: String,
    hook: bool,
    name: Option<String>,
    key: Option<String>,
    yes: bool,
) -> Result<()> {
    run_with_new_repo_id(env, hook, name, key, yes, false)
}

/// Execute `envcrew init` (or `envcrew init --new-repo-id`) in the current
/// working directory.
pub fn run_with_new_repo_id(
    env: String,
    hook: bool,
    name: Option<String>,
    key: Option<String>,
    yes: bool,
    new_repo_id: bool,
) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to determine current working directory")?;
    let home_dir = dirs::home_dir();
    run_in_with_options(
        &cwd,
        home_dir.as_deref(),
        None,
        env,
        hook,
        name,
        key,
        yes,
        new_repo_id,
    )
}

/// Execute `envcrew init` against an explicit repository root, optional home
/// directory, and optional config directory, supporting `--new-repo-id`.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_options(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    env: String,
    hook: bool,
    name: Option<String>,
    key: Option<String>,
    yes: bool,
    new_repo_id: bool,
) -> Result<()> {
    if new_repo_id {
        if hook || key.is_some() || name.is_some() {
            bail!("cannot combine `--new-repo-id` with `--hook`, `--key`, or `--name`");
        }
        return run_new_repo_id_in(repo_root, config_dir);
    }
    run_in_with_home_and_config(repo_root, home_dir, config_dir, env, hook, name, key, yes)
}

/// Execute `envcrew init --new-repo-id` against an explicit repository root.
pub fn run_new_repo_id_in(repo_root: &Path, config_dir: Option<&Path>) -> Result<()> {
    let mut stdout = anstream::stdout();
    run_new_repo_id_in_with_io(repo_root, config_dir, &mut stdout)
}

/// Deterministic, testable implementation of `envcrew init --new-repo-id`.
pub fn run_new_repo_id_in_with_io<W: Write>(
    repo_root: &Path,
    config_dir: Option<&Path>,
    stdout: &mut W,
) -> Result<()> {
    let config_path = EnvcrewConfig::path_in(repo_root);
    check_repo_target_safe(repo_root, &config_path)?;
    // Fail fast if `.envcrew.toml` is missing or invalid before taking ConfigLock.
    let _ = EnvcrewConfig::load_from_dir(repo_root)?;
    let _config_lock = trust::ConfigLock::acquire(repo_root, config_dir)?;
    let mut config = EnvcrewConfig::load_from_dir(repo_root)?;
    let new_id = config::generate_repo_id();
    config.repo_id = Some(new_id.clone());
    config
        .save_to_dir(repo_root)
        .context("failed to write `.envcrew.toml`")?;

    writeln!(
        stdout,
        "{} generated new `repo_id` in `.envcrew.toml`: {new_id}",
        "ok:".green().bold()
    )?;
    writeln!(stdout, "  next steps:")?;
    writeln!(
        stdout,
        "    1. sign encrypted files again: `envcrew lock --sign` (or `envcrew lock --env <ENV> --sign`)"
    )?;
    writeln!(
        stdout,
        "    2. confirm the new ID on every machine: `envcrew trust` (or `envcrew trust --env <ENV>`)"
    )?;
    writeln!(
        stdout,
        "    3. update CI with the new value: `ENVCREW_REPO_ID={new_id}`"
    )?;
    Ok(())
}

/// Execute `envcrew init` against an explicit repository root using the
/// platform's `dirs::home_dir()` and standard local trust-store config dir
/// resolution (`ENVCREW_CONFIG_DIR` -> `XDG_CONFIG_HOME` / `dirs::config_dir()`).
pub fn run_in(
    repo_root: &Path,
    env: String,
    hook: bool,
    name: Option<String>,
    key: Option<String>,
    yes: bool,
) -> Result<()> {
    let home_dir = dirs::home_dir();
    run_in_with_home_and_config(
        repo_root,
        home_dir.as_deref(),
        None,
        env,
        hook,
        name,
        key,
        yes,
    )
}

/// Execute `envcrew init` against an explicit repository root and optional
/// home directory (enabling deterministic cross-platform testing).
///
/// When `home_dir` is `Some(h)` and `ENVCREW_CONFIG_DIR` is unset, derives an
/// isolated `<h>/.config` trust-store directory so library callers and tests
/// never pollute the host user's real config directory.
pub fn run_in_with_home(
    repo_root: &Path,
    home_dir: Option<&Path>,
    env: String,
    hook: bool,
    name: Option<String>,
    key: Option<String>,
    yes: bool,
) -> Result<()> {
    let derived_config_dir =
        if std::env::var_os(trust::ENVCREW_CONFIG_DIR_VAR).is_some_and(|val| !val.is_empty()) {
            None
        } else {
            home_dir.map(|h| h.join(".config"))
        };
    run_in_with_home_and_config(
        repo_root,
        home_dir,
        derived_config_dir.as_deref(),
        env,
        hook,
        name,
        key,
        yes,
    )
}

/// Execute `envcrew init` against an explicit repository root, optional home
/// directory, and optional local trust-store configuration directory.
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_home_and_config(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    env: String,
    hook: bool,
    name: Option<String>,
    key: Option<String>,
    yes: bool,
) -> Result<()> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = anstream::stdout();
    let mut stderr = anstream::stderr();
    run_in_with_config_and_io(
        repo_root,
        home_dir,
        config_dir,
        env,
        hook,
        name,
        key,
        yes,
        &mut reader,
        &mut stdout,
        &mut stderr,
    )
}

/// Deterministic, testable implementation of `envcrew init` accepting injected
/// I/O streams (`reader`, `stdout`, `stderr`).
#[allow(clippy::too_many_arguments)]
pub fn run_in_with_config_and_io<R: BufRead, W: Write, E: Write>(
    repo_root: &Path,
    home_dir: Option<&Path>,
    config_dir: Option<&Path>,
    env: String,
    hook: bool,
    name: Option<String>,
    key: Option<String>,
    yes: bool,
    reader: &mut R,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    // Validate `--env` early before any filesystem mutation or interactive prompt.
    EnvcrewConfig::default()
        .upsert_recipient(&env, "init-probe", "age1probe")
        .context("invalid target environment name")?;

    // Validate `--name` early if provided.
    if let Some(ref explicit_name) = name {
        validate_explicit_alias(explicit_name)?;
    }

    // Carry-over symlink & repo-boundary guard (`TASK-05-03`).
    let config_path = EnvcrewConfig::path_in(repo_root);
    check_repo_target_safe(repo_root, &config_path)?;
    check_repo_target_safe(repo_root, &repo_root.join(".gitignore"))?;
    check_default_env_targets_safe(repo_root, &env)?;

    let config = load_init_config(repo_root, &config_path, &env)?;

    // Find out whether the hook can be installed before writing anything.
    let hook_plan = if hook {
        Some(git::plan_pre_commit_hook(repo_root).context("cannot install the pre-commit hook")?)
    } else {
        None
    };

    if is_initialized(&config, &env) {
        let _config_lock = trust::ConfigLock::acquire(repo_root, config_dir)?;
        return finish_already_initialized(
            repo_root,
            &load_init_config(repo_root, &config_path, &env)?,
            &env,
            key.is_some(),
            hook_plan.as_ref(),
            home_dir,
            stdout,
            stderr,
        );
    }

    // Resolve and strictly validate the initializer's public key (100% offline).
    let raw_key =
        resolve_initializer_key(repo_root, home_dir, key.as_deref(), yes, reader, stderr)?;
    let validated = crypto::parse_recipient(&raw_key).context("invalid initializer public key")?;
    let fingerprint = crypto::compute_fingerprint(&raw_key)
        .context("failed to compute public key fingerprint")?;
    let alias = determine_alias(name.as_deref(), &raw_key);

    let target_profile = config
        .env
        .get(&env)
        .cloned()
        .unwrap_or_else(|| EnvProfile::for_env(&env));
    let enable_sign = if !yes
        && signing::is_signing_key(&raw_key)
        && config::is_production_profile(&env, &target_profile)
        && !target_profile.sign
    {
        write!(
            stdout,
            "Enable ciphertext signing (`sign = true`) for production environment `{env}`? [y/N]: "
        )?;
        stdout.flush()?;
        let mut answer = String::new();
        let bytes_read = reader
            .read_line(&mut answer)
            .context("failed to read signing confirmation from stdin")?;
        bytes_read > 0 && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    } else {
        false
    };

    // Prompts are over. Lock, then check again against the config as it is
    // now: another command may have changed or created it in the meantime.
    let _config_lock = trust::ConfigLock::acquire(repo_root, config_dir)?;
    let config_existed = fs::symlink_metadata(&config_path).is_ok();
    let mut config = load_init_config(repo_root, &config_path, &env)?;
    if is_initialized(&config, &env) {
        return finish_already_initialized(
            repo_root,
            &config,
            &env,
            key.is_some(),
            hook_plan.as_ref(),
            home_dir,
            stdout,
            stderr,
        );
    }

    if let Some(existing_key) = config.recipients.get(&alias) {
        if existing_key.trim() != raw_key.trim() {
            bail!(
                "recipient alias `{alias}` already exists in `.envcrew.toml` with a different key; pass `--name <new_alias>` to avoid overwriting it"
            );
        }
    }

    let binding = [(alias.clone(), fingerprint.clone())];
    super::ensure_local_bindings_unchanged(repo_root, &env, &binding, config_dir)?;

    let generated_repo_id = if !config_existed {
        let id = config::generate_repo_id();
        config.repo_id = Some(id.clone());
        Some(id)
    } else {
        None
    };

    config
        .upsert_recipient(&env, &alias, raw_key.trim())
        .context("failed to register initializer recipient")?;
    if enable_sign {
        if let Some(profile) = config.env.get_mut(&env) {
            profile.sign = true;
        }
    }
    config
        .save_to_dir(repo_root)
        .context("failed to write `.envcrew.toml`")?;

    if raw_key.split_whitespace().next() == Some("ssh-rsa") {
        writeln!(
            stderr,
            "{} pinned an `ssh-rsa` key (its predecessor `envlock` `0.2.x` and older decrypt `ssh-rsa` with a library affected by timing advisory `RUSTSEC-2023-0071`). Prefer `ssh-ed25519` or `age1...` keys; `ssh-rsa` support is planned for deprecation in `v1.0`.",
            "warning:".yellow().bold()
        )?;
    }

    let profile = config.profile(&env)?;
    trust::upsert_trusted_env(
        repo_root,
        &env,
        &binding,
        (&profile.file, &profile.encrypted),
        config_dir,
    )
    .with_context(|| super::unrecorded_message(&env))?;
    if let Some(ref repo_id) = generated_repo_id {
        trust::record_trusted_repo_id(repo_root, repo_id, config_dir)
            .with_context(|| super::unrecorded_message(&env))?;
    }

    let gitignore_status = update_gitignore(repo_root, &profile.file, stderr)?;
    let hook_status = install_hook(hook_plan.as_ref(), home_dir, stderr)?;

    print_initialized_summary(
        stdout,
        &env,
        config.repo_id.as_deref(),
        &alias,
        validated.kind_label(),
        &fingerprint,
        profile.sign,
        &gitignore_status,
        hook_status.as_ref(),
    )?;

    Ok(())
}

/// Load `.envcrew.toml`, or an empty config when there is none, and check that
/// the paths of `env` stay inside the repository.
fn load_init_config(repo_root: &Path, config_path: &Path, env: &str) -> Result<EnvcrewConfig> {
    if fs::symlink_metadata(config_path).is_err() {
        EnvcrewConfig::reject_legacy_config(repo_root)?;
        return Ok(EnvcrewConfig::default());
    }
    let loaded = EnvcrewConfig::load_from_dir(repo_root)
        .context("failed to load existing `.envcrew.toml`")?;
    if let Ok(resolved) = loaded.resolve_env_profile(repo_root, env) {
        check_repo_target_safe(repo_root, &resolved.file)?;
        check_repo_target_safe(repo_root, &resolved.encrypted)?;
        if let Some(ref example) = resolved.example {
            check_repo_target_safe(repo_root, example)?;
        }
    }
    Ok(loaded)
}

fn is_initialized(config: &EnvcrewConfig, env: &str) -> bool {
    config
        .env
        .get(env)
        .is_some_and(|profile| !profile.recipients.is_empty())
}

/// Keep the recipients of an initialized `env`, and only update `.gitignore` and
/// the hook. Call while holding [`trust::ConfigLock`].
#[allow(clippy::too_many_arguments)]
fn finish_already_initialized<W: Write, E: Write>(
    repo_root: &Path,
    config: &EnvcrewConfig,
    env: &str,
    key_given: bool,
    hook_plan: Option<&git::HookPlan>,
    home_dir: Option<&Path>,
    stdout: &mut W,
    stderr: &mut E,
) -> Result<()> {
    let profile = config.profile(env)?;
    if key_given {
        writeln!(
            stderr,
            "{} environment `{env}` already has recipients configured; preserving existing recipients unchanged (use `envcrew add` to add another key)",
            "warning:".yellow().bold()
        )?;
    }
    let gitignore_status = update_gitignore(repo_root, &profile.file, stderr)?;
    let hook_status = install_hook(hook_plan, home_dir, stderr)?;
    print_already_initialized(stdout, env, &gitignore_status, hook_status.as_ref())?;
    Ok(())
}

/// Outcome of `--hook` for the summary.
struct HookReport {
    status: git::HookInstallStatus,
    /// Git may run hooks from another folder instead.
    is_bypassed: bool,
}

/// Install the planned hook, and warn when `core.hooksPath` makes Git skip it.
fn install_hook<E: Write>(
    plan: Option<&git::HookPlan>,
    home_dir: Option<&Path>,
    stderr: &mut E,
) -> Result<Option<HookReport>> {
    let Some(plan) = plan else {
        return Ok(None);
    };
    let status = plan
        .install()
        .context("failed to install pre-commit hook")?;
    let bypasses = plan.bypasses(home_dir);
    for bypass in &bypasses {
        writeln!(
            stderr,
            "{} the pre-commit hook does not protect this repository yet: `core.hooksPath` in `{}` makes Git run hooks from `{}`",
            "warning:".yellow().bold(),
            escape_unsafe(&bypass.source.to_string_lossy()),
            escape_unsafe(&bypass.hooks_path),
        )?;
    }
    if !bypasses.is_empty() {
        writeln!(
            stderr,
            "  add this line at the start of the `pre-commit` hook there, after `#!` (with Husky: in `.husky/pre-commit`):\n\n  {}\n",
            git::HOOK_CHAIN_LINE
        )?;
    }
    Ok(Some(HookReport {
        status,
        is_bypassed: !bypasses.is_empty(),
    }))
}

fn check_default_env_targets_safe(repo_root: &Path, env_name: &str) -> Result<()> {
    let profile = EnvProfile::for_env(env_name);
    check_repo_target_safe(repo_root, &repo_root.join(&profile.file))?;
    check_repo_target_safe(repo_root, &repo_root.join(&profile.encrypted))?;
    if let Some(ref example) = profile.example {
        check_repo_target_safe(repo_root, &repo_root.join(example))?;
    }
    Ok(())
}

fn check_repo_target_safe(repo_root: &Path, path: &Path) -> Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        crypto::ensure_path_within_repo(repo_root, path)
            .with_context(|| format!("unsafe repository target `{}`", path.display()))?;
    }
    Ok(())
}

pub(super) fn validate_explicit_alias(alias: &str) -> Result<()> {
    let trimmed = alias.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        bail!("recipient alias `--name` cannot be empty or contain whitespace");
    }
    // `.envcrew.toml` would not load with such an alias, so refuse it before saving.
    if trimmed.chars().any(config::is_alias_unsafe) {
        return Err(config::ConfigError::InvalidAlias(trimmed.to_string()).into());
    }
    Ok(())
}

fn resolve_initializer_key<R: BufRead, E: Write>(
    repo_root: &Path,
    home_dir: Option<&Path>,
    explicit_key: Option<&str>,
    yes: bool,
    reader: &mut R,
    stderr: &mut E,
) -> Result<String> {
    if let Some(target) = explicit_key {
        return resolve_offline_target(repo_root, target);
    }

    if let Some(home) = home_dir {
        let ssh_dir = home.join(".ssh");
        let ed25519 = ssh_dir.join("id_ed25519.pub");
        if ed25519.is_file() {
            return read_public_key_file(&ed25519);
        }
        let rsa = ssh_dir.join("id_rsa.pub");
        if rsa.is_file() {
            return read_public_key_file(&rsa);
        }
    }

    if yes {
        bail!(
            "no local SSH public key found at `~/.ssh/id_ed25519.pub` or `~/.ssh/id_rsa.pub`; pass `--key <path-or-public-key>` when running with `--yes`"
        );
    }

    write!(
        stderr,
        "No local SSH public key found (`~/.ssh/id_ed25519.pub` or `~/.ssh/id_rsa.pub`).\nEnter a local `.pub` file path or public key (`age1...`, `ssh-ed25519`, `ssh-rsa`): "
    )?;
    let _ = stderr.flush();

    let mut line = String::new();
    let bytes = reader
        .read_line(&mut line)
        .context("failed to read public key from stdin")?;
    if bytes == 0 || line.trim().is_empty() {
        bail!("no public key provided; pass `--key <path-or-public-key>`");
    }

    resolve_offline_target(repo_root, &line)
}

fn resolve_offline_target(repo_root: &Path, target: &str) -> Result<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        bail!("public key target cannot be empty");
    }
    if trimmed.starts_with('@') {
        bail!(
            "`envcrew init` is 100% offline (`INV-SEC-03`) and cannot fetch GitHub keys for `{trimmed}`; pass a local `.pub` file path or public key string to `--key`, or run `envcrew add {trimmed}` after initializing"
        );
    }

    if !trimmed.contains('\n') && !trimmed.contains('\r') {
        let direct_path = Path::new(trimmed);
        if direct_path.is_file() {
            return read_public_key_file(direct_path);
        }
        if direct_path.is_relative() {
            let repo_relative = repo_root.join(direct_path);
            if repo_relative.is_file() {
                return read_public_key_file(&repo_relative);
            }
        }
    }

    if looks_like_inline_key(trimmed) {
        return Ok(trimmed.to_string());
    }

    // Treat any other non-inline target as a file path so missing paths report a clear I/O error.
    read_public_key_file(&resolve_missing_path_hint(trimmed))
}

fn resolve_missing_path_hint(raw: &str) -> PathBuf {
    PathBuf::from(raw)
}

fn looks_like_inline_key(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("age1")
        || trimmed.starts_with("ssh-ed25519")
        || trimmed.starts_with("ssh-rsa")
        || trimmed.starts_with("ecdsa-")
        || trimmed.starts_with("sk-")
        || trimmed.starts_with("ssh-dss")
        || trimmed.chars().any(char::is_whitespace)
}

fn read_public_key_file(path: &Path) -> Result<String> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read public key file `{}`", path.display()))?;
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    for line in normalized.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Ok(trimmed.to_string());
        }
    }
    bail!(
        "public key file `{}` does not contain a public key",
        path.display()
    );
}

fn determine_alias(explicit_name: Option<&str>, raw_key: &str) -> String {
    if let Some(name) = explicit_name {
        return name.trim().to_string();
    }

    let os_user = std::env::var("USER")
        .ok()
        .or_else(|| std::env::var("USERNAME").ok())
        .and_then(|u| sanitize_alias(&u));
    if let Some(alias) = os_user {
        return alias;
    }

    if let Some(comment) = raw_key.split_whitespace().nth(2) {
        if let Some(alias) = sanitize_alias(comment) {
            return alias;
        }
    }

    "owner".to_string()
}

fn sanitize_alias(raw: &str) -> Option<String> {
    let token = raw.split_whitespace().next()?.trim();
    let cleaned: String = token
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Update `.gitignore`, then check that the plaintext `file` is really ignored:
/// a nested `.gitignore` can still expose it.
fn update_gitignore<E: Write>(
    repo_root: &Path,
    file: &Path,
    stderr: &mut E,
) -> Result<git::GitignoreUpdate> {
    let update =
        git::ensure_gitignore_patterns(repo_root).context("failed to update `.gitignore`")?;
    if !update.exposed.is_empty() {
        writeln!(
            stderr,
            "{} these `.gitignore` rules let Git track plaintext `.env` files: {}; remove them if such files hold secrets",
            "warning:".yellow().bold(),
            update
                .exposed
                .iter()
                .map(|rule| format!("`{rule}`"))
                .collect::<Vec<_>>()
                .join(", ")
        )?;
    }
    if update.exposed_incomplete {
        writeln!(
            stderr,
            "{} `.gitignore` has too many rules to look for every `!` rule that exposes a plaintext `.env` file",
            "warning:".yellow().bold()
        )?;
    }
    if let Err(err) = git::verify_gitignore_protects_file(repo_root, file) {
        writeln!(
            stderr,
            "{} plaintext secrets are not protected yet, so `envcrew lock` and `envcrew unlock` will refuse to run: {err}",
            "warning:".yellow().bold()
        )?;
    }
    Ok(update)
}

fn print_already_initialized<W: Write>(
    stdout: &mut W,
    env: &str,
    gitignore: &git::GitignoreUpdate,
    hook: Option<&HookReport>,
) -> Result<()> {
    writeln!(
        stdout,
        "{} `envcrew` is already initialized for environment `{env}`",
        "ok:".green().bold()
    )?;
    print_guardrail_status(stdout, gitignore, hook)
}

#[allow(clippy::too_many_arguments)]
fn print_initialized_summary<W: Write>(
    stdout: &mut W,
    env: &str,
    repo_id: Option<&str>,
    alias: &str,
    key_kind: &str,
    fingerprint: &str,
    sign_enabled: bool,
    gitignore: &git::GitignoreUpdate,
    hook: Option<&HookReport>,
) -> Result<()> {
    writeln!(
        stdout,
        "{} initialized `envcrew` for environment `{env}`",
        "ok:".green().bold()
    )?;
    if let Some(id) = repo_id {
        writeln!(stdout, "  repo_id:   {id}")?;
    }
    writeln!(stdout, "  recipient: {alias} ({key_kind}, {fingerprint})")?;
    if sign_enabled {
        writeln!(stdout, "  signing:   enabled (`sign = true`)")?;
    }
    print_guardrail_status(stdout, gitignore, hook)?;
    if env == "dev" {
        writeln!(
            stdout,
            "  next: run `envcrew add @teammate` or `envcrew lock`"
        )?;
    } else {
        writeln!(
            stdout,
            "  next: run `envcrew add @teammate --env={env}` or `envcrew lock --env={env}`"
        )?;
    }
    Ok(())
}

fn print_guardrail_status<W: Write>(
    stdout: &mut W,
    gitignore: &git::GitignoreUpdate,
    hook: Option<&HookReport>,
) -> Result<()> {
    if gitignore.moved {
        writeln!(
            stdout,
            "  .gitignore: moved the secret-protection patterns to the end, because other rules cancelled them"
        )?;
    } else if gitignore.changed {
        writeln!(
            stdout,
            "  .gitignore: added {} secret-protection pattern(s)",
            gitignore.added_patterns.len()
        )?;
    } else {
        writeln!(stdout, "  .gitignore: already up to date")?;
    }
    if let Some(HookReport {
        status,
        is_bypassed,
    }) = hook
    {
        let path = status.path.to_string_lossy();
        // Windows adds this prefix to absolute paths.
        let path = escape_unsafe(path.trim_start_matches(r"\\?\"));
        if *is_bypassed {
            writeln!(
                stdout,
                "  pre-commit hook: written to `{path}`, but Git does not run it (see the warning)"
            )?;
        } else if status.created {
            writeln!(stdout, "  pre-commit hook: installed at `{path}`")?;
        } else if status.updated_existing {
            writeln!(stdout, "  pre-commit hook: updated `{path}`")?;
        } else {
            writeln!(stdout, "  pre-commit hook: already up to date")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(deprecated)] // `age::x25519::Identity::generate`

    use super::*;
    use std::io::Cursor;
    use tempfile::TempDir;

    fn test_age_recipient() -> String {
        use age::secrecy::ExposeSecret;
        let identity = age::x25519::Identity::generate();
        let pubkey = identity.to_public().to_string();
        let _keep = identity.to_string().expose_secret().len();
        pubkey
    }

    #[allow(clippy::too_many_arguments)]
    fn run_in_with_io<R: BufRead>(
        repo_root: &Path,
        home_dir: Option<&Path>,
        config_dir: Option<&Path>,
        env: String,
        hook: bool,
        name: Option<String>,
        key: Option<String>,
        yes: bool,
        reader: &mut R,
    ) -> Result<()> {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_in_with_config_and_io(
            repo_root,
            home_dir,
            config_dir,
            env,
            hook,
            name,
            key,
            yes,
            reader,
            &mut stdout,
            &mut stderr,
        )
    }

    fn setup_repo_and_home() -> (TempDir, TempDir) {
        let repo = TempDir::new().expect("repo");
        fs::create_dir_all(repo.path().join(".git")).expect(".git");
        let home = TempDir::new().expect("home");
        fs::create_dir_all(home.path().join(".ssh")).expect(".ssh");
        (repo, home)
    }

    /// `envcrew init --env <env> --name <alias>` that types `key` at the prompt,
    /// running `meanwhile` while the prompt is open.
    fn init_at_prompt(
        repo: &Path,
        home: &Path,
        cfg: &Path,
        env: &str,
        alias: &str,
        key: &str,
        meanwhile: impl FnMut(),
    ) {
        let mut prompt = crate::commands::ActAtPrompt::new(&format!("{key}\n"), meanwhile);
        run_in_with_io(
            repo,
            Some(home),
            Some(cfg),
            env.to_string(),
            false,
            Some(alias.to_string()),
            None,
            false,
            &mut prompt,
        )
        .unwrap_or_else(|err| panic!("init {env}: {err:#}"));
    }

    fn init_with_key(repo: &Path, home: &Path, cfg: &Path, env: &str, alias: &str, key: &str) {
        run_in_with_io(
            repo,
            Some(home),
            Some(cfg),
            env.to_string(),
            false,
            Some(alias.to_string()),
            Some(key.to_string()),
            true,
            &mut Cursor::new(b""),
        )
        .unwrap_or_else(|err| panic!("init {env}: {err:#}"));
    }

    #[test]
    fn init_keeps_a_config_created_while_its_prompt_was_open() {
        let (repo, home) = setup_repo_and_home();
        let cfg_dir = TempDir::new().expect("cfg");
        let (r, h, c) = (repo.path(), home.path(), cfg_dir.path());
        let ci_key = test_age_recipient();

        // No `.envcrew.toml` yet when `init` asks for its key.
        init_at_prompt(r, h, c, "dev", "alice", &test_age_recipient(), || {
            init_with_key(r, h, c, "prod", "ci", &ci_key);
        });

        let config = EnvcrewConfig::load_from_dir(r).expect("load");
        assert_eq!(config.profile("prod").expect("prod").recipients, ["ci"]);
        assert_eq!(config.profile("dev").expect("dev").recipients, ["alice"]);
        assert_eq!(
            config.recipients.keys().collect::<Vec<_>>(),
            ["alice", "ci"]
        );
        assert_eq!(
            fs::read_dir(r).expect("read").count(),
            3,
            "only .git, .gitignore and .envcrew.toml"
        );
    }

    #[test]
    fn init_does_not_join_an_environment_initialized_while_its_prompt_was_open() {
        let (repo, home) = setup_repo_and_home();
        let cfg_dir = TempDir::new().expect("cfg");
        let (r, h, c) = (repo.path(), home.path(), cfg_dir.path());
        let bob_key = test_age_recipient();

        init_at_prompt(r, h, c, "dev", "alice", &test_age_recipient(), || {
            init_with_key(r, h, c, "dev", "bob", &bob_key);
        });

        // The same result as running the two one after the other.
        let config = EnvcrewConfig::load_from_dir(r).expect("load");
        assert_eq!(config.profile("dev").expect("dev").recipients, ["bob"]);
        assert_eq!(config.recipients.keys().collect::<Vec<_>>(), ["bob"]);
    }

    #[test]
    fn init_discovers_ed25519_pub_from_home_and_is_idempotent() {
        let (repo, home) = setup_repo_and_home();
        let ed_pub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop";
        fs::write(
            home.path().join(".ssh").join("id_ed25519.pub"),
            format!("{ed_pub}\r\n"),
        )
        .expect("write ed25519.pub");

        run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            true,
            Some("alice".to_string()),
            None,
            false,
        )
        .expect("init succeeds");

        let config = EnvcrewConfig::load_from_dir(repo.path()).expect("load config");
        assert_eq!(
            config.recipients.get("alice").map(String::as_str),
            Some(ed_pub)
        );
        assert_eq!(
            config.profile("dev").expect("dev").recipients,
            vec!["alice"]
        );

        let gitignore = fs::read_to_string(repo.path().join(".gitignore")).expect(".gitignore");
        assert!(gitignore.contains("!.env.enc\n"));
        let hook = fs::read(repo.path().join(".git/hooks/pre-commit")).expect("hook");
        assert!(!hook.contains(&b'\r'));

        // Re-running with a different key does not overwrite existing recipients.
        let other_age = test_age_recipient();
        run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            true,
            Some("bob".to_string()),
            Some(other_age),
            true,
        )
        .expect("idempotent re-run");

        let config_after = EnvcrewConfig::load_from_dir(repo.path()).expect("reload");
        assert_eq!(config_after, config);
    }

    #[test]
    fn init_falls_back_to_rsa_pub_when_ed25519_absent() {
        let (repo, home) = setup_repo_and_home();
        let rsa_pub = test_age_recipient(); // Also test age or rsa pub file
        fs::write(
            home.path().join(".ssh").join("id_rsa.pub"),
            format!("{rsa_pub}\n"),
        )
        .expect("write id_rsa.pub");

        run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            false,
            Some("owner".to_string()),
            None,
            false,
        )
        .expect("init succeeds via id_rsa.pub");

        let config = EnvcrewConfig::load_from_dir(repo.path()).expect("load config");
        assert_eq!(
            config.recipients.get("owner").map(String::as_str),
            Some(rsa_pub.as_str())
        );
    }

    #[test]
    fn init_rejects_github_handle_offline_and_rejects_plugin_keys() {
        let (repo, home) = setup_repo_and_home();

        let err_gh = run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            false,
            Some("alice".to_string()),
            Some("@alice".to_string()),
            true,
        )
        .expect_err("must reject @username in offline init");
        assert!(err_gh.to_string().contains("INV-SEC-03"));

        let err_plugin = run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            false,
            Some("alice".to_string()),
            Some("age1plugin1qpzry9x8gf2tvdw0s3jn54khce6mua7l".to_string()),
            true,
        )
        .expect_err("must reject age1plugin");
        assert!(err_plugin
            .to_string()
            .contains("invalid initializer public key"));
        assert!(!EnvcrewConfig::path_in(repo.path()).exists());
    }

    #[test]
    fn init_missing_pub_file_reports_file_error_and_collision_guards_alias() {
        let (repo, home) = setup_repo_and_home();
        let err_missing = run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            false,
            Some("alice".to_string()),
            Some("missing.pub".to_string()),
            true,
        )
        .expect_err("missing.pub must fail with file read error");
        assert!(err_missing
            .to_string()
            .contains("failed to read public key file"));

        let key1 = test_age_recipient();
        let key2 = test_age_recipient();

        run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            false,
            Some("ci".to_string()),
            Some(key1.clone()),
            true,
        )
        .expect("init dev");

        let err_collision = run_in_with_home(
            repo.path(),
            Some(home.path()),
            "prod".to_string(),
            false,
            Some("ci".to_string()),
            Some(key2.clone()),
            true,
        )
        .expect_err("alias collision across envs must fail");
        assert!(err_collision.to_string().contains("--name"));

        // Distinct alias succeeds for prod
        run_in_with_home(
            repo.path(),
            Some(home.path()),
            "prod".to_string(),
            false,
            Some("prod-ci".to_string()),
            Some(key2.clone()),
            true,
        )
        .expect("init prod with distinct alias");

        let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        assert_eq!(
            cfg.recipients.get("ci").map(String::as_str),
            Some(key1.as_str())
        );
        assert_eq!(
            cfg.recipients.get("prod-ci").map(String::as_str),
            Some(key2.as_str())
        );
    }

    #[test]
    fn init_prompts_when_no_local_key_and_respects_yes_flag() {
        let (repo, home) = setup_repo_and_home();
        let err_yes = run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            false,
            Some("alice".to_string()),
            None,
            true,
        )
        .expect_err("--yes without key must fail");
        assert!(err_yes.to_string().contains("--key"));

        let key = test_age_recipient();
        let cfg_dir = home.path().join(".config");
        let mut input = Cursor::new(format!("{key}\n"));
        run_in_with_io(
            repo.path(),
            Some(home.path()),
            Some(&cfg_dir),
            "dev".to_string(),
            false,
            Some("alice".to_string()),
            None,
            false,
            &mut input,
        )
        .expect("interactive stdin key succeeds");

        let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        assert_eq!(
            cfg.recipients.get("alice").map(String::as_str),
            Some(key.as_str())
        );
    }

    #[cfg(unix)]
    #[test]
    fn init_refuses_symlinked_env_or_gitignore_targets() {
        let (repo, home) = setup_repo_and_home();
        let key = test_age_recipient();
        let outside = repo.path().join("outside.txt");
        fs::write(&outside, "SECRET=123\n").expect("outside");
        std::os::unix::fs::symlink(&outside, repo.path().join(".env")).expect("symlink .env");

        let err = run_in_with_home(
            repo.path(),
            Some(home.path()),
            "dev".to_string(),
            false,
            Some("alice".to_string()),
            Some(key),
            true,
        )
        .expect_err("must reject symlinked .env");
        assert!(err.to_string().contains("unsafe repository target"));
        assert!(!EnvcrewConfig::path_in(repo.path()).exists());
    }

    #[test]
    fn init_generates_and_preserves_repo_id_and_new_repo_id_rotates_only_id() {
        let (repo, home) = setup_repo_and_home();
        let cfg_dir = TempDir::new().expect("cfg");
        let key = test_age_recipient();

        run_in_with_home_and_config(
            repo.path(),
            Some(home.path()),
            Some(cfg_dir.path()),
            "prod".to_string(),
            false,
            Some("alice".to_string()),
            Some(key.clone()),
            true,
        )
        .expect("fresh init");

        let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        let first_id = cfg.repo_id.clone().expect("repo_id generated");
        config::validate_repo_id(&first_id).expect("valid repo_id");
        assert_eq!(
            trust::load_trusted_repo_id(repo.path(), Some(cfg_dir.path())).expect("trusted"),
            Some(first_id.clone())
        );

        // `init --new-repo-id` ignores default `--env dev` even when only `[env.prod]` exists.
        let mut out = Vec::new();
        run_new_repo_id_in_with_io(repo.path(), Some(cfg_dir.path()), &mut out)
            .expect("--new-repo-id succeeds without dev env");
        let out_str = String::from_utf8(out).expect("utf8");
        let rotated = EnvcrewConfig::load_from_dir(repo.path()).expect("reload");
        let second_id = rotated.repo_id.clone().expect("rotated repo_id");
        assert_ne!(second_id, first_id);
        assert_eq!(rotated.recipients, cfg.recipients);
        assert_eq!(rotated.env, cfg.env);
        assert!(out_str.contains(&second_id));
        assert!(out_str.contains("envcrew lock --sign"));
        assert!(out_str.contains("envcrew trust"));
        assert!(out_str.contains(&format!("ENVCREW_REPO_ID={second_id}")));
        // Does NOT auto-trust the rotated repo_id.
        assert_eq!(
            trust::load_trusted_repo_id(repo.path(), Some(cfg_dir.path())).expect("trusted"),
            Some(first_id)
        );
    }

    #[test]
    fn init_on_existing_config_preserves_none_repo_id_and_rejects_new_repo_id_conflicts() {
        let (repo, home) = setup_repo_and_home();
        let cfg_dir = TempDir::new().expect("cfg");
        let key = test_age_recipient();
        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("prod", "alice", &key).expect("upsert");
        cfg.save_to_dir(repo.path()).expect("save");

        run_in_with_home_and_config(
            repo.path(),
            Some(home.path()),
            Some(cfg_dir.path()),
            "dev".to_string(),
            false,
            Some("alice".to_string()),
            Some(key),
            true,
        )
        .expect("init on existing config");
        let after = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        assert_eq!(after.repo_id, None);
        assert_eq!(
            trust::load_trusted_repo_id(repo.path(), Some(cfg_dir.path())).expect("trusted"),
            None
        );

        let err = run_in_with_options(
            repo.path(),
            Some(home.path()),
            Some(cfg_dir.path()),
            "dev".to_string(),
            true,
            None,
            None,
            false,
            true,
        )
        .expect_err("--new-repo-id + --hook must fail");
        assert!(err.to_string().contains("cannot combine"));
    }

    #[test]
    fn tc_105_init_offers_signing_for_prod_ed25519_only_when_interactive() {
        const SAMPLE_ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop";
        const SAMPLE_RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCWB53803clZItTkHr2BQs9DfNsBRsfl2FuYBGKRN/Mj7Ec6E1blVDX992YK+/zKSafYrxJvQZC+N32j25GnWmhBIicakmTr+U+a7OiX7JRg6vb5LjmxBQKaT/7jG5d2h50WZ8qJizi7A61WI5cu4MVwf/blVA95mT4p6ssi6GW5Nc5kblIVVFtozMWy0jzvOVsD4/8XXi5cU78Kdf033MaDaaUcmhnC33h95DxaTEl9f0gNTNEL2hP/cIXRXGkqOfasT0DXJNHKw0BJWbgKElaxntBG+cVODWq2ZYUrHOXFe7UzZ5qA6tFUqEqWN7PMV54/n/3XQW+zez8ugyHdh3X alice@workstation";

        // `y` sets `sign = true` and prints the signing summary line.
        for answer in ["y\n", "YES\r\n"] {
            let (repo, home) = setup_repo_and_home();
            let cfg_dir = TempDir::new().expect("cfg");
            let mut input = Cursor::new(answer);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            run_in_with_config_and_io(
                repo.path(),
                Some(home.path()),
                Some(cfg_dir.path()),
                "prod".to_string(),
                false,
                Some("alice".to_string()),
                Some(SAMPLE_ED25519.to_string()),
                false,
                &mut input,
                &mut stdout,
                &mut stderr,
            )
            .expect("init prod with yes answer");
            let out = String::from_utf8(stdout).expect("utf8");
            assert!(out.contains("Enable ciphertext signing (`sign = true`) for production environment `prod`? [y/N]: "));
            assert!(out.contains("  signing:   enabled (`sign = true`)"));
            let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
            assert!(cfg.profile("prod").expect("prod").sign);
        }

        // `n` and EOF leave `sign = false` and succeed.
        for answer in ["n\n", ""] {
            let (repo, home) = setup_repo_and_home();
            let cfg_dir = TempDir::new().expect("cfg");
            let mut input = Cursor::new(answer);
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            run_in_with_config_and_io(
                repo.path(),
                Some(home.path()),
                Some(cfg_dir.path()),
                "production".to_string(),
                false,
                Some("alice".to_string()),
                Some(SAMPLE_ED25519.to_string()),
                false,
                &mut input,
                &mut stdout,
                &mut stderr,
            )
            .expect("init production with n or EOF");
            let out = String::from_utf8(stdout).expect("utf8");
            assert!(out.contains("Enable ciphertext signing (`sign = true`) for production environment `production`? [y/N]: "));
            assert!(!out.contains("signing:   enabled"));
            let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
            assert!(!cfg.profile("production").expect("production").sign);
        }

        // `--yes`, non-prod (`dev`), `age1...`, and `ssh-rsa` must not prompt and must leave `sign = false`.
        let age_key = test_age_recipient();
        for (env, key, yes) in [
            ("prod", SAMPLE_ED25519, true),
            ("dev", SAMPLE_ED25519, false),
            ("prod", age_key.as_str(), false),
            ("prod", SAMPLE_RSA, false),
        ] {
            let (repo, home) = setup_repo_and_home();
            let cfg_dir = TempDir::new().expect("cfg");
            let mut input = Cursor::new("y\n");
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            run_in_with_config_and_io(
                repo.path(),
                Some(home.path()),
                Some(cfg_dir.path()),
                env.to_string(),
                false,
                Some("alice".to_string()),
                Some(key.to_string()),
                yes,
                &mut input,
                &mut stdout,
                &mut stderr,
            )
            .expect("init without signing prompt");
            let out = String::from_utf8(stdout).expect("utf8");
            assert!(
                !out.contains("Enable ciphertext signing"),
                "{env} {yes} {key}"
            );
            assert!(!out.contains("signing:   enabled"));
            let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
            assert!(!cfg.profile(env).expect(env).sign);
        }
    }

    #[test]
    fn tc_105_init_signing_prompt_does_not_hold_config_lock() {
        const SAMPLE_ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop";
        let (repo, home) = setup_repo_and_home();
        let cfg_dir = TempDir::new().expect("cfg");
        let (r, h, c) = (repo.path(), home.path(), cfg_dir.path());
        let staging_key = test_age_recipient();

        let mut prompt = crate::commands::ActAtPrompt::new("y\n", || {
            init_with_key(r, h, c, "staging", "ci", &staging_key);
        });
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        run_in_with_config_and_io(
            r,
            Some(h),
            Some(c),
            "prod".to_string(),
            false,
            Some("alice".to_string()),
            Some(SAMPLE_ED25519.to_string()),
            false,
            &mut prompt,
            &mut stdout,
            &mut stderr,
        )
        .expect("concurrent init succeeds without ConfigLock deadlock");

        let cfg = EnvcrewConfig::load_from_dir(r).expect("load");
        assert!(cfg.profile("prod").expect("prod").sign);
        assert!(!cfg.profile("staging").expect("staging").sign);
    }
}
