# Detailed Engineering Design — `envlock` (v0.1 – v0.2)

> **Document ID:** `DOC-DESIGN-04`
> **Version:** `1.1.0` (v0.2 Security Hardening)
> **Status:** `APPROVED`
> **Related Docs:** [OVERVIEW.md](./OVERVIEW.md) | [01-BRD.md](./01-BRD.md) | [02-PRD.md](./02-PRD.md) | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | [RULES.md](./RULES.md)

---

## 1. CLI Data Structures (`src/cli.rs` — `FEAT-01`)

```rust
use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "envlock",
    version,
    about = "Commit encrypted .env secrets to Git using your team's GitHub SSH keys — zero cloud, zero config."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize envlock in the current repository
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
        /// Optional public key target (@username, .pub path, or key string)
        #[arg(long)]
        key: Option<String>,
        /// Skip interactive confirmation prompts
        #[arg(short, long)]
        yes: bool,
    },
    /// Add a recipient's public key (@github_user, .pub path, or raw key)
    Add {
        /// @username, path to .pub file, or public key string
        target: String,
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Custom alias for this recipient in .envlock.toml
        #[arg(long)]
        name: Option<String>,
        /// Skip interactive fingerprint confirmation
        #[arg(short, long)]
        yes: bool,
        /// Pin all compatible keys when a target yields multiple keys
        #[arg(long)]
        all_keys: bool,
    },
    /// Remove a recipient's access from an environment (or all environments)
    Remove {
        /// Recipient alias in .envlock.toml
        alias: String,
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Remove recipient across all environments and global [recipients]
        #[arg(long)]
        all: bool,
    },
    /// Encrypt local .env into .env.enc and sync .env.example
    Lock {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Skip interactive untrusted-recipient confirmation prompt
        #[arg(short, long)]
        yes: bool,
        /// Retain inline `# comments` on variable assignments in `.env.example`
        #[arg(long)]
        keep_inline_comments: bool,
    },
    /// Decrypt .env.enc into local .env
    Unlock {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Explicit path to SSH or age private key
        #[arg(short, long)]
        identity: Option<PathBuf>,
        /// Overwrite existing .env without prompting even if modified
        #[arg(short, long)]
        force: bool,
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
}
```

---

## 2. Configuration Schema & Resolution (`src/config.rs` — `FEAT-02`)

### 2.1 `.envlock.toml` Data Model

Using `BTreeMap` ensures **deterministic key ordering** on every save so Git diffs of `.envlock.toml` never shuffle lines across platforms.

```rust
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const CONFIG_FILE_NAME: &str = ".envlock.toml";
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvlockConfig {
    pub version: u32,
    #[serde(default)]
    pub recipients: BTreeMap<String, String>,
    #[serde(default)]
    pub env: BTreeMap<String, EnvProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvProfile {
    pub file: PathBuf,
    pub encrypted: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub example: Option<PathBuf>,
    pub recipients: Vec<String>,
}
```

### 2.2 Default Environment Profile Rules

* For `env == "dev"`:
  * `file = ".env"`
  * `encrypted = ".env.enc"`
  * `example = Some(".env.example")`
* For any named `env == "<name>"` (e.g., `"prod"`):
  * `file = ".env.<name>"` (e.g., `.env.prod`)
  * `encrypted = ".env.<name>.enc"` (e.g., `.env.prod.enc`)
  * `example = None` by default in `.envlock.toml` (matching BRD Section 3.2 `[env.prod]`), while `envlock check --env <name>` resolves `profile.example.unwrap_or(".env.example")` unless `.env.<name>.example` exists on disk.
* Serialization always normalizes output to LF (`\n`) before writing to `.envlock.toml`.

### 2.2a `EnvlockConfig` API (as implemented)

* `from_toml_str` / `to_toml_string` (CRLF→LF, trailing newline) and `load_from_dir` / `save_to_dir(repo_root)` (temp file + `sync_all` + rename; refuses a symlinked `.envlock.toml`); version is probed first so a future `version` yields `UnsupportedVersion`.
* `resolve_env_profile(repo_root, env) -> ResolvedEnvPaths { file, encrypted, example }`.
* `upsert_recipient(env, alias, key)` (creates the env from `EnvProfile::for_env`, dedupes aliases), `resolve_env_recipient_keys(env) -> Result<Vec<(alias, key)>, ConfigError>`, `remove_recipient(alias, env, remove_all)` (prunes `[recipients]` entries no env references).

### 2.3 `ConfigError` (`thiserror`)

* `NotFound(PathBuf)` — instructs user to run `envlock init`.
* `UnsupportedVersion { found: u32, expected: u32 }`
* `EnvironmentNotFound(String)`
* `UnknownRecipientAlias { env: String, alias: String }`
* `NoRecipientsConfigured(String)`
* `InvalidEnvName(String)` — env names limited to `[A-Za-z0-9_-]+` (they become file names); `enc` and `example` are reserved (their defaults would collide with `dev`'s files).
* `InvalidPath { env, path }` — `file`/`encrypted`/`example` must be relative, contain a real component, avoid `..`, `.git`, `.github`, `:` and `.envlock.toml`, and be unique across all envs (case-insensitive). Blocks a hostile `.envlock.toml` redirecting `unlock` writes outside the repo or into Git/CI internals.
* `ParseError { line, column }` (location only — never the source line or value, since serde messages quote values; `INV-SEC-08`) / `SerializeError(#[from] toml::ser::Error)` / `Io(#[from] std::io::Error)`

---

## 3. Lossless `.env` Parser & `.env.example` Generator (`src/env_parser.rs` — `FEAT-03`, `FEAT-12`)

### 3.1 Parsing Requirements & State Machine

A standard `dotenv` loader discards comments, blank lines, and ordering. `envlock` implements a **lossless tokenizing parser** that preserves exact structural fidelity while extracting ordered keys, scrubbing commented-out secrets, and stripping secret values safely:

1. **Line-Ending Normalization on Input:** Accepts `\r\n` (CRLF) and `\n` (LF) seamlessly without leaving trailing `\r` characters attached to values or keys.
2. **AST / Entry Representation:**
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq)]
   pub enum EnvItem {
       BlankLine,
       Comment(String), // Full comment line (commented-out KEY=VAL scrubbed during parse_env)
       Entry {
           leading_ws: String,
           has_export: bool,     // Preserves `export KEY=...` -> `export KEY=`
           key: String,          // Validated identifier `[A-Za-z_][A-Za-z0-9_]*` (or trimmed key)
           inline_comment: Option<String>, // Optional `# comment` after quoted/unquoted value
       },
   }
   ```
   > **Security Hygiene (`INV-SEC-08`):** `EnvItem::Entry` never retains plaintext values, and commented-out assignments (`# OLD_STRIPE=sk_live_...`, `  # export DB_PW=hunter2`) are scrubbed immediately inside `parse_env` before constructing `EnvItem::Comment(...)` so `ParsedEnv` never retains secret values in memory or `Debug` output. Raw bytes of `.env` are passed directly to `crypto::encrypt_armored` during `lock`.
3. **Commented-Out Assignment Scrubbing & Suspicious Comment Scanning (`FEAT-12`):**
   * **Commented-out assignments:** For any full-line comment (`#` after horizontal `leading_ws`), strip leading `#` bytes and immediate horizontal whitespace, check for optional `export` prefix, and split on the first `=`. If the left-hand side passes `is_valid_key(raw_key)`, rewrite the stored comment immediately to `"{leading_ws}{hash_and_ws}{export_prefix}{raw_key}="`. Prose comments where the text before `=` is not a valid identifier (e.g., `# Example: FOO=bar`, `# Docs: https://example.com/?a=1`) are preserved intact.
   * **Suspicious kept-comment scanner (`scan_suspicious_comment_lines`):** Kept (non-scrubbed) full-line comments are scanned for high-confidence credential prefixes (`sk_live_`, `sk_test_`, `rk_live_`, `ghp_`, `github_pat_`, `gho_`, `glpat-`, `AKIA`, `xoxb-`, `xoxp-`, `-----BEGIN `) at the start of the comment or immediately after a non-ASCII-alphanumeric byte. Only 1-based physical line numbers (`start_line`, accurate after multiline quoted entries) are stored in `ParsedEnv::suspicious_comment_lines: Vec<usize>`—never the matched prefix or raw comment text (`INV-SEC-08`).
4. **Value & Multiline Lexing Rules:**
   * **Blank / Whitespace-only lines** -> `EnvItem::BlankLine`.
   * **Comment lines** (first non-whitespace char is `#`) -> `EnvItem::Comment` (scrubbed if commented-out `KEY=VAL`).
   * **Assignment lines:**
     * Optional `export ` prefix (followed by whitespace) is detected and recorded via `has_export = true`.
     * Split on the **first** `=` character (`KEY=postgres://a:b@c/d?x=1` -> key is `KEY`, everything after first `=` is value).
     * **Double-quoted value (`"..."`):** Scans until unescaped closing `"` (handling `\"` and `\\` escapes), allowing spans across multiple physical lines! Any trailing `# comment` on the closing line is captured as `inline_comment`.
     * **Single-quoted value (`'...'`):** Scans literally until closing `'`, including across multiple lines.
     * **Unquoted value:** Consumes single line; detects inline `# comment` preceded by whitespace.
5. **`.env.example` Renderer:**
   * `to_example_string_with_options(&self, keep_inline_comments: bool)` emits each `EnvItem` joined strictly by `\n` (LF), preserving trailing newline if present in input:
     * `BlankLine` -> `""`
     * `Comment(c)` -> `"{c}"`
     * `Entry` -> `"{leading_ws}{export_prefix}{key}="` when `keep_inline_comments == false` (default, `to_example_string()`), or `"{leading_ws}{export_prefix}{key}={optional_inline_comment}"` when `keep_inline_comments == true` (`envlock lock --keep-inline-comments`).
6. **Ordered Key Extraction (`extract_keys`):**
   * Returns ordered deduplicated keys (preserving first occurrence cleanly via `Vec<String>` + `HashSet`) for `diff.rs`. `EnvItem::Comment` lines are excluded.

### 3.2 `src/env_parser.rs` API & `EnvParseError` (as implemented)

* `parse_env(input: &str) -> Result<ParsedEnv, EnvParseError>` — strips optional UTF-8 BOM, normalizes `\r\n` to `\n`, scrubs commented-out assignments, tracks suspicious kept-comment line numbers, and parses into `ParsedEnv { items, trailing_newline, suspicious_comment_lines }`.
* `ParsedEnv::items()`, `ParsedEnv::has_trailing_newline()`, `ParsedEnv::keys()`, `ParsedEnv::scan_suspicious_comment_lines() -> Vec<usize>`, `ParsedEnv::to_example_string()` (defaults to `to_example_string_with_options(false)`), `ParsedEnv::to_example_string_with_options(keep_inline_comments: bool)`.
* Convenience functions: `extract_keys(input: &str) -> Result<Vec<String>, EnvParseError>`, `generate_example(input: &str) -> Result<String, EnvParseError>`, and `generate_example_with_options(input: &str, keep_inline_comments: bool) -> Result<String, EnvParseError>`.
* `EnvParseError` (`thiserror`): `MissingEquals { line }`, `EmptyKey { line }`, `InvalidKey { line }`, `UnclosedQuote { line, quote }`, `UnexpectedTrailingContent { line }` — stores only 1-based line numbers and quote delimiter (never raw lines or secret values; `INV-SEC-08`).

---

## 4. Cryptography & Key Validation Engine (`src/crypto.rs` — `FEAT-04`)

### 4.1 Strict Recipient Validation (`INV-SEC-02`)

```rust
pub enum ValidatedRecipient {
    Age(age::x25519::Recipient),
    Ssh(age::ssh::Recipient),
}
```

Validation logic on trimmed key line:
1. Reject empty lines or comment lines.
2. Explicitly **reject** any string starting with `age1plugin` or containing `plugin` recipient prefixes (`CryptoError::UnsupportedKeyType("age plugins are disabled for security")`).
3. Explicitly **reject** `ecdsa-*` and `sk-*` (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-*`) with `CryptoError::UnsupportedSshKeyType(prefix)` so `github.rs` and `add` can display clear user notices.
4. If prefix is `age1`: parse strictly via `key.parse::<age::x25519::Recipient>()`.
5. If prefix is `ssh-ed25519 ` or `ssh-rsa `: parse strictly via `key.parse::<age::ssh::Recipient>()` (handling `age::ssh::ParseRecipientKeyError`).
6. Any other format -> reject with `CryptoError::InvalidRecipientFormat`.

### 4.2 SHA-256 Key Fingerprinting

* **For SSH keys (`ssh-ed25519 <base64> [comment]`, `ssh-rsa <base64> [comment]`):**
  * Decode the second whitespace-delimited token (standard OpenSSH wire-format base64 blob).
  * Compute `SHA-256` digest over the raw decoded bytes.
  * Encode digest as standard Base64 without `=` padding, prefixed with `SHA256:` (matches `ssh-keygen -lf key.pub` output bit-for-bit so users can cross-check against GitHub Settings -> SSH Keys!).
* **For native `age1...` public keys:**
  * Compute `SHA-256` over the canonical lowercase trimmed `age1...` public key bytes, encoded as unpadded Base64 (`SHA256:<b64>`).

### 4.3 Multi-Recipient ASCII-Armored Encryption

* Accepts `plaintext: &[u8]` and `&[ValidatedRecipient]`.
* Fails if recipient slice is empty (`CryptoError::NoRecipients`).
* Converts recipients into `Box<dyn age::Recipient + Send>`.
* Uses `age::Encryptor::with_recipients(...)` wrapped in `age::armor::ArmoredWriter::wrap_output(..., age::armor::Format::AsciiArmor)`.
* Normalizes armor output line endings (`\r\n` -> `\n`) so `.env.enc` is always LF-clean on Windows, macOS, and Linux.

### 4.4 5-Step Private Identity Discovery, Zeroization & Decryption (`FEAT-04`, `FEAT-13`)

Identity candidate search order:
1. Explicit CLI `--identity <PATH>` (if supplied, **do not silently fall back** if this file is missing/unreadable—fail explicitly!).
2. `ENVLOCK_IDENTITY` environment variable (wrapped in `zeroize::Zeroizing<String>`):
   * If value points to an existing file path -> read identity from that path.
   * Inline `AGE-SECRET-KEY-1...` string -> stored as `InlineSecretKey(Zeroizing<String>)` with redacted `Debug`.
3. `dirs::home_dir()?.join(".ssh").join("id_ed25519")`
4. `dirs::home_dir()?.join(".ssh").join("id_rsa")`
5. `dirs::config_dir()?.join("envlock").join("key.txt")`

Parsing, Passphrase & Memory Zeroization:
* Identity file bytes are read into `Zeroizing<Vec<u8>>`.
* Native `age` identity files (`AGE-SECRET-KEY-1...`): parsed via `age::IdentityFile::from_buffer(...)`.
* SSH private keys (`-----BEGIN OPENSSH PRIVATE KEY-----` / PEM): parsed via `age::ssh::Identity::from_buffer(...)`.
  * `prompt_passphrase_tty` wraps `rpassword::prompt_password(...)` in `Zeroizing<String>`, and `PassphraseCallbacks` returns `Result<Zeroizing<String>, std::io::Error>` moved cleanly into `SecretString::from(std::mem::take(&mut *s))`.
* `decrypt_bytes` and `decrypt_bytes_with_identities` return `Result<Zeroizing<Vec<u8>>, CryptoError>`, and `lock.rs` / `unlock.rs` hold plaintext file reads in `Zeroizing<Vec<u8>>` so secret buffers are wiped on drop.

### 4.5 Atomic Symlink-Safe Restrictive Secret File Writer (`INV-SEC-05`, `FEAT-13`)

`crypto::write_secret_file(path: &Path, contents: &[u8]) -> Result<(), CryptoError>`:
1. Refuses symlink at destination `path` via `fs::symlink_metadata(path)` -> `CryptoError::SymlinkNotAllowed`.
2. Computes sibling temp path `<filename>.envlock-tmp` (covered by `.env.*` in `.gitignore` and disallowed as a tracked role filename in `config.rs`).
3. Refuses symlink at `<filename>.envlock-tmp` (removes stale regular file if present).
4. Opens `<filename>.envlock-tmp` exclusively with `OpenOptions::new().write(true).create_new(true)`:
   * On `#[cfg(unix)]`: sets `.mode(0o600)` at open time (`O_CREAT | O_EXCL` never follows symlinks) AND calls `file.set_permissions(Permissions::from_mode(0o600))` before writing any secret bytes.
   * On `#[cfg(not(unix))]` (Windows): creates exclusively without Unix imports (relies on per-user profile NTFS ACLs).
5. Writes `contents`, calls `file.sync_all()`, drops handle (cleaning up `.envlock-tmp` on any failure), re-checks `path` for symlinks, and atomically replaces `path` via `fs::rename(&tmp_path, path)`.

---

## 5. GitHub Key Fetcher (`src/github.rs` — `FEAT-06`)

* **Endpoint:** `https://github.com/{username}.keys` (validate `username` matches GitHub handle regex `^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$` to prevent URL path traversal or SSRF!).
* **HTTP Client:** `reqwest::blocking::Client::builder().timeout(Duration::from_secs(10)).user_agent("envlock/0.1").build()`.
* **Response Classification:**
  * `404 Not Found` -> actionable error: `GitHub user '@{username}' not found`.
  * `200 OK` -> split lines:
    * Compatible (`ssh-ed25519`, `ssh-rsa`) -> `FetchedKey { key_type, raw_key, fingerprint }`.
    * Skipped (`ecdsa-*`, `sk-*`, etc.) -> recorded in `skipped_notices: Vec<String>` so CLI informs user cleanly.
  * If `0` compatible keys remain -> clear error explaining which key types were found (if any) and how to add an `ed25519`/`rsa` or `age1` key.

---

## 6. Git Guardrails (`src/git.rs` — `FEAT-05`, `FEAT-10`, `FEAT-12`)

1. **`.gitignore` Guard:**
   * Required lines: `.env`, `.env.*`, `!.env.example`, `!.env.*.example`, `!.env.enc`, `!.env.*.enc`.
   * Parses existing `.gitignore` lines (trimmed); appends only missing entries under a `# envlock — protect plaintext secrets` comment block using LF (`\n`).
   * `verify_gitignore_protects_secrets(repo_root)` enforces runtime `.gitignore` coverage before `lock`/`unlock` inside Git repos (`FEAT-10`).
2. **Hardened Pre-Commit Hook (`--hook`, `PRE_COMMIT_HOOK_BLOCK`):**
   * Target path: `.git/hooks/pre-commit`.
   * POSIX `#!/bin/sh` script written strictly with `\n` bytes (no `\r\n` ever!) and `0o755` permissions on Unix.
   * Runs `git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR` so non-ASCII folder names (e.g., `servicé/.env`) and staged `git mv` renames are inspected unquoted.
   * Extracts each file's basename (`${file##*/}`) and lowercases it portably via `LC_ALL=C tr '[:upper:]' '[:lower:]'` so `.ENV` on case-insensitive macOS/Windows filesystems is caught.
   * For basenames matching `.env|.env.*`:
     * `*.example)` -> allow.
     * `*.enc)` -> inspect a bounded 64-byte prefix of the staged index blob (`git show ":$file" 2>/dev/null | head -c 64 | LC_ALL=C tr '\000' '?' | LC_ALL=C tr -d '\r' | head -n 1`)—translating NUL bytes to `?` rather than deleting them so NUL-prefixed binary payloads cannot spoof the header—and abort with exit `1` unless line 1 equals `-----BEGIN AGE ENCRYPTED FILE-----`.
     * `*)` -> print `error: refusing to commit plaintext secret file: <file>` and exit `1`.
   * Preserves `HOOK_START_MARKER` / `HOOK_END_MARKER` so re-running `envlock init --hook` idempotently upgrades older `v0.1.0` hook blocks via `replace_hook_marker_block` while leaving surrounding custom POSIX sh/bash hook logic intact.

---

## 7. Drift Checker (`src/diff.rs` — `FEAT-08`)

* Inputs: `example_content: &str`, `env_content: &str`.
* Calls `env_parser::extract_keys(example_content)` -> `expected_keys` and `env_parser::extract_keys(env_content)` -> `actual_keys`.
* Computes:
  * `missing_keys`: keys in `expected_keys` not in `actual_keys` (preserves `.env.example` order).
  * `extra_keys`: keys in `actual_keys` not in `expected_keys` (preserves `.env` order).
* `DriftReport { missing_keys, extra_keys }`:
  * `is_clean() -> bool`: `missing_keys.is_empty() && extra_keys.is_empty()`.
  * Terminal output uses `owo-colors` (respecting `NO_COLOR` / `--ci` formatting cleanly):
    * Red `- MISSING_KEY (present in .env.example, missing in .env)`
    * Yellow `+ EXTRA_KEY (present in .env, missing in .env.example)`
    * Green summary when in sync.

---

## 8. Out-of-Repo Local Recipient Trust Store (`src/trust.rs` — `FEAT-11`)

### 8.1 Threat Model & Purpose (`Finding 1 [High]`)

Because `.envlock.toml` is committed inside the Git repository, relying solely on `.envlock.toml` during `envlock lock` would allow a malicious Pull Request or compromised branch to silently inject an unauthorized recipient alias (`lead-laptop = "ssh-ed25519 AAAA..."`) or swap the public key under an existing teammate alias (`alice`), tricking a developer into encrypting secrets to the attacker on the next `envlock lock`.

`src/trust.rs` maintains an **out-of-repo TOFU fingerprint registry** at `<config_dir>/envlock/trusted.toml` keyed by `(canonical_repo_root, env_name)` -> sorted set of approved `SHA256:<base64>` public-key fingerprints.

### 8.2 Data Structures & `trusted.toml` Schema

```rust
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const ENVLOCK_CONFIG_DIR_VAR: &str = "ENVLOCK_CONFIG_DIR";
pub const CURRENT_TRUST_STORE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedRecipient {
    pub alias: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustStore {
    #[serde(default = "default_version")]
    pub version: u32, // 1
    #[serde(default)]
    pub repos: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    // canonical_repo_key -> env_name -> sorted set of approved "SHA256:..." fingerprints
}
```

Example `<config_dir>/envlock/trusted.toml` (deterministic `BTreeMap`/`BTreeSet` ordering, LF line endings, `0o600` permissions on Unix):

```toml
version = 1

[repos."/home/aman/app"]
dev = [
    "SHA256:eC1wKLLOgtDH5Km46wvhlgPXw7k7g9eVYZo+zbwtB44",
    "SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY",
]
prod = ["SHA256:eC1wKLLOgtDH5Km46wvhlgPXw7k7g9eVYZo+zbwtB44"]
```

### 8.3 Config Directory & Canonical Repo Key Resolution

1. **`resolve_config_dir(explicit: Option<&Path>) -> Result<PathBuf, TrustError>`:**
   * `Some(p)` -> `Ok(p.to_path_buf())` (used by dependency-injected unit tests so tests never read or mutate the host developer's real `~/.config/envlock/trusted.toml`).
   * `ENVLOCK_CONFIG_DIR` environment variable if set and non-empty.
   * On `#[cfg(unix)]`: `XDG_CONFIG_HOME` if set and non-empty (ensuring consistent test/CLI isolation across Linux and macOS), else `dirs::config_dir()`.
   * On `#[cfg(not(unix))]`: `dirs::config_dir()` (`%APPDATA%` on Windows).
   * Returns `Err(TrustError::NoConfigDir)` if no config root can be resolved.
2. **`trust_store_path(config_dir: Option<&Path>) -> Result<PathBuf, TrustError>`:**
   * Resolves `<config_dir>/envlock/trusted.toml`.
3. **`canonical_repo_key(repo_root: &Path) -> Result<String, TrustError>`:**
   * Calls `fs::canonicalize(repo_root)` and normalizes to a deterministic UTF-8 string (stripping the Windows `\\?\` verbatim UNC prefix when present so paths from different callers match reliably).

### 8.4 Atomic `0o600` I/O, Symlink Refusal & Core Operations

* **`TrustError` (`thiserror`):** Typed variants covering `NoConfigDir`, `SymlinkDetected(PathBuf)`, `UnsupportedVersion { found, expected }`, `Canonicalize { path, source }`, `ParseError`, `SerializeError`, and `Io`.
* **`load_trust_store(config_dir: Option<&Path>) -> Result<TrustStore, TrustError>`:**
  * Returns an empty v1 `TrustStore` if `trusted.toml` does not exist yet.
  * Refuses symlinks via `fs::symlink_metadata` on both `<config_dir>/envlock` and `trusted.toml` (`TrustError::SymlinkDetected`).
  * Parses TOML and enforces `version == 1`.
* **`save_trust_store(store: &TrustStore, config_dir: Option<&Path>) -> Result<PathBuf, TrustError>`:**
  * Creates `<config_dir>/envlock` if missing (setting `0o700` directory mode on `#[cfg(unix)]`) and refuses symlinks on both the directory and `trusted.toml`.
  * Serializes TOML normalized to LF (`\n`).
  * Writes atomically via a unique sibling temp file opened with `create_new(true)` (and `mode(0o600)` + `fs::set_permissions(..., 0o600)` on `#[cfg(unix)]`), calls `write_all` + `sync_all`, and atomically `fs::rename`s onto `trusted.toml` (cleaning up the temp file on any error).
* **`find_untrusted_recipients(repo_root: &Path, env: &str, recipients: &[(String, String)], config_dir: Option<&Path>) -> Result<Vec<UntrustedRecipient>, TrustError>`:**
  * Looks up the approved `BTreeSet<String>` for `(canonical_repo_key(repo_root)?, env)`.
  * Returns every `(alias, fingerprint)` in input order whose `fingerprint` is absent from the approved set—catching **both** newly added aliases (`lead-laptop`) and key swaps under an existing alias (`alice`).
* **`record_trusted_recipients(repo_root: &Path, env: &str, fingerprints: &[String], config_dir: Option<&Path>) -> Result<PathBuf, TrustError>`:**
  * Inserts `fingerprints` into `store.repos[repo_key][env]` and persists atomically via `save_trust_store`.
  * Invoked automatically when `envlock init` initializes a new environment, when `envlock add` pins confirmed recipient(s), and when `envlock lock` succeeds after the user confirms untrusted recipient(s) via `[y/N]` or `--yes`.

---

## 9. Selective Multi-Key Pinning (`src/commands/add.rs` — `FEAT-13`)

`select_candidates(candidates, env, yes, all_keys, reader, stdout) -> Result<Vec<CandidateKey>>`:
1. **Single candidate (`candidates.len() <= 1`):** Preserves existing `[y/N]: ` confirmation when `!yes`.
2. **Multiple candidates (`candidates.len() > 1`):**
   * `yes && !all_keys`: fails before mutating `.envlock.toml` or `trusted.toml` (`target returned N compatible public keys; re-run interactively to select specific key(s) or pass --all-keys with --yes to pin all N keys`).
   * `yes && all_keys`: selects all candidates without prompting.
   * `!yes && all_keys`: prompts `Add all N recipient(s) to environment '<env>'? [y/N]: `.
   * `!yes && !all_keys`: prompts `Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]: `:
     * Empty input -> `[1]`; `all` / `*` -> all candidates; `n` / `no` / `q` / `quit` / `cancel` / EOF -> abort cleanly; comma-separated 1-based indices -> validated (`1..=N`) and deduplicated in selection order.
     * Selecting 1 of N keys yields `selected.len() == 1`, assigning `<base>` with no `-2` suffix.
