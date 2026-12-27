# Detailed Engineering Design — `envcrew` (v0.1 – v0.3)

> **Document ID:** `DOC-DESIGN-04`
> **Version:** `1.3.0` (v0.4.0 Wave 9 rename from `envlock` to `envcrew`)
> **Status:** `APPROVED`
> **Related Docs:** [OVERVIEW.md](./OVERVIEW.md) | [01-BRD.md](./01-BRD.md) | [02-PRD.md](./02-PRD.md) | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | [RULES.md](./RULES.md)

---

## 1. CLI Data Structures (`src/cli.rs` — `FEAT-01`)

```rust
use clap::{Parser, Subcommand};
use std::path::PathBuf;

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
        /// Optional local public key (.pub path or public key string)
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
        /// Pin all compatible keys when a target yields multiple keys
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
        /// Remove recipient across all environments and global [recipients]
        #[arg(long)]
        all: bool,
    },
    /// Encrypt local .env into .env.enc and sync .env.example
    Lock {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Acknowledge non-key-injection prompts (e.g. external recipient removal); never auto-trusts unknown/changed fingerprints (`FEAT-15`)
        #[arg(short, long)]
        yes: bool,
        /// Explicitly trust specific new or rotated recipient SHA-256 fingerprint(s) non-interactively (`FEAT-15`)
        #[arg(long = "trust-fingerprint", value_name = "SHA256:...")]
        trust_fingerprints: Vec<String>,
        /// Retain inline `# comments` on variable assignments in `.env.example`
        #[arg(long)]
        keep_inline_comments: bool,
        /// Strip prose comments from `.env.example` (retaining only `# ---` / `## ` section headers) (`FEAT-17`)
        #[arg(long)]
        strip_comments: bool,
        /// Write detached OpenSSH `SSHSIG` signature `<encrypted>.sig` (`FEAT-16`)
        #[arg(long)]
        sign: bool,
        /// Optional explicit SSH signing key path when `--sign` / `sign = true` is active (`FEAT-16`)
        #[arg(short, long)]
        identity: Option<PathBuf>,
        /// Plaintext path `.envcrew.toml` must use (`FEAT-16`)
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Inspect, approve, or revoke out-of-repo local recipient and path trust (`FEAT-15`)
    Trust {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Print current `.envcrew.toml` vs `trusted.toml` audit table (exit 1 if unapproved changes exist)
        #[arg(long)]
        status: bool,
        /// Revoke a recipient alias from local `trusted.toml` for `--env`
        #[arg(long, value_name = "ALIAS")]
        revoke: Option<String>,
        /// Require detached `<encrypted>.sig` verification on future `unlock` runs for `--env` (`FEAT-16`)
        #[arg(long)]
        require_signature: bool,
        /// Add allowed signer alias(es) or `SHA256:...` fingerprint(s) for `--env` (`FEAT-16`)
        #[arg(long = "allow-signer")]
        allow_signers: Vec<String>,
        /// Stop requiring signatures for `--env` on this machine (`FEAT-16`)
        #[arg(long)]
        allow_unsigned: bool,
        /// Reset the remembered rollback version for `--env` to the current signed file's version (interactive only) (`#106`)
        #[arg(long)]
        reset_version: bool,
        /// Approve non-`KeyChanged` fresh-clone seeding non-interactively
        #[arg(short, long)]
        yes: bool,
    },
    /// Decrypt .env.enc into local .env
    Unlock {
        /// Target environment name
        #[arg(short, long, default_value = "dev")]
        env: String,
        /// Explicit path to SSH or age private key
        #[arg(short, long, env = "ENVCREW_IDENTITY", value_parser = IdentityPathParser)]
        identity: Option<PathBuf>,
        /// Overwrite existing .env without prompting even if modified
        #[arg(short, long)]
        force: bool,
        /// Require `<encrypted>.sig` signed by one of these `SHA256:...` fingerprints (`ENVCREW_ALLOWED_SIGNERS`) (`FEAT-16`)
        #[arg(long = "verify-signer")]
        verify_signers: Vec<String>,
        /// Plaintext path `.envcrew.toml` must use (`FEAT-16`)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Allow unlocking a signed file older than the remembered version (interactive only; never lowers the remembered version) (`#106`)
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
```

---

## 2. Configuration Schema & Resolution (`src/config.rs` — `FEAT-02`)

### 2.1 `.envcrew.toml` Data Model

Using `BTreeMap` ensures **deterministic key ordering** on every save so Git diffs of `.envcrew.toml` never shuffle lines across platforms.

```rust
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const CONFIG_FILE_NAME: &str = ".envcrew.toml";
pub const CURRENT_SCHEMA_VERSION: u32 = 1;
pub const REPO_ID_LEN: usize = 26;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvcrewConfig {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub recipients: BTreeMap<String, String>,
    #[serde(default)]
    pub env: BTreeMap<String, EnvProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvProfile {
    pub file: PathBuf,
    pub encrypted: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example: Option<PathBuf>,
    #[serde(default)]
    pub recipients: Vec<String>,
    /// Optional per-developer excluded keys stripped before encryption & preserved on unlock (`FEAT-17`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_keys: Vec<String>,
    /// Optional policy requiring `envcrew lock` to emit `<encrypted>.sig` (`FEAT-16`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub sign: bool,
    /// Optional policy stripping prose comments when generating `.env.example` (`FEAT-17`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_example: bool,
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
  * `example = None` by default in `.envcrew.toml` (matching BRD Section 3.2 `[env.prod]`), while `envcrew check --env <name>` resolves `profile.example.unwrap_or(".env.example")` unless `.env.<name>.example` exists on disk.
* Serialization always normalizes output to LF (`\n`) before writing to `.envcrew.toml`.

### 2.2a `EnvcrewConfig` API (as implemented)

* `from_toml_str` / `to_toml_string` (CRLF→LF, trailing newline) and `load_from_dir` / `save_to_dir(repo_root)` (temp file + `sync_all` + rename; refuses a symlinked `.envcrew.toml`); version is probed first so a higher `version` yields `NewerVersion` and a lower one `UnsupportedVersion` (issue #114).
* `resolve_env_profile(repo_root, env) -> ResolvedEnvPaths { file, encrypted, example }`.
* `upsert_recipient(env, alias, key)` (creates the env from `EnvProfile::for_env`, dedupes aliases), `resolve_env_recipient_keys(env) -> Result<Vec<(alias, key)>, ConfigError>`, `remove_recipient(alias, env, remove_all)` (prunes `[recipients]` entries no env references).

### 2.3 `ConfigError` (`thiserror`) & Wave 7–8 Path/Schema Hardening (`FEAT-14`, `FEAT-17`)

* `NotFound(PathBuf)` — instructs user to run `envcrew init`.
* `LegacyConfig` *(Wave 9: `FEAT-18`)* — `.envcrew.toml` is missing but a pre-rename `.envlock.toml` exists. Links to the upgrade steps in `docs/GUIDE.md`. The old file is never read, and `init` refuses to create a second config next to it.
* `UnsupportedVersion { found: u32, expected: u32 }` — `version` lower than this build supports.
* `NewerVersion { found: u32, supported: u32 }` — `version` higher than this build supports. Says to upgrade and links `crate::UPGRADE_GUIDE_URL` (`docs/GUIDE.md` section 12). The probe ignores other fields, so a newer schema with new settings reports this, not a parse error (issue #114).
* `EnvironmentNotFound(String)`
* `UnknownRecipientAlias { env: String, alias: String }`
* `NoRecipientsConfigured(String)`
* `InvalidEnvName(String)` — env names limited to `is_safe_env_suffix(name)` (`1..=32` chars of `[A-Za-z0-9_-]`, no dots, and never matching `FORBIDDEN_ROLE_SUFFIXES` or `php*` so `--env php` cannot create `.env.php`).
* `InvalidPath { env, path }` — `file`/`encrypted`/`example` must be relative, contain a real component, avoid `..`, `.git`, `.github`, `:`, parts that end in a dot or space (Windows drops these, so `public.` is `public`), and `.envcrew.toml`, and be unique across all envs (case-insensitive). In addition (`FEAT-14` / `N1`):
  1. **Single-Token Role Suffixes (`is_safe_env_suffix`):** `file` must be `.env` or `.env.<suffix>`; `encrypted` must be `.env.enc` or `.env.<suffix>.enc`; `example` must be `.env.example` or `.env.<suffix>.example`, where `<suffix>` is `1..=32` `[A-Za-z0-9_-]` characters (**zero dots**, preventing multi-extension Apache `mod_mime` web shells like `.env.php.prod`) and lowercased `<suffix>` does not start with `"php"` or `"envcrew-tmp"` and is not in `FORBIDDEN_ROLE_SUFFIXES` (`phtml`, `phar`, `inc`, `cgi`, `fcgi`, `pl`, `py`, `pyc`, `rb`, `erb`, `sh`, `bash`, `zsh`, `ksh`, `fish`, `csh`, `js`, `mjs`, `cjs`, `jsx`, `ts`, `tsx`, `html`, `htm`, `xhtml`, `shtml`, `svg`, `xml`, `wasm`, `asp`, `aspx`, `jsp`, `jspx`, `ps1`, `psm1`, `bat`, `cmd`, `vbs`, `exe`, `dll`, `so`, `dylib`, `bin`, `jar`, `war`, `htaccess`, `htpasswd`, `conf`, `config`, `ini`, `json`, `yml`, `yaml`, `toml`, `sql`, `enc`, `example`, `sig`, `tmp`, `envcrew-tmp`, `bak`, `swp`).
  2. **Web-Root Folder Refusal (`FORBIDDEN_WEB_ROOT_COMPONENTS`):** `profile.file` must not contain directory components equal (case-insensitively) to `public`, `www`, `htdocs`, `wwwroot`, `webroot`, `cgi-bin`, or `static` (while permitting monorepo application directories such as `apps/web/.env` or `services/api/.env.staging`).
* `InvalidLocalKey { env, reason }` *(Wave 8: `FEAT-17`)* — `local_keys` must contain `<= 200` unique `[A-Za-z_][A-Za-z0-9_]*` variable names and must be empty on production environment profiles (`is_production_profile(env_name, profile)`, matching `is_production_env` across `env_name` and the `file` / `encrypted` / `example` role suffixes where any `-` / `_` separated part equals `prod` or `production`, case-insensitive; `product*` is allowed). `EnvcrewConfig` and `EnvProfile` use `deny_unknown_fields`, so a misspelled or misplaced setting is a `ParseError`. The version is checked first, so a newer schema is still `UnsupportedVersion` (issue #96).
* `InvalidRepoId(String)` *(`#91`)* — `repo_id` when present must be exact length `REPO_ID_LEN` (`26`) ASCII alphanumeric `[A-Za-z0-9]` (rejecting `:`, `-`, `_`, whitespace, control/display-unsafe chars, shorter/longer strings, and empty strings). Generated via OS CSPRNG (`rand` / `getrandom`) using lowercase `[0-9a-z]` (~134.4 bits of entropy). `CURRENT_SCHEMA_VERSION` stays `1` so existing repositories remain opt-in and backward-compatible.
* `ParseError { line, column }` (location only — never the source line or value, since serde messages quote values; `INV-SEC-08`) / `SerializeError(#[from] toml::ser::Error)` / `Io(#[from] std::io::Error)`

---

## 3. Lossless `.env` Parser & `.env.example` Generator (`src/env_parser.rs` — `FEAT-03`, `FEAT-12`)

### 3.1 Parsing Requirements & State Machine

A standard `dotenv` loader discards comments, blank lines, and ordering. `envcrew` implements a **lossless tokenizing parser** that preserves exact structural fidelity while extracting ordered keys, scrubbing commented-out secrets, and stripping secret values safely:

1. **Line-Ending Normalization on Input:** Accepts `\r\n` (CRLF) and `\n` (LF) seamlessly without leaving trailing `\r` characters attached to values or keys. A lone `\r` is also a line break, including inside quoted values, because common `.env` loaders treat it as one; otherwise it could hide a `local_keys` assignment (issue #64). U+2028 and U+2029 are not converted, because loaders disagree on them; with `local_keys`, `lock` refuses the file instead (issue #94).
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
   * **Commented-out assignments:** For any full-line comment (`#` after horizontal `leading_ws`), strip leading `#` bytes and immediate horizontal whitespace, check for optional `export` prefix, and split on the first `=`. If the left-hand side passes `is_valid_key(raw_key)`, rewrite the stored comment immediately to `"{leading_ws}{hash_and_ws}{export_prefix}{raw_key}="`. Any mix of `#` and whitespace before the key is skipped (`# # KEY=value`). If the value opens a quote that a following comment line closes, the whole block is one item (`FEAT-17`). Blank lines may be part of it, and an assignment that opens the same quote ends it, because the first quote was never closed (issue #94). Prose comments where the text before `=` is not a valid identifier (e.g., `# Example: FOO=bar`, `# Docs: https://example.com/?a=1`) are preserved intact.
   * **Suspicious kept-comment scanner (`scan_suspicious_comment_lines`):** Kept (non-scrubbed) full-line comments are scanned for high-confidence credential prefixes (`sk_live_`, `sk_test_`, `rk_live_`, `ghp_`, `github_pat_`, `gho_`, `glpat-`, `AKIA`, `xoxb-`, `xoxp-`, `-----BEGIN `) at the start of the comment or immediately after a non-ASCII-alphanumeric byte. Only 1-based physical line numbers (`start_line`, accurate after multiline quoted entries) are stored in `ParsedEnv::suspicious_comment_lines: Vec<usize>`—never the matched prefix or raw comment text (`INV-SEC-08`).
4. **Value & Multiline Lexing Rules:**
   * **Blank / Whitespace-only lines** -> `EnvItem::BlankLine`.
   * **Comment lines** (first non-whitespace char is `#`) -> `EnvItem::Comment` (scrubbed if commented-out `KEY=VAL`).
   * **Assignment lines:**
     * Optional `export ` prefix (followed by whitespace) is detected and recorded via `has_export = true`.
     * Split on the **first** `=` character (`KEY=postgres://a:b@c/d?x=1` -> key is `KEY`, everything after first `=` is value).
     * **Double-quoted value (`"..."`):** Scans until unescaped closing `"` (handling `\"` and `\\` escapes), allowing spans across multiple physical lines! Any trailing `# comment` on the closing line is captured as `inline_comment`.
     * **Single-quoted value (`'...'`):** Scans literally until closing `'`, including across multiple lines.
     * **Backtick value:** Must close on the same line (`` \` `` is an escape), otherwise `UnclosedBacktick`: loaders disagree on whether it continues, so either reading could leak a value (issue #94). An inline comment can only start after the closing backtick.
     * **Unquoted value:** Consumes single line; detects inline `# comment` preceded by whitespace.
5. **`.env.example` Renderer:**
   * `to_example_string_with_options(&self, keep_inline_comments: bool)` emits each `EnvItem` joined strictly by `\n` (LF), preserving trailing newline if present in input:
     * `BlankLine` -> `""`
     * `Comment(c)` -> `"{c}"`
     * `Entry` -> `"{leading_ws}{export_prefix}{key}="` when `keep_inline_comments == false` (default, `to_example_string()`), or `"{leading_ws}{export_prefix}{key}={optional_inline_comment}"` when `keep_inline_comments == true` (`envcrew lock --keep-inline-comments`).
6. **Ordered Key Extraction (`extract_keys`):**
   * Returns ordered deduplicated keys (preserving first occurrence cleanly via `Vec<String>` + `HashSet`) for `diff.rs`. `EnvItem::Comment` lines are excluded.

### 3.2 `src/env_parser.rs` API, `EnvParseError` & Wave 8 `local_keys` / Comment Extensions (`FEAT-17`)

* `parse_env(input: &str) -> Result<ParsedEnv, EnvParseError>` — strips optional UTF-8 BOM, normalizes `\r\n` and lone `\r` to `\n`, scrubs commented-out assignments, tracks suspicious comment line numbers (full-line and inline), and parses into `ParsedEnv { items, trailing_newline, suspicious_comments }`.
* **Wave 8 Suspicious-Comment & `strict_example` Extensions (`FEAT-17` / `N8`):**
  * Expands `SUSPICIOUS_COMMENT_PREFIXES` with `sk-proj-`, `sk-svcacct-`, `sk-ant-`, `rk_test_`, `AIza`, `SG.`, `xapp-`, `xoxa-`, `ghs_`, `ghu_`, `ghr_`, `npm_`, `pypi-`, `ASIA`, `hf_`, `dop_v1_`, `whsec_`, plus structured JWT (`eyJ[A-Za-z0-9_-]{10,}\.eyJ`) and URI userinfo (`://[^/\s:]*:[^/\s]+@`, so `redis://:pass@host` with no user name is caught) credential checks. A token character must follow each prefix, so prose such as `ASIA region` is not flagged (emitting line-number-only warnings, `INV-SEC-08`).
  * `to_example_string_with_mode(keep_inline_comments: bool, strip_prose_comments: bool)`: when `strip_prose_comments` (`--strip-comments` or `profile.strict_example`) is `true` (`lock` then ignores `--keep-inline-comments`), drops `EnvItem::Comment` lines unless trimmed text starts with `# ---` or `## ` (preserving clean section dividers while eliminating free-text comment secret leaks).
* **Wave 8 `Zeroizing` Lossless `local_keys` Split & Merge (`FEAT-17` / `F1`):**
  * `strip_local_keys_for_encryption(input: &str, local_keys: &BTreeSet<&str>) -> Result<SharedContent, EnvParseError>` — scans logical items (keeping multiline single/double-quoted assignments intact), omits active assignments whose key is in `local_keys` and every full-line comment that names one as a whole word, and returns `SharedContent { text: Zeroizing<String>, omitted_comment_lines }` so `local_keys` values never enter `.env.enc` while `ParsedEnv` never stores values.
    Refuses an inline comment that names a local key (`LocalKeyInInlineComment`), because it could not be kept in the local file after `unlock`, and U+2028 / U+2029 (`UnicodeLineSeparator`). The merge below uses the same rule, so left-out comments stay in the developer's file.
  * `parse_env_for_example(input, local_keys)` — `parse_env` without the prose comments that name a local key. `mentioned_keys(input, keys)` finds keys that are assigned or named in a comment, for the removed-key gate in `lock`.
  * `merge_decrypted_with_local_keys(decrypted: &str, existing_local: Option<&str>, local_keys: &[String]) -> Result<(Zeroizing<String>, Vec<String>), MergeError>` — extracts raw LF-normalized assignment slices for `local_keys` from `existing_local` (if present), merges them deterministically with `decrypted` shared lines inside `Zeroizing<String>`, appends `KEY=` for any `local_keys` missing locally, and returns `(merged_env, missing_key_names)` with redacted errors/`Debug` (`INV-SEC-08`). Local lines keep their place relative to the shared lines (aligned by variable name with `similar`), because `${VAR}` references depend on order. Values for `local_keys` found in `decrypted` are ignored; `unlock` warns about them, and refuses when the signature was verified, because the unsigned `.envcrew.toml` must not hide signed values. `MergeError::{Decrypted, ExistingLocal}` says which input failed; a broken existing file stops `unlock` even with `--force`, so local values are never lost.
  * `canonicalize(input: &str) -> Zeroizing<String>` — BOM-free, LF, terminated form used to compare the existing file with the merged output, so CRLF files do not trigger overwrite prompts.
  * `lock` appends `KEY=` to the example file for every `local_keys` entry missing from the locker's own file, because `unlock` creates all of them and `check` compares key sets.
* `EnvParseError` (`thiserror`): `MissingEquals { line }`, `EmptyKey { line }`, `InvalidKey { line }`, `UnclosedQuote { line, quote }`, `UnexpectedTrailingContent { line }`, `UnclosedBacktick { line }`, `UnicodeLineSeparator { line }`, `LocalKeyInInlineComment { line }` — stores only 1-based line numbers and quote delimiter (never raw lines or secret values; `INV-SEC-08`).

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
2. `ENVCREW_IDENTITY` environment variable (wrapped in `zeroize::Zeroizing<String>`):
   * If value points to an existing file path -> read identity from that path.
   * Inline `AGE-SECRET-KEY-1...` string -> stored as `InlineSecretKey(Zeroizing<String>)` with redacted `Debug`.
3. `dirs::home_dir()?.join(".ssh").join("id_ed25519")`
4. `dirs::home_dir()?.join(".ssh").join("id_rsa")`
5. `dirs::config_dir()?.join("envcrew").join("key.txt")`

Parsing, Passphrase & Memory Zeroization:
* Identity file bytes are read into `Zeroizing<Vec<u8>>`.
* Native `age` identity files (`AGE-SECRET-KEY-1...`): parsed via `age::IdentityFile::from_buffer(...)`.
* SSH private keys (`-----BEGIN OPENSSH PRIVATE KEY-----` / PEM): parsed via `age::ssh::Identity::from_buffer(...)`.
  * `prompt_passphrase_tty` wraps `rpassword::prompt_password(...)` in `Zeroizing<String>`, and `PassphraseCallbacks` returns `Result<Zeroizing<String>, std::io::Error>` moved cleanly into `SecretString::from(std::mem::take(&mut *s))`.
* `decrypt_bytes_with_identities` uses `age::Decryptor::new_buffered`, because `Decryptor::new` takes quadratic time in the number of recipients.
  The plaintext buffer has the size of the ciphertext from the start, so it never grows and leaves an unwiped copy. Key prefixes are compared in place for the same reason (issue #64).
* `decrypt_bytes` and `decrypt_bytes_with_identities` return `Result<Zeroizing<Vec<u8>>, CryptoError>`, and `lock.rs` / `unlock.rs` hold plaintext file reads in `Zeroizing<Vec<u8>>` so secret buffers are wiped on drop.

### 4.5 Atomic Symlink-Safe Restrictive Secret File Writer (`INV-SEC-05`, `FEAT-13`)

`crypto::write_secret_file(path: &Path, contents: &[u8]) -> Result<(), CryptoError>`:
1. Refuses a symlink at `path` (`CryptoError::SymlinkNotAllowed`), and at `<filename>.envcrew-tmp`, the fixed temporary name up to `0.5.2`. A regular file with that name is removed.
2. `fs_util::TempFile::write` creates the sibling `<filename>.envcrew-tmp-<pid>-<counter>` with `create_new(true)`, which never follows a symlink, and retries with the next counter if the name is taken. `.env.*` in `.gitignore` covers the name, and `config.rs` refuses it as a role filename.
   * On `#[cfg(unix)]`: sets `0o600` at open time AND via `set_permissions` before writing any secret bytes.
   * On `#[cfg(not(unix))]` (Windows): creates exclusively without Unix imports (relies on per-user profile NTFS ACLs).
3. Writes `contents`, calls `sync_all()`, closes the file, re-checks `path` for symlinks, and renames the file over `path`. Dropping a `TempFile` without `commit` deletes it.

`TempFile` also writes `.envcrew.toml`, `trusted.toml` and the files of `lock`. Before writing, it removes files with such a name for the same target that are older than one minute, because a crash may have left plaintext in them. `lock` does the same for the plaintext file. A younger file may belong to a running process (issue #64).

`lock` stages the encrypted file, signature and example, then renames all of them while holding the trust store lock (section 8), so two concurrent locks never leave the encrypted file of one with the signature of the other. Without a writable config folder it continues without the lock.

---

## 5. GitHub Key Fetcher (`src/github.rs` — `FEAT-06`)

* **Endpoint:** `https://github.com/{username}.keys` (validate `username` matches GitHub handle regex `^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$` to prevent URL path traversal or SSRF!).
* **HTTP Client:** `reqwest::blocking::Client` with `.timeout(10s)`, `.https_only(true)`, `.redirect(Policy::none())` and the user agent `envcrew/<version>`.
* **Response Limits:** the body is read in chunks up to `MAX_KEYS_BODY_BYTES` (256 KiB) and stops at the first read that ends more than 10 seconds after the headers, because the client timeout applies to each read on its own. `parse_github_keys_body` enforces the same size and at most `MAX_KEY_LINES` (1000) key lines. Exceeding a limit is an error, never a partial list.
* **Response Classification:**
  * `404 Not Found` -> actionable error: `GitHub user '@{username}' not found`.
  * `403` / `429` -> `RateLimited`; any `3xx` -> `UnexpectedRedirect`; other statuses -> `HttpStatus`. Response bodies and redirect targets are never printed.
  * `200 OK` -> split lines:
    * Compatible (`ssh-ed25519`, `ssh-rsa`) -> `FetchedKey { key_type, raw_key, fingerprint }`.
    * Skipped (`ecdsa-*`, `sk-*`, etc.) -> recorded in `skipped_notices: Vec<String>` so CLI informs user cleanly.
  * If `0` compatible keys remain -> clear error explaining which key types were found (if any) and how to add an `ed25519`/`rsa` or `age1` key.

* **Repeated Keys:** for every `add` target, `drop_repeated_keys` keeps the first copy of each key, compared by fingerprint.
* **Key Comments Are Untrusted:** for every `add` target, `key_preview` shows only the key type and key data, because a comment could imitate or overwrite the fingerprint. A comment with control, bidi or invisible characters (`config::is_display_unsafe`: also `Default_Ignorable_Code_Point` except the variation selectors that emoji use) is dropped before pinning; other comments are pinned unchanged.

---

## 6. Git Guardrails (`src/git.rs` — `FEAT-05`, `FEAT-10`, `FEAT-12`, `FEAT-14`, `FEAT-16`, `FEAT-17`)

1. **Hierarchical `.gitignore` Guard (`FEAT-05`, `FEAT-10`, `FEAT-14`, `FEAT-16`):**
   * Required lines: `.env`, `.env.*`, `!.env.example`, `!.env.*.example`, `!.env.enc`, `!.env.*.enc` (extended with `!.env.enc.sig` and `!.env.*.enc.sig` in `FEAT-16` so detached `SSHSIG` files are tracked cleanly).
   * Parses existing `.gitignore` lines (dropping only trailing spaces, as Git does); appends only missing entries under a `# envcrew — protect plaintext secrets` comment block using LF (`\n`). The result is evaluated with the same matcher; if other rules cancel the patterns, they are moved to the end. `GitignoreUpdate::exposed` lists other `!` rules that expose a plaintext `.env` file, which are reported but kept. If a target is exposed while the patterns are in effect, `PlaintextReincluded` names the rule and its file instead of suggesting `envcrew init`.
   * **Wave 7 Hierarchical Matcher (`FEAT-14` / `N6`):** `verify_gitignore_protects_file(repo_root, rel_file)` uses `src/gitignore.rs` (pure Rust, zero shelling out). It gives the same results as Git, and a file counts as ignored only if it is under every `GitBehavior`: with and without `core.ignorecase`, and for Git versions that do or do not match the text before the first wildcard separately. Matching never backtracks, so a hostile pattern cannot hang the command, and ignore files over 1 MiB are refused (Git 2.46 and newer skip files over 100 MiB). Sources are left out where that can only make the check stricter: a file above the project that cannot be read or compared exactly, with everything below its precedence, and `info/exclude` if another repository encloses this one, since that repository can track the same files without reading it. Supported Git versions are 2.20 and newer, except 2.34.0: older ones and that release match some `**` patterns differently. `Repository::containing` finds the innermost repository that contains the file: the project, a folder above it, or one nested inside it. It then reads `.git/info/exclude` (if present) and every `.gitignore` from the top of that repository down to the file, in Git precedence order (rejecting symlinks in the project), and verifies that `rel_file`, `<filename>.envcrew-tmp`, `<filename>.envcrew-tmp-<pid>-0`, root `.env`, and root `.env.local` are all ignored—catching `!**/.env`, anchored `/.env.*` misses on subfolders, and nested `apps/api/.gitignore` `!.env` overrides.
2. **Hardened Pre-Commit Hook (`--hook`, `PRE_COMMIT_HOOK_BLOCK` — `FEAT-12`, `FEAT-16`, `FEAT-17`):**
   * Target path: `.git/hooks/pre-commit` (POSIX `#!/bin/sh`, strict `\n` LF bytes, `0o755` on Unix).
   * `plan_pre_commit_hook` finds the repository (following `.git` files and `commondir`) and checks everything before `init` writes a file; `HookPlan::install` writes. `HookPlan::bypasses` reports `core.hooksPath` settings found by `git_config.rs`, unless the hook in that folder contains `HOOK_CHAIN_LINE`. Files from `includeIf` count as possible settings; environment settings are not seen (issue #95).
   * Runs `git diff --cached --name-only -z --diff-filter=ACMRT`, so Git quotes no path (a newline in a name becomes `\001`, and such `.env` paths are refused), and lowercases basenames via `LC_ALL=C tr '[:upper:]' '[:lower:]'`.
   * For basenames matching `.env|.env.*`:
     * `*.example)` -> allow in `v0.2.0`; upgraded in `FEAT-17` (`N7`) to inspect the staged blob and reject any `KEY=VALUE` / `export KEY=VALUE` line with a non-empty value. Lines that are not blank, a comment or an assignment are rejected too. `KEY=`, `KEY=""`, `KEY=''` and `KEY= # inline comment` pass; `KEY=#x` is blocked because the parser reads `#x` as a value. A UTF-8 BOM is skipped and NUL bytes (UTF-16) are blocked. The `awk` script uses `[ \t]` instead of `[[:space:]]`, which old `mawk` versions lack.
     * `*.enc)` -> verifies `-----BEGIN AGE ENCRYPTED FILE-----` header (`v0.2.0`); upgraded in `FEAT-17` (`N7`) via POSIX `awk` (after NUL->`?` and `\r` stripping) to require line 1 == `-----BEGIN AGE ENCRYPTED FILE-----`, final line == `-----END AGE ENCRYPTED FILE-----`, and >=1 body lines matching `^[A-Za-z0-9+/]+=*$`, the first starting with base64 of `age-encryption.org/v1` (a bare word such as `hunter2` is valid base64 too). Only blank lines may follow the footer.
     * `*.enc.sig)` *(added in `FEAT-16` / `N2`)* -> validates full `-----BEGIN SSH SIGNATURE-----` .. base64 .. `-----END SSH SIGNATURE-----` armor structure.
     * `*)` -> print `error: refusing to commit plaintext secret file: <file>` and exit `1`.
   * Preserves `HOOK_START_MARKER` / `HOOK_END_MARKER` so re-running `envcrew init --hook` idempotently upgrades older `v0.1.0`/`v0.2.0` hook blocks.

---

## 7. Drift Checker (`src/diff.rs` — `FEAT-08`)

* Inputs: `example_content: &str`, `env_content: &str`.
* Calls `env_parser::extract_keys(example_content)` -> `expected_keys` and `env_parser::extract_keys(env_content)` -> `actual_keys`.
* Computes:
  * `missing_keys`: keys in `expected_keys` not in `actual_keys` (preserves `.env.example` order).
  * `extra_keys`: keys in `actual_keys` not in `expected_keys` (preserves `.env` order).
* `DriftReport { missing_keys, extra_keys }`:
  * `is_clean() -> bool`: `missing_keys.is_empty() && extra_keys.is_empty()`.
  * Terminal output uses `owo-colors` (respecting `NO_COLOR` / `--ci` formatting cleanly). All other messages go through `anstream`, which removes colors when the stream is not a terminal, `NO_COLOR` is set or `TERM=dumb`, and keeps them with `CLICOLOR_FORCE`:
    * Red `- MISSING_KEY (present in .env.example, missing in .env)`
    * Yellow `+ EXTRA_KEY (present in .env, missing in .env.example)`
    * Green summary when in sync.

---

## 8. Out-of-Repo Local Recipient, Path & Signer Trust Store (`src/trust.rs` — `FEAT-11`, `FEAT-15`, `FEAT-16`)

### 8.1 Threat Model & Evolution (`v1` -> `v2`)

`v0.2.0` (`FEAT-11`) introduced `<config_dir>/envcrew/trusted.toml` (`version = 1`) as a flat `BTreeSet<String>` of approved `SHA256:...` fingerprints per `(canonical_repo_root, env)`. In Wave 7 (`FEAT-15`), `trusted.toml` upgrades to **`version = 2`** (transparently reading and migrating existing `version = 1` files on load) to bind **`alias -> fingerprint`**, **pinned `(file, encrypted)` relative paths** (`N1` server defense-in-depth), and **out-of-repo `allowed_signers` / `require_signature` policy** (`FEAT-16` / `N2`):

```rust
pub const CURRENT_TRUST_STORE_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedVersionRecord {
    pub version: u64,
    pub ciphertext_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum RepoIdTrustStatus {
    #[default]
    None,
    Matched(String),
    New(String),
    Changed { trusted: String, current: String },
    Removed { trusted: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EnvTrustRecord {
    /// Approved `alias -> "SHA256:..."` map (`FEAT-15` / `N3`).
    #[serde(default)]
    pub recipients: BTreeMap<String, String>,
    /// Legacy v1 unmapped fingerprints migrated transparently until bound by alias.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub legacy_fingerprints: BTreeSet<String>,
    /// Approved relative plaintext & ciphertext paths (`FEAT-15` / `N1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_encrypted: Option<PathBuf>,
    /// Out-of-repo allowed `SSHSIG` signer `SHA256:...` fingerprints (`FEAT-16` / `N2`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allowed_signers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_signature: bool,
    /// The operator chose to accept unsigned files here (`FEAT-16`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_unsigned: bool,
    /// `local_keys` seen on this machine (`FEAT-17`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub local_keys: BTreeSet<String>,
    /// `strict_example` was seen on this machine (`FEAT-17`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_example: bool,
    /// Highest verified `envcrew-v2` signature version and canonical ciphertext SHA-256 (`#106`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified: Option<VerifiedVersionRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecipientTrustDiff {
    Unchanged { alias: String, fingerprint: String },
    New { alias: String, fingerprint: String },
    KeyChanged {
        alias: String,
        old_fingerprint: String,
        new_fingerprint: String,
    },
    Removed { alias: String, old_fingerprint: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChange {
    pub field: &'static str, // "file" | "encrypted"
    pub pinned: PathBuf,
    pub current: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrustAuditReport {
    pub diffs: Vec<RecipientTrustDiff>,
    pub path_changes: Vec<PathChange>,
    pub has_legacy_fingerprints: bool,
    pub had_prior_record: bool,
    pub pinned_file: Option<PathBuf>,
    pub pinned_encrypted: Option<PathBuf>,
    pub allowed_signers: BTreeSet<String>,
    pub require_signature: bool,
    pub allow_unsigned: bool,
    pub pinned_local_keys: BTreeSet<String>,
    pub pinned_strict_example: bool,
    pub repo_id_status: RepoIdTrustStatus,
    pub last_verified_version: Option<u64>,
}

impl TrustAuditReport {
    pub fn removed_local_keys(&self, current: &[String]) -> Vec<&str> { /* pinned but not current */ }
    pub fn has_recipient_changes(&self) -> bool { /* any diff != Unchanged */ }
    pub fn has_unapproved_changes(&self) -> bool {
        self.has_recipient_changes() || !self.path_changes.is_empty()
    }
    pub fn has_unapproved_repo_id(&self) -> bool { /* New | Changed | Removed */ }
    pub fn has_any_unapproved_changes(&self) -> bool {
        self.has_unapproved_changes() || self.has_unapproved_repo_id()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustStore {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repo_ids: BTreeMap<String, String>,
    #[serde(default)]
    pub repos: BTreeMap<String, BTreeMap<String, EnvTrustRecord>>,
}
```

Key `src/trust.rs` API functions:
* `resolve_config_dir` / `trust_store_path` / `canonical_repo_key` / `normalize_rel_path`. A relative `ENVCREW_CONFIG_DIR` is `TrustError::RelativeConfigDir`; a relative `XDG_CONFIG_HOME` is ignored, as the XDG specification says. An absolute folder inside the project is allowed, because the home folder can itself be a repository (issue #96).
* `load_trust_store` / `save_trust_store` (refusing symlinks on `<config_dir>/envcrew` and `trusted.toml`; atomic `create_new` + `sync_all` + `rename` with `0o700` dir / `0o600` file on Unix)
* `update_store` (every change to the store): runs the change on a copy, and only if something must be saved, takes `StoreLock`, loads the store again, applies the change and saves. `StoreLock` is an advisory lock on `trusted.toml.lock`; waiting longer than 10 seconds is `TrustError::Locked`. File systems without locks work as before (issue #64).
* `ConfigLock::acquire(repo_root, config_dir)`: advisory lock on one project's `.envcrew.toml`, for `init`, `add` and `remove`. The lock file is `<config_dir>/envcrew/config-<SHA-256 of canonical_repo_key>.lock`, never in the repository, and is never deleted. These commands load the config, ask their questions or call GitHub without the lock, then take it, load the config again, check the change against the new content (alias taken, key changed, environment already initialized), save, and update the trust store before releasing it. Waiting longer than 10 seconds is `TrustError::ConfigLocked`. A folder where the lock file cannot be created is `TrustError::ConfigLockUnavailable`, and the command changes nothing. The lock covers the commands that use the same config folder: another `ENVCREW_CONFIG_DIR` or another user in a shared checkout takes another lock file, so a lost change is then still possible in the moment between reload and save. `StoreLock` may be taken while holding it, never the reverse (issue #104). `lock` and `trust` only read `.envcrew.toml`: after their last question and before their first write, `lock_unchanged_config` takes the same lock and compares the file with the text their questions were about. If it differs, they stop without changes and ask to run again, so a recipient removed while a prompt was open is never encrypted for or trusted again. Without a writable config folder they go on without the lock, but still compare (issue #110). New files get their final Unix mode when they are created (`0o600` secrets and trust store, `0o644` `.gitignore`, `0o755` hook), so no other user can open one for writing before it is restricted.
* `audit_env_trust(repo_root, env, current_recipients, current_paths, config_dir) -> Result<TrustAuditReport, TrustError>`
* `check_pinned_paths(repo_root, env, current_paths, config_dir) -> Result<Vec<PathChange>, TrustError>`
* `record_trusted_env(repo_root, env, recipients, paths, config_dir)` (persists full approved `(alias, fingerprint)` snapshot + normalized `(file, encrypted)` paths, clears `legacy_fingerprints`, preserves `allowed_signers` and `require_signature`)
* `upsert_trusted_env(repo_root, env, recipients, paths, config_dir)` (incremental insert/update used by `init` and `add` without pruning existing trusted entries or overwriting diverging pinned paths)
* `load_local_records(repo_root, config_dir) -> Result<BTreeMap<String, EnvTrustRecord>, TrustError>` (used by `remove`, `add` and `init` to compare the untrusted `.envcrew.toml` with local trust before any write)
* `revoke_trusted_recipient` / `revoke_trusted_recipient_with_fingerprint(repo_root, alias, config_fingerprint, env_opt, config_dir)` (revokes the fingerprint bound to `alias` in `trusted.toml`; `config_fingerprint` comes from the untrusted `.envcrew.toml` and only matches `legacy_fingerprints` when `alias` has no binding; a key shared with another alias loses its signing rights, so revocation fails closed). `revoke_alias` is the same, but also returns the saved records, so `remove` and `trust` do not read the store again after saving
* `commands::AliasKeys` / `warn_remaining_trust` (shared by `remove` and `trust --revoke`): collect the keys of an alias from local trust and `.envcrew.toml` before the change, then report what the saved trust store still allows. Names from the untrusted `.envcrew.toml` only annotate a listed key; they never hide one. `shown_alias` (in a sentence) and `listed_alias` (in a list) quote and escape an alias with unusual characters, so its text cannot pass for a part of the message. Every message of `lock` and `trust` that prints an alias from `.envcrew.toml` uses one of them.
* `AliasKeys::foreign`: keys that local trust binds only to other aliases. If `.envcrew.toml` lists one for the removed alias, it is reported, but no command for it is suggested, neither by alias nor by fingerprint, and it selects no `legacy_fingerprints` entry.
* `remove::warn_if_listed_elsewhere`: when the removal is refused, reports where `.envcrew.toml` still lists the alias or its key, since a push may have renamed the alias or the environment, also behind a new environment with the old name. It suggests no command if the listed key is not the alias's own.
* Suggested commands use `--env=<name>` and `--revoke=<value>`, which also parse when the value starts with `-`. An alias with characters other than letters, digits, `-`, `_` and `.` is replaced by its trusted fingerprint (`revoke_command`) or by `<ALIAS>` (`remove_command`), because no quoting style works in every shell. For the same reason `path_argument` replaces a path from `.envcrew.toml` with `<PATH>` if it has other characters than these and `/`, or starts with `-`; `shown_path` quotes and escapes it in the text. The config also refuses a backtick in a path, which could forge a command in any other message.
* `AliasKeys::own_config_key` ignores the key in `.envcrew.toml` when local trust binds the alias to another key or the key only to another alias, so a swapped key never selects a `legacy_fingerprints` entry to revoke. Aliases use the stricter `config::is_alias_unsafe`.
* `load_trusted_repo_id` / `record_trusted_repo_id` / `clear_trusted_repo_id` / `record_verified_version` / `reset_verified_version` / `redirected_repo_policy` (`#91`, `#106`) — validate `repo_id` (`26` ASCII alphanumeric) and `last_verified` (`1 <= version < u64::MAX`, 64-char lowercase hex SHA-256) on load; extend symlink-redirection detection across `requires_signature`, `repo_ids`, and `last_verified` (`redirected_repo_policy`); clearing or changing `repo_id` via `envcrew trust` resets `last_verified = None` across all environments for that project.
* Backward-compatible wrappers: `find_untrusted_recipients`, `record_trusted_recipients`

Example `version = 2` `<config_dir>/envcrew/trusted.toml` (`0o600` on Unix, LF-only):

```toml
version = 2

[repos."/srv/app".prod]
pinned_file = ".env.prod"
pinned_encrypted = ".env.prod.enc"
require_signature = true
allowed_signers = ["SHA256:eC1wKLLOgtDH5Km46wvhlgPXw7k7g9eVYZo+zbwtB44"]

[repos."/srv/app".prod.recipients]
aman = "SHA256:eC1wKLLOgtDH5Km46wvhlgPXw7k7g9eVYZo+zbwtB44"
prod-server = "SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY"
```

### 8.2 Key Operations & Security Rules (`FEAT-15`)

1. **Seamless `v1` -> `v2` Migration:** When `VersionProbe` sees `version == 1`, `from_toml_str` parses the legacy `BTreeMap<String, BTreeMap<String, BTreeSet<String>>>` into `EnvTrustRecord { legacy_fingerprints, .. }` with `version = 2`. An `(alias, fp)` matching `legacy_fingerprints` promotes cleanly into `recipients[alias] = fp` on the next `lock`/`trust` save without re-prompting, while a swapped key for a bound `recipients[alias]` immediately classifies as `KeyChanged`!
2. **4-Gate `lock` Audit (`src/commands/lock.rs`):** After printing all recipients + `SHA256:...` fingerprints, `lock` evaluates `TrustAuditReport` across four sequential gates before writing `.env.enc`:
   * **Gate 1 (`KeyChanged` / `N3`):** Prints red `KEY CHANGED` (`was` vs `now`); skipped only if `--trust-fingerprint <new_fp>` matches, otherwise requires typing `<alias>` verbatim, or the quoted form that the prompt shows for an unusual alias (`confirm_key_change`, shared with `trust`; `--yes` never approves).
   * **Gate 2 (`New` / `N4`):** Prints `warning:` on `stderr`; skipped only if `--trust-fingerprint <fp>` matches, otherwise prompts `[y/N]` (`--yes` never approves).
   * **Gate 3 (`Removed` / `N5`):** Prints `warning:` (external removal / potential self-lockout) and prompts `[y/N]` unless `--yes` acknowledges.
   * **Gate 4 (`PathChange` / `N1`):** Prints `warning:` if `(file, encrypted)` differ from `trusted.toml` and prompts `[y/N]` unless `--yes` acknowledges.
   * After writing `.env.enc` and `.env.example`, calls `record_trusted_env` when `has_unapproved_changes()` or upgrading/seeding the record.
3. **`unlock` Path-Pinning Guard (`src/commands/unlock.rs` / `N1`):** Calls `check_pinned_paths` before decryption or touching `paths.file`. If `(repo, env)` has prior pinned paths and `.envcrew.toml` diverges, refuses when `--force` is passed (directing the user to inspect `.envcrew.toml` and run `envcrew trust --env <env>`) and prompts `[y/N]` interactively. Stateless runners with no prior record proceed without friction.
4. **Revocation & `ssh-rsa` Warning (`src/commands/remove.rs`, `init.rs`, `add.rs` / `N5`, `N10`):** `envcrew remove` calls `revoke_trusted_recipient_with_fingerprint` (`--env` or `--all`); `init` and `add` call `upsert_trusted_env` and emit a non-fatal `stderr` warning whenever pinning an `ssh-rsa` key (`RUSTSEC-2023-0071`, fixed for this build by `age` `0.13` / `rsa` `0.10`, but still present in envcrew `0.2.x` and older used by teammates).
5. **Directory-Scoped Isolation & Offline `envcrew trust` (`src/commands/trust.rs` / `N9`):** `trusted.toml` remains keyed by `canonical_repo_key(repo_root)` (never `.git/config` `remote.origin.url`). `run_in_with_io` rejects `--status` + `--revoke` together, revokes aliases via `revoke_trusted_recipient_with_fingerprint`, prints `[TRUSTED]`/`[NEW]`/`[KEY CHANGED]`/`[REMOVED]` and `PATH CHANGED` under `--status` (bailing if `has_unapproved_changes()`), and in default mode requires typed `<alias>` on `KeyChanged` (even with `--yes`) while allowing `--yes` to seed non-`KeyChanged` fresh clones.

---

## 9. Selective Multi-Key Pinning (`src/commands/add.rs` — `FEAT-13`)

`select_candidates(candidates, env, yes, all_keys, reader, stdout) -> Result<Vec<CandidateKey>>`:
1. **Single candidate (`candidates.len() <= 1`):** Preserves existing `[y/N]: ` confirmation when `!yes`.
2. **Multiple candidates (`candidates.len() > 1`):**
   * `yes && !all_keys`: fails before mutating `.envcrew.toml` or `trusted.toml` (`target returned N compatible public keys; re-run interactively to select specific key(s) or pass --all-keys with --yes to pin all N keys`).
   * `yes && all_keys`: selects all candidates without prompting.
   * `!yes && all_keys`: prompts `Add all N recipient(s) to environment '<env>'? [y/N]: `.
   * `!yes && !all_keys`: prompts `Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]: `:
     * Empty input -> `[1]`; `all` / `*` -> all candidates; `n` / `no` / `q` / `quit` / `cancel` / EOF -> abort cleanly; comma-separated 1-based indices -> validated (`1..=N`) and deduplicated in selection order.
     * Selecting 1 of N keys yields `selected.len() == 1`, assigning `<base>` with no `-2` suffix.

---

## 10. OpenSSH `SSHSIG` Detached Ciphertext Signing & Verification (`src/signing.rs` — `FEAT-16`, `#91`, `#106`)

### 10.1 Cryptographic Protocol & Replay / Rollback Protection (`Finding N2 [High]`, `#91`, `#106`)

Because `age` encryption is anonymous, any contributor holding `[env.prod]`'s public keys can encrypt attacker-chosen variables into `.env.prod.enc`. `src/signing.rs` adds **sender authentication, repository binding, and rollback protection** via standard OpenSSH detached signatures (`SSHSIG`, `PROTOCOL.sshsig`) implemented in-process with RustCrypto's `ssh-key` crate (`features = ["ed25519", "encryption", "std"]`, `INV-SEC-01`, `INV-SEC-04`):

* **Sidecar Path:** `<encrypted_path>.sig` (e.g., `.env.prod.enc.sig`), keeping `.env.prod.enc` 100% standard `age` ASCII armor.
* **Unified `v2` & Legacy `v1` Namespaces:**
  * **Current (`v2`):** `namespace = format!("envcrew-v2:{repo_id}:{env_name}:{version}")` (`1 <= version <= MAX_SIGNATURE_VERSION = u64::MAX - 1`, `HashAlg::Sha512`). Binding `repo_id`, `<env_name>`, and `<version>` inside the signed `SSHSIG` preamble makes cross-repository replay (`#91`), cross-environment replay, and rollback/version tampering (`#106`) cryptographically invalid without modifying `.envcrew.toml` on every lock.
  * **Legacy (`v1`):** `namespace = format!("envcrew-v1:{env_name}")` — accepted (with a warning) only when no `repo_id` is trusted in `trusted.toml` / `ENVCREW_REPO_ID` and `ENVCREW_MIN_VERSION` is unset.
* **Signing (`envcrew lock --sign` or `[env.<name>] sign = true`):**
  1. Validates `ENVCREW_REPO_ID` (if set) and enforces `repo_id` consistency against `ENVCREW_REPO_ID` / `trusted.toml` before encrypting or signing (refusing mismatches; interactively prompting for untrusted `config.repo_id` and refusing `--yes`; falling back to `envcrew-v1:<env>` with a warning only when neither has a `repo_id`).
  2. Resolves the locker's `ssh-ed25519` private key (`--identity` -> `ENVCREW_IDENTITY` -> `~/.ssh/id_ed25519`), decrypting in memory via `Zeroizing<String>` passphrase callback if encrypted. (Emits an actionable error if an X25519 `AGE-SECRET-KEY-1...` or legacy `ssh-rsa` key is selected for signing.)
  3. Verifies the signing key's OpenSSH `SHA256:...` fingerprint matches one of `[env.<name>]`'s configured recipients.
  4. When signing `v2`, computes `next_v = max(local_verified, read_v2_signature_version(&existing_sig)) + 1` (refusing `u64::MAX`, `NewerFormat`, or corrupt existing `.sig`), signs the exact LF-normalized `.env*.enc` bytes under `envcrew-v2:<repo-id>:<env>:<next_v>`, writes `<encrypted>.sig` (`-----BEGIN SSH SIGNATURE-----` .. `-----END SSH SIGNATURE-----`, LF-only) atomically, and persists `VerifiedVersionRecord { version: next_v, ciphertext_sha256 }` in `trusted.toml`.
* **Verification (`envcrew unlock`):**
  1. Validates `ENVCREW_REPO_ID` and `ENVCREW_MIN_VERSION` if set (fail closed), checks `redirected_repo_policy`, and verifies `config.repo_id` against `ENVCREW_REPO_ID` / `trusted.toml` before decryption (`unlock` never writes `config.repo_id` into `trusted.toml`).
  2. Computes effective allowed signer fingerprints (`BTreeSet<String>`):
     * Explicit `--verify-signer <SHA256:...>` flags, else `ENVCREW_ALLOWED_SIGNERS` (highest precedence; for stateless CI/CD and systemd servers). Malformed or set-but-empty values are errors.
     * Else, when `redirected_repo_policy` detects another recorded directory with signer/repo_id/version state now resolving to this directory: refuse (`redirected_repo_policy`). This runs first so a swapped folder cannot borrow another project's policy.
     * Else, when `trusted.toml` has `require_signature` or a non-empty `allowed_signers`: exactly `allowed_signers`. An empty list refuses everything.
     * Else, when `profile.sign == true` or `<encrypted>.sig` exists, and there are locally trusted recipients: those recipients, and the policy is pinned on success.
     * Else, when another project in the same Git work tree has a policy for `env` and this one is not marked `allow_unsigned`: refuse (`work_tree_signer_policy`; submodules count as part of the enclosing repository). Covers a committed symlink that is pointed at a new folder.
     * Else, when signed: `ssh-ed25519` recipients from `.envcrew.toml`, with a `stderr` warning; nothing is pinned.
     * Else no signature is required (though `ENVCREW_MIN_VERSION` still refuses unsigned files).
  3. When signature verification is active, reads `<encrypted>.sig` (refusing symlinks and missing signature files), canonicalizes `ciphertext` (`canonical_ciphertext`), computes `ciphertext_sha256_hex`, and calls `verify_detached_with_repo`:
     * Checks `NewerFormat` (`v3`+), `ssh-ed25519` + `sha512`, namespace syntax (`v1` vs `v2` exact 3 colon-separated parts, canonical decimal `1 <= n < u64::MAX`), `env`, `repo_id` (`RepoIdMismatch` / `LegacySignatureRefused`), cryptographic `SshSig::verify`, and `allowed_signers`.
     * Enforces `n >= ENVCREW_MIN_VERSION` (refusing `v1` and `< min_v` even with `--allow-older`) and local `last_verified` (`n == stored.version` must match `stored.ciphertext_sha256` even with `--allow-older`; `n < stored.version` is refused unless interactive `--allow-older` is confirmed without lowering `last_verified`).
     * Aborts **before** `age` decryption or any touch to `paths.file` on any failure.
  4. On successful unlock, updates `last_verified` in `trusted.toml` when `v2` verified and `n > stored` (or `None`) and `--allow-older` was not used.

### 10.2 Implementation Decisions

* **`ssh-key` `0.7`**, not `0.6`: `0.6` adds `crypto-bigint 0.5` to `Cargo.lock` (`RUSTSEC-2026-0387`), which fails the `cargo audit` gate. This raises the MSRV to `1.89`.
* **Format versions (issue #114, `#91`, `#106`):** `SIGNATURE_FORMAT_VERSION` is `2` (`envcrew-v2:<repo-id>:<env>:<n>`). Before algorithm and namespace checks, a namespace `envcrew-v<N>:...` with decimal `N > 2` (i.e. `v3`+) is refused as `SigningError::NewerFormat { found, supported: 2 }`, which says to upgrade and links `crate::UPGRADE_GUIDE_URL`. Any other mismatch stays `NamespaceMismatch`, `RepoIdMismatch`, or `LegacySignatureRefused`. All stop before decryption. A higher `version` in `trusted.toml` is `TrustError::NewerVersion` in the same way.
* **Backward-compatible opt-in `.envcrew.toml`:** `repo_id` is an optional field on `.envcrew.toml` `version = 1`, keeping existing repositories backward-compatible until they opt in via `envcrew init --new-repo-id`. Future schema-breaking changes to `.envcrew.toml` raise `version` to `2` so `0.6.2`+ stops cleanly at the version probe.
* **Accepted signatures:** `ssh-ed25519` with `sha512` only. Output is identical to `ssh-keygen -Y sign -n envcrew-v2:<repo-id>:<env>:<n>` (and `envcrew-v1:<env>` for legacy mode; tested).
* **Signing order in `lock`:** `repo_id` consistency and trust gates run before reading/decrypting the signing key and before any write; recipient membership is checked before the passphrase prompt and again on the decrypted key.
* **Unsigned re-lock** deletes an outdated `<encrypted>.sig` and warns, since the pair would no longer verify.
* **Policy pinning:** a successful `lock --sign`, or a verified `unlock` on a machine with trusted recipients, records `require_signature` and a snapshot of the trusted `ssh-ed25519` recipients, so a later push cannot strip the signature. `trust --require-signature` without `--allow-signer` takes the same snapshot. Only `trust --allow-unsigned` relaxes it, and records that choice. The snapshot is never retaken after revocation empties the list; `--allow-signer` is then required.
* **After a folder swap**, `trust` accepts new signers for that folder only as `SHA256:...` fingerprints, because its `.envcrew.toml` is untrusted.
* **Signing rights** are granted only by that snapshot or `--allow-signer`, never by approving a recipient later. Rotating out, removing or revoking a recipient key withdraws its rights.
* **`lock --yes` never signs after a path change** and never auto-trusts an untrusted `repo_id`, because a push could point `file` at attacker-written plaintext or substitute another repo's ID.
* **Tracked plaintext:** `git pull` overwrites an ignored file that someone force-added, so `lock` refuses to sign while `file` is in the Git index, and refuses when the index cannot be read. `unlock` and unsigned `lock` only warn. `src/git_index.rs` parses index versions 2 to 4 (SHA-1, SHA-256, split index, `.git` files) without running `git` (`INV-SEC-04`), and compares paths case-insensitively.
* **Expected output path:** signatures do not cover `file`. Without a pinned path, signing with `lock`, and `unlock` with explicit signers, accept only the default path or the one given with `--file`. Paths containing `\` are rejected.
* **Keys given as paths:** an unreadable `ENVCREW_IDENTITY` value is never printed, and `--identity` values that look like a key are hidden (`INV-SEC-08`).

### 10.3 Known Limits

* **Unsigned production warning & `init` signing offer (`#105`):**
  * **Warning in `lock` and `unlock`:** When no signature is produced/verified, no local signer policy applies, `!allow_unsigned` (`TrustAuditReport.allow_unsigned` in `lock`; `SignerPolicy.allow_unsigned` in `unlock`), and `config::is_production_profile(env, profile)` is `true`, both commands emit a non-fatal `stderr` `warning:` naming `envcrew lock --env=<env> --sign` (and `envcrew trust --env=<env> --require-signature` on `unlock`) and `envcrew trust --env=<env> --allow-unsigned`. Running `envcrew trust --env <env> --allow-unsigned` suppresses the warning on that machine without changing exit codes.
  * **Interactive `sign = true` offer in `init` (`src/commands/init.rs`):** `run_in_with_config_and_io` exposes deterministic injected `reader`/`stdout`/`stderr` streams while preserving all existing `pub fn` signatures. When initializing an uninitialized production profile (`is_production_profile(&env, &target_profile) && !target_profile.sign`) with an `ssh-ed25519` key and `!yes`, `init` prompts `[y/N]` on `stdout` **before** acquiring `ConfigLock::acquire` (`y`/`yes` sets `profile.sign = true`; `n`/empty/EOF leaves `sign = false` and exits `0`). `--yes` never enables `sign = true` by itself.
* **First contact:** a machine with no signer policy, no trusted `repo_id`, or no remembered version / `ENVCREW_MIN_VERSION` emits a warning and cannot prevent first-contact unsigned files, cross-repo replays, or rollbacks until configured. Servers and CI should run `envcrew trust` (or set `ENVCREW_ALLOWED_SIGNERS`, `ENVCREW_REPO_ID`, and `ENVCREW_MIN_VERSION`) before the first unlock.
* **Moved or copied clones** start without a local policy, `repo_id`, or remembered version, because records are keyed by canonical path.
* **Untracking without checking:** after `git rm --cached`, the replaced values are still on disk and no longer tracked, so `lock` would sign them. The refusal message therefore points to `envcrew unlock`, which restores the last locked values. Pulling a later commit that removes the file is not a bypass: Git deletes the file, or refuses the pull if it was edited.
* **Lost edits:** Git cannot restore an ignored file it has overwritten; edits made since the last `lock` are gone.
* **Committed symlinks:** a deploy path that goes through a symlink inside the repository can be pointed at a sibling project that has its own policy, trusted recipients or `--allow-unsigned`. Deploy from the real folder.

---

## 11. Hardcoded Secret Scan (`src/scan.rs` & `src/commands/scan.rs` — `FEAT-19`)

Full scope, detection methods, skips, output and decisions: [FEAT-19](./features/FEAT-19-hardcoded-secret-scan.md). Implemented architecture and types:

* **Domain Types (`src/scan.rs`):**
  * `Method`: `KnownValue`, `KnownName { source: String }`, `SuspiciousName`, `KnownFormat`.
  * `Finding { path: PathBuf, line: usize, name: String, method: Method, env: Option<String> }` — intentionally has no value field, so neither `Display` nor `Debug` can leak plaintext secret material (`INV-SEC-08`).
  * `ScanOptions { envs: Vec<String>, staged: bool }` and `ScanReport { findings: Vec<Finding>, files_scanned: usize }` (`is_clean()`, `format_report(use_color, ci)` escaping paths and names via `config::escape_unsafe`).
  * `ScanError`: `Config`, `Crypto`, `EnvParse`, `NotAGitRepository`, `GitIndex`, `SymlinkNotAllowed`, `IgnoreFileTooLarge`, `Io` — never interpolates secret values.
* **Dependencies & Reuse:**
  * Plaintext `.env*` values extracted via `env_parser::extract_key_values` live strictly in `zeroize::Zeroizing` buffers during `scan_repo`; Method 1 matching uses `aho_corasick::AhoCorasick` (`MatchKind::LeftmostLongest`), and Methods 2/3a/3b use `regex::Regex`. Both crates (`aho-corasick` `1.1.5` and `regex` `1.13.2`) were already resolved in `Cargo.lock` via `predicates` (`[dev-dependencies]`), adding zero new crates.
  * Instead of adding the `ignore` crate, `scan.rs` reuses `src/gitignore.rs` (`RuleSet`, `evaluate`, and `is_dir_ignored` for directory pruning outside Git) to evaluate both `.gitignore` and `.envcrewscanignore` consistently.
* **Git Index & Working-Tree Enumeration (`src/git_index.rs`):**
  * `list_tracked_paths(start)` and `list_staged_paths(start)` read `.git/index` (and split-index `sharedindex`) in-process (`INV-SEC-04`, versions `2..=4`, SHA-1/SHA-256), returning `Ok(None)` outside a Git repo (`scan --staged` maps `Ok(None)` to `ScanError::NotAGitRepository`, exit `1`). `list_staged_paths` excludes untracked working-tree files and `skip-worktree` entries (`extended_flags & 0x4000 != 0`) and deduplicates merge stages. Staged blobs are not read from `.git/objects` in v1; working-tree copies are scanned.
* **Invariants:** Read-only (`INV-SEC-05`), zero network calls (`INV-SEC-03`, `INV-SEC-07`), warning-only exit `0` via `src/commands/scan.rs` (`run`, `run_in`, `run_in_with_writer`), and no changes to `.envcrew.toml` (`version` remains `1`). Allowlisting uses inline `envcrew:allow` comments and repository-root `.envcrewscanignore`.
