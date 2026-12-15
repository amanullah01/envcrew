# Product Requirements Document (PRD) — `envlock` (v0.1 – v0.2)

> **Document ID:** `DOC-PRD-02`
> **Version:** `1.1.0` (v0.2 Security Hardening)
> **Status:** `APPROVED`
> **Related Docs:** [OVERVIEW.md](./OVERVIEW.md) | [01-BRD.md](./01-BRD.md) | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | [04-DESIGN.md](./04-DESIGN.md) | [RULES.md](./RULES.md)

---

## 1. User Personas & Core User Stories

### 1.1 Personas

1. **Alex (Tech Lead / Initializer):** Sets up repositories, configures environments (`dev`, `prod`), onboards/offboards teammates, and enforces pre-commit/CI guardrails.
2. **Sam (Teammate Developer on Windows/macOS/Linux):** Clones the repo, runs `envlock unlock` using their existing `~/.ssh/id_ed25519` key, adds new env vars locally, and runs `envlock lock` before committing.
3. **CI Bot (GitHub Actions Runner):** Runs `envlock check --ci` on Pull Requests or `envlock unlock --env prod` using `ENVLOCK_IDENTITY` (`age1...` keypair) during deployment.

### 1.2 User Stories

| Story ID | User Story | Priority | Mapped Feature(s) |
| :--- | :--- | :--- | :--- |
| `US-01` | As a Tech Lead, I want to run `envlock init --hook` so `.envlock.toml`, `.gitignore` rules, and a pre-commit leak-blocker are configured automatically with my local SSH key. | P0 | `FEAT-01`, `FEAT-02`, `FEAT-05` |
| `US-02` | As a Tech Lead, I want to run `envlock add @teammate` and verify their SSH key SHA-256 fingerprint before pinning their public key into `.envlock.toml`. | P0 | `FEAT-04`, `FEAT-06` |
| `US-03` | As a Tech Lead, I want to add a native `age1...` key or `.pub` file for CI/production via `envlock add age1... --env prod --name prod-ci`. | P0 | `FEAT-04`, `FEAT-06` |
| `US-04` | As a Tech Lead, I want to revoke a departing member's future access via `envlock remove teammate` and receive explicit guidance on re-locking and secret rotation. | P0 | `FEAT-02`, `FEAT-06` |
| `US-05` | As a Developer, I want `envlock lock` to encrypt my `.env` into `.env.enc` offline and automatically update `.env.example` while keeping all my comments and key order intact. | P0 | `FEAT-03`, `FEAT-04`, `FEAT-07` |
| `US-06` | As a Developer, I want `envlock unlock` to automatically find my SSH/age private key, prompt securely if passphrase-protected, warn before clobbering local changes, and set `0600` permissions. | P0 | `FEAT-04`, `FEAT-07` |
| `US-07` | As a Developer or CI Runner, I want `envlock check` to report missing or extra keys between `.env` and `.env.example` with colored diffs and exit non-zero on drift. | P0 | `FEAT-03`, `FEAT-08` |
| `US-08` | As a Developer, I want `envlock lock` to always display every recipient's `SHA256:...` fingerprint and prompt `[y/N]` before encrypting to any new or swapped recipient key in `.envlock.toml` that I have not locally approved in `<config_dir>/envlock/trusted.toml`. | P0 | `FEAT-11` |

---

## 2. Global CLI UX & Environment Naming Conventions

* **Binary Name:** `envlock`
* **Environment Flag:** Every environment-aware command accepts `-e, --env <NAME>` (default: `dev`).
* **Default File Mapping Convention:**
  * When `--env dev` (default):
    * Plaintext file: `.env`
    * Encrypted file: `.env.enc`
    * Example file: `.env.example`
  * When `--env <NAME>` (e.g., `--env prod`):
    * Plaintext file: `.env.<NAME>` (e.g., `.env.prod`)
    * Encrypted file: `.env.<NAME>.enc` (e.g., `.env.prod.enc`)
    * Example file: Optional in `[env.<NAME>]` (if `example` is configured in `.envlock.toml`, sync/check against it; otherwise fall back cleanly or skip example sync for non-example environments as defined in `04-DESIGN.md`).
* **Exit Codes:**
  * `0`: Command succeeded (or `envlock check` confirmed zero drift).
  * `1`: Operational error, validation error, user cancellation, or `envlock check` detected key drift.
  * `2`: Invalid CLI arguments/flags (standard `clap` usage error).
* **Error Message Principles:**
  * Actionable human-readable context (`anyhow` chain), zero Rust backtraces/panics in normal usage, and **zero plaintext secret values** ever echoed to `stdout` or `stderr`.

---

## 3. Detailed Functional Specifications by Command

### 3.1 `envlock init` (`FEAT-05`)

* **Synopsis:** `envlock init [--env <ENV>] [--hook] [--name <ALIAS>] [--key <TARGET>] [--yes]`
* **Functional Behavior:**
  1. Checks for `.envlock.toml` in the current directory. If it already exists and the target environment is already initialized, exits gracefully with an informative message (idempotent safety) rather than overwriting existing recipients.
  2. Resolves the initializer's public key (100% offline — `INV-SEC-03`):
     * Checks `<HOME>/.ssh/id_ed25519.pub` via `dirs::home_dir()`, then `<HOME>/.ssh/id_rsa.pub` (or `--key <TARGET>` if explicitly supplied as a local `.pub` file path or public key string; `@username` is rejected with guidance to use `envlock add @username` after initialization).
     * If no local `.pub` key is found (and `--yes` is not passed), prompts the user interactively for a local `.pub` file path or public key string (`age1...`, `ssh-ed25519`, `ssh-rsa`).
  3. Validates the public key via `crypto.rs`, pins the initializer as the first recipient in `[recipients]` and `[env.dev]` (or `[env.<ENV>]`), and records the initializer's `SHA256:...` fingerprint in the out-of-repo local trust store (`<CONFIG_DIR>/envlock/trusted.toml`, `0o600` on Unix) for `(canonical_repo_root, <ENV>)` (`FEAT-11`). Re-running `envlock init` on an already-initialized environment does **not** blindly auto-trust pre-existing `.envlock.toml` recipients.
  4. Inspects `.gitignore` in the repository root. Appends missing secret-protection patterns safely:
     ```gitignore
     .env
     .env.*
     !.env.example
     !.env.*.example
     !.env.enc
     !.env.*.enc
     ```
  5. When `--hook` is passed:
     * Verifies `.git/hooks` exists (fails with clear guidance if not a Git repository).
     * Writes `.git/hooks/pre-commit` strictly with LF (`\n`) line endings so it runs on Linux, macOS, and Git for Windows.
     * Marks `.git/hooks/pre-commit` executable (`0o755`) on Unix (`#[cfg(unix)]`).
     * The hook inspects `git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR` (handling non-ASCII paths and `git mv` renames), matches basenames case-insensitively (`LC_ALL=C tr '[:upper:]' '[:lower:]'`), aborts if any staged path matches `.env` or `.env.*` (excluding `*.enc` and `*.example`), and verifies staged `*.enc` blobs start with `-----BEGIN AGE ENCRYPTED FILE-----` (`FEAT-12`). Re-running `envlock init --hook` idempotently upgrades existing hook blocks.
* **Acceptance Criteria:**
  * Running `envlock init --hook` in a fresh repo with `~/.ssh/id_ed25519.pub` creates valid `.envlock.toml`, updates `.gitignore` without duplicates, and installs an executable LF-only pre-commit hook.

---

### 3.2 `envlock add` (`FEAT-06`, `FEAT-13`)

* **Synopsis:** `envlock add <TARGET> [--env <ENV>] [--name <ALIAS>] [--yes] [--all-keys]`
* **Supported `<TARGET>` Inputs:**
  1. **GitHub Handle (`@username`):** Performs `GET https://github.com/<username>.keys`. Filters for `ssh-ed25519` and `ssh-rsa`. Emits a clear notice for any ignored `ecdsa-*` or `sk-*` keys. Fails cleanly if user does not exist or has 0 compatible keys.
  2. **File Path (`path/to/key.pub`):** Reads public key(s) from disk.
  3. **Direct Key String:** Inline `ssh-ed25519 AAAA...`, `ssh-rsa AAAA...`, or `age1...`.
* **Functional Behavior:**
  1. Validates key(s) strictly against allowed formats (`age1...`, `ssh-ed25519`, `ssh-rsa`). Rejects `age` plugin recipients (`age1plugin...`) and unsupported SSH key types.
  2. Computes and displays each key type, truncated/full key preview, and `SHA256:<base64>` fingerprint.
  3. **TOFU Confirmation & Selective Multi-Key Pinning (`FEAT-13`):**
     * **Single candidate (`1` key):** Prompts `Add recipient(s) to environment '<ENV>'? [y/N]: ` (bypassed when `--yes` is passed).
     * **Multiple candidates (`>1` keys):**
       * Interactive (`!yes && !all_keys`): Prompts `Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]: ` (empty Enter selects key `[1]` only; accepts comma-separated 1-based indices, `all`/`*`, or `n`/`no`/`q`/`quit`/`cancel`/EOF to abort).
       * Interactive with `--all-keys` (`!yes && all_keys`): Prompts `Add all <N> recipient(s) to environment '<ENV>'? [y/N]: `.
       * Non-interactive `--yes` without `--all-keys`: Exits `1` before modifying `.envlock.toml` or `trusted.toml` with an actionable error explaining interactive selection vs `--yes --all-keys`.
       * Non-interactive `--yes --all-keys`: Pins all compatible candidate keys without prompting.
  4. Determines recipient alias (`--name <ALIAS>`, defaulting to `<username>` for `@username`, file stem for `.pub` path, or key comment/prompted alias; handles multi-key selections cleanly via indexed aliases like `alice`, `alice-2`, while selecting 1 of N keys yields `<base>` with no `-2` suffix).
  5. Saves pinned key(s) in `[recipients]`, appends alias(es) to `[env.<ENV>].recipients` (creating `[env.<ENV>]` with standard defaults if adding to a new named environment), and records the confirmed `SHA256:...` fingerprint(s) in `<CONFIG_DIR>/envlock/trusted.toml` for `(canonical_repo_root, <ENV>)` so subsequent `envlock lock` runs on that workstation do not double-prompt (`FEAT-11`).
  6. Prints an explicit reminder: `Run 'envlock lock' (or 'envlock lock --env <ENV>') to re-encrypt secrets for the newly added recipient.`
* **Acceptance Criteria:**
  * Keys are pinned verbatim in `.envlock.toml`.
  * Multi-key targets default to key `[1]` interactively and refuse `--yes` without `--all-keys` so retired/unwanted keys are not silently pinned.
  * Unsupported `ecdsa-sha2-nistp256` and `sk-ssh-ed25519@openssh.com` lines are filtered out with an informative notice rather than crashing or being written to config.

---

### 3.3 `envlock remove` (`FEAT-06`)

* **Synopsis:** `envlock remove <ALIAS> [--env <ENV>] [--all]`
* **Functional Behavior:**
  1. Loads `.envlock.toml`.
  2. If `--all` is set: removes `<ALIAS>` from `recipients` in every `[env.*]` section and removes `<ALIAS>` from `[recipients]`.
  3. Otherwise: removes `<ALIAS>` from `[env.<ENV>].recipients` (and cleans up `[recipients]` entry if no longer referenced by any environment, or retains unused global alias only if referenced elsewhere). Fails cleanly if `<ALIAS>` is not present in the target scope.
  4. Saves `.envlock.toml`.
  5. **Mandatory Security Warning:** Always prints a high-visibility yellow/red warning block instructing:
     * Run `envlock lock` immediately to re-encrypt `.env.enc` without `<ALIAS>`.
     * Rotate all sensitive credentials `<ALIAS>` previously accessed, because historical `.env.enc` commits remain in Git history.
* **Acceptance Criteria:**
  * `<ALIAS>` is removed cleanly and the two-step rotation/re-lock warning is always displayed on `stdout`/`stderr`.

---

### 3.4 `envlock lock` (`FEAT-07`, `FEAT-10`, `FEAT-11`, `FEAT-12`)

* **Synopsis:** `envlock lock [--env <ENV>] [--yes|-y] [--keep-inline-comments]`
* **Functional Behavior:**
  1. Loads `.envlock.toml` (enforcing `.env*` role basenames per `FEAT-10`), verifies `.gitignore` covers `.env` and `.env.*` when inside a Git repository, and looks up `[env.<ENV>]`.
  2. Resolves all pinned recipient public keys for `<ENV>`. Fails immediately with an actionable error if `recipients` is empty (`0` recipients).
  3. **Offline Guarantee:** Never performs any network call.
  4. Reads plaintext env file (e.g., `.env` or `.env.prod`). Fails cleanly if plaintext file does not exist.
  5. **Always-On Recipient Fingerprint Audit (`FEAT-11`):** Parses each recipient public key, computes its `SHA256:...` fingerprint, and prints every `(alias, fingerprint)` being encrypted to on `stdout` (e.g., `Encrypting 'dev' for 2 recipients:` followed by `  - <alias> (SHA256:...)`).
  6. **Out-of-Repo Local Recipient Trust Gate (`FEAT-11`):** Checks all `(alias, fingerprint)` pairs against the local trust store at `<CONFIG_DIR>/envlock/trusted.toml` (overridable via `ENVLOCK_CONFIG_DIR`). If one or more recipient fingerprints are not yet trusted for `(canonical_repo_root, <ENV>)` (catching both newly injected aliases and swapped keys under an existing alias):
     * Always emits a prominent warning on `stderr` listing every untrusted alias and `SHA256:...` fingerprint (even when `--yes` is passed).
     * Unless `--yes` (`-y`) is passed, prompts `Trust and encrypt to <N> new/changed recipient(s) for environment '<ENV>'? [y/N]: ` and aborts (`exit 1`) **before** writing `.env.enc`, `.env.example`, or `trusted.toml` if the user answers anything other than `y`/`yes` or if `stdin` reaches non-TTY EOF.
  7. Encrypts the exact file bytes using `age` with ASCII armor (`-----BEGIN AGE ENCRYPTED FILE-----`) normalized to LF (`\n`) line endings, writing to `.env.enc` (or configured `encrypted` path).
  8. **Lossless `.env.example` Auto-Sync & Comment Sanitization (`FEAT-03`, `FEAT-12`):** If an `example` path is configured for `<ENV>` (default `.env.example` for `dev`), parses the plaintext `.env` (handling LF and CRLF):
     * Scrubs commented-out assignments (`# OLD_KEY=secret` -> `# OLD_KEY=`, `# export OLD_KEY=secret` -> `# export OLD_KEY=`) while preserving prose comments.
     * Strips trailing inline `# comments` on variable assignments by default; preserves them only when `--keep-inline-comments` is passed.
     * Scans kept full-line comments for high-confidence credential prefixes (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `-----BEGIN `, etc.) via `scan_suspicious_comment_lines()` and emits an `INV-SEC-08`-safe line-number-only warning on `stderr` if any match.
     * Preserves blank lines, `export` prefixes, and exact key ordering, and writes `.env.example` with LF (`\n`) line endings.
  9. If untrusted recipients were approved (`y`/`yes` or `--yes`), records their `SHA256:...` fingerprints in `<CONFIG_DIR>/envlock/trusted.toml` (`0o600` atomic write on Unix) after encryption succeeds.
* **Acceptance Criteria:**
  * Resulting `.env.enc` decrypts bit-for-bit identically for every recipient in `[env.<ENV>].recipients`.
  * `envlock lock` always prints every recipient alias and `SHA256:...` fingerprint on `stdout`.
  * Normal `envlock init` -> `envlock add` -> `envlock lock` workflows succeed without redundant trust prompts because `init` and `add` seed `trusted.toml`.
  * Externally injecting a new recipient or swapping an existing recipient's key in `.envlock.toml` triggers a `stderr` warning with the untrusted `SHA256:...` fingerprint and aborts (`exit 1`) on `n` or non-TTY EOF unless interactively confirmed (`y`) or `--yes` is passed.
  * `.env.example` preserves prose `# comments`, blank lines, and key order, scrubs commented-out `KEY=VAL` assignments, omits inline assignment comments unless `--keep-inline-comments` is passed, warns on `stderr` by line number only for suspicious kept comments (`INV-SEC-08`), contains zero secret values, and uses `\n` line endings even when input `.env` used `\r\n`.

---

### 3.5 `envlock unlock` (`FEAT-07`, `FEAT-13`)

* **Synopsis:** `envlock unlock [--env <ENV>] [--identity <PATH>] [--force]`
* **Functional Behavior:**
  1. Resolves encrypted file path from `.envlock.toml` `[env.<ENV>]` (or standard convention fallback if `.envlock.toml` specifies it).
  2. Discovers private identity key in strict priority order:
     1. `--identity <PATH>` CLI flag
     2. `ENVLOCK_IDENTITY` environment variable
     3. `<HOME>/.ssh/id_ed25519`
     4. `<HOME>/.ssh/id_rsa`
     5. `<CONFIG_DIR>/envlock/key.txt`
  3. If the identity is an encrypted SSH key, prompts securely for passphrase via `rpassword` (no terminal echo) into a `zeroize::Zeroizing<String>` buffer.
  4. Decrypts `.env.enc` into a `zeroize::Zeroizing<Vec<u8>>` buffer in memory. Fails with a clear message if the current identity is not among the encrypted file's recipients.
  5. Checks target plaintext path (e.g., `.env`):
     * If it exists and its content differs from decrypted bytes, warns the user and asks confirmation before overwriting (or aborts in non-TTY) unless `--force` is passed.
     * If it exists and is already identical, reports up-to-date cleanly.
  6. Writes plaintext `.env` atomically via sibling `<filename>.envlock-tmp` (`create_new(true)`, `0o600` on Unix via `#[cfg(unix)]`, `sync_all()`, and `rename()`, refusing symlinks on both temp and target paths) (`FEAT-13`).
* **Acceptance Criteria:**
  * Unauthorized keys fail cleanly without corrupting or deleting an existing `.env`.
  * Decrypted `.env` on Linux/macOS has exact `0o600` mode bits, leaves zero `.envlock-tmp` files, and wipes plaintext/passphrase buffers on drop.

---

### 3.6 `envlock check` (`FEAT-08`)

* **Synopsis:** `envlock check [--env <ENV>] [--ci]`
* **Functional Behavior:**
  1. Resolves target plaintext `.env` file and `.env.example` file for `<ENV>`.
  2. Extracts ordered key sets from both files via `env_parser.rs` (ignoring comments, blank lines, and CRLF vs LF differences; never displaying secret values).
  3. Compares key sets:
     * **Missing Keys:** Keys defined in `.env.example` that are absent in `.env` -> highlighted in **red** (`- KEY_NAME`).
     * **Extra Keys:** Keys defined in `.env` that are absent in `.env.example` -> highlighted in **yellow** (`+ KEY_NAME`).
  4. When `--ci` is passed: disables interactive prompts and formats deterministic CI-friendly output.
  5. Exits with code `0` if zero missing and zero extra keys; exits with code `1` if any drift exists.
* **Acceptance Criteria:**
  * Identical keys across Windows CRLF `.env` and Unix LF `.env.example` exit `0` with zero false positives.
  * Any missing or extra key prints a clear diff (key names only—never secret values!) and exits `1`.
