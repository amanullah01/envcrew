# Product Requirements Document (PRD) — `envlock` (v0.1 – v0.3)

> **Document ID:** `DOC-PRD-02`
> **Version:** `1.2.0` (v0.2.1 – v0.3.0 Wave 7–8 Security Hardening & `local_keys`)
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
| `US-08` | As a Developer, I want `envlock lock` to display every recipient's `SHA256:...` fingerprint, distinguish newly added recipients from dangerous `KEY CHANGED` swaps or silent removals against `<config_dir>/envlock/trusted.toml` v2, and never silently auto-trust unknown fingerprints under `--yes`. | P0 | `FEAT-11`, `FEAT-15` |
| `US-09` | As a Tech Lead or Teammate on a fresh clone, I want `envlock trust` to inspect, approve, or revoke trusted recipient fingerprints, pinned paths, and allowed signers offline in one dedicated step. | P1 | `FEAT-15`, `FEAT-16` |
| `US-10` | As a Tech Lead deploying production secrets, I want `envlock lock --sign` (or `sign = true`) to write an environment-bound OpenSSH `SSHSIG` detached signature (`.env.prod.enc.sig`) and `envlock unlock --verify-signer` (or `ENVLOCK_ALLOWED_SIGNERS` / `trusted.toml`) to reject unsigned or forged ciphertexts before writing `.env.prod`. | P0 | `FEAT-16` |
| `US-11` | As a Developer using a single-`.env` framework (e.g., Laravel), I want `local_keys = ["DB_PASSWORD", ...]` in `[env.dev]` so `lock` excludes my local DB credentials from `.env.enc` while keeping keys in `.env.example`, and `unlock` updates shared secrets while preserving my local values. | P1 | `FEAT-17` |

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
     * Validates the public key via `crypto.rs` (emitting a non-fatal `stderr` warning if an `ssh-rsa` key is used, recommending `ssh-ed25519` or `age1...` per `FEAT-15` / `N10`), pins the initializer as the first recipient in `[recipients]` and `[env.dev]` (or `[env.<ENV>]`), and records the initializer's `alias -> SHA256:...` mapping and `(file, encrypted)` paths in the out-of-repo local trust store (`<CONFIG_DIR>/envlock/trusted.toml` v2, `0o600` on Unix) for `(canonical_repo_root, <ENV>)` (`FEAT-11`, `FEAT-15`). Re-running `envlock init` on an already-initialized environment does **not** blindly auto-trust pre-existing `.envlock.toml` recipients.
  4. Inspects `.gitignore` in the repository root. Appends missing secret-protection patterns safely:
     ```gitignore
     .env
     .env.*
     !.env.example
     !.env.*.example
     !.env.enc
     !.env.*.enc
     !.env.enc.sig
     !.env.*.enc.sig
     ```
  5. When `--hook` is passed:
     * Verifies `.git/hooks` exists (fails with clear guidance if not a Git repository).
     * Writes `.git/hooks/pre-commit` strictly with LF (`\n`) line endings so it runs on Linux, macOS, and Git for Windows.
     * Marks `.git/hooks/pre-commit` executable (`0o755`) on Unix (`#[cfg(unix)]`).
     * The hook inspects `git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR` (handling non-ASCII paths and `git mv` renames), matches basenames case-insensitively (`LC_ALL=C tr '[:upper:]' '[:lower:]'`), aborts if any staged path matches `.env` or `.env.*` (excluding `*.enc`, `*.enc.sig`, and `*.example`), validates the full ASCII-armor structure of staged `*.enc` (`-----BEGIN/END AGE ENCRYPTED FILE-----` + base64 body) and `*.enc.sig` (`-----BEGIN/END SSH SIGNATURE-----` + base64 body), and rejects staged `*.example` files containing non-empty `KEY=VALUE` values (`KEY=""` counts as empty) (`FEAT-12`, `FEAT-16`, `FEAT-17`). Re-running `envlock init --hook` idempotently upgrades existing hook blocks.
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
  1. Validates key(s) strictly against allowed formats (`age1...`, `ssh-ed25519`, `ssh-rsa`). Rejects `age` plugin recipients (`age1plugin...`) and unsupported SSH key types. When an `ssh-rsa` key is selected, emits a non-fatal `stderr` warning recommending `ssh-ed25519` or `age1...` (`RUSTSEC-2023-0071`, `FEAT-15`).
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
  4. Saves `.envlock.toml` and revokes `<ALIAS>` from `<CONFIG_DIR>/envlock/trusted.toml` for `<ENV>` (or across all environments of this repository when `--all` is passed) so a later re-injection of the removed key is treated as untrusted (`FEAT-15`).
  5. **Mandatory Security Warning:** Always prints a high-visibility yellow/red warning block instructing:
     * Run `envlock lock` immediately to re-encrypt `.env.enc` without `<ALIAS>`.
     * Rotate all sensitive credentials `<ALIAS>` previously accessed, because historical `.env.enc` commits remain in Git history.
* **Acceptance Criteria:**
  * `<ALIAS>` is removed cleanly and the two-step rotation/re-lock warning is always displayed on `stdout`/`stderr`.

---

### 3.4 `envlock lock` (`FEAT-07`, `FEAT-10`..`FEAT-12`, `FEAT-14`..`FEAT-17`)

* **Synopsis:** `envlock lock [--env <ENV>] [--yes|-y] [--trust-fingerprint <SHA256:...>]... [--keep-inline-comments] [--strip-comments] [--sign] [--identity <PATH>] [--file <PATH>]`
* **Functional Behavior:**
  1. Loads `.envlock.toml` (enforcing single-token `.env.<suffix>` role basenames and refusing executable/web suffixes and HTTP web-root folders per `FEAT-10` / `FEAT-14`), evaluates hierarchical `.gitignore` rules via `ignore::gitignore::GitignoreBuilder` when inside a Git repository (`FEAT-14`), and looks up `[env.<ENV>]`.
  2. Resolves all pinned recipient public keys for `<ENV>`. Fails immediately with an actionable error if `recipients` is empty (`0` recipients).
  3. **Offline Guarantee:** Never performs any network call.
  4. Reads plaintext env file (e.g., `.env` or `.env.prod`) into `Zeroizing<Vec<u8>>`. Fails cleanly if plaintext file does not exist.
  5. **Always-On Recipient Fingerprint Audit (`FEAT-11`):** Parses each recipient public key, computes its `SHA256:...` fingerprint, and prints every `(alias, fingerprint)` being encrypted to on `stdout`.
  6. **Alias-Bound Out-of-Repo Trust & Lockout Gate (`FEAT-11`, `FEAT-15`):** Audits current `(alias, fingerprint)` pairs and `(file, encrypted)` paths against `<CONFIG_DIR>/envlock/trusted.toml` v2:
     * **Key Swap (`KeyChanged { alias, old_fingerprint, new_fingerprint }`):** Always prints a red `KEY CHANGED` block on `stderr` comparing `was` vs `now`. Unless `--trust-fingerprint <new_fp>` was explicitly passed, requires the user to interactively type `<alias>` verbatim (`--yes` **never** approves `KeyChanged`); otherwise aborts (`exit 1`) before writing anything.
     * **New Recipient (`New { alias, fingerprint }`):** Prints a `stderr` warning listing each new alias + `SHA256:...`. Unless covered by explicit `--trust-fingerprint <fp>`, prompts `[y/N]` interactively (`--yes` **never** approves `New` recipients, failing cleanly in non-interactive runs with guidance to pass `--trust-fingerprint` or run `envlock trust`).
     * **External Recipient Removal (`Removed { alias, old_fingerprint }`):** When a previously trusted alias was deleted from `.envlock.toml` outside `envlock remove`, warns prominently on `stderr` (preventing silent self-lockout) and prompts `[y/N]` (acknowledged by `--yes`; aborts on non-TTY EOF).
     * **Pinned Path Change (`PathChange`):** When `(file, encrypted)` paths in `.envlock.toml` differ from previously pinned paths in `trusted.toml` v2, warns on `stderr` and prompts `[y/N]` (acknowledged by `--yes`; aborts on non-TTY EOF).
     * **Removed Local Key (`FEAT-17`):** When a key remembered from an earlier `lock` / `unlock` is no longer in `local_keys` and the plaintext file assigns it (commented-out copies included), warns on `stderr` and prompts `[y/N]` before encrypting the developer's own value. `--yes` **never** approves this; `envlock trust` does.
  7. **`local_keys` Exclusion (`FEAT-17`):** When `[env.<ENV>].local_keys` is non-empty (rejected on `prod` profiles), strips those variable assignments (including multiline quoted values and commented-out copies) inside a `Zeroizing` buffer before encrypting `.env.enc` while keeping empty `KEY=` placeholders in `.env.example` (also for listed keys the locker has not set, with a `stderr` note). Prints the excluded key names on `stdout`.
  8. Encrypts the shared payload using `age` with ASCII armor (`-----BEGIN AGE ENCRYPTED FILE-----`) normalized to LF (`\n`), writing atomically to `.env.enc` (or configured `encrypted` path).
  9. **Optional Detached `SSHSIG` Signing (`FEAT-16`):** When `--sign` is passed or `sign = true` is set on `[env.<ENV>]`, resolves the locker's `ssh-ed25519` private key (`--identity` / `ENVLOCK_IDENTITY` / `~/.ssh/id_ed25519`), verifies its `SHA256:...` fingerprint belongs to `[env.<ENV>]` recipients, signs the armored ciphertext bytes under namespace `envlock-v1:<ENV>`, and writes `<encrypted>.sig` atomically (LF-normalized). Default unsigned `lock` never touches private keys; it removes an outdated `<encrypted>.sig` with a warning, and rejects `--identity` without signing. A signed `lock` pins the signature policy locally, and `--yes` refuses to sign after a path change. Signing an unpinned, non-default path needs `--file <PATH>`. Signing is refused while the plaintext file is tracked by Git, and the error explains how to restore the last locked values with `envlock unlock` (or to check every value when nothing was locked yet); `unlock` and unsigned `lock` warn.
  10. **Lossless `.env.example` Auto-Sync & Comment Sanitization (`FEAT-03`, `FEAT-12`, `FEAT-17`):** If an `example` path is configured for `<ENV>`:
      * Scrubs commented-out assignments (`# OLD_KEY=secret` -> `# OLD_KEY=`) while preserving prose comments (unless `--strip-comments` or `strict_example = true` is active, which omits prose comments and retains only `# ---` / `## ` section headers).
      * Strips trailing inline `# comments` on variable assignments by default; preserves them only when `--keep-inline-comments` is passed.
      * Scans kept full-line comments for expanded credential prefixes (`sk_live_`, `sk-proj-`, `sk-ant-`, `ghp_`, `github_pat_`, `AKIA`, `ASIA`, `AIza`, `SG.`, `npm_`, `pypi-`, `-----BEGIN `, etc.), structured JWTs (`eyJ...`), and `scheme://user:pass@` URIs (`FEAT-12`, `FEAT-17`), emitting line-number-only warnings on `stderr` (`INV-SEC-08`).
  11. Persists the approved `alias -> SHA256:...` snapshot and normalized `(file, encrypted)` paths in `<CONFIG_DIR>/envlock/trusted.toml` (`0o600` atomic write on Unix, promoting any legacy `v1` entries and pruning approved removals while preserving signer policy) after encryption succeeds.

---

### 3.5 `envlock unlock` (`FEAT-07`, `FEAT-13`..`FEAT-17`)

* **Synopsis:** `envlock unlock [--env <ENV>] [--identity <PATH>] [--force] [--verify-signer <SHA256:...>]... [--file <PATH>]`
* **Functional Behavior:**
  1. Loads `.envlock.toml` (enforcing strict `.env.<suffix>` & web-root refusal per `FEAT-14`) and verifies hierarchical `.gitignore` protection when inside a Git repo (`FEAT-14`).
  2. **Pinned-Path Check (`FEAT-15` / `N1`):** Before reading ciphertext or touching `paths.file`, checks `<CONFIG_DIR>/envlock/trusted.toml` for previously pinned `(file, encrypted)` paths for `(canonical_repo_root, <ENV>)`. If `.envlock.toml` diverges, prints a `stderr` warning and refuses under `--force` or non-TTY EOF (instructing the user to inspect `.envlock.toml` and run `envlock trust --env <ENV>`), or prompts `Accept changed paths in .envlock.toml for environment '<ENV>' and continue unlock? [y/N]: ` interactively. Stateless CI runners and fresh clones with no prior `trusted.toml` entry proceed without friction.
  3. **Detached `SSHSIG` Sender Verification (`FEAT-16` / `N2`):** Determines effective signer policy from `--verify-signer` CLI flags, `ENVLOCK_ALLOWED_SIGNERS` env var, `trusted.toml` (`require_signature` / `allowed_signers`), `profile.sign`, or the presence of `<encrypted>.sig`. When active, verifies `<encrypted>.sig` against the ciphertext under namespace `envlock-v1:<ENV>` **before** decrypting or touching `paths.file`, refusing missing, invalid, cross-env replayed, or unauthorized signatures. A verified unlock pins the policy on machines with local trust. With explicit signers and no pinned path, only the default plaintext path or `--file <PATH>` is accepted.
  4. Discovers private identity key in strict 5-step priority order (`--identity` -> `ENVLOCK_IDENTITY` -> `~/.ssh/id_ed25519` -> `~/.ssh/id_rsa` -> `<CONFIG_DIR>/envlock/key.txt`), prompting securely via `rpassword` into `Zeroizing<String>` if passphrase-protected.
  5. Decrypts `.env.enc` into `Zeroizing<Vec<u8>>` in memory.
  6. **`local_keys` Merge & Overwrite Guard (`FEAT-07`, `FEAT-17`):**
     * When `[env.<ENV>].local_keys` is configured, merges decrypted shared entries with the developer's existing values for `local_keys` from `paths.file` inside a `Zeroizing` buffer (writing `KEY=` + a `stderr` note listing missing key names when unset). Local lines keep their position. Adding only empty entries for unset keys does not prompt. Shared values found for `local_keys` are ignored with a warning, or refused when the signature was verified. Stops without writing, even with `--force`, when the existing file cannot be parsed.
     * Compares `paths.file` against the target output bytes: if identical, re-tightens `0o600` permissions and reports up-to-date (so local-only `local_keys` edits never trigger false overwrite prompts); if different, prompts `[y/N]` unless `--force` is passed.
  7. Writes plaintext `.env` atomically via sibling `<filename>.envlock-tmp` (`create_new(true)`, `0o600` on Unix, `sync_all()`, `rename()`, refusing symlinks) (`FEAT-13`).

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

---

### 3.7 `envlock trust` (`FEAT-15`, `FEAT-16`)

* **Synopsis:**
  * `envlock trust [--env <ENV>] [--status] [--revoke <ALIAS_OR_FP>] [--require-signature] [--allow-signer <ALIAS_OR_FP>]... [--allow-unsigned] [--yes]`
* **Functional Behavior (100% Offline — `INV-SEC-03`):**
  1. Validates `--env` and rejects combining `--status` with `--revoke`.
  2. When `--revoke <ALIAS>` is passed: removes `<ALIAS>` (and any matching `legacy_fingerprints` entry) from `<CONFIG_DIR>/envlock/trusted.toml` for `(canonical_repo_root, <ENV>)`, failing cleanly if `<ALIAS>` is not currently trusted for `<ENV>`.
  3. Loads `.envlock.toml` and audits against `<CONFIG_DIR>/envlock/trusted.toml` v2 for `(canonical_repo_root, <ENV>)`.
  4. When `--status` is passed: displays `(file, encrypted)`, any `PATH CHANGED` diffs, and every recipient's trust state (`[TRUSTED]`, `[NEW]`, `[KEY CHANGED]`, `[REMOVED]`), exiting `0` if fully trusted with zero unapproved changes and `1` otherwise. Also displays the signature policy and allowed signers when one is set (`FEAT-16`).
     Removed local keys are shown as `[LOCAL KEY REMOVED]` and count as unapproved changes (`FEAT-17`).
  5. Default approval mode: prints `file`, `encrypted`, and all recipients + `SHA256:...` fingerprints; exits `0` immediately if the trust record is already up to date with pinned paths and no legacy fingerprints. Otherwise warns on `New`, `Removed`, and `PathChange`, requires typing `<alias>` verbatim for every `KeyChanged` (even when `--yes` is passed!), prompts `Trust these recipients and paths for environment '<ENV>'? [y/N]: ` for remaining non-`KeyChanged` changes unless `--yes` is passed, and persists `trusted.toml` v2 atomically (`0o600` on Unix). After approval, records `--require-signature` and `--allow-signer` (`FEAT-16`): aliases must be `ssh-ed25519` recipients of `<ENV>`, and neither flag combines with `--status` / `--revoke`. `--allow-unsigned` clears the signature policy.
