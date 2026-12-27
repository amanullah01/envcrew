# Product Requirements Document (PRD) — `envcrew` (v0.1 – v0.3)

> **Document ID:** `DOC-PRD-02`
> **Version:** `1.3.0` (v0.4.0 Wave 9 rename from `envlock` to `envcrew`)
> **Status:** `APPROVED`
> **Related Docs:** [OVERVIEW.md](./OVERVIEW.md) | [01-BRD.md](./01-BRD.md) | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | [04-DESIGN.md](./04-DESIGN.md) | [RULES.md](./RULES.md)

---

## 1. User Personas & Core User Stories

### 1.1 Personas

1. **Alex (Tech Lead / Initializer):** Sets up repositories, configures environments (`dev`, `prod`), onboards/offboards teammates, and enforces pre-commit/CI guardrails.
2. **Sam (Teammate Developer on Windows/macOS/Linux):** Clones the repo, runs `envcrew unlock` using their existing `~/.ssh/id_ed25519` key, adds new env vars locally, and runs `envcrew lock` before committing.
3. **CI Bot (GitHub Actions Runner):** Runs `envcrew check --ci` on Pull Requests or `envcrew unlock --env prod` using `ENVCREW_IDENTITY` (`age1...` keypair) during deployment.

### 1.2 User Stories

| Story ID | User Story | Priority | Mapped Feature(s) |
| :--- | :--- | :--- | :--- |
| `US-01` | As a Tech Lead, I want to run `envcrew init --hook` so `.envcrew.toml`, `.gitignore` rules, and a pre-commit leak-blocker are configured automatically with my local SSH key. | P0 | `FEAT-01`, `FEAT-02`, `FEAT-05` |
| `US-02` | As a Tech Lead, I want to run `envcrew add @teammate` and verify their SSH key SHA-256 fingerprint before pinning their public key into `.envcrew.toml`. | P0 | `FEAT-04`, `FEAT-06` |
| `US-03` | As a Tech Lead, I want to add a native `age1...` key or `.pub` file for CI/production via `envcrew add age1... --env prod --name prod-ci`. | P0 | `FEAT-04`, `FEAT-06` |
| `US-04` | As a Tech Lead, I want to revoke a departing member's future access via `envcrew remove teammate` and receive explicit guidance on re-locking and secret rotation. | P0 | `FEAT-02`, `FEAT-06` |
| `US-05` | As a Developer, I want `envcrew lock` to encrypt my `.env` into `.env.enc` offline and automatically update `.env.example` while keeping all my comments and key order intact. | P0 | `FEAT-03`, `FEAT-04`, `FEAT-07` |
| `US-06` | As a Developer, I want `envcrew unlock` to automatically find my SSH/age private key, prompt securely if passphrase-protected, warn before clobbering local changes, and set `0600` permissions. | P0 | `FEAT-04`, `FEAT-07` |
| `US-07` | As a Developer or CI Runner, I want `envcrew check` to report missing or extra keys between `.env` and `.env.example` with colored diffs and exit non-zero on drift. | P0 | `FEAT-03`, `FEAT-08` |
| `US-08` | As a Developer, I want `envcrew lock` to display every recipient's `SHA256:...` fingerprint, distinguish newly added recipients from dangerous `KEY CHANGED` swaps or silent removals against `<config_dir>/envcrew/trusted.toml` v2, and never silently auto-trust unknown fingerprints under `--yes`. | P0 | `FEAT-11`, `FEAT-15` |
| `US-09` | As a Tech Lead or Teammate on a fresh clone, I want `envcrew trust` to inspect, approve, or revoke trusted recipient fingerprints, pinned paths, and allowed signers offline in one dedicated step. | P1 | `FEAT-15`, `FEAT-16` |
| `US-10` | As a Tech Lead deploying production secrets, I want `envcrew lock --sign` (or `sign = true`) to write a repository-bound, rollback-protected OpenSSH `SSHSIG` detached signature (`envcrew-v2:<repo-id>:<env>:<n>` in `.env.prod.enc.sig`) and `envcrew unlock --verify-signer` (or `ENVCREW_ALLOWED_SIGNERS` / `trusted.toml`, plus `ENVCREW_REPO_ID` / `ENVCREW_MIN_VERSION`) to reject unsigned, forged, cross-repo replayed, or rolled-back ciphertexts before writing `.env.prod`. | P0 | `FEAT-16`, `#91`, `#106` |
| `US-11` | As a Developer using a single-`.env` framework (e.g., Laravel), I want `local_keys = ["DB_PASSWORD", ...]` in `[env.dev]` so `lock` excludes my local DB credentials from `.env.enc` while keeping keys in `.env.example`, and `unlock` updates shared secrets while preserving my local values. | P1 | `FEAT-17` |

---

## 2. Global CLI UX & Environment Naming Conventions

* **Binary Name:** `envcrew`
* **Environment Flag:** Every environment-aware command accepts `-e, --env <NAME>` (default: `dev`).
* **Default File Mapping Convention:**
  * When `--env dev` (default):
    * Plaintext file: `.env`
    * Encrypted file: `.env.enc`
    * Example file: `.env.example`
  * When `--env <NAME>` (e.g., `--env prod`):
    * Plaintext file: `.env.<NAME>` (e.g., `.env.prod`)
    * Encrypted file: `.env.<NAME>.enc` (e.g., `.env.prod.enc`)
    * Example file: Optional in `[env.<NAME>]` (if `example` is configured in `.envcrew.toml`, sync/check against it; otherwise fall back cleanly or skip example sync for non-example environments as defined in `04-DESIGN.md`).
* **Exit Codes:**
  * `0`: Command succeeded (or `envcrew check` confirmed zero drift).
  * `1`: Operational error, validation error, user cancellation, or `envcrew check` detected key drift.
  * `2`: Invalid CLI arguments/flags (standard `clap` usage error).
* **Error Message Principles:**
  * Actionable human-readable context (`anyhow` chain), zero Rust backtraces/panics in normal usage, and **zero plaintext secret values** ever echoed to `stdout` or `stderr`.

---

## 3. Detailed Functional Specifications by Command

### 3.0 Rename from `envlock` (`FEAT-18`)

All commands that need the config, including `init` and `check`, exit `1` when the folder has `.envlock.toml` but no `.envcrew.toml`. The message says the project was renamed and links to the upgrade steps in `docs/GUIDE.md`. `envcrew` never reads the old config, `ENVLOCK_*` variables, the old trust store, or `envlock-v1:` signatures.

### 3.1 `envcrew init` (`FEAT-05`, `#91`)

* **Synopsis:** `envcrew init [--env <ENV>] [--hook] [--name <ALIAS>] [--key <TARGET>] [--yes] [--new-repo-id]`
* **Functional Behavior:**
  1. When `--new-repo-id` is passed (cannot combine with `--hook`, `--key`, or `--name`; ignores default `--env`), checks `.envcrew.toml` for symlinks/existence, acquires `ConfigLock`, replaces **only** `repo_id` in `.envcrew.toml` with a fresh random 26-character ASCII alphanumeric `[A-Za-z0-9]` ID (`--yes` is a harmless no-op), leaves `trusted.toml` untouched, and instructs the user to re-sign encrypted files (`envcrew lock --sign`), confirm the new ID on every machine (`envcrew trust`), and update `ENVCREW_REPO_ID` in CI.
  2. Otherwise, checks for `.envcrew.toml` in the current directory. When creating a new `.envcrew.toml`, generates a fresh 26-character `repo_id` (`config.repo_id = Some(id)`) and records it in `trusted.toml`. When `.envcrew.toml` already exists, preserves `config.repo_id` unchanged (never auto-trusting an existing `repo_id`) and, if the target environment is already initialized, exits gracefully with an informative message rather than overwriting existing recipients.
  2. Resolves the initializer's public key (100% offline — `INV-SEC-03`):
     * Checks `<HOME>/.ssh/id_ed25519.pub` via `dirs::home_dir()`, then `<HOME>/.ssh/id_rsa.pub` (or `--key <TARGET>` if explicitly supplied as a local `.pub` file path or public key string; `@username` is rejected with guidance to use `envcrew add @username` after initialization).
     * If no local `.pub` key is found (and `--yes` is not passed), prompts the user interactively for a local `.pub` file path or public key string (`age1...`, `ssh-ed25519`, `ssh-rsa`).
     * Validates the public key via `crypto.rs` (emitting a non-fatal `stderr` warning if an `ssh-rsa` key is used, recommending `ssh-ed25519` or `age1...` per `FEAT-15` / `N10`), pins the initializer as the first recipient in `[recipients]` and `[env.dev]` (or `[env.<ENV>]`), and records the initializer's `alias -> SHA256:...` mapping and `(file, encrypted)` paths in the out-of-repo local trust store (`<CONFIG_DIR>/envcrew/trusted.toml` v2, `0o600` on Unix) for `(canonical_repo_root, <ENV>)` (`FEAT-11`, `FEAT-15`). Re-running `envcrew init` on an already-initialized environment does **not** blindly auto-trust pre-existing `.envcrew.toml` recipients.
     * When initializing an uninitialized production environment (`is_production_profile`, e.g., `prod` or `production`) with an `ssh-ed25519` key and **without** `--yes` (`#105`), prompts `[y/N]` before acquiring `ConfigLock` to enable `sign = true` on `[env.<ENV>]` (defaulting to `false` on `n`, empty input, or EOF; `--yes` never enables `sign = true` by itself, and non-production or `age1`/`ssh-rsa` keys never prompt).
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
     Spaces count as in Git. If other rules cancel the patterns, moves them to the end of the file. Warns, without changing the rule, about other `!` rules that expose a plaintext `.env` file, including wildcard and nested paths, and when the environment's plaintext file is still not ignored.
  5. When `--hook` is passed:
     * Finds the repository from the project folder, a subfolder, a worktree or a submodule, and checks that the hook can be installed before writing any file (fails with clear guidance outside Git).
     * Warns when `core.hooksPath` makes Git run hooks from another folder, and prints a line that chains the installed hook. The warning stops once that line is in the `pre-commit` hook there.
     * Writes `.git/hooks/pre-commit` strictly with LF (`\n`) line endings so it runs on Linux, macOS, and Git for Windows.
     * Marks `.git/hooks/pre-commit` executable (`0o755`) on Unix (`#[cfg(unix)]`).
     * The hook inspects `git diff --cached --name-only -z --diff-filter=ACMRT` (handling non-ASCII and quoted paths, `git mv` renames and type changes), matches basenames case-insensitively (`LC_ALL=C tr '[:upper:]' '[:lower:]'`), aborts if any staged path matches `.env` or `.env.*` (excluding `*.enc`, `*.enc.sig`, and `*.example`), validates the full ASCII-armor structure of staged `*.enc` (`-----BEGIN/END AGE ENCRYPTED FILE-----` + base64 body) and `*.enc.sig` (`-----BEGIN/END SSH SIGNATURE-----` + base64 body), rejects staged `*.example` files containing non-empty `KEY=VALUE` values (`KEY=""` counts as empty), and then runs `envcrew scan --staged` as a non-blocking warning when `envcrew` is on `PATH` (printing a single skip notice otherwise) (`FEAT-12`, `FEAT-16`, `FEAT-17`, `FEAT-19`). Re-running `envcrew init --hook` idempotently upgrades existing hook blocks.
* **Acceptance Criteria:**
  * Running `envcrew init --hook` in a fresh repo with `~/.ssh/id_ed25519.pub` creates valid `.envcrew.toml`, updates `.gitignore` without duplicates, and installs an executable LF-only pre-commit hook.

---

### 3.2 `envcrew add` (`FEAT-06`, `FEAT-13`)

* **Synopsis:** `envcrew add <TARGET> [--env <ENV>] [--name <ALIAS>] [--yes] [--all-keys]`
* **Supported `<TARGET>` Inputs:**
  1. **GitHub Handle (`@username`):** Performs `GET https://github.com/<username>.keys` over HTTPS only, without following redirects, and refuses oversized or slow responses. Filters for `ssh-ed25519` and `ssh-rsa`. Repeated keys, here and in `.pub` files, are offered once, with a notice. Emits a clear notice for any ignored `ecdsa-*` or `sk-*` keys. Fails cleanly if user does not exist, has 0 compatible keys, or GitHub is limiting requests.
  2. **File Path (`path/to/key.pub`):** Reads public key(s) from disk.
  3. **Direct Key String:** Inline `ssh-ed25519 AAAA...`, `ssh-rsa AAAA...`, or `age1...`.
* **Functional Behavior:**
  1. Validates key(s) strictly against allowed formats (`age1...`, `ssh-ed25519`, `ssh-rsa`). Rejects `age` plugin recipients (`age1plugin...`) and unsupported SSH key types. When an `ssh-rsa` key is selected, emits a non-fatal `stderr` warning recommending `ssh-ed25519` or `age1...` (`RUSTSEC-2023-0071`, `FEAT-15`).
  2. Computes and displays each key type, truncated/full key preview without the comment, and `SHA256:<base64>` fingerprint.
  3. **TOFU Confirmation & Selective Multi-Key Pinning (`FEAT-13`):**
     * **Single candidate (`1` key):** Prompts `Add recipient(s) to environment '<ENV>'? [y/N]: ` (bypassed when `--yes` is passed).
     * **Multiple candidates (`>1` keys):**
       * Interactive (`!yes && !all_keys`): Prompts `Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]: ` (empty Enter selects key `[1]` only; accepts comma-separated 1-based indices, `all`/`*`, or `n`/`no`/`q`/`quit`/`cancel`/EOF to abort).
       * Interactive with `--all-keys` (`!yes && all_keys`): Prompts `Add all <N> recipient(s) to environment '<ENV>'? [y/N]: `.
       * Non-interactive `--yes` without `--all-keys`: Exits `1` before modifying `.envcrew.toml` or `trusted.toml` with an actionable error explaining interactive selection vs `--yes --all-keys`.
       * Non-interactive `--yes --all-keys`: Pins all compatible candidate keys without prompting.
  4. Determines recipient alias (`--name <ALIAS>`, defaulting to `<username>` for `@username`, file stem for `.pub` path, or key comment/prompted alias; handles multi-key selections cleanly via indexed aliases like `alice`, `alice-2`, while selecting 1 of N keys yields `<base>` with no `-2` suffix). An explicit `--name` must not contain whitespace and is refused, before any write, when the alias already belongs to a key with a different fingerprint. `add` and `init` also refuse, before any write, a key that differs from the one `trusted.toml` binds to the alias for `<ENV>`.
  5. Saves pinned key(s) in `[recipients]`, appends alias(es) to `[env.<ENV>].recipients` (creating `[env.<ENV>]` with standard defaults if adding to a new named environment), and records the confirmed `SHA256:...` fingerprint(s) in `<CONFIG_DIR>/envcrew/trusted.toml` for `(canonical_repo_root, <ENV>)` so subsequent `envcrew lock` runs on that workstation do not double-prompt (`FEAT-11`).
  6. Prints an explicit reminder: `Run 'envcrew lock' (or 'envcrew lock --env <ENV>') to re-encrypt secrets for the newly added recipient.`
* **Acceptance Criteria:**
  * Keys are pinned verbatim in `.envcrew.toml`.
  * Multi-key targets default to key `[1]` interactively and refuse `--yes` without `--all-keys` so retired/unwanted keys are not silently pinned.
  * Unsupported `ecdsa-sha2-nistp256` and `sk-ssh-ed25519@openssh.com` lines are filtered out with an informative notice rather than crashing or being written to config.

---

### 3.3 `envcrew remove` (`FEAT-06`)

* **Synopsis:** `envcrew remove <ALIAS> [--env <ENV>] [--all]`
* **Functional Behavior:**
  1. Loads `.envcrew.toml`.
  2. If `--all` is set: removes `<ALIAS>` from `recipients` in every `[env.*]` section and removes `<ALIAS>` from `[recipients]`.
  3. Otherwise: removes `<ALIAS>` from `[env.<ENV>].recipients` (and cleans up `[recipients]` entry if no longer referenced by any environment, or retains unused global alias only if referenced elsewhere). Fails cleanly if `<ALIAS>` is not present in the target scope.
  4. Saves `.envcrew.toml` and revokes `<ALIAS>` from `<CONFIG_DIR>/envcrew/trusted.toml` for `<ENV>` (or across all environments of this repository when `--all` is passed) so a later re-injection of the removed key is treated as untrusted (`FEAT-15`). If `<ALIAS>` is gone from `.envcrew.toml` but still trusted locally, fails without changes and prints the `envcrew trust --revoke` command for each environment; the same applies if `<ENV>` is gone from `.envcrew.toml`. Such a refusal also says where `.envcrew.toml` still lists `<ALIAS>` or its key, since a push may have renamed either. If the trust store cannot be written, says that `.envcrew.toml` was already changed and prints the remaining commands.
  5. **Mandatory Security Warning:** Always prints a high-visibility yellow/red warning block instructing:
     * Run `envcrew lock` immediately to re-encrypt without `<ALIAS>`. With `--all`, one exact command is printed per affected environment. Affected environments come from `.envcrew.toml` and the local `trusted.toml`, including its `legacy_fingerprints`; those missing from `.envcrew.toml` are reported in a warning.
     * Rights that remain, each with the command that ends them: a key of `<ALIAS>` that can still sign or is still in `legacy_fingerprints`, allowed signers and `legacy_fingerprints` that match no local recipient, and the same key under another alias in the environments in scope, whether `.envcrew.toml` or only the local trust store names it. If local trust binds that key only to other aliases, or binds one of the two aliases to a different key, the warning says so and suggests no command, because `.envcrew.toml` may have been changed to get a teammate removed.
     * Rotate all sensitive credentials `<ALIAS>` previously accessed, because historical `.env.enc` commits remain in Git history.
     * For each affected environment, the variable names to change, read without a private key from the plaintext `file`, else the configured `example`, never through a symlink or outside the repository. `local_keys` are left out. Names only, never values (`INV-SEC-08`). If neither file can be read, or one is not a valid `.env` file, says so; the removal is not undone. Ends with a note that Git history may contain other names (issue #107).
* **Acceptance Criteria:**
  * `<ALIAS>` is removed cleanly and the two-step rotation/re-lock warning is always displayed on `stdout`/`stderr`.
  * The warning lists the variable names to change per affected environment, and never a value.

---

### 3.4 `envcrew lock` (`FEAT-07`, `FEAT-10`..`FEAT-12`, `FEAT-14`..`FEAT-17`)

* **Synopsis:** `envcrew lock [--env <ENV>] [--yes|-y] [--trust-fingerprint <SHA256:...>]... [--keep-inline-comments] [--strip-comments] [--sign] [--identity <PATH>] [--file <PATH>]`
* **Functional Behavior:**
  1. Loads `.envcrew.toml` (enforcing single-token `.env.<suffix>` role basenames and refusing executable/web suffixes and HTTP web-root folders per `FEAT-10` / `FEAT-14`), evaluates hierarchical `.gitignore` rules as Git does (`src/gitignore.rs`) when the plaintext file is inside a Git repository, whether that starts at the project, above it or in a nested folder (`FEAT-14`), and looks up `[env.<ENV>]`.
  2. Resolves all pinned recipient public keys for `<ENV>`. Fails immediately with an actionable error if `recipients` is empty (`0` recipients).
  3. **Offline Guarantee:** Never performs any network call.
  4. Reads plaintext env file (e.g., `.env` or `.env.prod`) into `Zeroizing<Vec<u8>>`. Fails cleanly if plaintext file does not exist.
  5. **Always-On Recipient Fingerprint Audit (`FEAT-11`):** Parses each recipient public key, computes its `SHA256:...` fingerprint, and prints every `(alias, fingerprint)` being encrypted to on `stdout`.
  6. **Alias-Bound Out-of-Repo Trust & Lockout Gate (`FEAT-11`, `FEAT-15`):** Audits current `(alias, fingerprint)` pairs and `(file, encrypted)` paths against `<CONFIG_DIR>/envcrew/trusted.toml` v2:
     * **Key Swap (`KeyChanged { alias, old_fingerprint, new_fingerprint }`):** Always prints a red `KEY CHANGED` block on `stderr` comparing `was` vs `now`. Unless `--trust-fingerprint <new_fp>` was explicitly passed, requires the user to interactively type `<alias>` verbatim, or its quoted form if it has unusual characters (`--yes` **never** approves `KeyChanged`); otherwise aborts (`exit 1`) before writing anything.
     * **New Recipient (`New { alias, fingerprint }`):** Prints a `stderr` warning listing each new alias + `SHA256:...`. Unless covered by explicit `--trust-fingerprint <fp>`, prompts `[y/N]` interactively (`--yes` **never** approves `New` recipients, failing cleanly in non-interactive runs with guidance to pass `--trust-fingerprint` or run `envcrew trust`).
     * **External Recipient Removal (`Removed { alias, old_fingerprint }`):** When a previously trusted alias was deleted from `.envcrew.toml` outside `envcrew remove`, warns prominently on `stderr` (preventing silent self-lockout) and prompts `[y/N]` (acknowledged by `--yes`; aborts on non-TTY EOF).
     * **Pinned Path Change (`PathChange`):** When `(file, encrypted)` paths in `.envcrew.toml` differ from previously pinned paths in `trusted.toml` v2, warns on `stderr` and prompts `[y/N]` (acknowledged by `--yes`; aborts on non-TTY EOF).
     * **Removed Local Key (`FEAT-17`):** When a key remembered from an earlier `lock` / `unlock` is no longer in `local_keys` and the plaintext file assigns it (commented-out copies included), warns on `stderr` and prompts `[y/N]` before encrypting the developer's own value. `--yes` **never** approves this; `envcrew trust` does. A comment that names the key counts as well.
     * **Removed `strict_example` (`FEAT-17`):** When `strict_example` is remembered from an earlier `lock` / `unlock` but no longer set, and the example file would get comments that it kept out, warns on `stderr` and prompts `[y/N]`. `--yes` **never** approves this; `envcrew trust` does, and `--strip-comments` avoids it.
  7. **`local_keys` Exclusion (`FEAT-17`):** When `[env.<ENV>].local_keys` is non-empty (rejected when the environment name, `file` or `encrypted` is a production name), strips those variable assignments (including multiline quoted values and commented-out copies) inside a `Zeroizing` buffer before encrypting `.env.enc` while keeping empty `KEY=` placeholders in `.env.example` (also for listed keys the locker has not set, with a `stderr` note). Prints the excluded key names on `stdout`. Full-line comments that name a listed key are left out of both files, with a line-number note on `stderr`. Refuses, with the line number, a comment after a shared value that names a listed key, and any U+2028 / U+2029 in the file.
  8. Encrypts the shared payload using `age` with ASCII armor (`-----BEGIN AGE ENCRYPTED FILE-----`) normalized to LF (`\n`), writing atomically to `.env.enc` (or configured `encrypted` path). The encrypted, signature and example files are all written to temporary files before any is replaced. If a later replacement still fails, the error says how to recover.
  9. **Optional Detached `SSHSIG` Signing (`FEAT-16`, `#91`, `#105`, `#106`):** When `--sign` is passed or `sign = true` is set on `[env.<ENV>]`, validates `ENVCREW_REPO_ID` (if set) and compares `.envcrew.toml`'s `repo_id` against `ENVCREW_REPO_ID` or local `trusted.toml` **before** encrypting or signing: mismatches or missing `repo_id` when trusted fail closed; if `config.repo_id` is `Some(...)` and no `repo_id` is trusted yet, prompts interactively (`--yes` never auto-trusts a new `repo_id`); if neither has a `repo_id`, warns and signs using legacy `envcrew-v1:<ENV>`. Resolves the locker's `ssh-ed25519` private key (`--identity` / `ENVCREW_IDENTITY` / `~/.ssh/id_ed25519`), verifies its `SHA256:...` fingerprint belongs to `[env.<ENV>]` recipients, computes monotonic `next_v = max(local_verified, current_sig) + 1` (refusing `u64::MAX`), signs the armored ciphertext bytes under namespace `envcrew-v2:<repo-id>:<ENV>:<next_v>` (or `envcrew-v1:<ENV>` when no `repo_id` is present), and writes `<encrypted>.sig` atomically (LF-normalized). On success with `v2`, updates `last_verified` (`version` + canonical `ciphertext_sha256`) in `trusted.toml`. Default unsigned `lock` never touches private keys; it removes an outdated `<encrypted>.sig` with a warning, and rejects `--identity` without signing. When an unsigned `lock` succeeds on a production profile (`is_production_profile`) whose local trust does not already require signatures or set `allow_unsigned`, it prints a non-fatal `stderr` warning naming `envcrew lock --env=<ENV> --sign` and `envcrew trust --env=<ENV> --allow-unsigned` (`#105`). A signed `lock` pins the signature policy locally, and `--yes` refuses to sign after a path change. Signing an unpinned, non-default path needs `--file <PATH>`. Signing is refused while the plaintext file is tracked by Git, and the error explains how to restore the last locked values with `envcrew unlock` (or to check every value when nothing was locked yet); `unlock` and unsigned `lock` warn.
  10. **Lossless `.env.example` Auto-Sync & Comment Sanitization (`FEAT-03`, `FEAT-12`, `FEAT-17`):** If an `example` path is configured for `<ENV>`:
      * Scrubs commented-out assignments (`# OLD_KEY=secret` -> `# OLD_KEY=`) while preserving prose comments (unless `--strip-comments` or `strict_example = true` is active, which omits prose comments and retains only `# ---` / `## ` section headers).
      * Strips trailing inline `# comments` on variable assignments by default; preserves them only when `--keep-inline-comments` is passed.
      * Scans kept comments (inline ones too with `--keep-inline-comments`) for expanded credential prefixes (`sk_live_`, `sk-proj-`, `sk-ant-`, `ghp_`, `github_pat_`, `AKIA`, `ASIA`, `AIza`, `SG.`, `npm_`, `pypi-`, `-----BEGIN `, etc.), structured JWTs (`eyJ...`), and `scheme://user:pass@` URIs (`FEAT-12`, `FEAT-17`), emitting line-number-only warnings on `stderr` (`INV-SEC-08`).
  11. Persists the approved `alias -> SHA256:...` snapshot and normalized `(file, encrypted)` paths in `<CONFIG_DIR>/envcrew/trusted.toml` (`0o600` atomic write on Unix, promoting any legacy `v1` entries and pruning approved removals while preserving signer policy) after encryption succeeds.

---

### 3.5 `envcrew unlock` (`FEAT-07`, `FEAT-13`..`FEAT-17`, `#91`, `#106`)

* **Synopsis:** `envcrew unlock [--env <ENV>] [--identity <PATH>] [--force] [--verify-signer <SHA256:...>]... [--file <PATH>] [--allow-older]`
* **Functional Behavior:**
  1. Validates `--allow-older` (refuses `--force`, `CI` env var, and non-TTY stdin) and validates `ENVCREW_REPO_ID` and `ENVCREW_MIN_VERSION` if set (fail closed on malformed values). Loads `.envcrew.toml` (enforcing strict `.env.<suffix>` & web-root refusal per `FEAT-14`) and verifies hierarchical `.gitignore` protection when inside a Git repo (`FEAT-14`).
  2. **Pinned-Path, Redirected-Policy & `repo_id` Checks (`FEAT-15` / `N1`, `#91`):** Before reading ciphertext or touching `paths.file`, checks `<CONFIG_DIR>/envcrew/trusted.toml` for redirected symlink policies (`redirected_repo_policy`), `repo_id` consistency (against `ENVCREW_REPO_ID` or `trusted.toml`, refusing mismatches before decryption and warning without auto-saving if no trusted `repo_id` exists), and previously pinned `(file, encrypted)` paths for `(canonical_repo_root, <ENV>)`. If `.envcrew.toml` paths diverge, prints a `stderr` warning and refuses under `--force` or non-TTY EOF (instructing the user to inspect `.envcrew.toml` and run `envcrew trust --env <ENV>`), or prompts `Accept changed paths in .envcrew.toml for environment '<ENV>' and continue unlock? [y/N]: ` interactively.
  3. **Detached `SSHSIG` Sender, Repository & Rollback Verification (`FEAT-16` / `N2`, `#91`, `#105`, `#106`):** Determines effective signer policy from `--verify-signer` CLI flags, `ENVCREW_ALLOWED_SIGNERS` env var, `trusted.toml` (`require_signature` / `allowed_signers`), `profile.sign`, or the presence of `<encrypted>.sig`. When `ENVCREW_MIN_VERSION` is set, an unsigned file is refused before decryption. When no signature is required or verified and `!signer_policy.allow_unsigned && is_production_profile(env, profile)`, emits a non-fatal `stderr` warning naming `envcrew lock --env=<ENV> --sign`, `envcrew trust --env=<ENV> --require-signature`, and `envcrew trust --env=<ENV> --allow-unsigned` (`#105`). When signature verification is active, verifies `<encrypted>.sig` against the canonicalized ciphertext under `envcrew-v2:<repo-id>:<ENV>:<n>` (or legacy `envcrew-v1:<ENV>` only with a warning when no `repo_id` is trusted and `ENVCREW_MIN_VERSION` is unset; `u64::MAX` is refused) **before** decrypting or touching `paths.file`, enforcing `n >= ENVCREW_MIN_VERSION` and local `last_verified` (`n >= stored.version`; if `n == stored.version`, canonical `ciphertext_sha256` must match even with `--allow-older`; if `n < stored.version`, refused unless interactive `--allow-older` is confirmed without lowering `last_verified`). A verified unlock pins the signer policy and updates `last_verified` on machines with local trust (unless `--allow-older` was used). With explicit signers and no pinned path, only the default plaintext path or `--file <PATH>` is accepted.
  4. Discovers private identity key in strict 5-step priority order (`--identity` -> `ENVCREW_IDENTITY` -> `~/.ssh/id_ed25519` -> `~/.ssh/id_rsa` -> `<CONFIG_DIR>/envcrew/key.txt`), prompting securely via `rpassword` into `Zeroizing<String>` if passphrase-protected.
  5. Decrypts `.env.enc` into `Zeroizing<Vec<u8>>` in memory.
  6. **`local_keys` Merge & Overwrite Guard (`FEAT-07`, `FEAT-17`):**
     * When `[env.<ENV>].local_keys` is configured, merges decrypted shared entries with the developer's existing values for `local_keys` from `paths.file` inside a `Zeroizing` buffer (writing `KEY=` + a `stderr` note listing missing key names when unset). Local lines keep their position. Adding only empty entries for unset keys does not prompt. Shared values found for `local_keys` are ignored with a warning, or refused when the signature was verified. Stops without writing, even with `--force`, when the existing file cannot be parsed.
     * Compares `paths.file` against the target output bytes: if identical, re-tightens `0o600` permissions and reports up-to-date (so local-only `local_keys` edits never trigger false overwrite prompts); if different, prompts `[y/N]` unless `--force` is passed.
  7. Writes plaintext `.env` atomically via sibling `<filename>.envcrew-tmp-<pid>-<n>` (`create_new(true)`, `0o600` on Unix, `sync_all()`, `rename()`, refusing symlinks) (`FEAT-13`).

---

### 3.6 `envcrew check` (`FEAT-08`)

* **Synopsis:** `envcrew check [--env <ENV>] [--ci]`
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

### 3.7 `envcrew trust` (`FEAT-15`, `FEAT-16`, `#91`, `#106`)

* **Synopsis:**
  * `envcrew trust [--env <ENV>] [--status] [--revoke <ALIAS_OR_FP>] [--require-signature] [--allow-signer <ALIAS_OR_FP>]... [--allow-unsigned] [--reset-version] [--yes]`
* **Functional Behavior (100% Offline — `INV-SEC-03`):**
  1. Validates `--env` and rejects combining `--status`, `--revoke`, or `--reset-version`, and rejects `--reset-version` with `--yes`, `CI`, or non-TTY stdin.
  2. When `--revoke <ALIAS>` is passed: removes `<ALIAS>` and the signing rights of the key bound to it from `<CONFIG_DIR>/envcrew/trusted.toml` for `(canonical_repo_root, <ENV>)`, failing cleanly if `<ALIAS>` is not currently trusted for `<ENV>`. The key in `.envcrew.toml` is untrusted: it is used only to find an unmigrated `legacy_fingerprints` entry, and a warning is printed if it can still sign or is still in `legacy_fingerprints`. Other local aliases of the same key are reported, and allowed signers and `legacy_fingerprints` that match no local recipient are listed.
  3. When `--reset-version` is passed: verifies `repo_id` matches local trust, checks pinned paths and `redirected_repo_policy`, verifies the current `<encrypted>` + `<encrypted>.sig` `envcrew-v2` signature against signers trusted in `trusted.toml`, prompts for interactive `[y/N]` confirmation, and sets `last_verified` to that file's version and canonical ciphertext SHA-256.
  4. Loads `.envcrew.toml` and audits against `<CONFIG_DIR>/envcrew/trusted.toml` v2 for `(canonical_repo_root, <ENV>)`.
  5. When `--status` is passed: displays `(file, encrypted)`, `repo_id` trust status (`[TRUSTED]`, `[NEW]`, `[REPO ID CHANGED]`, `[REPO ID REMOVED]`), `last verified version` (when recorded), any `PATH CHANGED` diffs, and every recipient's trust state (`[TRUSTED]`, `[NEW]`, `[KEY CHANGED]`, `[REMOVED]`), exiting `0` if fully trusted with zero unapproved changes (`has_any_unapproved_changes()`) and `1` otherwise. Also displays the signature policy and allowed signers when one is set (`FEAT-16`).
     Removed local keys are shown as `[LOCAL KEY REMOVED]` and count as unapproved changes (`FEAT-17`).
  6. Default approval mode: prints `file`, `encrypted`, `repo_id` state, and all recipients + `SHA256:...` fingerprints; exits `0` immediately if the trust record is already up to date with pinned paths, `repo_id`, and no legacy fingerprints. Otherwise warns on `New`, `Removed`, and `PathChange`, requires typing `<alias>` verbatim for every `KeyChanged` and typing `<current>` / `<trusted>` verbatim for `RepoIdTrustStatus::{Changed, Removed}` (even when `--yes` is passed! Confirming a `repo_id` change or removal clears `last_verified` across all environments for that project), prompts `Trust these recipients and paths for environment '<ENV>'? [y/N]: ` for remaining non-key-changed / non-repo-id-changed changes unless `--yes` is passed, and persists `trusted.toml` v2 atomically (`0o600` on Unix). After approval, records `--require-signature` and `--allow-signer` (`FEAT-16`): aliases must be `ssh-ed25519` recipients of `<ENV>`, and neither flag combines with `--status` / `--revoke` / `--reset-version`. `--allow-unsigned` clears the signature policy.

### 3.8 `envcrew scan` (`FEAT-19`)

* **Synopsis:** `envcrew scan [--env <ENV>]... [--staged] [--ci]`
* **Functional Behavior (100% Offline, read-only):**
  1. Inside a Git repository, scans tracked paths from `.git/index` (with `--staged`, scans index-staged paths excluding untracked files and `skip-worktree` entries; `--staged` outside a Git repository fails with exit `1`). Outside a Git repository (without `--staged`), walks non-`.gitignore`d files under the current directory. Skips `.env*` roles, `.envcrew.toml`, `.envcrewscanignore` itself, configured `profile` paths, files over 1 MiB, binary files (NUL in first 8 KiB), symlinks, paths outside the repository, `.envcrewscanignore`-matched paths, and lines containing `envcrew:allow`.
  2. Reports secrets written directly in those files, by four methods: (1) exact known values from local plaintext `.env*` files (skipping short/low-variety literals, common non-secret literals, and `local_keys`), (2) known variable names from `.env*.example` (or plaintext `.env*`) assigned a non-placeholder literal, (3a) suspicious variable names (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PASSWD`, `PWD`, `CREDENTIAL`, `PRIVATE`, excluding non-secret metadata suffixes like `_URL` / `_PREFIX`) assigned a literal, and (3b) built-in high-confidence secret formats (Stripe, AWS, GitHub, Slack, Google, PEM private keys). Works without `.envcrew.toml` for Methods 3a and 3b (or with explicit `--env` when matching `.env*`/`.env*.example` files exist).
  3. Prints escaped path, line, escaped variable or format name, method tag, and environment for each finding. Never prints the value or any prefix, suffix, length, or hash of it (`INV-SEC-08`).
  4. Warning only: exits `0` even when findings exist (including `--ci` and `--staged`). Exits `1` only on hard errors (such as an invalid `--env`, malformed `.envcrew.toml`, `--staged` outside Git, unreadable/corrupt `.git/index`, or symlinked/oversized ignore files). The pre-commit hook runs `envcrew scan --staged` when `envcrew` is on `PATH` (printing one skip notice otherwise) and never changes the hook's exit code.
* **Acceptance Criteria:** see [FEAT-19](./features/FEAT-19-hardcoded-secret-scan.md) and `TC-19-01..06`.
