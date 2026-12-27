# System & Security Architecture — `envcrew` (v0.1 – v0.3)

> **Document ID:** `DOC-ARCH-03`
> **Version:** `1.3.0` (v0.4.0 Wave 9 rename from `envlock` to `envcrew`)
> **Status:** `APPROVED`
> **Related Docs:** [OVERVIEW.md](./OVERVIEW.md) | [01-BRD.md](./01-BRD.md) | [02-PRD.md](./02-PRD.md) | [04-DESIGN.md](./04-DESIGN.md) | [RULES.md](./RULES.md) | [WORKFLOWS.md](./workflows/WORKFLOWS.md)

---

## 1. Architectural Principles

1. **Single Static Cross-Platform Binary:** Pure-Rust compilation across Linux, macOS, and Windows (`x86_64` and `aarch64`) with zero external C/OpenSSL dependencies (`rustls-tls`) and zero shelling out to `ssh`, `age`, or `git` for cryptography.
2. **Offline-First & Zero-Cloud:** All encryption (`lock`), decryption (`unlock`), drift checking (`check`), initialization (`init`), and revocation (`remove`) operate strictly on local files. Outbound network I/O is isolated to a single module (`src/github.rs`) invoked exclusively during `envcrew add @username`.
3. **Audited Cryptography Only:** Delegate asymmetric encryption exclusively to the audited `age` v1 crate (`features = ["ssh", "armor"]`) and detached sender signatures exclusively to the audited RustCrypto `ssh-key` crate (`SSHSIG` `ed25519` format, `FEAT-16`).
4. **Deterministic & Git-Friendly Artifacts:** Normalize generated repository artifacts (`.envcrew.toml`, `.env.enc`, `.env.example`, `.git/hooks/pre-commit`) to deterministic ordering and LF (`\n`) line endings so mixed-OS teams never experience spurious diffs.

---

## 2. Technology Stack & Crate Matrix

| Layer | Crate | Features / Configuration | Architectural Rationale |
| :--- | :--- | :--- | :--- |
| **Language / Toolchain** | Rust | Edition 2021 (or 2024), MSRV `1.89+` | Memory safety, zero-cost abstractions, single static binary distribution. |
| **CLI Interface** | `clap` | `features = ["derive", "env"]` | Type-safe subcommand parsing, help generation, and `ENVCREW_IDENTITY` env support. |
| **Cryptography (Encryption)** | `age` | `features = ["ssh", "armor"]` | Audited `age` v1 format, native `ssh-ed25519` / `ssh-rsa` / `age1` recipient & identity support, ASCII armor. |
| **Cryptography (Signing — Wave 8, `#91`/`#106`)** | `ssh-key` | `0.7`, `features = ["ed25519", "encryption", "std"]` | Audited RustCrypto OpenSSH `SSHSIG` detached ciphertext signing & verification (`envcrew-v2:<repo-id>:<env>:<n>` & legacy `envcrew-v1:<env>`) with zero OpenSSL or shelling out (`FEAT-16`, `#91`, `#106`). |
| **Gitignore Semantics** | `src/gitignore.rs` (no crate) | N/A | Gives the same results as Git, compared with `git check-ignore` in CI. The `ignore` crate used before read braces and letter case differently from Git, which could hide a rule exposing `.env` (issue #77). |
| **Config Serialization** | `serde`, `toml` | `serde` `features = ["derive"]` | Type-safe parsing and deterministic serialization of `.envcrew.toml`. |
| **HTTP Client** | `reqwest` | `default-features = false, features = ["blocking", "rustls-tls"]` | Pure-Rust TLS for `GET https://github.com/<user>.keys`; eliminates OpenSSL cross-compile failures on Windows/Linux. |
| **Diff & Terminal Styling** | `similar`, `owo-colors`, `anstream` | Standard | Crisp colored drift reporting and security warnings across Linux, macOS, Windows Terminal, and PowerShell. `anstream` (already used by `clap`) removes colors when output is not a terminal or `NO_COLOR` is set. |
| **Error Handling** | `thiserror`, `anyhow` | Standard | Structured typed errors in domain modules (`thiserror`); ergonomic user-facing context chains in CLI handlers (`anyhow`). |
| **OS Paths** | `dirs` | Standard | Cross-platform resolution of `<HOME>` and `<CONFIG_DIR>` without hardcoded `~` or `/`. |
| **Passphrase Input** | `rpassword` | Standard | Secure no-echo terminal passphrase prompt for encrypted SSH private keys. |
| **Memory Zeroization** | `zeroize` (`1`) | Standard | `Zeroizing<Vec<u8>>` / `Zeroizing<String>` wiping of decrypted secrets, inline keys, and passphrases on drop (`FEAT-13`). |
| **Key Fingerprinting** | `sha2`, `base64` | Standard | Computing OpenSSH-compatible `SHA256:<base64>` public key fingerprints during TOFU verification. |
| **Hardcoded Secret Scan** | `aho-corasick` (`1`), `regex` (`1`) | Standard | Already resolved in `Cargo.lock` (`1.1.5` and `1.13.2` via `predicates`) with zero new crates added; `aho-corasick` matches Method 1 known values in `Zeroizing` buffers and `regex` matches Methods 2/3a/3b, while reusing `src/gitignore.rs` (no `ignore` crate). |
| **Integration Testing** | `tempfile`, `assert_cmd`, `predicates` | `[dev-dependencies]` | Isolated filesystem sandboxes and black-box binary execution tests. |

---

## 3. Repository & Module Architecture

```text
envcrew/
├── .github/
│   ├── dependabot.yml           # Weekly github-actions & cargo dependency update PRs (FEAT-13)
│   ├── ISSUE_TEMPLATE/          # Bug report & feature request forms; security reports routed to private disclosure
│   ├── pull_request_template.md
│   └── workflows/
│       ├── audit.yml            # Weekly cargo audit for new advisories (SHA-pinned)
│       ├── ci.yml               # Multi-OS fmt, clippy, test, cargo audit & case-insensitive .env gate (SHA-pinned)
│       └── release.yml          # Uncached tag-triggered (`v*`) binary, SHA256SUMS & provenance publisher (SHA-pinned)
├── docs/
│   └── GUIDE.md                 # End-user setup, SSH/multi-key guide, team workflow & troubleshooting
├── knowledge/                   # Living specification, architecture, workflows, features, tasks & rules
├── AGENTS.md                    # Root AI agent & contributor rules and release workflow
├── Cargo.toml                   # Package manifest (MIT OR Apache-2.0)
├── README.md                    # Product pitch, demo, install, usage & security model
├── CHANGELOG.md                 # Keep a Changelog release history
├── SECURITY.md                  # Private vulnerability disclosure policy
├── CONTRIBUTING.md              # Local dev setup & PR checklist
├── CODE_OF_CONDUCT.md           # Contributor Covenant 2.0 & enforcement contact
├── LICENSE-MIT                  # MIT license text
├── LICENSE-APACHE               # Apache-2.0 license text
├── .gitignore
├── src/
│   ├── main.rs                  # Entry point, command dispatch, top-level error formatting & exit codes
│   ├── lib.rs                   # Library root re-exporting domain modules for unit & integration testing
│   ├── cli.rs                   # clap derive structs for global flags & subcommands (+ `trust` in FEAT-15, `scan` in FEAT-19)
│   ├── commands/                # Thin command orchestration handlers (`init`, `add`, `remove`, `lock`, `unlock`, `check`, `trust`, `scan`)
│   ├── config.rs                # .envcrew.toml schema, 26-char repo_id, strict role/web-root path guards & `local_keys` (FEAT-14, FEAT-17, #91)
│   ├── crypto.rs                # age encrypt/decrypt, strict key validation, fingerprints, atomic 0600 writer
│   ├── signing.rs               # OpenSSH SSHSIG (`envcrew-v2:<repo-id>:<env>:<n>` & legacy `v1`) detached signing & verification (FEAT-16, #91, #106)
│   ├── env_parser.rs            # Lossless LF/CRLF .env parser, comment sanitizer, `extract_key_values` & `local_keys` Zeroizing split/merge (FEAT-17, FEAT-19)
│   ├── github.rs                # Fetch & filter https://github.com/<user>.keys (ONLY network module)
│   ├── git.rs                   # Hierarchical .gitignore guard & hardened LF pre-commit hook + `envcrew scan --staged` hook block (FEAT-14, FEAT-17, FEAT-19)
│   ├── git_config.rs            # Read-only core.hooksPath lookup in Git configuration (FEAT-05)
│   ├── gitignore.rs             # Pure-Rust .gitignore & .envcrewscanignore matching + `is_dir_ignored` exactly as Git does (FEAT-14, FEAT-19)
│   ├── git_index.rs             # Read-only Git index parser: `is_tracked`, `list_tracked_paths`, `list_staged_paths` (FEAT-16, FEAT-19)
│   ├── trust.rs                 # Out-of-repo alias-bound TOFU trust store v2 (`trusted.toml`, 0600) (FEAT-11, FEAT-15)
│   ├── scan.rs                  # Read-only hardcoded secret scan engine (`scan_repo`, `ScanReport`, `Finding`, `Method`, `ScanError`); findings never hold values (FEAT-19)
│   └── diff.rs                  # Key-set drift calculation & colored terminal diff renderer
└── tests/
    ├── cli_smoke.rs             # clap surface smoke tests (FEAT-01)
    ├── crypto_ssh.rs            # ssh-keygen interop crypto tests (FEAT-04)
    ├── init_cli.rs              # `envcrew init` + pre-commit hook CLI tests (FEAT-05)
    ├── recipients_cli.rs        # `envcrew add` / `remove` CLI tests (FEAT-06)
    ├── lock_unlock_cli.rs       # `envcrew lock` / `unlock` CLI tests (FEAT-07)
    ├── check_cli.rs             # `envcrew check` drift CLI tests (FEAT-08)
    ├── scan_cli.rs              # `envcrew scan` CLI & allowlist tests (FEAT-19: TC-19-04)
    ├── cli_integration.rs       # End-to-end team lifecycle, revocation, multi-env & hook tests (FEAT-09: TC-09-01..03)
    └── security_audit.rs        # Static INV-SEC scan of production src/ & Cargo.toml (FEAT-09: TC-09-04)
```

> **Note on `src/lib.rs`:** Exporting the core domain modules (`cli`, `config`, `crypto`, `env_parser`, `github`, `git`, `trust`, `diff`) via `src/lib.rs` while keeping `src/main.rs` as a thin binary wrapper keeps the exact module layout from the BRD while allowing integration tests and benchmarks to test internal invariants cleanly alongside `assert_cmd` binary tests.

### 3.1 Module Dependency Rules (Layered DAG)

* **Presentation & Orchestration Layer (`main.rs`, `cli.rs`, `commands/*`):** Depends on domain modules; owns terminal prompts, `stdout`/`stderr` rendering, and process exit codes (`0` / `1`).
* **Domain Modules (`config.rs`, `crypto.rs`, `env_parser.rs`, `github.rs`, `git.rs`, `trust.rs`, `diff.rs`):**
  * `config.rs` -> independent schema & path resolution (uses `crypto::validate_recipient` when validating recipient strings and the `env_parser.rs` variable-name check for `local_keys`).
  * `env_parser.rs` -> pure string/bytes parser (zero I/O or network dependencies); uses `similar` to place `local_keys` lines when merging and `zeroize` for every buffer holding values.
  * `crypto.rs` -> pure cryptographic & secure file-permission routines (zero network dependencies).
  * `signing.rs` *(Wave 8: `FEAT-16`)* -> pure-Rust OpenSSH `SSHSIG` detached ciphertext signing & verification depending on `ssh-key` and `crypto.rs` fingerprint helpers (zero network or shell dependencies).
  * `github.rs` -> depends on `reqwest` and `crypto.rs` (for key validation & SHA-256 fingerprint computation).
  * `git.rs` -> filesystem helper for hierarchical `.gitignore` verification (matching in `gitignore.rs`, `FEAT-14`) and `.git/hooks/pre-commit` (zero network or crypto dependencies); `git_config.rs` finds `core.hooksPath` without running Git.
  * `fs_util.rs` -> crate-private atomic file replacement through uniquely named temporary files (zero dependencies), used by `config.rs`, `crypto.rs`, `git.rs`, `trust.rs` and `commands/lock.rs`, and the advisory `FileLock` behind both locks of `trust.rs`.
  * `git_index.rs` -> read-only, in-process Git index parser providing `is_tracked`, `list_tracked_paths`, and `list_staged_paths` (zero network or shell dependencies).
  * `scan.rs` -> read-only hardcoded secret scanner (`FEAT-19`) depending on `config.rs`, `crypto.rs`, `env_parser.rs`, `git_index.rs`, `gitignore.rs`, `aho-corasick`, `regex`, `owo-colors`, and `zeroize` (zero network or shell dependencies); `commands/scan.rs` renders `ScanReport` to `stdout`.
  * `trust.rs` -> out-of-repo `<config_dir>/envcrew/trusted.toml` v2 alias-bound persistence (`0o600` atomic I/O, v1 migration, symlink refusal, `ENVCREW_CONFIG_DIR` / `XDG_CONFIG_HOME` / `dirs::config_dir` resolution, absolute paths only; changes serialized with an advisory lock, as are changes to `.envcrew.toml` by `init`, `add` and `remove`, with a per-project lock file next to the store, which `lock` and `trust` also take to check that the file did not change during their prompts; zero network or crypto dependencies).
  * `diff.rs` -> depends on `env_parser.rs`, `similar`, and `owo-colors`.

---

## 4. Security Architecture & Threat Model

Every feature and PR **must** preserve all eight security invariants:

### 4.1 Threat Model Summary

| Threat | Attack Vector | Architectural Defense |
| :--- | :--- | :--- |
| **Plaintext Secret Commit** | Developer stages `.env`, `servicé/.env`, `.ENV`, `git mv` rename, `!**/.env` / nested `.gitignore` negation, fake `.env.enc` (`BEGIN` + plaintext), or real values in `.env.example` | `envcrew init` enforces `.gitignore` patterns, `lock`/`unlock` evaluate full hierarchical coverage with Git's matching rules across nested `.gitignore` files (`FEAT-14`), + hardened LF `pre-commit` hook validating full `age`/`SSHSIG` ASCII armor and empty-value `.env*.example` lines (`FEAT-05`, `FEAT-10`, `FEAT-12`, `FEAT-17`). |
| **Arbitrary Repo File / Web-Shell Overwrite** | Malicious `.envcrew.toml` points `file` or `example` at `scripts/setup.sh`, `Makefile`, `public/.env.php`, or `.env.prod.php` | `config.rs` enforces single-token `.env.<suffix>` basenames (`[A-Za-z0-9_-]{1,32}`, no dots), blocks executable/web suffixes (`php*`, `js`, `html`, `sh`, `cgi`, etc.) and HTTP web-root folders (`public/`, `www/`, `htdocs/`, `static/`), and `unlock` checks pinned `(file, encrypted)` paths in `trusted.toml` v2 (`FEAT-10`, `FEAT-14`, `FEAT-15`). |
| **Silent Recipient Injection / Key Swap / Lockout in `.envcrew.toml`** | Malicious PR adds attacker key, swaps `prod-server`'s key under the same alias, or deletes the lead from `prod` | **Invariant #3 & #5:** `<CONFIG_DIR>/envcrew/trusted.toml` v2 (`0o600`) binds `alias -> SHA256:...` per `(repo, env)`. `lock --yes` never auto-trusts unknown/changed keys (`--trust-fingerprint` required), `KeyChanged` requires typing `<alias>`, external removals warn & prompt before lockout, `remove` revokes local trust, and `envcrew trust` provides explicit offline auditing (`FEAT-11`, `FEAT-15`). |
| **Unauthenticated Ciphertext Forgery (`.env*.enc`)** | Repo contributor without `prod` key encrypts attacker-chosen secrets to `prod-server`'s public key and pushes `.env.prod.enc` | `envcrew lock --sign` / `sign = true` writes an OpenSSH `SSHSIG` signature (`.env.prod.enc.sig`, namespace `envcrew-v2:<repo-id>:prod:<n>` or legacy `envcrew-v1:prod`), and `envcrew unlock` verifies the signer against out-of-repo `--verify-signer` / `ENVCREW_ALLOWED_SIGNERS` or `trusted.toml` `allowed_signers` before decrypting (`FEAT-16`), paired with `CODEOWNERS` on `.env*.enc` & `.env*.enc.sig`. |
| **Cross-Repository Replay, Rollback & Branch-Collision Equivocation (`#91`, `#106`)** | Attacker copies `.env.prod.enc` + `.sig` from repo B with shared signer, replays an older signed pair from history, or signs conflicting contents at the same version | `envcrew-v2:<repo-id>:<env>:<n>` binds `repo_id` (26-char `[A-Za-z0-9]` pinned in `trusted.toml` `repo_ids` or `ENVCREW_REPO_ID`) and monotonic version `<n>` (`last_verified` `{ version, ciphertext_sha256 }` or `ENVCREW_MIN_VERSION`). `unlock` refuses cross-repo replays, `v1` downgrades once a `repo_id` is trusted, `n < stored` / `n < ENVCREW_MIN_VERSION`, `n == stored` with mismatched SHA-256, and `u64::MAX` before decryption (`#91`, `#106`). |
| **Hiding Signed Values With `local_keys`** | Contributor who cannot sign adds a shared key to `local_keys` in the unsigned `.envcrew.toml`, so `unlock` would skip a signed rotation | `unlock` refuses a verified file that assigns a `local_keys` entry, and warns for unsigned files (`FEAT-17`). |
| **Harvesting Local Values** | Recipient with push access removes a key from `local_keys`, so the next `lock` encrypts another developer's own value for everyone | `lock` and `unlock` remember `local_keys` in `trusted.toml`; `lock` asks before sharing a removed key and `--yes` never approves it (`FEAT-17`). *Limit:* a machine that never ran `lock` or `unlock` with the key listed cannot notice. |
| **Local Values in Comments or Ambiguous Syntax** | A `local_keys` value sits in a comment (`# old: DB_PASSWORD=...`), after U+2028, or in an unclosed backtick quote, where loaders and the parser disagree | `lock` leaves out full-line comments that name a local key and refuses the other cases by line number (issue #94). *Limit:* a value copied into a comment or variable that does not name the key cannot be recognized. |
| **Publishing Comments** | Contributor removes `strict_example` from `.envcrew.toml`, so the next `lock` writes prose comments to `.env.example` | `trusted.toml` remembers the setting; `lock` asks first and `--yes` never approves it (issue #94). |
| **Plaintext Swap Before Signing** | Repo contributor force-adds their own `.env.prod`; `git pull` overwrites the signer's ignored copy, and `lock --sign` would vouch for it | `lock` refuses to sign while the plaintext file is in the Git index (`git_index.rs`) and points to `envcrew unlock` to restore the last locked values; `unlock` and unsigned `lock` warn (`FEAT-16`). |
| **Arbitrary Code Execution via `age` Plugins** | Malicious `.envcrew.toml` contains `age1plugin...` recipient | **Invariant #2:** `crypto.rs` explicitly allowlists only `age1...` (Bech32 x25519), `ssh-ed25519`, and `ssh-rsa`. Plugin strings are rejected before `age` dispatch (`FEAT-04`). |
| **Multi-Key Over-Pinning** | `@username` or `.pub` contains multiple keys including a retired/compromised laptop key | `envcrew add` defaults interactive multi-key selection to `[1]` (`1`, `1,2`, `all`) and refuses `--yes` without `--all-keys` (`FEAT-13`). |
| **Remote Key Swap / GitHub Compromise** | Attacker adds rogue key to teammate's GitHub profile prior to `lock` | **Invariant #3 (TOFU):** Keys are fetched *only* during `envcrew add`, verified by SHA-256 fingerprint, and pinned verbatim in `.envcrew.toml`. `envcrew lock` never touches the network (`FEAT-06`, `FEAT-07`). |
| **Multi-User Local Read / Symlink Race** | Shared Unix workstation reads unlocked `.env` or races temp/destination symlink | **Invariant #5:** `envcrew unlock` writes atomically via exclusive `<filename>.envcrew-tmp-<pid>-<n>` (`create_new`, `0o600` at open + `set_permissions` on `#[cfg(unix)]`, `sync_all`, `rename`) and refuses symlinks (`FEAT-04`, `FEAT-07`, `FEAT-13`). |
| **Secret Leakage in Logs / Memory / `.env.example` / Crash Output** | Parser error, debug print, residual heap buffer, or commented-out `.env` secrets (`# OLD_KEY=sk_live_...`) leak secrets | **Invariant #8:** Errors report line numbers and key names only—never raw line values or decrypted buffers. Parser scrubs commented-out assignments, strips inline comments by default (`--keep-inline-comments` opt-in), and warns by line number only on suspicious kept comments (`FEAT-12`); `zeroize::Zeroizing` wipes plaintext, inline keys, and passphrases on drop (`FEAT-13`). |
| **Forged Fingerprint Prompt** | Crafted `.pub` file hides terminal control codes in a key comment to show a false fingerprint in `envcrew add` | Comments are never displayed, and one with unsafe characters is not pinned (`FEAT-06`). |
| **Hostile Network Response** | Proxy or server answers the `.keys` request with an endless body or a redirect to another host | `github.rs` uses HTTPS only, follows no redirects, and limits body size, key count and total time (`FEAT-06`). |
| **Command Injection / Binary Hijacking** | Malicious `$PATH` intercepts `ssh` or `age` subprocess | **Invariant #4:** Zero `std::process::Command` calls for crypto or Git operations; 100% in-process Rust crates (`FEAT-04`, `FEAT-05`). |
| **CI/CD & Release Supply-Chain Tampering** | Mutable action tags, cached release artifacts, or unverified binary downloads | All actions in `ci.yml` / `release.yml` pinned to verified 40-char commit SHAs (with weekly Dependabot), `release.yml` uses top-level `contents: read` (write/OIDC scoped to `publish`, OIDC to `publish-crate` for tokenless crates.io publishing), zero build cache in `release.yml`, publishing only if the tagged commit is on `main` and the test suite passes, `--locked` Cargo commands, `actions/attest-build-provenance` (including `SHA256SUMS.txt`), and a version-pinned `cargo audit` in CI, weekly (`audit.yml`) and before publishing (`FEAT-13`, issue #96). The checks in `release.yml` run from the tagged commit, so they catch mistakes, not an attacker who can push a tag with an edited workflow; only tag rulesets and the `crates-io` environment approval limit that. |
| **Stale Access After Teammate Offboarding** | Removed user decrypts historical Git commits | `envcrew remove` emits mandatory high-visibility warning requiring immediate re-`lock` and credential rotation (`FEAT-06`). |

### 4.2 Mandatory Security Invariants Checklist

1. **INV-SEC-01 (Zero Custom Crypto):** Exclusively use the audited `age` crate (`ssh`, `armor`) for encryption and the audited RustCrypto `ssh-key` crate (`ed25519` OpenSSH `SSHSIG`, `FEAT-16`) for detached signatures. Never hand-roll ciphers, KDFs, or signature schemes.
2. **INV-SEC-02 (Strict Recipient Validation):** Accept only `age1...` (standard x25519, *not* `age1plugin...`), `ssh-ed25519`, and `ssh-rsa` (emitting a deprecation/recommendation warning on `ssh-rsa` per `FEAT-15`). Reject `ecdsa-*`, `sk-*`, and unknown prefixes.
3. **INV-SEC-03 (TOFU Key Pinning & Out-of-Repo Trust Verification):** Outbound network allowed *only* in `envcrew add @username`. `init`, `add`, and `trust` record approved `alias -> SHA256:...` mappings per `(canonical_repo_root, env)` in `<CONFIG_DIR>/envcrew/trusted.toml` outside Git (`remove` revokes them), and `envcrew lock` verifies every recipient offline against `trusted.toml` (never auto-trusting under `--yes`). `lock`, `unlock`, `check`, `init`, `remove`, and `trust` are 100% offline.
4. **INV-SEC-04 (No Shelling Out):** Never call external `ssh`, `age`, or `git` executables via `std::process::Command`.
5. **INV-SEC-05 (Restrictive File Permissions):** Set `0o600` on unlocked `.env` files and `<CONFIG_DIR>/envcrew/trusted.toml` (with `0o700` on newly created `<CONFIG_DIR>/envcrew`) on Unix (`#[cfg(unix)]`); compile cleanly on Windows without Unix imports.
6. **INV-SEC-06 (Plaintext Leak Prevention):** Enforce `.gitignore` rules on `init` (and verify hierarchical `.gitignore` coverage at runtime on `lock`/`unlock`) and provide hardened LF-normalized `pre-commit` hook (`0o755` on Unix) blocking non-ASCII, case-insensitive `.ENV`, renamed plaintext `.env`, malformed `age`/`SSHSIG` armor, and non-empty `.env*.example` values.
7. **INV-SEC-07 (Zero Telemetry):** Zero analytics, crash reporting, or background network calls anywhere in the binary.
8. **INV-SEC-08 (Memory & Error Hygiene):** Never log, display, or include plaintext secret values in errors, warnings, diffs, or panic messages; scrub commented-out assignments, default-strip inline comments, and support `strict_example` / `--strip-comments` in `.env.example`; wrap decrypted plaintext, `local_keys` merge buffers, inline identity keys, and passphrases in `zeroize::Zeroizing` (`FEAT-13`, `FEAT-17`).

### 4.3 Security Review v2 (`v0.2.0`) Engineering Analysis & Disposition

Every finding and suggested fix in `.local/envcrew-security-review-v2.md` was analyzed against `INV-SEC-01`..`08`, backward compatibility, and multi-OS/CI ergonomics before inclusion in Waves 7–8:

| Review Item | Decision | Architectural Refinements Over Raw Review Sketch |
| :--- | :--- | :--- |
| **N1** (`public/.env.php` web shell) | **Required (`FEAT-14`, `FEAT-15`)** | Extended suffix ban across `file`, `encrypted`, `example`, and `validate_env_name` (including `php*`, `cgi`, `htaccess`, etc., single-token **no dots** to defeat Apache `mod_mime` `.env.php.prod`); blocked HTTP web roots (`public/`, `www/`, `htdocs/`, `static/`) while preserving monorepo `apps/web/.env` (avoiding global `--allow-path` flag bloat); added `trusted.toml` path-change refusal on already-pinned servers while keeping stateless CI zero-friction. |
| **N2** (Unauthenticated `.env*.enc` forgery) | **Required (`FEAT-16`, extended in `#91`/`#106`)** | Fixed 4 gaps in review sketch: (1) kept default `lock` zero-private-key (opt-in `--sign` / `sign = true`), (2) bound `envcrew-v1:<env>` in `FEAT-16` and upgraded to unified `envcrew-v2:<repo-id>:<env>:<n>` in `#91` + `#106` (blocking `staging` -> `prod`, cross-repository replay, rollback, and same-version ciphertext equivocation), (3) updated `.gitignore`, `pre-commit`, and `ci.yml` so `.env*.enc.sig` is not blocked by `envcrew`'s own guardrails, and (4) added stateless `--verify-signer` / `ENVCREW_ALLOWED_SIGNERS` / `ENVCREW_REPO_ID` / `ENVCREW_MIN_VERSION` alongside stateful `trusted.toml` `allowed_signers`, `repo_ids`, and `last_verified`. |
| **N3** (Alias key-swap display) | **Required (`FEAT-15`)** | Upgraded `trusted.toml` to `version = 2` (`alias -> fingerprint`) with automatic `version = 1` read migration so existing `v0.2.0` installations never break; required typed-alias confirmation on `KeyChanged` across all envs. |
| **N4** (`lock --yes` auto-trust) | **Required (`FEAT-15`)** | Removed untrusted-key auto-approval from `--yes`; added explicit repeatable `--trust-fingerprint <SHA256:...>`. |
| **N5** (Silent removals & `remove` revocation) | **Required (`FEAT-15`, redesigned)** | Wired `remove` to revoke trust in `trusted.toml`. Replaced reviewer's private-key decryption probe in `lock` (which breaks passphrase-less `lock` and non-default `-i` keys) with `trusted.toml` v2 `Removed` diff warnings & `[y/N]` lockout gate. |
| **N6** (`.gitignore` `!**/.env` & nested files) | **Required (`FEAT-14`)** | Adopted pure-Rust `ignore::gitignore::GitignoreBuilder` checking `profile.file`, `<filename>.envcrew-tmp-<pid>-<n>`, and root `.env` / `.env.*` in Git precedence order with symlink refusal. |
| **N7** (Hook armor tail & `.example` values) | **Required (`FEAT-17`)** | Adopted full `BEGIN` + base64 + `END` armor check on `*.enc` (and `*.enc.sig` in `FEAT-16`) plus empty-value enforcement on `*.example` (preserving `--keep-inline-comments` compatibility). |
| **N8** (Comment prefixes & free-text secrets) | **Selective (`FEAT-17`)** | Adopted expanded prefixes (`sk-proj-`, `sk-ant-`, `AIza`, `SG.`, etc.), structured JWT/URI-credential scanning, and opt-in `strict_example` / `--strip-comments`. **Rejected** raw 20-char Shannon-entropy warnings on prose comments due to high false-positive alert fatigue on URLs, UUIDs, and long env-var names. |
| **N9** (Path-keyed trust store UX) | **Partial (`FEAT-15`)** | Adopted offline `envcrew trust` command for one-step review/seeding on fresh clones. **Rejected** keying `trusted.toml` by `.git/config` `remote.origin.url`, which violates directory-level repository isolation (`TC-11-01`). |
| **N10** (`ssh-rsa` Marvin notice) | **Required (`FEAT-15` + Docs)** | Added `stderr` recommendation notice on `init`/`add` when `ssh-rsa` is pinned and documented `v1.0` deprecation path. |
| **N11** (`CODEOWNERS` scope) | **Required (Immediate Docs + `FEAT-15`)** | Expanded `CODEOWNERS` in `README.md` and `docs/GUIDE.md` to cover `.envcrew.toml`, `.env*.enc`, `.env*.enc.sig`, `.gitignore`, and `.github/`. |
| **F1** (`local_keys` `.env` exclusion) | **Required (`FEAT-17`)** | Fixed 3 issues in review sketch: wrapped all split/merge buffers in `Zeroizing`, normalized LF/CRLF cleanly across multiline quoted entries, and matched segmented `prod`/`production`/`prod-*`/`*-prod` names so `product*` envs are not falsely rejected. Also kept local lines in place (instead of appending them) so `${VAR}` references still resolve, and stripped commented-out copies. |

---

## 5. Cross-Platform Compatibility Matrix

| Concern | Linux (`x86_64`, `aarch64`) | macOS (`x86_64`, `aarch64`) | Windows (`x86_64-pc-windows-msvc`) |
| :--- | :--- | :--- | :--- |
| **Home Directory** | `dirs::home_dir()` (`$HOME`) | `dirs::home_dir()` (`$HOME`) | `dirs::home_dir()` (`%USERPROFILE%`) |
| **Fallback `age` Key Path** | `~/.config/envcrew/key.txt` | `~/Library/Application Support/envcrew/key.txt` | `%APPDATA%\envcrew\key.txt` |
| **Local Trust Store (`trusted.toml`)** | `$ENVCREW_CONFIG_DIR` / `$XDG_CONFIG_HOME` / `~/.config/envcrew/trusted.toml` (`0o600`) | `$ENVCREW_CONFIG_DIR` / `$XDG_CONFIG_HOME` / `~/Library/Application Support/envcrew/trusted.toml` (`0o600`) | `%ENVCREW_CONFIG_DIR%` / `%APPDATA%\envcrew\trusted.toml` (user ACLs) |
| **Release Binary Linking** | Static `*-unknown-linux-musl`, no glibc dependency; also packaged as `.deb` by `packaging/build-deb.sh` | `*-apple-darwin` | `x86_64-pc-windows-msvc` |
| **TLS Stack** | `rustls-tls` (no `libssl-dev`) | `rustls-tls` | `rustls-tls` (no OpenSSL/vcpkg) |
| **Unlocked `.env` Permissions** | `0o600` via `PermissionsExt` (`#[cfg(unix)]`) | `0o600` via `PermissionsExt` (`#[cfg(unix)]`) | User profile directory ACLs (no Unix syscall) |
| **Pre-Commit Hook Mode & EOL** | LF (`\n`) + `0o755` (`#[cfg(unix)]`) | LF (`\n`) + `0o755` (`#[cfg(unix)]`) | LF (`\n`) (executed cleanly by Git for Windows `sh`) |
| **Input `.env` Line Endings** | LF or CRLF accepted | LF or CRLF accepted | CRLF or LF accepted |
| **Output `.env.enc` / `.env.example`** | Strictly LF (`\n`) | Strictly LF (`\n`) | Strictly LF (`\n`) |
