# System & Security Architecture — `envlock` (v0.1 – v0.2)

> **Document ID:** `DOC-ARCH-03`
> **Version:** `1.1.0` (v0.2 Security Hardening)
> **Status:** `APPROVED`
> **Related Docs:** [OVERVIEW.md](./OVERVIEW.md) | [01-BRD.md](./01-BRD.md) | [02-PRD.md](./02-PRD.md) | [04-DESIGN.md](./04-DESIGN.md) | [RULES.md](./RULES.md) | [WORKFLOWS.md](./workflows/WORKFLOWS.md)

---

## 1. Architectural Principles

1. **Single Static Cross-Platform Binary:** Pure-Rust compilation across Linux, macOS, and Windows (`x86_64` and `aarch64`) with zero external C/OpenSSL dependencies (`rustls-tls`) and zero shelling out to `ssh`, `age`, or `git` for cryptography.
2. **Offline-First & Zero-Cloud:** All encryption (`lock`), decryption (`unlock`), drift checking (`check`), initialization (`init`), and revocation (`remove`) operate strictly on local files. Outbound network I/O is isolated to a single module (`src/github.rs`) invoked exclusively during `envlock add @username`.
3. **Audited Cryptography Only:** Delegate all asymmetric and payload encryption to the audited `age` v1 crate (`features = ["ssh", "armor"]`).
4. **Deterministic & Git-Friendly Artifacts:** Normalize generated repository artifacts (`.envlock.toml`, `.env.enc`, `.env.example`, `.git/hooks/pre-commit`) to deterministic ordering and LF (`\n`) line endings so mixed-OS teams never experience spurious diffs.

---

## 2. Technology Stack & Crate Matrix

| Layer | Crate | Features / Configuration | Architectural Rationale |
| :--- | :--- | :--- | :--- |
| **Language / Toolchain** | Rust | Edition 2021 (or 2024), MSRV `1.80+` | Memory safety, zero-cost abstractions, single static binary distribution. |
| **CLI Interface** | `clap` | `features = ["derive", "env"]` | Type-safe subcommand parsing, help generation, and `ENVLOCK_IDENTITY` env support. |
| **Cryptography** | `age` | `features = ["ssh", "armor"]` | Audited `age` v1 format, native `ssh-ed25519` / `ssh-rsa` / `age1` recipient & identity support, ASCII armor. |
| **Config Serialization** | `serde`, `toml` | `serde` `features = ["derive"]` | Type-safe parsing and deterministic serialization of `.envlock.toml`. |
| **HTTP Client** | `reqwest` | `default-features = false, features = ["blocking", "rustls-tls"]` | Pure-Rust TLS for `GET https://github.com/<user>.keys`; eliminates OpenSSL cross-compile failures on Windows/Linux. |
| **Diff & Terminal Styling** | `similar`, `owo-colors` | Standard | Crisp colored drift reporting and security warnings across Linux, macOS, Windows Terminal, and PowerShell. |
| **Error Handling** | `thiserror`, `anyhow` | Standard | Structured typed errors in domain modules (`thiserror`); ergonomic user-facing context chains in CLI handlers (`anyhow`). |
| **OS Paths** | `dirs` | Standard | Cross-platform resolution of `<HOME>` and `<CONFIG_DIR>` without hardcoded `~` or `/`. |
| **Passphrase Input** | `rpassword` | Standard | Secure no-echo terminal passphrase prompt for encrypted SSH private keys. |
| **Memory Zeroization** | `zeroize` (`1`) | Standard | `Zeroizing<Vec<u8>>` / `Zeroizing<String>` wiping of decrypted secrets, inline keys, and passphrases on drop (`FEAT-13`). |
| **Key Fingerprinting** | `sha2`, `base64` | Standard | Computing OpenSSH-compatible `SHA256:<base64>` public key fingerprints during TOFU verification. |
| **Integration Testing** | `tempfile`, `assert_cmd`, `predicates` | `[dev-dependencies]` | Isolated filesystem sandboxes and black-box binary execution tests. |

---

## 3. Repository & Module Architecture

```text
envlock/
├── .github/
│   ├── dependabot.yml           # Weekly github-actions & cargo dependency update PRs (FEAT-13)
│   ├── pull_request_template.md
│   └── workflows/
│       ├── ci.yml               # Multi-OS fmt, clippy, test, cargo audit & case-insensitive .env gate (SHA-pinned)
│       └── release.yml          # Uncached tag-triggered (`v*`) binary, SHA256SUMS & provenance publisher (SHA-pinned)
├── docs/
│   └── GUIDE.md                 # End-user setup, SSH/multi-key guide, team workflow & troubleshooting
├── knowledge/                   # Living specification, architecture, workflows, features, tasks & rules
├── AGENTS.md                    # Root AI agent & contributor rules and release workflow
├── Cargo.toml                   # Package manifest (v0.1.0, MIT OR Apache-2.0)
├── README.md                    # Product pitch, demo, install, usage & security model
├── CHANGELOG.md                 # Keep a Changelog release history
├── SECURITY.md                  # Private vulnerability disclosure policy
├── CONTRIBUTING.md              # Local dev setup & PR checklist
├── LICENSE-MIT                  # MIT license text
├── LICENSE-APACHE               # Apache-2.0 license text
├── .gitignore
├── src/
│   ├── main.rs                  # Entry point, command dispatch, top-level error formatting & exit codes
│   ├── lib.rs                   # Library root re-exporting domain modules for unit & integration testing
│   ├── cli.rs                   # clap derive structs for global flags & 6 subcommands
│   ├── commands/                # Thin command orchestration handlers (or grouped cleanly in commands.rs)
│   ├── config.rs                # .envlock.toml schema, load/save, env path & recipient resolution
│   ├── crypto.rs                # age encrypt/decrypt, strict key validation, fingerprints, 0600 writer
│   ├── env_parser.rs            # Lossless LF/CRLF .env parser, key extractor & .env.example stripper
│   ├── github.rs                # Fetch & filter https://github.com/<user>.keys (ONLY network module)
│   ├── git.rs                   # .gitignore pattern/coverage guard & LF-normalized pre-commit hook installer
│   ├── trust.rs                 # Out-of-repo TOFU fingerprint trust store (<config_dir>/envlock/trusted.toml, 0600)
│   └── diff.rs                  # Key-set drift calculation & colored terminal diff renderer
└── tests/
    ├── cli_smoke.rs             # clap surface smoke tests (FEAT-01)
    ├── crypto_ssh.rs            # ssh-keygen interop crypto tests (FEAT-04)
    ├── init_cli.rs              # `envlock init` + pre-commit hook CLI tests (FEAT-05)
    ├── recipients_cli.rs        # `envlock add` / `remove` CLI tests (FEAT-06)
    ├── lock_unlock_cli.rs       # `envlock lock` / `unlock` CLI tests (FEAT-07)
    ├── check_cli.rs             # `envlock check` drift CLI tests (FEAT-08)
    ├── cli_integration.rs       # End-to-end team lifecycle, revocation, multi-env & hook tests (FEAT-09: TC-09-01..03)
    └── security_audit.rs        # Static INV-SEC scan of production src/ & Cargo.toml (FEAT-09: TC-09-04)
```

> **Note on `src/lib.rs`:** Exporting the core domain modules (`cli`, `config`, `crypto`, `env_parser`, `github`, `git`, `trust`, `diff`) via `src/lib.rs` while keeping `src/main.rs` as a thin binary wrapper keeps the exact module layout from the BRD while allowing integration tests and benchmarks to test internal invariants cleanly alongside `assert_cmd` binary tests.

### 3.1 Module Dependency Rules (Layered DAG)

* **Presentation & Orchestration Layer (`main.rs`, `cli.rs`, `commands/*`):** Depends on domain modules; owns terminal prompts, `stdout`/`stderr` rendering, and process exit codes (`0` / `1`).
* **Domain Modules (`config.rs`, `crypto.rs`, `env_parser.rs`, `github.rs`, `git.rs`, `trust.rs`, `diff.rs`):**
  * `config.rs` -> independent schema & path resolution (uses `crypto::validate_recipient` when validating recipient strings).
  * `env_parser.rs` -> pure string/bytes parser (zero I/O or network dependencies).
  * `crypto.rs` -> pure cryptographic & secure file-permission routines (zero network dependencies).
  * `github.rs` -> depends on `reqwest` and `crypto.rs` (for key validation & SHA-256 fingerprint computation).
  * `git.rs` -> filesystem helper for `.gitignore` and `.git/hooks/pre-commit` (zero network or crypto dependencies).
  * `trust.rs` -> out-of-repo `<config_dir>/envlock/trusted.toml` persistence (`0o600` atomic I/O, symlink refusal, `ENVLOCK_CONFIG_DIR` / `XDG_CONFIG_HOME` / `dirs::config_dir` resolution; zero network or crypto dependencies).
  * `diff.rs` -> depends on `env_parser.rs`, `similar`, and `owo-colors`.

---

## 4. Security Architecture & Threat Model

Every feature and PR **must** preserve all eight security invariants:

### 4.1 Threat Model Summary

| Threat | Attack Vector | Architectural Defense |
| :--- | :--- | :--- |
| **Plaintext Secret Commit** | Developer runs `git add .` including `.env`, `servicé/.env`, `.ENV`, `git mv` rename, or fake `.env.enc` | `envlock init` enforces `.gitignore` patterns, `lock`/`unlock` verify `.gitignore` coverage at runtime in Git repos, + hardened LF `pre-commit` hook (`core.quotePath=false`, `--diff-filter=ACMR`, case-insensitive `.ENV`, `-----BEGIN AGE ENCRYPTED FILE-----` check on `.env*.enc`) (`FEAT-05`, `FEAT-10`, `FEAT-12`). |
| **Arbitrary Repo File Overwrite** | Malicious `.envlock.toml` points `file` or `example` at `scripts/setup.sh` or `Makefile` | `config.rs` strictly restricts profile basenames to `.env` / `.env.<name>`, `.env*.enc`, and `.env*.example` (`FEAT-10`). |
| **Silent Recipient Injection / Key Swap in `.envlock.toml`** | Malicious PR or compromised branch adds attacker key (`lead-laptop`) or swaps `alice`'s key in `.envlock.toml` before victim runs `envlock lock` | **Invariant #3 & #5:** Approved recipient `SHA256:...` fingerprints are stored out-of-repo in `<CONFIG_DIR>/envlock/trusted.toml` (`0o600`, symlink-guarded). `envlock lock` prints all recipient fingerprints and blocks unapproved additions/swaps behind a `stderr` warning + `[y/N]` prompt (unless `--yes`), paired with recommended `.github/CODEOWNERS` protection (`FEAT-11`). |
| **Arbitrary Code Execution via `age` Plugins** | Malicious `.envlock.toml` contains `age1plugin...` recipient | **Invariant #2:** `crypto.rs` explicitly allowlists only `age1...` (Bech32 x25519), `ssh-ed25519`, and `ssh-rsa`. Plugin strings are rejected before `age` dispatch (`FEAT-04`). |
| **Multi-Key Over-Pinning** | `@username` or `.pub` contains multiple keys including a retired/compromised laptop key | `envlock add` defaults interactive multi-key selection to `[1]` (`1`, `1,2`, `all`) and refuses `--yes` without `--all-keys` (`FEAT-13`). |
| **Remote Key Swap / GitHub Compromise** | Attacker adds rogue key to teammate's GitHub profile prior to `lock` | **Invariant #3 (TOFU):** Keys are fetched *only* during `envlock add`, verified by SHA-256 fingerprint, and pinned verbatim in `.envlock.toml`. `envlock lock` never touches the network (`FEAT-06`, `FEAT-07`). |
| **Multi-User Local Read / Symlink Race** | Shared Unix workstation reads unlocked `.env` or races temp/destination symlink | **Invariant #5:** `envlock unlock` writes atomically via exclusive `<filename>.envlock-tmp` (`create_new`, `0o600` at open + `set_permissions` on `#[cfg(unix)]`, `sync_all`, `rename`) and refuses symlinks on both temp and destination paths (`FEAT-04`, `FEAT-07`, `FEAT-13`). |
| **Secret Leakage in Logs / Memory / `.env.example` / Crash Output** | Parser error, debug print, residual heap buffer, or commented-out `.env` secrets (`# OLD_KEY=sk_live_...`) leak secrets | **Invariant #8:** Errors report line numbers and key names only—never raw line values or decrypted buffers. Parser scrubs commented-out assignments, strips inline comments by default (`--keep-inline-comments` opt-in), and warns by line number only on suspicious kept comments (`FEAT-12`); `zeroize::Zeroizing` wipes plaintext, inline keys, and passphrases on drop (`FEAT-13`). |
| **Command Injection / Binary Hijacking** | Malicious `$PATH` intercepts `ssh` or `age` subprocess | **Invariant #4:** Zero `std::process::Command` calls for crypto or Git operations; 100% in-process Rust crates (`FEAT-04`, `FEAT-05`). |
| **CI/CD & Release Supply-Chain Tampering** | Mutable action tags, cached release artifacts, or unverified binary downloads | All actions in `ci.yml` / `release.yml` pinned to verified 40-char commit SHAs (with weekly Dependabot), `release.yml` uses top-level `contents: read` (write/OIDC scoped to `publish`), zero build cache in `release.yml`, `actions/attest-build-provenance`, `SHA256SUMS.txt`, and `cargo audit` (`FEAT-13`). |
| **Stale Access After Teammate Offboarding** | Removed user decrypts historical Git commits | `envlock remove` emits mandatory high-visibility warning requiring immediate re-`lock` and credential rotation (`FEAT-06`). |

### 4.2 Mandatory Security Invariants Checklist

1. **INV-SEC-01 (Zero Custom Crypto):** Exclusively use `age` crate (`ssh`, `armor`).
2. **INV-SEC-02 (Strict Recipient Validation):** Accept only `age1...` (standard x25519, *not* `age1plugin...`), `ssh-ed25519`, and `ssh-rsa`. Reject `ecdsa-*`, `sk-*`, and unknown prefixes.
3. **INV-SEC-03 (TOFU Key Pinning & Out-of-Repo Fingerprint Verification):** Outbound network allowed *only* in `envlock add @username`. `init` and `add` record approved `SHA256:...` fingerprints per `(canonical_repo_root, env)` in `<CONFIG_DIR>/envlock/trusted.toml` outside Git, and `envlock lock` verifies every recipient fingerprint offline against `trusted.toml` (requiring `[y/N]` approval or `--yes` for new/changed keys). `lock`, `unlock`, `check`, `init`, and `remove` are 100% offline.
4. **INV-SEC-04 (No Shelling Out):** Never call external `ssh`, `age`, or `git` executables via `std::process::Command`.
5. **INV-SEC-05 (Restrictive File Permissions):** Set `0o600` on unlocked `.env` files and `<CONFIG_DIR>/envlock/trusted.toml` (with `0o700` on newly created `<CONFIG_DIR>/envlock`) on Unix (`#[cfg(unix)]`); compile cleanly on Windows without Unix imports.
6. **INV-SEC-06 (Plaintext Leak Prevention):** Enforce `.gitignore` rules on `init` (and verify coverage at runtime on `lock`/`unlock`) and provide hardened LF-normalized `pre-commit` hook (`0o755` on Unix) blocking non-ASCII, case-insensitive `.ENV`, renamed plaintext `.env`, and unarmored `.env*.enc`.
7. **INV-SEC-07 (Zero Telemetry):** Zero analytics, crash reporting, or background network calls anywhere in the binary.
8. **INV-SEC-08 (Memory & Error Hygiene):** Never log, display, or include plaintext secret values in errors, warnings, diffs, or panic messages; scrub commented-out assignments and default-strip inline comments in `.env.example`; wrap decrypted plaintext, inline identity keys, and passphrases in `zeroize::Zeroizing` (`FEAT-13`).

---

## 5. Cross-Platform Compatibility Matrix

| Concern | Linux (`x86_64`, `aarch64`) | macOS (`x86_64`, `aarch64`) | Windows (`x86_64-pc-windows-msvc`) |
| :--- | :--- | :--- | :--- |
| **Home Directory** | `dirs::home_dir()` (`$HOME`) | `dirs::home_dir()` (`$HOME`) | `dirs::home_dir()` (`%USERPROFILE%`) |
| **Fallback `age` Key Path** | `~/.config/envlock/key.txt` | `~/Library/Application Support/envlock/key.txt` | `%APPDATA%\envlock\key.txt` |
| **Local Trust Store (`trusted.toml`)** | `$ENVLOCK_CONFIG_DIR` / `$XDG_CONFIG_HOME` / `~/.config/envlock/trusted.toml` (`0o600`) | `$ENVLOCK_CONFIG_DIR` / `$XDG_CONFIG_HOME` / `~/Library/Application Support/envlock/trusted.toml` (`0o600`) | `%ENVLOCK_CONFIG_DIR%` / `%APPDATA%\envlock\trusted.toml` (user ACLs) |
| **TLS Stack** | `rustls-tls` (no `libssl-dev`) | `rustls-tls` | `rustls-tls` (no OpenSSL/vcpkg) |
| **Unlocked `.env` Permissions** | `0o600` via `PermissionsExt` (`#[cfg(unix)]`) | `0o600` via `PermissionsExt` (`#[cfg(unix)]`) | User profile directory ACLs (no Unix syscall) |
| **Pre-Commit Hook Mode & EOL** | LF (`\n`) + `0o755` (`#[cfg(unix)]`) | LF (`\n`) + `0o755` (`#[cfg(unix)]`) | LF (`\n`) (executed cleanly by Git for Windows `sh`) |
| **Input `.env` Line Endings** | LF or CRLF accepted | LF or CRLF accepted | CRLF or LF accepted |
| **Output `.env.enc` / `.env.example`** | Strictly LF (`\n`) | Strictly LF (`\n`) | Strictly LF (`\n`) |
