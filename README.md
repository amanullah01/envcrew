# `envlock`

> **Stop pasting `.env` files in Slack.** Commit encrypted secrets to Git using your team's existing GitHub SSH keys—zero cloud, zero config.

[![CI](https://github.com/amanullah01/envlock/actions/workflows/ci.yml/badge.svg)](https://github.com/amanullah01/envlock/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust: 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange.svg)](https://www.rust-lang.org/)
[![Platform: Linux | macOS | Windows](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-informational.svg)](#installation)

`envlock` is a single static cross-platform Rust CLI (**macOS**, **Linux**, and **Windows**) that encrypts local `.env` files into Git-safe `.env.enc` files using modern [`age`](https://age-encryption.org/) encryption backed by your teammates' existing GitHub SSH public keys (`ssh-ed25519`, `ssh-rsa`) or native `age1...` keys. It also keeps `.env.example` automatically synchronized and catches missing or extra environment variables in CI/CD.

---

## Project Status (`v0.1.0` MVP Roadmap)

> **Current Stage:** `v0.1.0` MVP feature-complete (`9 / 9` features implemented, E2E + security audit green), pending release tag. See [`knowledge/OVERVIEW.md`](./knowledge/OVERVIEW.md) for task-by-task progress.

| Feature ID | Capability | Status |
| :--- | :--- | :--- |
| [`FEAT-01`](./knowledge/features/FEAT-01-project-scaffold-cli.md) | Project Scaffold & `clap` CLI Foundation | `Done` |
| [`FEAT-02`](./knowledge/features/FEAT-02-config-schema-management.md) | `.envlock.toml` Deterministic Schema & Env Profiles | `Done` |
| [`FEAT-03`](./knowledge/features/FEAT-03-lossless-env-parser.md) | Lossless LF/CRLF `.env` Parser & `.env.example` Generator | `Done` |
| [`FEAT-04`](./knowledge/features/FEAT-04-age-crypto-engine.md) | Audited `age` Crypto Engine, Key Validation & `0600` Writer | `Done` |
| [`FEAT-05`](./knowledge/features/FEAT-05-init-git-guardrails.md) | `envlock init` — `.gitignore` Guard & Pre-Commit Leak Blocker | `Done` |
| [`FEAT-06`](./knowledge/features/FEAT-06-recipient-management.md) | `envlock add` / `remove` — GitHub SSH Key TOFU Pinning | `Done` |
| [`FEAT-07`](./knowledge/features/FEAT-07-lock-unlock-commands.md) | `envlock lock` / `unlock` — Offline Multi-Recipient Workflows | `Done` |
| [`FEAT-08`](./knowledge/features/FEAT-08-drift-checker.md) | `envlock check` — Colored Key Drift Detection for Dev & CI | `Done` |
| [`FEAT-09`](./knowledge/features/FEAT-09-e2e-quality-release-docs.md) | End-to-End Integration Suite, Security Audit & `v0.1.0` Release | `Done` |

---

## Why `envlock`?

Small engineering teams (2–20 developers) often skip heavy enterprise secret managers and paste `.env` files over Slack or WhatsApp—leading to leaked API keys and broken local builds whenever `.env.example` drifts out of sync.

| Capability | `envlock` | `git-crypt` | `SOPS` + `age` | Hosted SaaS (`Doppler` / `Vault`) |
| :--- | :--- | :--- | :--- | :--- |
| **Zero Cloud / Zero Accounts** | **Yes** | Yes | Yes | No (SaaS dependency & seat cost) |
| **Uses Existing GitHub SSH Keys** | **Yes (`@username`)** | No (GPG key ceremony) | Manual key distribution | N/A |
| **Auto-Syncs `.env.example`** | **Yes (lossless comments & order)** | No | No | No |
| **Built-in `.env` Drift Check (`CI`)** | **Yes (`envlock check --ci`)** | No | No | External CLI wrapper |
| **Single Static Binary (Win/Mac/Linux)** | **Yes (pure Rust + `rustls`)** | Needs `gpg` + C++ build | Go binary | Requires network daemon/CLI |
| **Pre-Commit Plaintext Leak Guard** | **Yes (`envlock init --hook`)** | Transparent filter | Manual hook | Manual hook |

---

## Installation

`envlock` ships as a **single self-contained binary** for **Linux**, **macOS**, and **Windows**—**no Rust toolchain or OpenSSL required**.

### Pre-built Binaries (Recommended — No Rust Required)

Download the archive for your platform from [**GitHub Releases**](https://github.com/amanullah01/envlock/releases), verify against `SHA256SUMS.txt`, and place `envlock` on your `PATH`:

| Platform | Target Archive |
| :--- | :--- |
| **Linux (x86_64)** | `envlock-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` |
| **Linux (ARM64)** | `envlock-v0.1.0-aarch64-unknown-linux-gnu.tar.gz` |
| **macOS (Apple Silicon)** | `envlock-v0.1.0-aarch64-apple-darwin.tar.gz` |
| **macOS (Intel)** | `envlock-v0.1.0-x86_64-apple-darwin.tar.gz` |
| **Windows (x86_64)** | `envlock-v0.1.0-x86_64-pc-windows-msvc.zip` |

```bash
# Example: Linux x86_64
curl -fsSLO https://github.com/amanullah01/envlock/releases/download/v0.1.0/envlock-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
tar -xzf envlock-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 envlock-v0.1.0-x86_64-unknown-linux-gnu/envlock /usr/local/bin/envlock

# Verify
envlock --version   # envlock 0.1.0
```

### Build from Source (Rust `1.80+`)

```bash
# Install the tagged v0.1.0 release with Cargo (Linux, macOS, Windows)
cargo install --git https://github.com/amanullah01/envlock.git --tag v0.1.0 --locked

# Or build the latest `main` from source
git clone https://github.com/amanullah01/envlock.git
cd envlock
cargo install --path . --locked
```

---

## 60-Second Quickstart

### 1. Initialize your repository (Tech Lead)

```bash
# Detects ~/.ssh/id_ed25519.pub (or id_rsa.pub), creates .envlock.toml,
# protects .env in .gitignore, and installs an LF-safe Git pre-commit hook:
envlock init --hook
```

### 2. Onboard a teammate via their GitHub username

```bash
# Fetches https://github.com/teammate.keys, verifies SHA-256 fingerprint,
# and pins their public key into .envlock.toml:
envlock add @teammate
```

### 3. Encrypt `.env` & auto-sync `.env.example`

```bash
# Offline encryption -> writes ASCII-armored .env.enc and value-stripped .env.example
envlock lock

git add .envlock.toml .env.enc .env.example .gitignore
git commit -m "chore: lock dev environment secrets"
```

### 4. Teammate clones & unlocks secrets

```bash
git pull
# Automatically uses ~/.ssh/id_ed25519 (prompts securely if passphrase-protected)
# and writes .env with 0600 permissions on Linux/macOS:
envlock unlock
```

### 5. Catch missing or extra keys locally & in CI

```bash
envlock check --ci
# Exits 0 when .env and .env.example keys match; prints red/yellow diff and exits 1 on drift
```

### Example session

```text
$ envlock init --hook
ok: initialized `envlock` for environment `dev`
  recipient: aman (ssh, SHA256:eC1wKLLOgtDH5Km46wvhlgPXw7k7g9eVYZo+zbwtB44)
  .gitignore: added 6 secret-protection pattern(s)
  pre-commit hook: installed at `.git/hooks/pre-commit`
  next: run `envlock add @teammate` or `envlock lock`

$ envlock add @teammate
Candidate recipient key(s) for environment `dev`:
  [1] ssh-ed25519  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIORy...zkLzTN5 teammate  (SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY)
Add recipient(s) to environment 'dev'? [y/N]: y
added: Pinned recipient `teammate` (SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY) in environment `dev`.
Run 'envlock lock' to re-encrypt secrets for the newly added recipient(s).

$ envlock lock
Locked `dev` -> `/home/aman/app/.env.enc` (2 recipients)
Synced example -> `/home/aman/app/.env.example`

$ cat .env.example
# Database
DATABASE_URL=
export STRIPE_KEY= # test mode

$ envlock check --ci
drift detected between .env.example and .env (0 missing, 1 extra):
+ NEW_FLAG (present in .env, missing in .env.example)
error: environment `dev` has key drift (0 missing, 1 extra)
```

---

## Multiple Environments

Each environment has its own plaintext file, ciphertext, and recipient list, so production access can be narrower than development access:

```bash
# Give only the lead and a CI key access to production
envlock add @lead --env prod
envlock add age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --env prod --name prod-ci

# .env.prod -> .env.prod.enc (dev files are never touched)
envlock lock --env prod
envlock unlock --env prod
```

A recipient who is only listed under `[env.dev]` cannot decrypt `.env.prod.enc`.

## Using `envlock` in CI/CD

Generate a dedicated `age` key for CI with [`age-keygen`](https://github.com/FiloSottile/age), pin its public key with `envlock add age1... --env <ENV> --name ci`, and store the secret key file path in `ENVLOCK_IDENTITY`:

```yaml
# GitHub Actions example
- name: Decrypt secrets
  env:
    ENVLOCK_IDENTITY: ${{ runner.temp }}/envlock-key.txt
  run: |
    printf '%s\n' "${{ secrets.ENVLOCK_AGE_KEY }}" > "$ENVLOCK_IDENTITY"
    envlock unlock --env prod --force
- name: Verify .env.example is in sync
  run: envlock check --ci
```

---

## CLI Reference

Every environment-scoped command accepts `-e, --env <NAME>` (defaults to `dev`, mapping to `.env` / `.env.enc`; named environments such as `-e prod` map to `.env.prod` / `.env.prod.enc`).

| Command | Description |
| :--- | :--- |
| `envlock init [--env <ENV>] [--hook] [--name <ALIAS>] [--key <TARGET>] [--yes]` | Initialize `.envlock.toml` offline, ensure `.gitignore` ignores plaintext `.env` files, and optionally install `.git/hooks/pre-commit`. |
| `envlock add <TARGET> [--env <ENV>] [--name <ALIAS>] [--yes]` | Pin a recipient key from `@github_username`, a `.pub` file path, or a raw `ssh-ed25519` / `ssh-rsa` / `age1...` string after SHA-256 fingerprint confirmation. |
| `envlock remove <ALIAS> [--env <ENV>] [--all]` | Remove a recipient from an environment (or all environments) and display mandatory re-encryption + credential-rotation guidance. |
| `envlock lock [--env <ENV>]` | Encrypt `.env` -> `.env.enc` (100% offline using pinned keys) and losslessly regenerate `.env.example` without secret values. |
| `envlock unlock [--env <ENV>] [--identity <PATH>] [--force]` | Decrypt `.env.enc` -> `.env` (`0600` on Unix), warning before overwriting local changes unless `--force` is passed. |
| `envlock check [--env <ENV>] [--ci]` | Compare keys between `.env.example` and `.env` across LF/CRLF without printing secret values; exits `1` if keys drifted. |

### Private Key Discovery Order (`envlock unlock`)

`envlock unlock` searches for a private key in this order:
1. `--identity <PATH>` CLI flag
2. `ENVLOCK_IDENTITY` environment variable (ideal for CI/CD using a native `age` secret key)
3. `<HOME>/.ssh/id_ed25519`
4. `<HOME>/.ssh/id_rsa`
5. `<CONFIG_DIR>/envlock/key.txt` (`~/.config/envlock/key.txt` on Linux, `~/Library/Application Support/envlock/key.txt` on macOS, `%APPDATA%\envlock\key.txt` on Windows)

---

## Configuration (`.envlock.toml`)

Committed to the repository root with deterministic ordering and LF line endings:

```toml
version = 1

[recipients]
aman = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey1..."
teammate = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey2..."
prod-ci = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.dev]
file = ".env"
encrypted = ".env.enc"
example = ".env.example"
recipients = ["aman", "teammate"]

[env.prod]
file = ".env.prod"
encrypted = ".env.prod.enc"
recipients = ["aman", "prod-ci"]
```

Rules enforced on load: `version` must be `1`; environment names use letters, digits, `-` or `_`; `file`/`encrypted`/`example` must be relative paths without `..`; every alias in `[env.*].recipients` must exist in `[recipients]`. `dev` defaults to `.env` / `.env.enc` / `.env.example`; any other `<name>` defaults to `.env.<name>` / `.env.<name>.enc`. CRLF input is accepted; output is always LF.

---

## Security Model

1. **Audited Cryptography (`age` v1):** Uses the Rust [`age`](https://crates.io/crates/age) crate (`ssh` + `armor` features) exclusively in-process—zero custom crypto and zero shelling out to external `ssh`, `age`, or `git` binaries.
2. **Trust-On-First-Use (TOFU) Key Pinning:** `envlock` fetches `https://github.com/<user>.keys` **only** during `envlock add @user`, displays the OpenSSH-compatible `SHA256:...` fingerprint for verification, and pins the exact public key string in `.envlock.toml`. `lock`, `unlock`, and `check` are **100% offline**.
3. **Strict Recipient Allowlist (Zero Plugin Execution):** Only `age1...` (native x25519), `ssh-ed25519`, and `ssh-rsa` keys are accepted. `age1plugin...`, `ecdsa-*`, and hardware `sk-*` keys are explicitly rejected or skipped to prevent arbitrary binary execution.
4. **Local File & Log Hygiene:** Unlocked `.env` files are written with `0600` (`rw-------`) permissions on Unix, and error/diff outputs never echo plaintext secret values.
5. **Offboarding & Git History Reality:** Removing a recipient via `envlock remove` prevents them from decrypting *future* `.env.enc` commits after you run `envlock lock`, **not** historical Git commits they already pulled. Always rotate sensitive credentials when offboarding a team member.
6. **Zero Telemetry:** `envlock` sends zero analytics, crash reports, or usage telemetry.
7. **Path & Symlink Safety:** `lock`, `unlock`, `init`, and `check` refuse to read or write secret files through symlinks or paths escaping the repository root.

### Threat Model at a Glance

| Threat | Mitigation |
| :--- | :--- |
| Plaintext `.env` committed by accident | `.gitignore` patterns plus the `envlock init --hook` pre-commit block |
| Swapped or malicious GitHub key | TOFU fingerprint confirmation at `add` time; keys pinned verbatim, never re-fetched |
| Network attacker during `lock`/`unlock` | Those commands make no network calls; the only fetch (`add @user`) uses HTTPS via `rustls` |
| Malicious recipient type triggering plugin execution | `age1plugin…`, `ecdsa-*`, and `sk-*` keys rejected; no external binaries are ever spawned |
| Secret leakage via logs, diffs, or examples | Parser AST never stores values; errors and drift reports print key names and line numbers only |
| Other local users reading `.env` | `0600` permissions on unlocked files (Unix) |
| Former teammate with old Git history | Out of scope for crypto: re-`lock` after `remove` and **rotate credentials** |

To report a vulnerability, see [`SECURITY.md`](./SECURITY.md).

---

## Development & Architecture Documentation

* **Contributing Guide:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · **Changelog:** [`CHANGELOG.md`](./CHANGELOG.md) · **Security Policy:** [`SECURITY.md`](./SECURITY.md)
* **Contributor & AI Agent Rules:** [`AGENTS.md`](./AGENTS.md) and [`knowledge/RULES.md`](./knowledge/RULES.md)
* **Master Feature & Task Progress Tracker:** [`knowledge/OVERVIEW.md`](./knowledge/OVERVIEW.md)
* **Specifications & Design:**
  * [`knowledge/01-BRD.md`](./knowledge/01-BRD.md) — Business Requirements
  * [`knowledge/02-PRD.md`](./knowledge/02-PRD.md) — Product & CLI UX Requirements
  * [`knowledge/03-SYSTEM-ARCHITECTURE.md`](./knowledge/03-SYSTEM-ARCHITECTURE.md) — Technical & Security Architecture
  * [`knowledge/04-DESIGN.md`](./knowledge/04-DESIGN.md) — Detailed Engineering Design
  * [`knowledge/05-TEST-PLAN.md`](./knowledge/05-TEST-PLAN.md) — Master Test Plan (`TC-01-01`–`TC-09-05`) & Autonomous Auto-Fix Gate
  * [`knowledge/workflows/WORKFLOWS.md`](./knowledge/workflows/WORKFLOWS.md) — Mermaid Architecture & Execution Diagrams

Before opening any Pull Request, ensure all checks pass cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

The suite includes black-box CLI tests per command, an end-to-end team lifecycle suite ([`tests/cli_integration.rs`](./tests/cli_integration.rs)), and a static security-invariant audit ([`tests/security_audit.rs`](./tests/security_audit.rs)). Tests use ephemeral keys only and never touch your real `~/.ssh` or the network.

---

## License

Dual-licensed under either of:

* **MIT License** ([`LICENSE-MIT`](./LICENSE-MIT) or https://opensource.org/licenses/MIT)
* **Apache License, Version 2.0** ([`LICENSE-APACHE`](./LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
