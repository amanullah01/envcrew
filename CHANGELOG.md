# Changelog

All notable changes to `envlock` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- `envlock lock` now checks every recipient fingerprint against a local trust store outside the repository (`<CONFIG_DIR>/envlock/trusted.toml`, override with `ENVLOCK_CONFIG_DIR`), so a recipient injected or swapped in `.envlock.toml` needs `[y/N]` approval.
- `.envlock.toml` aliases and paths containing control or text-direction characters are rejected, so they cannot hide that warning.

### Changed

- `envlock lock` prints every recipient's `SHA256:` fingerprint and accepts `--yes` / `-y`. **Upgrade note:** the first `lock` on each machine asks for approval once; non-interactive scripts and CI that run `lock` must pass `--yes`.

## [0.1.0] - 2026-12-12

First public MVP release.

### Added

- `envlock init [--env <ENV>] [--hook] [--name <ALIAS>] [--key <TARGET>] [--yes]` — creates `.envlock.toml` offline, auto-detects `~/.ssh/id_ed25519.pub` / `id_rsa.pub`, adds plaintext `.env` patterns to `.gitignore`, and optionally installs an LF-normalized `.git/hooks/pre-commit` that blocks staged plaintext `.env*` files (chains safely with existing POSIX hooks).
- `envlock add <@user | path.pub | key> [--env <ENV>] [--name <ALIAS>] [--yes]` — fetches `https://github.com/<user>.keys` over `rustls` (only network call in the tool), shows OpenSSH-compatible `SHA256:` fingerprints, and pins the exact key in `.envlock.toml` after Trust-On-First-Use confirmation.
- `envlock remove <ALIAS> [--env <ENV>] [--all]` — unpins a recipient and prints a mandatory re-encryption and credential-rotation warning.
- `envlock lock [--env <ENV>]` — 100% offline multi-recipient ASCII-armored `age` encryption to `.env.enc` plus lossless `.env.example` regeneration (comments, blank lines, `export` prefixes and key order preserved; values stripped).
- `envlock unlock [--env <ENV>] [--identity <PATH>] [--force]` — 5-step identity discovery (`--identity`, `ENVLOCK_IDENTITY`, `~/.ssh/id_ed25519`, `~/.ssh/id_rsa`, `<config>/envlock/key.txt`), hidden passphrase prompt for encrypted SSH keys, overwrite guard, and `0600` output on Unix.
- `envlock check [--env <ENV>] [--ci]` — LF/CRLF-tolerant key drift detection between `.env.example` and `.env`, colored locally, plain in CI, exit code `1` on drift.
- Deterministic `.envlock.toml` schema (`version = 1`) with named environment profiles (`dev`, `prod`, …) and LF output.
- Cross-platform support for Linux, macOS and Windows with a pure-Rust TLS stack (no OpenSSL).
- End-to-end CLI integration suite (`tests/cli_integration.rs`) and automated static security audit (`tests/security_audit.rs`).
- Automated cross-platform GitHub Release workflow (`.github/workflows/release.yml`) publishing pre-built Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`) archives plus `SHA256SUMS.txt`.
- Comprehensive end-user setup & team workflow guide (`docs/GUIDE.md`).
- Dual `MIT OR Apache-2.0` licensing, `SECURITY.md` and `CONTRIBUTING.md`.

### Security

- Cryptography delegated exclusively to the audited `age` crate (`ssh` + `armor`); no custom primitives.
- Strict recipient allowlist: `age1…`, `ssh-ed25519`, `ssh-rsa` only; `age1plugin…`, `ecdsa-*` and `sk-*` keys are rejected to prevent plugin/binary execution.
- No shelling out to `ssh`, `age` or `git`; no telemetry; plaintext secret values never appear in errors, diffs, `Debug` output or `.env.example`.
- Symlinked or repository-escaping secret paths are refused.

[Unreleased]: https://github.com/amanullah01/envlock/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/amanullah01/envlock/releases/tag/v0.1.0
