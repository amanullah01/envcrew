# `TASK-05-03` — Wire `envcrew init` Command Handler with Local SSH Key Auto-Detection

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-05-03` |
| **Parent Feature ID** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md) |
| **Git Branch** | `feat/FEAT-05-init-git-guardrails` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-05-01](./TASK-05-01-gitignore-guard.md), [TASK-05-02](./TASK-05-02-precommit-hook-installer.md) |
| **Blocks** | [TASK-05-04](./TASK-05-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.1](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement the `envcrew init` subcommand orchestrating local SSH `.pub` auto-detection (`<HOME>/.ssh/id_ed25519.pub` -> `<HOME>/.ssh/id_rsa.pub` via `dirs::home_dir()`, or explicit `--key` / interactive prompt), creating `.envcrew.toml` with the initial recipient in `[env.<env>]`, updating `.gitignore`, and optionally installing the `pre-commit` hook (`--hook`).

## 2. Implementation Checklist

- [x] Implement local public key discovery helper using `dirs::home_dir()` (never hardcoding `~` or `/`).
- [x] Validate key via `crypto::parse_recipient` and display SHA-256 fingerprint.
- [x] Write `.envcrew.toml` safely (preserving existing config if adding a new `--env` or reporting idempotently if already initialized).
- [x] Run `.gitignore` guard and optional `--hook` installer, printing clear next steps.

## 3. Verification Criteria

- [x] `envcrew init --hook --key <temp_pub_key> --name alice --yes` initializes `.envcrew.toml`, `.gitignore`, and `.git/hooks/pre-commit` in one step.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `src/commands/mod.rs`, `src/commands/init.rs` (`run`, `run_in`, `run_in_with_home`), offline `INV-SEC-03` key discovery, alias collision guards, symlink carry-over guards, and wired `Commands::Init` in `src/lib.rs`. Gate 1 (`tests/init_cli.rs`) and Gate 2 verified 87 tests passing with zero bugs.
* **Next Exact Resume Step:** Proceed to `TASK-05-04` PR creation for `FEAT-05`.
* **Last Updated:** `2026-12-11`

> **Security carry-over from FEAT-02 audit:** `init`/`lock` must refuse to write through symlinked `.env*`, `.env.example` or `.gitignore` targets (config validation is lexical only).
