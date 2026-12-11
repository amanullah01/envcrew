# `TASK-05-03` — Wire `envlock init` Command Handler with Local SSH Key Auto-Detection

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-05-03` |
| **Parent Feature ID** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md) |
| **Git Branch** | `feat/FEAT-05-init-git-guardrails` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-05-01](./TASK-05-01-gitignore-guard.md), [TASK-05-02](./TASK-05-02-precommit-hook-installer.md) |
| **Blocks** | [TASK-05-04](./TASK-05-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.1](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement the `envlock init` subcommand orchestrating local SSH `.pub` auto-detection (`<HOME>/.ssh/id_ed25519.pub` -> `<HOME>/.ssh/id_rsa.pub` via `dirs::home_dir()`, or explicit `--key` / interactive prompt), creating `.envlock.toml` with the initial recipient in `[env.<env>]`, updating `.gitignore`, and optionally installing the `pre-commit` hook (`--hook`).

## 2. Implementation Checklist

- [ ] Implement local public key discovery helper using `dirs::home_dir()` (never hardcoding `~` or `/`).
- [ ] Validate key via `crypto::parse_recipient` and display SHA-256 fingerprint.
- [ ] Write `.envlock.toml` safely (preserving existing config if adding a new `--env` or reporting idempotently if already initialized).
- [ ] Run `.gitignore` guard and optional `--hook` installer, printing clear next steps.

## 3. Verification Criteria

- [ ] `envlock init --hook --key <temp_pub_key> --name alice --yes` initializes `.envlock.toml`, `.gitignore`, and `.git/hooks/pre-commit` in one step.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Wire `envlock init` handler after `TASK-05-01` and `TASK-05-02`.
* **Last Updated:** `2026-12-11`

> **Security carry-over from FEAT-02 audit:** `init`/`lock` must refuse to write through symlinked `.env*`, `.env.example` or `.gitignore` targets (config validation is lexical only).
