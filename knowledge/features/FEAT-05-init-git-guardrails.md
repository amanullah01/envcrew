# `FEAT-05` — Repository Initialization & Git Guardrails

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-05` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `Balanced Coding` *(e.g., Gemini Pro / Claude Sonnet — fresh session, no mid-feature switch)* |
| **Git Branch** | `feat/FEAT-05-init-git-guardrails` |
| **PR Status** | `NOT_CREATED` (Target: `main`) |
| **Required Test Cases** | `TC-05-01` .. `TC-05-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-02](./FEAT-02-config-schema-management.md) (`TASK-02-04`), [FEAT-04](./FEAT-04-age-crypto-engine.md) (`TASK-04-04`) |
| **Blocks (Features)** | [FEAT-09](./FEAT-09-e2e-quality-release-docs.md) |
| **Related Specs** | [01-BRD.md §2.1.1, §4](../01-BRD.md) \| [02-PRD.md §3.1](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4–5](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §6](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Implement `src/git.rs` and the `envlock init` subcommand (`--env`, `--hook`, `--name`, `--key`, `--yes`). Automatically detect the user's local SSH public key via `dirs::home_dir()` (`<HOME>/.ssh/id_ed25519.pub`, falling back to `<HOME>/.ssh/id_rsa.pub`) or accept/prompt a key target, create `.envlock.toml` with the initializer pinned in `[env.dev]`, enforce `.gitignore` rules protecting plaintext `.env` / `.env.*` while tracking `.env.example` and `.env*.enc`, and optionally install an LF-normalized (`\n`), Unix-executable (`0o755`) `.git/hooks/pre-commit` hook blocking staged unencrypted `.env` commits (`INV-SEC-06`).

---

## 2. Task Breakdown (`FEAT-05`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-05-01` | Implement `.gitignore` secret-pattern checker and idempotent updater (`src/git.rs`) | `TASK-02-04`, `TASK-04-04` | `TASK-05-03` | `COMPLETED` | [TASK-05-01-gitignore-guard.md](../tasks/TASK-05-01-gitignore-guard.md) |
| `TASK-05-02` | Implement cross-platform LF-normalized `.git/hooks/pre-commit` installer (`--hook`) | `TASK-05-01` | `TASK-05-03` | `COMPLETED` | [TASK-05-02-precommit-hook-installer.md](../tasks/TASK-05-02-precommit-hook-installer.md) |
| `TASK-05-03` | Wire `envlock init` command handler with local SSH `.pub` auto-detection | `TASK-05-01`, `TASK-05-02` | `TASK-05-04` | `COMPLETED` | [TASK-05-03-init-command-handler.md](../tasks/TASK-05-03-init-command-handler.md) |
| `TASK-05-04` | Unit & CLI tests for `init`, `.gitignore`, and pre-commit hook, doc sync & PR (`FEAT-05`) | `TASK-05-03` | `FEAT-09` | `COMPLETED` | [TASK-05-04-test-docsync-pr.md](../tasks/TASK-05-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] `.gitignore` updater appends missing patterns once and is 100% idempotent on repeated `envlock init` runs.
- [x] Pre-commit hook file contains zero `\r` bytes (strict LF) and has `0o755` mode on Unix (`#[cfg(unix)]`).
- [x] `envlock init` initializes `.envlock.toml` cleanly using `dirs::home_dir()` / explicit key in isolated `tempfile` sandboxes without performing network calls (`INV-SEC-03`).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** `FEAT-05` implementation, Gate 1 (`tests/init_cli.rs`), Gate 2 review/challenge (87 tests passing, 0 bugs), and living doc sync complete; PR ready to open targeting `main`.
* **PR Link:** _Pending_
