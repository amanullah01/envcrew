# `TASK-07-01` — Implement `envlock lock` Command (Offline Encryption & `.env.example` Auto-Sync)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-07-01` |
| **Parent Feature ID** | [FEAT-07](../features/FEAT-07-lock-unlock-commands.md) |
| **Git Branch** | `feat/FEAT-07-lock-unlock-commands` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-03](../features/FEAT-03-lossless-env-parser.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md), [TASK-03-03](./TASK-03-03-test-docsync-pr.md), [TASK-04-04](./TASK-04-04-test-docsync-pr.md) |
| **Blocks** | [TASK-07-03](./TASK-07-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.4](../01-BRD.md) \| [02-PRD.md §3.4](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `envlock lock [--env <ENV>]` strictly offline (`INV-SEC-03`): resolve pinned recipient keys from `.envlock.toml` (fail cleanly if `0` recipients), encrypt plaintext `.env` (or `.env.<env>`) into LF-normalized ASCII-armored `.env.enc`, and auto-sync value-stripped `.env.example` with LF line endings.

## 2. Implementation Checklist

- [x] Create branch `feat/FEAT-07-lock-unlock-commands` from `main` (after `FEAT-02`, `FEAT-03`, and `FEAT-04` PRs are merged).
- [x] Load `.envlock.toml`, resolve target `[env.<ENV>]` paths and pinned recipient keys (aborting on `0` recipients).
- [x] Read plaintext `.env` bytes and encrypt via `crypto::encrypt_armored` -> write LF `.env.enc`.
- [x] When `profile.example` is `Some(example_path)`, call `env_parser::generate_example` and write LF `.env.example`.

## 3. Verification Criteria

- [x] `envlock lock` produces `.env.enc` + value-free LF `.env.example` offline and exits `1` cleanly when `recipients = []`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `src/commands/lock.rs` (`run`, `run_in`, offline recipient resolution & validation, symlink/repo-boundary guards, atomic LF writes for `.env.enc` and `.env.example`, unit tests) and wired `Commands::Lock` in `src/lib.rs`. Gate 1 + Gate 2 verified all `88` tests passing.
* **Next Exact Resume Step:** Feature ready for PR to `main` (`TASK-07-03`).
* **Last Updated:** `2026-12-11`
