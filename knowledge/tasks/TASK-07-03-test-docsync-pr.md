# `TASK-07-03` — Feature Tests for `lock` / `unlock`, Knowledge Doc Sync & Git PR (`FEAT-07`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-07-03` |
| **Parent Feature ID** | [FEAT-07](../features/FEAT-07-lock-unlock-commands.md) |
| **Git Branch** | `feat/FEAT-07-lock-unlock-commands` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-03](../features/FEAT-03-lossless-env-parser.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-07-01](./TASK-07-01-lock-command-handler.md), [TASK-07-02](./TASK-07-02-unlock-command-handler.md) |
| **Blocks** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Run comprehensive feature tests for `envlock lock` and `envlock unlock` across `dev` and named environments (`--env prod`), sync `knowledge/` documents, and create the Git PR targeting `main`.

## 2. Implementation & Gate Checklist

- [ ] Test round-trip `lock` -> `unlock` for `dev` and `prod` (`--env prod`), `ENVLOCK_IDENTITY`, `--identity`, `--force`, and `0`-recipient error handling.
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test`.
- [ ] Sync `README.md` (`FEAT-07` status & `envlock lock`/`unlock` usage), `FEAT-07`, `TASK-07-01..03`, `02-PRD.md` / `04-DESIGN.md` (if needed), and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-07-lock-unlock-commands` and open Git PR targeting `main`.

## 3. Verification Criteria

- [ ] All local checks and multi-OS GitHub Actions CI checks pass.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Run `FEAT-07` verification suite, sync docs, and create PR after `TASK-07-01` & `TASK-07-02`.
* **Last Updated:** `2026-12-11`
