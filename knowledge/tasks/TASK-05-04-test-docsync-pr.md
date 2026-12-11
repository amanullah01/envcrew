# `TASK-05-04` — Unit & CLI Tests for `init`, Knowledge Doc Sync & Git PR (`FEAT-05`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-05-04` |
| **Parent Feature ID** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md) |
| **Git Branch** | `feat/FEAT-05-init-git-guardrails` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-05-03](./TASK-05-03-init-command-handler.md) |
| **Blocks** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Run full unit and CLI verification for `FEAT-05` (`src/git.rs` + `envlock init`), synchronize impacted `knowledge/` documents, and create the Git PR targeting `main`.

## 2. Implementation & Gate Checklist

- [ ] Verify CLI tests for `envlock init`, `envlock init --hook`, idempotent re-run, and `.gitignore` preservation.
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test`.
- [ ] Sync `README.md` (`FEAT-05` status & `envlock init` usage), `FEAT-05`, `TASK-05-01..04`, `02-PRD.md` / `04-DESIGN.md` (if needed), and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-05-init-git-guardrails` and open Git PR targeting `main`.

## 3. Verification Criteria

- [ ] All local checks and multi-OS GitHub Actions CI checks pass.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Run `FEAT-05` test gate, sync docs, and create PR after `TASK-05-03`.
* **Last Updated:** `2026-12-11`
