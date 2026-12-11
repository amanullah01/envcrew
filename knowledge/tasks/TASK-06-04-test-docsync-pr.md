# `TASK-06-04` — Unit & CLI Tests for `github.rs`, `add` & `remove`, Doc Sync & PR (`FEAT-06`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-06-04` |
| **Parent Feature ID** | [FEAT-06](../features/FEAT-06-recipient-management.md) |
| **Git Branch** | `feat/FEAT-06-recipient-management` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-06-02](./TASK-06-02-add-command-tofu.md), [TASK-06-03](./TASK-06-03-remove-command-warnings.md) |
| **Blocks** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Run full unit and CLI test verification for `FEAT-06` (`src/github.rs`, `envlock add`, `envlock remove`), synchronize impacted `knowledge/` documents, and create the Git PR targeting `main`.

## 2. Implementation & Gate Checklist

- [ ] Verify unit & CLI tests for GitHub key filtering, invalid handles, `.pub` & inline `add`, `--env prod`, `remove`, and `remove --all`.
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test`.
- [ ] Sync `README.md` (`FEAT-06` status & `envlock add`/`remove` usage), `FEAT-06`, `TASK-06-01..04`, `02-PRD.md` / `04-DESIGN.md` (if needed), and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-06-recipient-management` and open Git PR targeting `main`.

## 3. Verification Criteria

- [ ] All local checks and multi-OS GitHub Actions CI checks pass.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Run `FEAT-06` test gate, sync docs, and create PR after `TASK-06-02` & `TASK-06-03`.
* **Last Updated:** `2026-12-11`
