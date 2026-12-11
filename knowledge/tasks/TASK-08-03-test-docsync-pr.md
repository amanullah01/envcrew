# `TASK-08-03` — Unit & CLI Tests for `envlock check`, Knowledge Doc Sync & Git PR (`FEAT-08`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-08-03` |
| **Parent Feature ID** | [FEAT-08](../features/FEAT-08-drift-checker.md) |
| **Git Branch** | `feat/FEAT-08-drift-checker` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Depends On (Tasks)** | [TASK-08-02](./TASK-08-02-check-command-ci.md) |
| **Blocks** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Complete feature verification for `FEAT-08` (`src/diff.rs` + `envlock check`), synchronize impacted `knowledge/` documents, and create the Git PR targeting `main`.

## 2. Implementation & Gate Checklist

- [ ] Verify unit and CLI tests for missing keys (red), extra keys (yellow), mixed LF/CRLF parity, `--env`, and `--ci` exit codes.
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test`.
- [ ] Sync `README.md` (`FEAT-08` status & `envlock check` usage), `FEAT-08`, `TASK-08-01..03`, `02-PRD.md` / `04-DESIGN.md` (if needed), and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-08-drift-checker` and open Git PR targeting `main`.

## 3. Verification Criteria

- [ ] All local checks and multi-OS GitHub Actions CI checks pass.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Run `FEAT-08` test gate, sync docs, and create PR after `TASK-08-02`.
* **Last Updated:** `2026-12-11`
