# `TASK-08-03` — Unit & CLI Tests for `envcrew check`, Knowledge Doc Sync & Git PR (`FEAT-08`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-08-03` |
| **Parent Feature ID** | [FEAT-08](../features/FEAT-08-drift-checker.md) |
| **Git Branch** | `feat/FEAT-08-drift-checker` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Depends On (Tasks)** | [TASK-08-02](./TASK-08-02-check-command-ci.md) |
| **Blocks** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Complete feature verification for `FEAT-08` (`src/diff.rs` + `envcrew check`), synchronize impacted `knowledge/` documents, and create the Git PR targeting `main`.

## 2. Implementation & Gate Checklist

- [x] Verify unit and CLI tests for missing keys (red), extra keys (yellow), mixed LF/CRLF parity, `--env`, and `--ci` exit codes.
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test`.
- [x] Sync `README.md` (`FEAT-08` status & `envcrew check` usage), `FEAT-08`, `TASK-08-01..03`, `02-PRD.md` / `04-DESIGN.md` (if needed), and `OVERVIEW.md`.
- [x] Prepare `feat/FEAT-08-drift-checker` for Git PR targeting `main` (PR creation handled by orchestrator).

## 3. Verification Criteria

- [x] All local checks pass (Gate 1 + Gate 2 verified 82 tests passing; multi-OS GitHub Actions CI runs on PR).

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Gate 1 (`tests/check_cli.rs` + unit tests) and Gate 2 (`reviewer` + `challenger`) verified 82 tests passing with 0 bugs; `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --all-targets --all-features` all green; `README.md`, `05-TEST-PLAN.md`, `FEAT-08`, `TASK-08-01..03`, and `OVERVIEW.md` synchronized.
* **Next Exact Resume Step:** Open PR from `feat/FEAT-08-drift-checker` targeting `main`.
* **Last Updated:** `2026-12-11`
