# `TASK-19-04` — Test gate (`TC-19-01..06`), doc sync & PR (`FEAT-19`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-19-04` |
| **Parent Feature ID** | [FEAT-19](../features/FEAT-19-hardcoded-secret-scan.md) |
| **Git Branch** | `feat/FEAT-19-hardcoded-secret-scan` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-18](../features/FEAT-18-rename-envcrew.md) |
| **Depends On (Tasks)** | `TASK-19-02`, `TASK-19-03` |
| **Blocks** | `Next minor release` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.19](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Pass the full gate, update the docs and open the PR.

## 2. Implementation Checklist

- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-targets --all-features`.
- [ ] Mark `TC-19-01..06` `PASSED` in `05-TEST-PLAN.md`.
- [ ] Update `README.md` (command, hook, comparison with dedicated scanners), `docs/GUIDE.md`, `CHANGELOG.md`, `01-BRD.md`, `02-PRD.md`, `03-SYSTEM-ARCHITECTURE.md`, `04-DESIGN.md`, `workflows/*.mmd`, `OVERVIEW.md`.
- [ ] Open the PR with the full template and pass CI on Linux, macOS and Windows.

## 3. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None.
* **Next Exact Resume Step:** Wait for its dependencies.
* **Last Updated:** `2026-12-22`
