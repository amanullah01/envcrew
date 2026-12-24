# `TASK-19-03` — Pre-commit hook integration & hook upgrade

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-19-03` |
| **Parent Feature ID** | [FEAT-19](../features/FEAT-19-hardcoded-secret-scan.md) |
| **Git Branch** | `feat/FEAT-19-hardcoded-secret-scan` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-18](../features/FEAT-18-rename-envcrew.md) |
| **Depends On (Tasks)** | `TASK-19-01` |
| **Blocks** | `TASK-19-04` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.19](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Run the scan from the existing pre-commit hook without blocking the commit.

## 2. Implementation Checklist

- [ ] Extend `PRE_COMMIT_HOOK_BLOCK` in `src/git.rs`: if `envcrew` is on `PATH`, run `envcrew scan --staged`; else print one skip line.
- [ ] Keep every existing hook check and its exit codes unchanged; the scan never changes the hook's exit code.
- [ ] Upgrade hooks installed by earlier versions in place, idempotently, LF only, `0o755` on Unix.
- [ ] Tests `TC-19-05`.

## 3. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None.
* **Next Exact Resume Step:** Wait for its dependencies.
* **Last Updated:** `2026-12-22`
