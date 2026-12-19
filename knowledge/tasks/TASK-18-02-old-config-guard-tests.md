# `TASK-18-02` — Old-config message and leftover-name guard tests (`TC-18-01..02`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-18-02` |
| **Parent Feature ID** | [FEAT-18](../features/FEAT-18-rename-envcrew.md) |
| **Git Branch** | `feat/FEAT-18-rename-envcrew` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-17](../features/FEAT-17-local-keys-hook-comment-hardening.md) |
| **Depends On (Tasks)** | `TASK-18-01` |
| **Blocks** | `TASK-18-03` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.18](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Help anyone who still has an old config, and stop the old name from returning.

## 2. Implementation Checklist

- [x] Add `ConfigError::LegacyConfig` and use it in config loading and `init`.
- [x] Add `tests/rename_guard.rs` (`TC-18-01`, `TC-18-02`).

## 3. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added the guard and its tests.
* **Next Exact Resume Step:** None.
* **Last Updated:** `2026-12-19`
