# `TASK-19-02` — `envcrew scan` command, flags, output & allowlist

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-19-02` |
| **Parent Feature ID** | [FEAT-19](../features/FEAT-19-hardcoded-secret-scan.md) |
| **Git Branch** | `feat/FEAT-19-hardcoded-secret-scan` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-18](../features/FEAT-18-rename-envcrew.md) |
| **Depends On (Tasks)** | `TASK-19-01` |
| **Blocks** | `TASK-19-04` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.19](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Expose the engine as `envcrew scan [--env <ENV>]... [--staged] [--ci]`, warning only.

## 2. Implementation Checklist

- [x] Add `Scan` to `src/cli.rs` and dispatch in `src/lib.rs`; handler in `src/commands/scan.rs`.
- [x] Grouped, aligned output with method and environment; `--ci` plain lines; escaped paths and names.
- [x] Exit `0` with or without findings (warning-only decision); errors such as an unreadable index exit `1`.
- [x] Work without `.envcrew.toml` (methods 3a and 3b only) and outside a Git repository.
- [x] CLI tests `TC-19-04` with planted secrets searched in all output.

## 3. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added `Commands::Scan` in `src/cli.rs`, wired dispatch in `src/lib.rs`, implemented `src/commands/scan.rs`, and verified `TC-19-04` in `tests/scan_cli.rs`.
* **Next Exact Resume Step:** Proceed to `TASK-19-04`.
* **Last Updated:** `2026-12-27`
