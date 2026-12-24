# `TASK-19-02` — `envcrew scan` command, flags, output & allowlist

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-19-02` |
| **Parent Feature ID** | [FEAT-19](../features/FEAT-19-hardcoded-secret-scan.md) |
| **Git Branch** | `feat/FEAT-19-hardcoded-secret-scan` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-18](../features/FEAT-18-rename-envcrew.md) |
| **Depends On (Tasks)** | `TASK-19-01` |
| **Blocks** | `TASK-19-04` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.19](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Expose the engine as `envcrew scan [--env <ENV>]... [--staged] [--ci]`, warning only.

## 2. Implementation Checklist

- [ ] Add `Scan` to `src/cli.rs` and dispatch in `src/lib.rs`; handler in `src/commands/scan.rs`.
- [ ] Grouped, aligned output with method and environment; `--ci` plain lines; escaped paths and names.
- [ ] Exit `0` with or without findings (warning-only decision); errors such as an unreadable index exit `1`.
- [ ] Work without `.envcrew.toml` (methods 3a and 3b only) and outside a Git repository.
- [ ] CLI tests `TC-19-04` with planted secrets searched in all output.

## 3. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None.
* **Next Exact Resume Step:** Wait for its dependencies.
* **Last Updated:** `2026-12-22`
