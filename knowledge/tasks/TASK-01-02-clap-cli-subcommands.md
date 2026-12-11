# `TASK-01-02` — Implement `clap` CLI Definitions (`src/cli.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-01-02` |
| **Parent Feature ID** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Git Branch** | `feat/FEAT-01-project-scaffold-cli` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | `None` (within `FEAT-01`) |
| **Depends On (Tasks)** | [TASK-01-01](./TASK-01-01-cargo-module-scaffold.md) |
| **Blocks** | [TASK-01-03](./TASK-01-03-main-entrypoint-errors.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §2–3](../02-PRD.md) \| [04-DESIGN.md §1](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `Cli` and `Commands` structs in `src/cli.rs` using `clap` derive macros for all 6 subcommands (`init`, `add`, `remove`, `lock`, `unlock`, `check`) and their exact flags (`-e/--env`, `--hook`, `--name`, `--key`, `--yes`, `--all`, `--identity`, `--force`, `--ci`).

## 2. Implementation Checklist

- [x] Implement `Cli` parser with `name = "envlock"`, `version`, and `about`.
- [x] Define `Init`, `Add`, `Remove`, `Lock`, `Unlock`, and `Check` variants in `Commands` matching `04-DESIGN.md §1`.
- [x] Add unit tests in `src/cli.rs` using `Cli::command().debug_assert()` and `Cli::try_parse_from(...)` for every subcommand and flag combination.

## 3. Verification Criteria

- [x] `cargo test cli::` passes all subcommand flag parsing and default `-e dev` assertions.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** All checklist and verification items done; fmt, clippy and tests green.
* **Next Exact Resume Step:** None — proceed to next FEAT-01 task.
* **Last Updated:** `2026-12-11`
