# `TASK-01-03` — Implement `src/main.rs` Entrypoint, Error Formatting & Exit Codes

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-01-03` |
| **Parent Feature ID** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Git Branch** | `feat/FEAT-01-project-scaffold-cli` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | `None` (within `FEAT-01`) |
| **Depends On (Tasks)** | [TASK-01-02](./TASK-01-02-clap-cli-subcommands.md) |
| **Blocks** | [TASK-01-04](./TASK-01-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §2](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §3](../03-SYSTEM-ARCHITECTURE.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Wire `src/main.rs` to parse `Cli`, dispatch all 6 subcommands cleanly, format `anyhow::Error` chains concisely to `stderr` with `owo-colors` without leaking debug internals, and return deterministic process exit codes (`ExitCode::SUCCESS` / `ExitCode::FAILURE`).

## 2. Implementation Checklist

- [x] Implement `run(cli: Cli) -> anyhow::Result<()>` dispatch skeleton in `src/main.rs` (or `src/lib.rs`).
- [x] Format top-level errors cleanly (`error: <msg>` + `: <cause>` chain) and return exit code `1` on failure.
- [x] Ensure zero `.unwrap()` or `.expect()` in `src/main.rs`.
- [x] Verify `envcrew --help` and `envcrew --version` via `assert_cmd` smoke test.

## 3. Verification Criteria

- [x] `cargo run -- --help` and `cargo run -- --version` exit `0` with expected CLI help output.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** All checklist and verification items done; fmt, clippy and tests green.
* **Next Exact Resume Step:** None — proceed to next FEAT-01 task.
* **Last Updated:** `2026-12-11`
