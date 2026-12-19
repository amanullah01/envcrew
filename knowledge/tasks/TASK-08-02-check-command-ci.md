# `TASK-08-02` — Wire `envcrew check [--env <ENV>] [--ci]` with Exit Codes `0` / `1`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-08-02` |
| **Parent Feature ID** | [FEAT-08](../features/FEAT-08-drift-checker.md) |
| **Git Branch** | `feat/FEAT-08-drift-checker` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Depends On (Tasks)** | [TASK-08-01](./TASK-08-01-drift-diff-engine.md) |
| **Blocks** | [TASK-08-03](./TASK-08-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.6](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Wire the `envcrew check` subcommand (`--env`, `--ci`) to resolve target `.env` and `.env.example` paths, print the formatted drift summary, and return exit code `0` when in sync and exit code `1` when drift or missing files are detected.

## 2. Implementation Checklist

- [x] Resolve `.env` and `.env.example` paths via `.envcrew.toml` `[env.<ENV>]` (or default `.env` / `.env.example` fallback when `.envcrew.toml` is absent in lightweight CI checks).
- [x] Execute `diff::compute_drift`, render formatted output, and propagate non-zero exit code (`1`) on drift.

## 3. Verification Criteria

- [x] `assert_cmd` tests verify exit code `0` on clean sync and exit code `1` on missing/extra keys with `--ci`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `src/commands/mod.rs`, `src/commands/check.rs` (`run`, `run_in`, `run_in_with_writer`, `.envcrew.toml` + `EnvProfile::for_env` fallback, `.env.<env>.example` / `.env.example` fallback, `ensure_path_within_repo`, color gating, and unit tests), wired `Commands::Check` in `src/lib.rs`, and verified `assert_cmd` tests in `tests/check_cli.rs` (Gate 1 + Gate 2 verified 82 tests passing).
* **Next Exact Resume Step:** Completed on `feat/FEAT-08-drift-checker`.
* **Last Updated:** `2026-12-11`
