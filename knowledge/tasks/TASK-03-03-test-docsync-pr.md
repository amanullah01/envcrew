# `TASK-03-03` — Unit Tests for `.env` Edge Cases, Knowledge Doc Sync & Git PR (`FEAT-03`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-03-03` |
| **Parent Feature ID** | [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Git Branch** | `feat/FEAT-03-lossless-env-parser` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-03-02](./TASK-03-02-env-example-generator.md) |
| **Blocks** | [FEAT-07](../features/FEAT-07-lock-unlock-commands.md), [FEAT-08](../features/FEAT-08-drift-checker.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Run full edge-case test verification for `src/env_parser.rs`, synchronize impacted `knowledge/` documents, and create the Git PR for `FEAT-03` targeting `main`.

## 2. Implementation & Gate Checklist

- [ ] Verify unit test coverage for comments, blank lines, `export`, single/double quotes, multiline secrets, `=` inside values, empty values, inline `#` comments, and CRLF vs LF parity.
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test`.
- [ ] Sync `README.md` (`FEAT-03` status & `.env.example` notes), `FEAT-03`, `TASK-03-01..03`, `04-DESIGN.md` (if AST refined), and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-03-lossless-env-parser` and open Git PR targeting `main`.

## 3. Verification Criteria

- [ ] All local checks and multi-OS GitHub Actions CI checks pass.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Run `FEAT-03` verification suite, sync docs, and open PR after `TASK-03-02`.
* **Last Updated:** `2026-12-11`
