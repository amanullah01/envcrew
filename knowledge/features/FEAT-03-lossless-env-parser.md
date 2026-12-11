# `FEAT-03` — Lossless `.env` Parser & `.env.example` Generator

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-03` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking — fresh session)* |
| **Git Branch** | `feat/FEAT-03-lossless-env-parser` |
| **PR Status** | `MERGED` ([#5](https://github.com/amanullah01/envlock/pull/5), Target: `main`) |
| **Required Test Cases** | `TC-03-01` .. `TC-03-04` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-01](./FEAT-01-project-scaffold-cli.md) (`TASK-01-04` merged) |
| **Blocks (Features)** | [FEAT-07](./FEAT-07-lock-unlock-commands.md), [FEAT-08](./FEAT-08-drift-checker.md) |
| **Related Specs** | [01-BRD.md §2.1, §5](../01-BRD.md) \| [02-PRD.md §3.4, §3.6](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4–5](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Implement `src/env_parser.rs` to parse `.env` and `.env.example` files losslessly across both Unix LF (`\n`) and Windows CRLF (`\r\n`) inputs. Preserve comments (`# ...`), blank lines, `export KEY=VAL` prefixes, inline structure, and exact key ordering. Handle single-quoted, double-quoted, multiline values, and `=` inside values. Generate LF-normalized `.env.example` files with all secret values stripped while upholding `INV-SEC-08` (never storing or printing secret values in errors/debug output).

---

## 2. Task Breakdown (`FEAT-03`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-03-01` | Implement LF/CRLF-tolerant lossless `.env` lexer/parser & key extractor | `TASK-01-04` (`FEAT-01`) | `TASK-03-02` | `COMPLETED` | [TASK-03-01-lossless-env-lexer.md](../tasks/TASK-03-01-lossless-env-lexer.md) |
| `TASK-03-02` | Implement `.env.example` value stripper with LF normalization | `TASK-03-01` | `TASK-03-03` | `COMPLETED` | [TASK-03-02-env-example-generator.md](../tasks/TASK-03-02-env-example-generator.md) |
| `TASK-03-03` | Unit tests for all `.env` edge cases, knowledge doc sync, and Git PR (`FEAT-03`) | `TASK-03-02` | `FEAT-07`, `FEAT-08` | `COMPLETED` | [TASK-03-03-test-docsync-pr.md](../tasks/TASK-03-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Unit tests verify comments, blank lines, `export KEY=VAL`, single/double quotes, multiline values, `=` inside values (e.g., connection URLs), and CRLF vs LF inputs.
- [x] Generated `.env.example` output contains zero secret substrings and strictly uses LF (`\n`) line endings.
- [x] `EnvParseError` messages report line numbers / key syntax issues without echoing raw secret values (`INV-SEC-08`).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** Merged to `main` via PR #5; `TC-03-01..04`, `fmt`, `clippy`, and `cargo test` all pass.
* **PR Link:** [#5](https://github.com/amanullah01/envlock/pull/5)
