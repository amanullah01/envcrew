# `FEAT-08` — Environment Drift Checker (`envcrew check`)

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-08` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `Fast / Efficient` *(e.g., Gemini Flash — fresh session, no mid-feature switch)* |
| **Git Branch** | `feat/FEAT-08-drift-checker` |
| **PR Status** | `NOT_CREATED` (Target: `main`) |
| **Required Test Cases** | `TC-08-01` .. `TC-08-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-02](./FEAT-02-config-schema-management.md) (`TASK-02-04`), [FEAT-03](./FEAT-03-lossless-env-parser.md) (`TASK-03-03`) |
| **Blocks (Features)** | [FEAT-09](./FEAT-09-e2e-quality-release-docs.md) |
| **Related Specs** | [01-BRD.md §2.1.6](../01-BRD.md) \| [02-PRD.md §3.6](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §3–5](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §7](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Implement `src/diff.rs` and the `envcrew check [--env <ENV>] [--ci]` subcommand to detect key drift between `.env.example` and `.env` across mixed LF and CRLF files without false positives. Render crisp Git-style colored terminal diffs (`similar` + `owo-colors`) showing missing keys in **red** (`- KEY`) and extra keys in **yellow** (`+ KEY`)—never printing secret values (`INV-SEC-08`). Exit `0` when in sync and `1` when drift is detected for CI/CD enforcement.

---

## 2. Task Breakdown (`FEAT-08`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-08-01` | Implement key-set drift analyzer and colored Git-style diff formatter (`src/diff.rs`) | `TASK-02-04`, `TASK-03-03` | `TASK-08-02` | `COMPLETED` | [TASK-08-01-drift-diff-engine.md](../tasks/TASK-08-01-drift-diff-engine.md) |
| `TASK-08-02` | Wire `envcrew check [--env <ENV>] [--ci]` with deterministic exit codes (`0` / `1`) | `TASK-08-01` | `TASK-08-03` | `COMPLETED` | [TASK-08-02-check-command-ci.md](../tasks/TASK-08-02-check-command-ci.md) |
| `TASK-08-03` | Unit & CLI tests for missing/extra keys, CRLF parity & `--ci`, doc sync & PR (`FEAT-08`) | `TASK-08-02` | `FEAT-09` | `COMPLETED` | [TASK-08-03-test-docsync-pr.md](../tasks/TASK-08-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Clean match between LF `.env.example` and CRLF `.env` exits `0` with zero false-positive diffs.
- [x] Missing keys render in red, extra keys render in yellow, and exit code equals `1`.
- [x] Diff output never prints any secret value from `.env` (`INV-SEC-08`).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** All `FEAT-08` tasks (`TASK-08-01..03`) and `TC-08-01..03` verified (Gate 1 + Gate 2 passed, 82 tests passing); PR ready to open targeting `main`.
* **PR Link:** _Pending_
