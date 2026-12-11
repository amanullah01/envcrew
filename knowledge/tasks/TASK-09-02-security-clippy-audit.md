# `TASK-09-02` — Execute Security Invariant Audit (`INV-SEC-01..08`), Zero-Panic Scan & Lints

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-09-02` |
| **Parent Feature ID** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Git Branch** | `feat/FEAT-09-e2e-quality-release-docs` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md), [FEAT-06](../features/FEAT-06-recipient-management.md), [FEAT-07](../features/FEAT-07-lock-unlock-commands.md), [FEAT-08](../features/FEAT-08-drift-checker.md) |
| **Depends On (Tasks)** | [TASK-09-01](./TASK-09-01-e2e-cli-integration-suite.md) |
| **Blocks** | [TASK-09-03](./TASK-09-03-readme-license-release-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Audit the entire `src/` codebase against all eight mandatory security invariants (`INV-SEC-01` through `INV-SEC-08`) and engineering rules (zero `.unwrap()`/`.expect()` in non-test production code, zero `std::process::Command`, zero telemetry, strict cross-platform `#[cfg(unix)]` guards).

## 2. Implementation Checklist

- [ ] Audit `src/` for any `.unwrap()`, `.expect()`, `todo!()`, `unimplemented!()`, or `std::process::Command` outside `#[cfg(test)]`.
- [ ] Confirm `src/github.rs` is the sole module referencing `reqwest` / network I/O.
- [ ] Confirm no error enum or display message interpolates plaintext secret values.
- [ ] Run `cargo clippy --all-targets --all-features -- -D warnings` and `cargo fmt --all -- --check`.

## 3. Verification Criteria

- [ ] Security audit checklist passes with zero violations and zero compiler/clippy warnings.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Run full security and code-quality audit after `TASK-09-01`.
* **Last Updated:** `2026-12-11`
