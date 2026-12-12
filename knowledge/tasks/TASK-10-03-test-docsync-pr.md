# `TASK-10-03` — Security Regression Tests (`TC-10-01..03`), Living Doc Sync & Git PR (`FEAT-10`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-10-03` |
| **Parent Feature ID** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Git Branch** | `feat/FEAT-10-config-role-paths-gitignore-guard` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Depends On (Tasks)** | [TASK-10-01](./TASK-10-01-config-role-filename-validation.md), [TASK-10-02](./TASK-10-02-runtime-gitignore-coverage-guard.md) |
| **Blocks** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md), [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Add black-box attack-reproduction tests (`TC-10-01..03`) in `tests/security_audit.rs`, run the full `fmt` / `clippy` / `test` gate, synchronize `README.md` and `knowledge/` living specifications, and open/merge the `FEAT-10` Pull Request.

## 2. Implementation Checklist

- [x] Add `TC-10-01`..`TC-10-03` black-box CLI reproduction tests in `tests/security_audit.rs` (verifying `scripts/setup.sh` overwrite attack and unignored Git repo plaintext leak are refused).
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`.
- [x] Synchronize `README.md`, `knowledge/02-PRD.md`, `03-SYSTEM-ARCHITECTURE.md`, `04-DESIGN.md`, `05-TEST-PLAN.md`, `workflows/*.mmd`, `FEAT-10`, `TASK-10-*`, and `OVERVIEW.md`.
- [x] Push `feat/FEAT-10-config-role-paths-gitignore-guard` and open PR targeting `main` following `.github/pull_request_template.md`.

## 3. Verification Criteria

- [x] 100% of `TC-01-01`..`TC-10-03` tests, `fmt`, and `clippy` pass cleanly.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added `tc_10_03_arbitrary_repo_file_overwrite_and_unprotected_gitignore_are_refused` in `tests/security_audit.rs`, synced `README.md` & `knowledge/` docs, and verified `fmt`/`clippy`/`test` pass.
* **Next Exact Resume Step:** Open & merge `FEAT-10` PR, then start `FEAT-11` (`TASK-11-01`).
* **Last Updated:** `2026-12-12`
