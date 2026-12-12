# `TASK-11-03` — Attack-Reproduction Tests (`TC-11-01..03`), `CODEOWNERS` Docs Sync & Git PR (`FEAT-11`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-11-03` |
| **Parent Feature ID** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md) |
| **Git Branch** | `feat/FEAT-11-local-recipient-trust-store` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md) |
| **Depends On (Tasks)** | [TASK-11-02](./TASK-11-02-wire-trust-init-add-lock.md) |
| **Blocks** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Add `TC-11-01..03` tests reproducing the silent-recipient-injection attack (`lead-laptop` key injection into `.envlock.toml`), verify all tests/lints pass, document `CODEOWNERS` protection and `trusted.toml` in `README.md` and `knowledge/`, and open the `FEAT-11` PR.

## 2. Implementation Checklist

- [x] Implement `TC-11-01`..`TC-11-03` in `src/trust.rs`, `tests/lock_unlock_cli.rs`, and `tests/security_audit.rs`.
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`.
- [x] Synchronize `README.md` (including `.github/CODEOWNERS` recommendation) and `knowledge/` docs, then push and open PR to `main`.

## 3. Verification Criteria

- [x] 100% of `TC-01-01`..`TC-11-03` tests pass with zero warnings.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** `TC-11-02`, `TC-11-03`; existing tests isolated from the real trust store; docs synced; `fmt`, `clippy`, `cargo test` (168 passed) green.
* **Next Exact Resume Step:** Open the `FEAT-11` PR, wait for CI on all three OSes, then merge.
* **Last Updated:** `2026-12-12`
