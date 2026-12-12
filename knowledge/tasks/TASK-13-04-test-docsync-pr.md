# `TASK-13-04` — Full Security Review Regression Suite (`TC-13-01..04`), Doc Sync, `CHANGELOG.md` & PR (`FEAT-13`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-13-04` |
| **Parent Feature ID** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Git Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Depends On (Tasks)** | [TASK-13-01](./TASK-13-01-selective-multi-key-pinning.md), [TASK-13-02](./TASK-13-02-atomic-secret-write-zeroize.md), [TASK-13-03](./TASK-13-03-ci-release-supply-chain-hardening.md) |
| **Blocks** | `v0.2.0 Release` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md](../05-TEST-PLAN.md) \| [CHANGELOG.md](../../CHANGELOG.md) |

## 1. Objective

Complete the `tests/security_audit.rs` regression suite covering all 8 security review findings, synchronize all `knowledge/` docs, `README.md`, and `CHANGELOG.md`, verify 100% green `fmt`/`clippy`/`test`, and open/merge the final Wave 6 Pull Request.

## 2. Implementation Checklist

- [ ] Add `TC-13-01`..`TC-13-04` tests in `tests/security_audit.rs` (including static checks on `release.yml` permissions/cache/SHA pins and `Cargo.toml` `zeroize`).
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`.
- [ ] Update `README.md`, `CHANGELOG.md` (`[Unreleased]` / `0.2.0` Security section), `knowledge/01..05`, `workflows/*.mmd`, and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-13-key-selection-atomic-io-supply-chain` and open PR targeting `main`.

## 3. Verification Criteria

- [ ] 100% of `TC-01-01`..`TC-13-04` tests pass across Linux, macOS, and Windows CI.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** `None`
* **Next Exact Resume Step:** Start after `TASK-13-03`.
* **Last Updated:** `2026-12-12`
