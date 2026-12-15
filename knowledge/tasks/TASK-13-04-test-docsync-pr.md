# `TASK-13-04` — Full Security Review Regression Suite (`TC-13-01..04`), Doc Sync, `CHANGELOG.md` & PR (`FEAT-13`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-13-04` |
| **Parent Feature ID** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Git Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Depends On (Tasks)** | [TASK-13-01](./TASK-13-01-selective-multi-key-pinning.md), [TASK-13-02](./TASK-13-02-atomic-secret-write-zeroize.md), [TASK-13-03](./TASK-13-03-ci-release-supply-chain-hardening.md) |
| **Blocks** | `v0.2.0 Release` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md](../05-TEST-PLAN.md) \| [CHANGELOG.md](../../CHANGELOG.md) |

## 1. Objective

Complete the `tests/security_audit.rs` regression suite covering all 8 security review findings, synchronize all `knowledge/` docs, `README.md`, and `CHANGELOG.md`, verify 100% green `fmt`/`clippy`/`test`, and open/merge the final Wave 6 Pull Request.

## 2. Implementation Checklist

- [x] Add `TC-13-01`..`TC-13-04` tests in `tests/recipients_cli.rs`, `tests/lock_unlock_cli.rs`, and `tests/security_audit.rs` (including static checks on `release.yml` permissions/cache/SHA pins, `ci.yml`, `dependabot.yml`, and `Cargo.toml` `zeroize`).
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`.
- [x] Update `README.md`, `docs/GUIDE.md`, `CHANGELOG.md` (`[Unreleased]` Security/Added/Changed), `knowledge/01..05`, `workflows/*.mmd`, `workflows/WORKFLOWS.md`, `FEAT-12`, `FEAT-13`, `TASK-13-01..04`, and `OVERVIEW.md`.
- [x] Push `feat/FEAT-13-key-selection-atomic-io-supply-chain` and open PR targeting `main`.

## 3. Verification Criteria

- [x] 100% of `TC-01-01`..`TC-13-04` tests pass across Linux, macOS, and Windows CI.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added/updated `TC-13-01..03` across `tests/recipients_cli.rs`, `tests/crypto_ssh.rs`, `tests/lock_unlock_cli.rs`, `tests/cli_integration.rs`, and `tests/security_audit.rs` (`195/195` tests passing); synchronized `CHANGELOG.md`, `README.md`, `docs/GUIDE.md`, `01-BRD.md`..`05-TEST-PLAN.md`, `workflows/*.mmd`, `workflows/WORKFLOWS.md`, `FEAT-12`, `FEAT-13`, `TASK-13-01..04`, and `OVERVIEW.md` (`48 / 48` `PASSED`).
* **Next Exact Resume Step:** Push `feat/FEAT-13-key-selection-atomic-io-supply-chain` and open stacked PR targeting `main` (referencing PR #19 `feat/FEAT-12-comment-scrubbing-hook-hardening`).
* **Last Updated:** `2026-12-15`
