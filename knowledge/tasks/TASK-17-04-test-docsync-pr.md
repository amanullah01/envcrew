# `TASK-17-04` — Full Wave 7–8 Regression Suite (`TC-17-01..04`), Doc Sync, `CHANGELOG` & Git PR (`FEAT-17`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-17-04` |
| **Parent Feature ID** | [FEAT-17](../features/FEAT-17-local-keys-hook-comment-hardening.md) |
| **Git Branch** | `feat/FEAT-17-local-keys-hook-comment-hardening` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md) |
| **Depends On (Tasks)** | [TASK-17-01](./TASK-17-01-local-keys-strict-example-parser.md), [TASK-17-02](./TASK-17-02-wire-local-keys-lock-unlock.md), [TASK-17-03](./TASK-17-03-hook-full-armor-example-value-guard.md) |
| **Blocks** | `v0.3.0 Release` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.17](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Execute the final Wave 7–8 verification gate (`TC-17-01`..`TC-17-04`), synchronize all living docs (`README.md`, `docs/GUIDE.md`, `CHANGELOG.md`, `knowledge/`), and open the `FEAT-17` Pull Request to `main` ahead of the `v0.3.0` release.

## 2. Implementation Checklist

- [x] Add end-to-end tests (`TC-17-01`..`TC-17-03`) in `tests/lock_unlock_cli.rs`, `tests/cli_integration.rs`, and `tests/security_audit.rs`.
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` until 100% pass.
- [x] Mark `TC-17-01..04` as `PASSED` in `knowledge/05-TEST-PLAN.md` and sync `README.md`, `docs/GUIDE.md`, `CHANGELOG.md` (`[Unreleased]`), `knowledge/OVERVIEW.md`, `FEAT-17`, and `TASK-17-*`.
- [x] Push `feat/FEAT-17-local-keys-hook-comment-hardening` and open PR targeting `main`.

## 3. Verification Criteria

- [x] 100% of `TC-01-01`..`TC-17-04` (62 test cases) pass across Linux, macOS, and Windows CI.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added the end-to-end tests; `fmt`, `clippy` and the full test suite pass on Linux; synced the living docs. After the `security-check` and `build-validator` gates: fixed signed values hidden through `local_keys`, leaks of multi-line and doubly commented-out values, ignored misspelled settings, hook gaps for non-identifier keys, and a needless overwrite prompt; each has a regression test. Then added, as approved by the maintainer: `trusted.toml` remembers `local_keys`, and `lock` asks before sharing a value whose key was removed from the list.
* **Next Exact Resume Step:** Review and merge PR [#41](https://github.com/amanullah01/envcrew/pull/41), then prepare the `v0.3.0` release.
* **Last Updated:** `2026-12-17`
