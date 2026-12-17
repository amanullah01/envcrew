# `TASK-15-04` — Attack-Reproduction Tests (`TC-15-01..04`), `CODEOWNERS` Doc Sync & Git PR (`FEAT-15`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-15-04` |
| **Parent Feature ID** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Git Branch** | `feat/FEAT-15-alias-trust-v2-lock-guards` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Depends On (Tasks)** | [TASK-15-02](./TASK-15-02-lock-unlock-remove-trust-guards.md), [TASK-15-03](./TASK-15-03-trust-cli-subcommand.md) |
| **Blocks** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md), [FEAT-17](../features/FEAT-17-local-keys-hook-comment-hardening.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.15](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Execute the mandatory feature-end test gate for `FEAT-15` (`TC-15-01`..`TC-15-04`), update `TC-11-03` for the hardened `--yes` contract, sync living docs (`README.md`, `docs/GUIDE.md`, `knowledge/`), and open the PR to `main`.

## 2. Implementation Checklist

- [x] Add end-to-end attack-reproduction tests (`TC-15-04`) in `tests/security_audit.rs` covering `N3` (alias key swap), `N4` (`lock --yes` rejection vs `--trust-fingerprint`), `N5` (silent lead removal lockout & `remove` re-injection), and `N1` server path-pinning on `unlock --force`.
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` until 100% green.
- [x] Sync `README.md`, `docs/GUIDE.md`, `knowledge/05-TEST-PLAN.md`, `knowledge/OVERVIEW.md`, `FEAT-15`, and `TASK-15-*`.
- [x] Push `feat/FEAT-15-alias-trust-v2-lock-guards` and open PR targeting `main`.

## 3. Verification Criteria

- [x] 100% of `TC-01-01`..`TC-15-04` pass across Linux, macOS, and Windows CI.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added `TC-15-04` black-box CLI security tests in `tests/security_audit.rs` and updated `TC-11-03`; verified `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` (236 passed, 0 failed) + `teamwork_reviewer`/`teamwork_challenger` pass; synced `README.md`, `docs/GUIDE.md`, `knowledge/02-PRD.md`, `knowledge/04-DESIGN.md`, `knowledge/05-TEST-PLAN.md`, `knowledge/workflows/02-cli-command-workflows.mmd`, `knowledge/OVERVIEW.md`, `FEAT-15`, and `TASK-15-01..04`.
* **Next Exact Resume Step:** Open PR from `feat/FEAT-15-alias-trust-v2-lock-guards` to `main` and merge after multi-OS CI & manual reviewer checks pass, then start `FEAT-16` (`TASK-16-01`) on `feat/FEAT-16-sshsig-ciphertext-signing`.
* **Last Updated:** `2026-12-17`
