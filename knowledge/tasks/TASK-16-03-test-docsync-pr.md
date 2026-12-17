# `TASK-16-03` — Forged-Ciphertext & Cross-Env Replay Tests (`TC-16-01..03`), Doc Sync & Git PR (`FEAT-16`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-16-03` |
| **Parent Feature ID** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md) |
| **Git Branch** | `feat/FEAT-16-sshsig-ciphertext-signing` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Depends On (Tasks)** | [TASK-16-01](./TASK-16-01-sshsig-signing-verification-engine.md), [TASK-16-02](./TASK-16-02-wire-signed-lock-unlock-guardrails.md) |
| **Blocks** | [FEAT-17](../features/FEAT-17-local-keys-hook-comment-hardening.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.16](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Execute the mandatory feature-end test gate for `FEAT-16` (`TC-16-01`..`TC-16-03`), synchronize living docs (`README.md`, `docs/GUIDE.md`, `knowledge/`), and open the PR to `main`.

## 2. Implementation Checklist

- [x] Add end-to-end `N2` attack-reproduction tests (`TC-16-03`) in `tests/security_audit.rs`: unauthorized pusher `sarah` attempts (a) unsigned `.env.prod.enc`, (b) `.env.prod.enc` signed by `sarah`, (c) stripping `sign = true` + deleting `.env.prod.enc.sig`, and (d) replaying `aman`-signed `.env.staging.enc.sig` as `prod` — `prod-server` rejects all four!
- [x] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` until 100% green.
- [x] Sync `README.md`, `docs/GUIDE.md`, `knowledge/05-TEST-PLAN.md`, `knowledge/OVERVIEW.md`, `FEAT-16`, and `TASK-16-*`.
- [x] Push `feat/FEAT-16-sshsig-ciphertext-signing` and open PR targeting `main`.

## 3. Verification Criteria

- [x] 100% of `TC-01-01`..`TC-16-03` pass across Linux, macOS, and Windows CI.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added the `N2` attack reproductions to `tests/security_audit.rs`; ran `fmt`, `clippy`, `cargo audit` and the full test suite; synced living docs. After the `security-check` and `build-validator` gates: fixed policy loss through a symlinked project folder, signer rights surviving rotation or removal, silent signer widening, signing after a path change under `--yes`, signature stripping, output redirection in stateless CI, and pasted keys in errors; each has a `tc_16_02_*` regression test.
* **Next Exact Resume Step:** Merge PR [#37](https://github.com/amanullah01/envlock/pull/37) after the manual reviewer checks, then start `FEAT-17` (`TASK-17-01`).
* **Last Updated:** `2026-12-17`
