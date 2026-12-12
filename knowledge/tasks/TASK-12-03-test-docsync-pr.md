# `TASK-12-03` — Parser & Git Hook Security Tests (`TC-12-01..03`), Living Doc Sync & Git PR (`FEAT-12`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-12-03` |
| **Parent Feature ID** | [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Git Branch** | `feat/FEAT-12-comment-scrubbing-hook-hardening` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Depends On (Tasks)** | [TASK-12-01](./TASK-12-01-env-example-comment-sanitization.md), [TASK-12-02](./TASK-12-02-precommit-hook-hardening.md) |
| **Blocks** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Verify `TC-12-01..03` and all prior regression tests, document CI server-side secret scanning and `--keep-inline-comments` in `README.md` and `knowledge/`, and open/merge the `FEAT-12` Pull Request.

## 2. Implementation Checklist

- [ ] Add `TC-12-01`..`TC-12-03` tests in `src/env_parser.rs`, `tests/cli_integration.rs`, and `tests/security_audit.rs`.
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`.
- [ ] Synchronize `README.md` (including recommended GitHub Actions secret-scan snippet) and `knowledge/` docs, then push and open PR to `main`.

## 3. Verification Criteria

- [ ] 100% of `TC-01-01`..`TC-12-03` tests pass with zero warnings.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** `None`
* **Next Exact Resume Step:** Start after `TASK-12-02`.
* **Last Updated:** `2026-12-12`
