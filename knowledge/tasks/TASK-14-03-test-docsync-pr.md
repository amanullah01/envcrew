# `TASK-14-03` — Security Regression Tests (`TC-14-01..03`), Doc Sync & Git PR (`FEAT-14`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-14-03` |
| **Parent Feature ID** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Git Branch** | `feat/FEAT-14-strict-path-roles-gitignore-engine` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Depends On (Tasks)** | [TASK-14-01](./TASK-14-01-strict-role-suffixes-webroot-guard.md), [TASK-14-02](./TASK-14-02-hierarchical-gitignore-engine.md) |
| **Blocks** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.14](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Execute the mandatory feature-end test gate for `FEAT-14` (`TC-14-01`..`TC-14-03`), synchronize living docs (`README.md` + `knowledge/`), and open the Pull Request to `main`.

## 2. Implementation Checklist

- [ ] Add black-box CLI attack-reproduction tests (`TC-14-03`) in `tests/security_audit.rs` covering `N1` (`file = "public/.env.php"` and `.env.prod.php` on `lock`/`unlock --force`) and `N6` (`!**/.env` and nested `apps/api/.gitignore` `!.env`).
- [ ] Run `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` (autonomous self-healing loop until 100% green).
- [ ] Mark `TC-14-01..03` as `PASSED` in `knowledge/05-TEST-PLAN.md` and sync `README.md`, `knowledge/OVERVIEW.md`, `FEAT-14`, and `TASK-14-*`.
- [ ] Push `feat/FEAT-14-strict-path-roles-gitignore-engine` and open PR targeting `main` with full `.github/pull_request_template.md` sections.

## 3. Verification Criteria

- [ ] 100% of unit, CLI, and `security_audit` tests pass with zero warnings.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Complete `TASK-14-01` and `TASK-14-02` first.
* **Last Updated:** `2026-12-15`
