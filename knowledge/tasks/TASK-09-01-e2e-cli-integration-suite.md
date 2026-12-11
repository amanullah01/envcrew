# `TASK-09-01` — Build Comprehensive E2E CLI Integration Tests (`tests/cli_integration.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-09-01` |
| **Parent Feature ID** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Git Branch** | `feat/FEAT-09-e2e-quality-release-docs` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md), [FEAT-06](../features/FEAT-06-recipient-management.md), [FEAT-07](../features/FEAT-07-lock-unlock-commands.md), [FEAT-08](../features/FEAT-08-drift-checker.md) |
| **Depends On (Tasks)** | [TASK-05-04](./TASK-05-04-test-docsync-pr.md), [TASK-06-04](./TASK-06-04-test-docsync-pr.md), [TASK-07-03](./TASK-07-03-test-docsync-pr.md), [TASK-08-03](./TASK-08-03-test-docsync-pr.md) |
| **Blocks** | [TASK-09-02](./TASK-09-02-security-clippy-audit.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §5](../01-BRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement full end-to-end black-box CLI workflow tests in `tests/cli_integration.rs` using `assert_cmd`, `predicates`, `tempfile`, and freshly generated ephemeral `age` and SSH keys.

## 2. Implementation Checklist

- [ ] Create branch `feat/FEAT-09-e2e-quality-release-docs` from `main` (after `FEAT-05..08` PRs are merged).
- [ ] Write full lifecycle E2E test: `init --hook` -> `add` teammate key -> create `.env` (with comments, quotes, CRLF) -> `lock` -> assert `.env.enc` & `.env.example` -> delete `.env` -> `unlock` -> assert bit-exact `.env` & `0o600` on Unix -> `check` (exit `0`).
- [ ] Write drift & revocation E2E tests: mutate `.env` -> `check --ci` (exit `1`) -> `remove` teammate -> re-`lock` -> verify removed key fails `unlock` while remaining key succeeds.
- [ ] Write multi-environment E2E test (`--env prod`).

## 3. Verification Criteria

- [ ] `cargo test --test cli_integration` passes 100% offline in isolated temporary directories.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Branch `feat/FEAT-09-e2e-quality-release-docs` after `FEAT-05..08` merge and build `tests/cli_integration.rs`.
* **Last Updated:** `2026-12-11`
