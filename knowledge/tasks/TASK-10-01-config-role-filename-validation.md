# `TASK-10-01` — Enforce Strict `.env` / `.env*.enc` / `.env*.example` Filename Roles in `src/config.rs`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-10-01` |
| **Parent Feature ID** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Git Branch** | `feat/FEAT-10-config-role-paths-gitignore-guard` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-09](../features/FEAT-09-e2e-quality-release-docs.md) |
| **Depends On (Tasks)** | [TASK-09-03](./TASK-09-03-readme-license-release-pr.md) |
| **Blocks** | [TASK-10-02](./TASK-10-02-runtime-gitignore-coverage-guard.md), [TASK-10-03](./TASK-10-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [04-DESIGN.md §2](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Prevent malicious or misconfigured `.envlock.toml` files from overwriting arbitrary repository scripts or source files during `unlock` or `lock` (`Finding 2 [High]`) and guarantee all plaintext target filenames conform to `.env` / `.env.<suffix>` patterns covered by `.gitignore` and Git hooks (`Finding 3 [Medium]`).

## 2. Implementation Checklist

- [x] Create branch `feat/FEAT-10-config-role-paths-gitignore-guard` from `main`.
- [x] Add role-specific basename validation in `EnvlockConfig::validate()` (`src/config.rs`):
  - `file` basename (lowercased): must equal `.env` or start with `.env.` (with non-empty suffix), and must **not** end with `.enc`, `.example`, `.tmp`, or `.envlock-tmp`.
  - `encrypted` basename (lowercased): must start with `.env.` and end with `.enc` (e.g., `.env.enc`, `.env.prod.enc`).
  - `example` basename (lowercased): must start with `.env.` and end with `.example` (e.g., `.env.example`, `.env.prod.example`).
- [x] Add unit tests in `src/config.rs` covering arbitrary scripts (`scripts/setup.sh`, `Makefile`, `.envrc`, `.husky/pre-commit`, `config/secrets.env`), role swaps, and valid subdirectory env paths (`apps/api/.env`, `apps/api/.env.prod`).

## 3. Verification Criteria

- [x] `TC-10-01` unit assertions pass with zero panics and clear `ConfigError::InvalidPath` messages.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `validate_profile_roles` in `src/config.rs` and `tc_10_01_rejects_arbitrary_repo_files_and_swapped_roles`; updated custom profile paths in `tests/check_cli.rs` to `.env.<name>`.
* **Next Exact Resume Step:** `TASK-10-02` completed.
* **Last Updated:** `2026-12-12`
