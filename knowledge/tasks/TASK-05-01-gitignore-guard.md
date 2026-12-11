# `TASK-05-01` — Implement `.gitignore` Secret-Pattern Checker & Idempotent Updater (`src/git.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-05-01` |
| **Parent Feature ID** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md) |
| **Git Branch** | `feat/FEAT-05-init-git-guardrails` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md), [TASK-04-04](./TASK-04-04-test-docsync-pr.md) |
| **Blocks** | [TASK-05-02](./TASK-05-02-precommit-hook-installer.md), [TASK-05-03](./TASK-05-03-init-command-handler.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.1](../02-PRD.md) \| [04-DESIGN.md §6](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `ensure_gitignore_patterns(repo_root: &Path)` in `src/git.rs` to inspect `.gitignore` (handling LF and CRLF) and idempotently append any missing secret-protection rules (`.env`, `.env.*`, `!.env.example`, `!.env.*.example`, `!.env.enc`, `!.env.*.enc`) with LF line endings (`INV-SEC-06`).

## 2. Implementation Checklist

- [x] Create branch `feat/FEAT-05-init-git-guardrails` from `main` (after `FEAT-02` and `FEAT-04` PRs are merged).
- [x] Define `GitError` (`thiserror`) in `src/git.rs`.
- [x] Implement `.gitignore` inspection & safe append without duplicating pre-existing rules.

## 3. Verification Criteria

- [x] Unit tests confirm missing `.gitignore` creation, partial `.gitignore` completion, and zero changes when all patterns already exist.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `GitError`, `REQUIRED_GITIGNORE_PATTERNS`, `GitignoreUpdate`, symlink/repo-boundary checks, atomic LF-only `.gitignore` updates, and `TC-05-01` unit tests in `src/git.rs`. Gate 1 (`tests/init_cli.rs`) and Gate 2 verified 87 tests passing with zero bugs.
* **Next Exact Resume Step:** Proceed to `TASK-05-04` PR creation for `FEAT-05`.
* **Last Updated:** `2026-12-11`
