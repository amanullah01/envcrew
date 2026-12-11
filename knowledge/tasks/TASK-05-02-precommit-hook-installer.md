# `TASK-05-02` — Implement Cross-Platform LF-Normalized Pre-Commit Hook Installer

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-05-02` |
| **Parent Feature ID** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md) |
| **Git Branch** | `feat/FEAT-05-init-git-guardrails` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-05-01](./TASK-05-01-gitignore-guard.md) |
| **Blocks** | [TASK-05-03](./TASK-05-03-init-command-handler.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.1](../01-BRD.md) \| [04-DESIGN.md §6](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `install_pre_commit_hook(repo_root: &Path)` in `src/git.rs` writing a POSIX `#!/bin/sh` script to `.git/hooks/pre-commit` strictly with LF (`\n`) bytes (compatible with Unix and Git for Windows) and marking it executable (`0o755`) under `#[cfg(unix)]`.

## 2. Implementation Checklist

- [x] Verify `.git/hooks` directory exists (create `hooks/` if `.git/` exists; return clear `GitError::NotAGitRepository` if `.git` is missing).
- [x] Write LF-only hook script blocking staged `.env` and `.env.*` files while permitting `.env.example`, `.env.*.example`, `.env.enc`, and `.env.*.enc`.
- [x] Guard `0o755` chmod behind `#[cfg(unix)]` and handle pre-existing custom hooks safely (idempotent marker block).

## 3. Verification Criteria

- [x] Unit test asserts zero `\r` bytes in `.git/hooks/pre-commit`, `0o755` mode on Unix, and accurate pattern matching on `.env`, `.env.prod`, `.env.enc`, and `.env.example`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `install_pre_commit_hook`, `HookInstallStatus`, symlink/repo-boundary checks, existing POSIX sh/bash shebang insertion, atomic LF-only writes, `#[cfg(unix)]` `0o755` chmod, and `TC-05-02` unit tests in `src/git.rs`. Gate 1 (`tests/init_cli.rs`) and Gate 2 verified 87 tests passing with zero bugs.
* **Next Exact Resume Step:** Proceed to `TASK-05-04` PR creation for `FEAT-05`.
* **Last Updated:** `2026-12-11`
