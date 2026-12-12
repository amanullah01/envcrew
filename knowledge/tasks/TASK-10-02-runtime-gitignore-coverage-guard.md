# `TASK-10-02` — Implement Git-Repo `.gitignore` Coverage Guard in `src/git.rs`, `lock`, and `unlock`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-10-02` |
| **Parent Feature ID** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Git Branch** | `feat/FEAT-10-config-role-paths-gitignore-guard` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Depends On (Tasks)** | [TASK-10-01](./TASK-10-01-config-role-filename-validation.md) |
| **Blocks** | [TASK-10-03](./TASK-10-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Add defense-in-depth `.gitignore` secret-coverage verification (`Finding 3 [Medium]`): when operating inside a Git repository (`repo_root/.git` exists), refuse to `lock` or `unlock` plaintext secrets unless `.gitignore` ignores `.env` and `.env.*` (and does not negate plaintext files), directing the user to run `envlock init`.

## 2. Implementation Checklist

- [x] Implement `git::verify_gitignore_protects_secrets(repo_root: &Path) -> Result<(), GitError>` in `src/git.rs` (no-op when `.git` is absent so standalone/non-Git directories continue working; strict `.env` + `.env.*` verification when `.git` exists).
- [x] Invoke `git::verify_gitignore_protects_secrets(repo_root)?` at the start of `commands::lock::run_in` and `commands::unlock` before reading or writing plaintext secrets.
- [x] Add unit & CLI tests (`TC-10-02`) verifying refusal inside an unguarded `.git` repo and clean execution after `envlock init` or in non-Git directories.

## 3. Verification Criteria

- [x] `TC-10-02` passes across unit and CLI integration tests without breaking existing non-Git tempdir tests.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `git::verify_gitignore_protects_secrets` and wired into `commands::lock` and `commands::unlock`; verified unit + CLI tests pass.
* **Next Exact Resume Step:** `TASK-10-03`.
* **Last Updated:** `2026-12-12`
