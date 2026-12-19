# `TASK-12-02` — Harden `PRE_COMMIT_HOOK_BLOCK` (Non-ASCII, Case-Insensitive `.ENV`, `ACMR`, `AGE` Armor Check)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-12-02` |
| **Parent Feature ID** | [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Git Branch** | `feat/FEAT-12-comment-scrubbing-hook-hardening` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Depends On (Tasks)** | [TASK-10-03](./TASK-10-03-test-docsync-pr.md) |
| **Blocks** | [TASK-12-03](./TASK-12-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Close the pre-commit hook bypasses identified in `Finding 5 [Low–Medium]`: quoted non-ASCII directory paths (`servicé/.env`), case-insensitive `.ENV` filenames, staged renames (`R`), and plaintext files disguised as `.env*.enc`.

## 2. Implementation Checklist

- [x] Update `PRE_COMMIT_HOOK_BLOCK` in `src/git.rs`:
  - Use `git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR`.
  - Lowercase basename via `LC_ALL=C tr '[:upper:]' '[:lower:]'` before matching `.env|.env.*`.
  - For staged `.env*.enc` files, verify the staged index blob (`git show ":$file"`) begins with `-----BEGIN AGE ENCRYPTED FILE-----`.
- [x] Ensure re-running `envcrew init --hook` idempotently upgrades existing `v0.1.0` marker blocks in `.git/hooks/pre-commit`.

## 3. Verification Criteria

- [x] Real `git init` tests verify `servicé/.env`, `.ENV`, `git mv` renames, and fake `.env.enc` plaintext files are blocked (`exit 1`), while valid `age`-armored `.env.enc` and `.env.example` pass (`exit 0`).

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Hardened `PRE_COMMIT_HOOK_BLOCK` in `src/git.rs` (`core.quotePath=false`, `--diff-filter=ACMR`, `LC_ALL=C tr`, bounded 64-byte `-----BEGIN AGE ENCRYPTED FILE-----` check on `.env*.enc`), updated hook assertions, and added `v0.1.0` marker-block upgrade unit test.
* **Next Exact Resume Step:** Proceed to `TASK-12-03` on `feat/FEAT-12-comment-scrubbing-hook-hardening`.
* **Last Updated:** `2026-12-15`
