# `TASK-14-02` — Implement Hierarchical `ignore` Crate `.gitignore` Matcher (`src/git.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-14-02` |
| **Parent Feature ID** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Git Branch** | `feat/FEAT-14-strict-path-roles-gitignore-engine` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Depends On (Tasks)** | [TASK-14-01](./TASK-14-01-strict-role-suffixes-webroot-guard.md) |
| **Blocks** | [TASK-14-03](./TASK-14-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §2 & §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §6](../04-DESIGN.md) |

## 1. Objective

Remediate **Finding N6 (Low–Medium)** by evaluating real Git `gitignore(5)` semantics across `.git/info/exclude`, `<repo_root>/.gitignore`, and nested directory `.gitignore` files using the pure-Rust `ignore` crate (`INV-SEC-04`: zero shelling out).

## 2. Implementation Checklist

- [x] Add `ignore = "0.4"` to `Cargo.toml` and update `Cargo.lock`.
- [x] Implement `git::verify_gitignore_protects_file(repo_root: &Path, rel_file: &Path) -> Result<(), GitError>` using `ignore::gitignore::GitignoreBuilder`:
  - Return `Ok(())` when `<repo_root>/.git` does not exist (standalone non-Git directory).
  - Require `<repo_root>/.gitignore` to exist (not a symlink) and add `.git/info/exclude` (if regular file), `<repo_root>/.gitignore`, and every ancestor `<subdir>/.gitignore` along `rel_file.parent()` in Git precedence order (rejecting symlinks on each).
  - Verify via `matched_path_or_any_parents(..., false).is_ignore()` that `rel_file`, its sibling `<filename>.envcrew-tmp`, root `.env`, and root `.env.local` (`.env.*` probe) are all ignored.
- [x] Wire `git::verify_gitignore_protects_file(repo_root, &profile.file)` into `src/commands/lock.rs` and `src/commands/unlock.rs` (keeping `verify_gitignore_protects_secrets(repo_root)` checking `.env`).

## 3. Verification Criteria

- [x] Unit tests (`TC-14-02`) verify `!**/.env`, `[.]env` negations, anchored `/.env.*` with nested `apps/api/.env.staging`, and nested `apps/api/.gitignore` `!.env` overrides all fail with `GitError::UnprotectedPlaintextSecrets`, while `TC-10-02` continues passing.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added `ignore = "0.4"` to `Cargo.toml` / `Cargo.lock`, implemented per-scope hierarchical `verify_gitignore_protects_file` in `src/git.rs` (covering `.git/info/exclude`, root `.gitignore`, and nested ancestor `.gitignore`s with symlink refusal), wired into `src/commands/lock.rs` and `src/commands/unlock.rs`, and verified unit tests (`TC-14-02` + `TC-10-02`).
* **Next Exact Resume Step:** Completed (`TASK-14-03` also completed locally; push/PR deferred per local-only boundary).
* **Last Updated:** `2026-12-17`
