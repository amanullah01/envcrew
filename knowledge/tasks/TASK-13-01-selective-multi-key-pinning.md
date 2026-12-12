# `TASK-13-01` — Add Interactive Multi-Key Selection & `--all-keys` Flag to `envlock add`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-13-01` |
| **Parent Feature ID** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Git Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md), [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Depends On (Tasks)** | [TASK-11-03](./TASK-11-03-test-docsync-pr.md), [TASK-12-03](./TASK-12-03-test-docsync-pr.md) |
| **Blocks** | [TASK-13-04](./TASK-13-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Prevent `envlock add @user` (or multi-key `.pub` files) from silently pinning forgotten or retired SSH keys (`Finding 6 [Low]`).

## 2. Implementation Checklist

- [ ] Add `--all-keys` flag to `Commands::Add` in `src/cli.rs`.
- [ ] Keep single-key `[y/N]` confirmation unchanged when `candidates.len() == 1`.
- [ ] When `candidates.len() > 1`:
  - If `--all-keys` is set (with `--yes` or after `[y/N]` confirmation), pin all compatible keys.
  - If `--yes` is set *without* `--all-keys`, return an actionable error listing the candidate count and instructing `--all-keys` or interactive selection.
  - In interactive mode (`!yes && !all_keys`), prompt `Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]: ` (defaulting empty Enter to `[1]`).

## 3. Verification Criteria

- [ ] `TC-13-01` unit and CLI tests verify single-key UX, multi-key index selection (`1`, `1,2`, `all`, `n`), and `--yes` vs `--yes --all-keys`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** `None`
* **Next Exact Resume Step:** Start in Wave 6 after Wave 5 merges.
* **Last Updated:** `2026-12-12`
