# `TASK-02-03` — Implement Recipient Lookup, Pinning & Removal Operations

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-02-03` |
| **Parent Feature ID** | [FEAT-02](../features/FEAT-02-config-schema-management.md) |
| **Git Branch** | `feat/FEAT-02-config-schema` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-02-02](./TASK-02-02-config-io-env-resolution.md) |
| **Blocks** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.2–3.4](../02-PRD.md) \| [04-DESIGN.md §2](../04-DESIGN.md) |

## 1. Objective

Implement mutation and lookup methods on `EnvlockConfig` for pinning recipients into `[recipients]` + `[env.<name>].recipients`, resolving pinned public key strings for an environment (failing on `0` recipients or dangling aliases), and removing aliases from one environment or `--all` environments.

## 2. Implementation Checklist

- [ ] Implement `upsert_recipient(env_name, alias, public_key)` with deduplicated alias lists.
- [ ] Implement `resolve_env_recipient_keys(env_name) -> Result<Vec<(String, String)>, ConfigError>` failing cleanly when empty or referencing an unknown alias.
- [ ] Implement `remove_recipient(alias, env_name, remove_all)` pruning unreferenced `[recipients]` entries cleanly.

## 3. Verification Criteria

- [ ] Unit tests verify single-env add/remove, multi-env shared alias retention, `--all` global removal, and `0`-recipient error.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Implement recipient mutation/lookup methods on `EnvlockConfig` after `TASK-02-02`.
* **Last Updated:** `2026-12-11`
