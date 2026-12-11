# `TASK-06-03` — Implement `envlock remove` Handler with Mandatory Security Rotation Warning

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-06-03` |
| **Parent Feature ID** | [FEAT-06](../features/FEAT-06-recipient-management.md) |
| **Git Branch** | `feat/FEAT-06-recipient-management` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md) |
| **Depends On (Tasks)** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md) |
| **Blocks** | [TASK-06-04](./TASK-06-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.3](../01-BRD.md) \| [02-PRD.md §3.3](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `envlock remove <ALIAS> [--env <ENV>] [--all]` to revoke a recipient from `.envlock.toml` and emit the mandatory, prominent yellow/red security warning (`owo-colors`) instructing immediate `envlock lock` re-encryption and rotation of previously exposed credentials.

## 2. Implementation Checklist

- [ ] Invoke `config.remove_recipient(&alias, &env, all)` and save deterministic `.envlock.toml`.
- [ ] Render prominent yellow/red warning banner covering both (1) `envlock lock` re-encryption and (2) secret rotation due to historical Git commits.

## 3. Verification Criteria

- [ ] CLI test confirms `<ALIAS>` is removed from `.envlock.toml` and output contains both re-lock and credential-rotation instructions.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Implement `envlock remove` handler on `feat/FEAT-06-recipient-management`.
* **Last Updated:** `2026-12-11`
