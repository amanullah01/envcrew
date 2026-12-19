# `TASK-06-03` — Implement `envcrew remove` Handler with Mandatory Security Rotation Warning

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-06-03` |
| **Parent Feature ID** | [FEAT-06](../features/FEAT-06-recipient-management.md) |
| **Git Branch** | `feat/FEAT-06-recipient-management` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md) |
| **Depends On (Tasks)** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md) |
| **Blocks** | [TASK-06-04](./TASK-06-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.3](../01-BRD.md) \| [02-PRD.md §3.3](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `envcrew remove <ALIAS> [--env <ENV>] [--all]` to revoke a recipient from `.envcrew.toml` and emit the mandatory, prominent yellow/red security warning (`owo-colors`) instructing immediate `envcrew lock` re-encryption and rotation of previously exposed credentials.

## 2. Implementation Checklist

- [x] Invoke `config.remove_recipient(&alias, &env, all)` and save deterministic `.envcrew.toml`.
- [x] Render prominent yellow/red warning banner covering both (1) `envcrew lock` re-encryption and (2) secret rotation due to historical Git commits.

## 3. Verification Criteria

- [x] CLI test confirms `<ALIAS>` is removed from `.envcrew.toml` and output contains both re-lock and credential-rotation instructions.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `src/commands/remove.rs` (`run`, `run_in`, `run_in_with_io`), wired `Commands::Remove` in `src/lib.rs`, and verified unit + CLI integration tests (`TC-06-04`) with Gate 1 + Gate 2 (`80` tests passing).
* **Next Exact Resume Step:** Feature complete; ready for PR review and merge to `main`.
* **Last Updated:** `2026-12-11`
