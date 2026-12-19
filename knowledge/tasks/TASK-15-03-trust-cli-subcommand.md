# `TASK-15-03` — Implement Offline `envcrew trust` Subcommand (`src/cli.rs`, `src/commands/trust.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-15-03` |
| **Parent Feature ID** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Git Branch** | `feat/FEAT-15-alias-trust-v2-lock-guards` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Depends On (Tasks)** | [TASK-15-01](./TASK-15-01-alias-bound-trust-store-v2.md), [TASK-15-02](./TASK-15-02-lock-unlock-remove-trust-guards.md) |
| **Blocks** | [TASK-15-04](./TASK-15-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.7](../02-PRD.md) \| [04-DESIGN.md §1 & §8](../04-DESIGN.md) |

## 1. Objective

Remediate **Finding N9 (Low)** without weakening repository directory isolation (`TC-11-01`) by adding an explicit, 100% offline `envcrew trust` subcommand to inspect, approve, or revoke local recipient & path trust for a repository environment.

## 2. Implementation Checklist

- [x] Add `Commands::Trust { env: String, status: bool, revoke: Option<String>, yes: bool }` to `src/cli.rs` and dispatch to `src/commands/trust.rs`.
- [x] `--status`: print current `.envcrew.toml` vs `trusted.toml` recipient table (`TRUSTED`, `NEW`, `KEY CHANGED`, `REMOVED`) and pinned `(file, encrypted)` paths for `env`, exiting `0` when fully trusted and `1` when unapproved changes exist.
- [x] `--revoke <ALIAS>`: remove `<ALIAS>` from `trusted.toml` for `(repo, env)` (offline).
- [x] Default interactive `envcrew trust [--env <ENV>] [--yes]`: display all recipients + `SHA256:...` fingerprints and `(file, encrypted)` paths, prompt once for confirmation (or require typed alias if `KeyChanged`, or approve non-`KeyChanged` fresh-clone seeding with `--yes`), and persist to `trusted.toml`.

## 3. Verification Criteria

- [x] CLI tests (`TC-15-03`) verify `envcrew trust --status`, fresh-clone onboarding via `envcrew trust`, and `envcrew trust --revoke <alias>`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added `Commands::Trust` in `src/cli.rs`, wired dispatch in `src/lib.rs`, and implemented offline `src/commands/trust.rs` (`--status`, `--revoke`, default interactive + `--yes` fresh-clone seeding with mandatory typed-alias confirmation on `KeyChanged`) with unit and CLI `TC-15-03` tests.
* **Next Exact Resume Step:** Proceed to `TASK-15-04` (completed).
* **Last Updated:** `2026-12-17`
