# `TASK-15-03` — Implement Offline `envlock trust` Subcommand (`src/cli.rs`, `src/commands/trust.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-15-03` |
| **Parent Feature ID** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Git Branch** | `feat/FEAT-15-alias-trust-v2-lock-guards` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Depends On (Tasks)** | [TASK-15-01](./TASK-15-01-alias-bound-trust-store-v2.md), [TASK-15-02](./TASK-15-02-lock-unlock-remove-trust-guards.md) |
| **Blocks** | [TASK-15-04](./TASK-15-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.7](../02-PRD.md) \| [04-DESIGN.md §1 & §8](../04-DESIGN.md) |

## 1. Objective

Remediate **Finding N9 (Low)** without weakening repository directory isolation (`TC-11-01`) by adding an explicit, 100% offline `envlock trust` subcommand to inspect, approve, or revoke local recipient & path trust for a repository environment.

## 2. Implementation Checklist

- [ ] Add `Commands::Trust { env: String, status: bool, revoke: Option<String>, yes: bool }` to `src/cli.rs` and dispatch to `src/commands/trust.rs`.
- [ ] `--status`: print current `.envlock.toml` vs `trusted.toml` recipient table (`TRUSTED`, `NEW`, `KEY CHANGED`, `REMOVED`) and pinned `(file, encrypted)` paths for `env`, exiting `0` when fully trusted and `1` when unapproved changes exist.
- [ ] `--revoke <ALIAS>`: remove `<ALIAS>` from `trusted.toml` for `(repo, env)` (offline).
- [ ] Default interactive `envlock trust [--env <ENV>] [--yes]`: display all recipients + `SHA256:...` fingerprints and `(file, encrypted)` paths, prompt once for confirmation (or require typed alias if `KeyChanged`, or approve non-`KeyChanged` fresh-clone seeding with `--yes`), and persist to `trusted.toml`.

## 3. Verification Criteria

- [ ] CLI tests (`TC-15-03`) verify `envlock trust --status`, fresh-clone onboarding via `envlock trust`, and `envlock trust --revoke <alias>`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Complete `TASK-15-01` and `TASK-15-02` first.
* **Last Updated:** `2026-12-15`
