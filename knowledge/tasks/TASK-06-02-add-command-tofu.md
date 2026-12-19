# `TASK-06-02` — Implement `envcrew add` Handler with TOFU Fingerprint Confirmation

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-06-02` |
| **Parent Feature ID** | [FEAT-06](../features/FEAT-06-recipient-management.md) |
| **Git Branch** | `feat/FEAT-06-recipient-management` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-06-01](./TASK-06-01-github-keys-fetcher.md) |
| **Blocks** | [TASK-06-04](./TASK-06-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.2](../01-BRD.md) \| [02-PRD.md §3.2](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `envcrew add <TARGET> [--env <ENV>] [--name <ALIAS>] [--yes]` supporting `@username`, `.pub` file paths, and inline public key strings (`ssh-ed25519 ...`, `ssh-rsa ...`, `age1...`), displaying key(s) + SHA-256 fingerprint(s) for TOFU confirmation (`--yes` to bypass), pinning verbatim in `.envcrew.toml`, and reminding the user to run `envcrew lock`.

## 2. Implementation Checklist

- [x] Classify `<TARGET>` (`@username` vs existing `.pub`/file path vs inline `ssh-*` / `age1*` key string).
- [x] Display key preview and `SHA256:...` fingerprint; prompt `[y/N]` unless `--yes` is set.
- [x] Pin key(s) into `[recipients]` and add alias(es) into `[env.<ENV>].recipients` via `config.rs`.
- [x] Print actionable reminder to run `envcrew lock` (or `envcrew lock --env <ENV>`).

## 3. Verification Criteria

- [x] CLI tests verify adding `.pub` files and inline `ssh-ed25519` / `age1` keys into `dev` and `prod` environments and rejecting `age1plugin...` strings.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `src/commands/add.rs` (`run`, `run_in`, `run_in_with_io`), wired `Commands::Add` in `src/lib.rs`, and verified unit + CLI integration tests (`TC-06-02`, `TC-06-03`) with Gate 1 + Gate 2 (`80` tests passing).
* **Next Exact Resume Step:** Feature complete; ready for PR review and merge to `main`.
* **Last Updated:** `2026-12-11`
