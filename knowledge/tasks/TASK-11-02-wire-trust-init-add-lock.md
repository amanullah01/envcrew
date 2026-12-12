# `TASK-11-02` — Wire Trust Seeding in `init`/`add`, Recipient Fingerprint Audit & `--yes` Prompt in `lock`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-11-02` |
| **Parent Feature ID** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md) |
| **Git Branch** | `feat/FEAT-11-local-recipient-trust-store` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md) |
| **Depends On (Tasks)** | [TASK-11-01](./TASK-11-01-local-trust-store-module.md) |
| **Blocks** | [TASK-11-03](./TASK-11-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Integrate `src/trust.rs` across `init`, `add`, and `lock`, add `--yes` (`-y`) to `envlock lock`, and ensure `envlock lock` always prints every recipient alias and `SHA256:...` fingerprint (`Finding 1 [High]`).

## 2. Implementation Checklist

- [x] Add `--yes` (`-y`) flag to `Commands::Lock` in `src/cli.rs`.
- [x] Record approved recipient fingerprints into `trusted.toml` during `envlock init` and `envlock add` (injecting `config_dir`).
- [x] Update `commands::lock` to print all `(alias, fingerprint)` entries, detect untrusted fingerprints against `trusted.toml`, prompt `[y/N]` (aborting on decline or EOF unless `--yes` is passed), and persist newly approved fingerprints after successful encryption.

## 3. Verification Criteria

- [x] Normal `init` -> `add` -> `lock` workflow succeeds without redundant prompts; externally injected `.envlock.toml` recipient triggers warning + confirmation gate.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** `--yes` flag, `src/lib.rs` dispatch, trust seeding in `init`/`add`, recipient audit and `[y/N]` gate in `lock`.
* **Next Exact Resume Step:** Done. Continue with `TASK-11-03`.
* **Last Updated:** `2026-12-12`
