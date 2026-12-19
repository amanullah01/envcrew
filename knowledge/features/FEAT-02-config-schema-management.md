# `FEAT-02` — Configuration Schema & Environment Resolution

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-02` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `Balanced Coding` *(e.g., Gemini Pro / Claude Sonnet — fresh session, no mid-feature switch)* |
| **Git Branch** | `feat/FEAT-02-config-schema` |
| **PR Status** | `MERGED` ([#4](https://github.com/amanullah01/envcrew/pull/4)) |
| **Required Test Cases** | `TC-02-01` .. `TC-02-04` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-01](./FEAT-01-project-scaffold-cli.md) (`TASK-01-04` merged) |
| **Blocks (Features)** | [FEAT-05](./FEAT-05-init-git-guardrails.md), [FEAT-06](./FEAT-06-recipient-management.md), [FEAT-07](./FEAT-07-lock-unlock-commands.md), [FEAT-08](./FEAT-08-drift-checker.md) |
| **Related Specs** | [01-BRD.md §2.1](../01-BRD.md) \| [02-PRD.md §2](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §3](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §2](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Implement `src/config.rs` to parse, validate, mutate, and deterministically serialize `.envcrew.toml` (`version = 1`, `[recipients]`, `[env.<name>]`). Provide clean environment file resolution (`dev` -> `.env` / `.env.enc` / `.env.example`, `<name>` -> `.env.<name>` / `.env.<name>.enc`), LF-normalized serialization using `BTreeMap`, recipient pinning/removal helpers, and typed `ConfigError` (`thiserror`) variants.

---

## 2. Task Breakdown (`FEAT-02`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-02-01` | Define `.envcrew.toml` serde models and deterministic `BTreeMap` layout | `TASK-01-04` (`FEAT-01`) | `TASK-02-02`, `TASK-02-03` | `COMPLETED` | [TASK-02-01-toml-schema-models.md](../tasks/TASK-02-01-toml-schema-models.md) |
| `TASK-02-02` | Implement config load/save, LF output, env file resolution & `ConfigError` | `TASK-02-01` | `TASK-02-03`, `TASK-02-04` | `COMPLETED` | [TASK-02-02-config-io-env-resolution.md](../tasks/TASK-02-02-config-io-env-resolution.md) |
| `TASK-02-03` | Implement recipient lookup, pinning, and single-env / `--all` removal | `TASK-02-02` | `TASK-02-04` | `COMPLETED` | [TASK-02-03-recipient-pin-remove-ops.md](../tasks/TASK-02-03-recipient-pin-remove-ops.md) |
| `TASK-02-04` | Unit tests for `src/config.rs`, knowledge doc sync, and Git PR (`FEAT-02`) | `TASK-02-03` | `FEAT-05`, `FEAT-06`, `FEAT-07`, `FEAT-08` | `COMPLETED` | [TASK-02-04-test-docsync-pr.md](../tasks/TASK-02-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Round-trip parse and serialize tests match the BRD §3.2 `.envcrew.toml` schema verbatim.
- [x] Re-saving `.envcrew.toml` produces byte-for-byte deterministic output with LF (`\n`) line endings.
- [x] Unit tests cover missing file, invalid `version`, unknown `env`, unknown recipient alias, `0` recipients, and `--all` vs single-env removal.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** `TASK-02-01..03` COMPLETED; all tasks COMPLETED; all `TC-02-*` PASSED; merged to `main` via PR #4.
* **PR Link:** [#4](https://github.com/amanullah01/envcrew/pull/4) (merged)
