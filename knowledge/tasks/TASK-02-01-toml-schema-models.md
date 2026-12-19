# `TASK-02-01` — Define `.envcrew.toml` Serde Models & Deterministic `BTreeMap` Layout

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-02-01` |
| **Parent Feature ID** | [FEAT-02](../features/FEAT-02-config-schema-management.md) |
| **Git Branch** | `feat/FEAT-02-config-schema` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-01-04](./TASK-01-04-test-docsync-pr.md) |
| **Blocks** | [TASK-02-02](./TASK-02-02-config-io-env-resolution.md), [TASK-02-03](./TASK-02-03-recipient-pin-remove-ops.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §3.2](../01-BRD.md) \| [04-DESIGN.md §2](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Define `EnvcrewConfig` and `EnvProfile` serde models in `src/config.rs` using `BTreeMap` so `.envcrew.toml` deserializes the BRD §3.2 schema and always serializes keys in deterministic order.

## 2. Implementation Checklist

- [x] Create branch `feat/FEAT-02-config-schema` from `main` (after `FEAT-01` PR is merged).
- [x] Define `CURRENT_SCHEMA_VERSION = 1`, `CONFIG_FILE_NAME = ".envcrew.toml"`, `EnvcrewConfig`, and `EnvProfile`.
- [x] Implement default `EnvProfile::for_env(env_name: &str)` mapping `dev` -> `.env`/`.env.enc`/`.env.example` and `<name>` -> `.env.<name>`/`.env.<name>.enc`.

## 3. Verification Criteria

- [x] Unit test confirms deserializing and re-serializing the BRD §3.2 TOML produces valid, deterministic TOML.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `EnvcrewConfig`/`EnvProfile`, constants and `EnvProfile::for_env` in `src/config.rs`; BRD §3.2 round-trip test passes.
* **Next Exact Resume Step:** Start `TASK-02-02`.
* **Last Updated:** `2026-12-11`
