# `TASK-02-02` — Implement Config Load/Save, LF Output, Env Resolution & `ConfigError`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-02-02` |
| **Parent Feature ID** | [FEAT-02](../features/FEAT-02-config-schema-management.md) |
| **Git Branch** | `feat/FEAT-02-config-schema` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-02-01](./TASK-02-01-toml-schema-models.md) |
| **Blocks** | [TASK-02-03](./TASK-02-03-recipient-pin-remove-ops.md), [TASK-02-04](./TASK-02-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [04-DESIGN.md §2.2–2.3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement typed `ConfigError` (`thiserror`), disk load/save helpers normalizing output line endings to LF (`\n`), schema `version == 1` enforcement, and environment path resolution relative to a repository directory.

## 2. Implementation Checklist

- [x] Define `ConfigError` enum (`NotFound`, `UnsupportedVersion`, `EnvironmentNotFound`, `UnknownRecipientAlias`, `NoRecipientsConfigured`, `ParseError`, `SerializeError`, `Io`).
- [x] Implement `EnvlockConfig::load_from_dir(repo_root: &Path)` and `EnvlockConfig::save_to_dir(repo_root: &Path)` with LF normalization.
- [x] Implement `resolve_env_profile(env: &str)` returning resolved `file`, `encrypted`, and `example` paths.

## 3. Verification Criteria

- [x] Unit tests cover missing `.envlock.toml`, invalid `version = 99`, CRLF input config, and LF-only saved config bytes.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `ConfigError`, `load_from_dir`/`save_to_dir` (LF-only), `from_toml_str`/`to_toml_string`, `resolve_env_profile`, version probe + path/env-name validation; tests pass.
* **Next Exact Resume Step:** Start `TASK-02-03`.
* **Last Updated:** `2026-12-11`
