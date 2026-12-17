# `TASK-15-01` — Upgrade `src/trust.rs` to Alias-Bound Schema v2 with v1 Migration, Diffing & Revocation

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-15-01` |
| **Parent Feature ID** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Git Branch** | `feat/FEAT-15-alias-trust-v2-lock-guards` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Depends On (Tasks)** | [TASK-14-03](./TASK-14-03-test-docsync-pr.md) |
| **Blocks** | [TASK-15-02](./TASK-15-02-lock-unlock-remove-trust-guards.md), [TASK-15-03](./TASK-15-03-trust-cli-subcommand.md), [TASK-15-04](./TASK-15-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §8](../04-DESIGN.md) |

## 1. Objective

Upgrade `<config_dir>/envlock/trusted.toml` (`src/trust.rs`) to schema `version = 2` binding `alias -> SHA256:...` fingerprints, pinned `(file, encrypted)` relative paths (`N1` server defense-in-depth), and signer policy fields per `(canonical_repo_key, env)`, while seamlessly migrating legacy `version = 1` flat fingerprint sets (`N3`, `N5`).

## 2. Implementation Checklist

- [x] Bump `CURRENT_TRUST_STORE_VERSION` to `2` with `EnvTrustRecord { recipients: BTreeMap<String, String>, legacy_fingerprints: BTreeSet<String> (transient/migrated), pinned_file: Option<PathBuf>, pinned_encrypted: Option<PathBuf>, allowed_signers: BTreeSet<String>, require_signature: bool }`.
- [x] Implement lossless `version = 1` -> `version = 2` migration inside `TrustStore::from_toml_str` so `v0.2.0` `trusted.toml` files load without error and upgrade cleanly on next save.
- [x] Implement `audit_env_trust(repo_root, env, current_recipients, current_paths, config_dir) -> Result<TrustAuditReport, TrustError>` classifying recipient diffs into `Unchanged`, `New { alias, fingerprint }`, `KeyChanged { alias, old_fingerprint, new_fingerprint }`, and `Removed { alias, old_fingerprint }`, plus `PathChange` detection when `pinned_file`/`pinned_encrypted` already exist and differ.
- [x] Implement `record_trusted_env(...)` (replacing old alias fingerprints on approved rotation and pruning approved removals) and `revoke_trusted_recipient(repo_root, alias, env_opt, config_dir)`.

## 3. Verification Criteria

- [x] Unit tests (`TC-15-01`) verify v1 migration, `New` vs `KeyChanged` vs `Removed` classification, path-change detection, `revoke_trusted_recipient`, and `0o600` atomic symlink-safe persistence.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Upgraded `src/trust.rs` to schema `version = 2` with seamless `v1` migration, alias-bound recipient diffs (`Unchanged`, `New`, `KeyChanged`, `Removed`), `PathChange` detection (`check_pinned_paths`, `normalize_rel_path`), `record_trusted_env`, `upsert_trusted_env`, `revoke_trusted_recipient[_with_fingerprint]`, and `TC-15-01` unit tests (`0o600` atomic writes, symlink refusal).
* **Next Exact Resume Step:** Proceed to `TASK-15-02` (completed).
* **Last Updated:** `2026-12-17`
