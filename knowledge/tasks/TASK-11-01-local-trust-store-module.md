# `TASK-11-01` — Implement `src/trust.rs` Local Fingerprint Trust Store (`trusted.toml`, `0o600` Atomic I/O)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-11-01` |
| **Parent Feature ID** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md) |
| **Git Branch** | `feat/FEAT-11-local-recipient-trust-store` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Depends On (Tasks)** | [TASK-10-03](./TASK-10-03-test-docsync-pr.md) |
| **Blocks** | [TASK-11-02](./TASK-11-02-wire-trust-init-add-lock.md), [TASK-11-03](./TASK-11-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §4](../04-DESIGN.md) |

## 1. Objective

Create `src/trust.rs` to store locally approved recipient SHA-256 fingerprints outside the Git repository at `<config_dir>/envlock/trusted.toml` (`Finding 1 [High]`), keyed by canonical repository root path and environment name.

## 2. Implementation Checklist

- [x] Implement `src/trust.rs` with deterministic `BTreeMap`/`BTreeSet` serialization, `TrustError` (`thiserror`), canonical repo-path normalization, `find_untrusted_recipients`, and `record_trusted_recipients`.
- [x] Enforce `0o600` atomic file writes (`create_new(true)` + `sync_all` + `rename`) and refuse symlinks on `trusted.toml`.
- [x] Accept explicit `config_dir: Option<&Path>` in all APIs so tests remain 100% isolated.

## 3. Verification Criteria

- [x] Unit tests verify empty store, incremental approval, swapped-key detection, and `0o600` permissions on Unix.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** `src/trust.rs` (store, `0600` atomic writes, symlink refusal) and `pub mod trust;` in `src/lib.rs`; `TC-11-01` passing.
* **Next Exact Resume Step:** Done. Continue with `TASK-11-02`.
* **Last Updated:** `2026-12-12`
