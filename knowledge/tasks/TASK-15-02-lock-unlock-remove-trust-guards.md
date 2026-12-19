# `TASK-15-02` — Harden `lock`, `unlock`, `remove` & `ssh-rsa` Trust/Safety Guards

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-15-02` |
| **Parent Feature ID** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Git Branch** | `feat/FEAT-15-alias-trust-v2-lock-guards` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Depends On (Tasks)** | [TASK-15-01](./TASK-15-01-alias-bound-trust-store-v2.md) |
| **Blocks** | [TASK-15-03](./TASK-15-03-trust-cli-subcommand.md), [TASK-15-04](./TASK-15-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.1–3.5](../02-PRD.md) \| [04-DESIGN.md §1 & §8](../04-DESIGN.md) |

## 1. Objective

Remediate **Findings N3, N4, N5, N10**, and **N1 path-pin checking** across `lock`, `unlock`, `remove`, `init`, and `add`.

## 2. Implementation Checklist

- [x] **`N4` (`src/cli.rs`, `src/commands/lock.rs`):** Add repeatable `--trust-fingerprint <SHA256:...>` to `Commands::Lock`. Ensure `--yes` **never** auto-approves `New` or `KeyChanged` recipients (failing with an actionable error listing `--trust-fingerprint` or `envcrew trust`).
- [x] **`N3` (`src/commands/lock.rs`):** For `KeyChanged { alias, old_fingerprint, new_fingerprint }`, display a prominent red `KEY CHANGED` block (`was: <old>` / `now: <new>`) and require typing `<alias>` verbatim interactively (unless `--trust-fingerprint <new>` was explicitly passed).
- [x] **`N5` (`src/commands/remove.rs`, `src/commands/lock.rs`):** Have `envcrew remove` call `trust::revoke_trusted_recipient` (`--env` or `--all`). In `envcrew lock`, warn on externally `Removed` recipients and require `[y/N]` confirmation (or `--yes` to acknowledge removal; aborting on non-TTY EOF) before encrypting so leads cannot silently lock themselves out.
- [x] **`N1` Path Pin (`src/commands/unlock.rs`):** Check `trusted.toml` for prior `pinned_file`/`pinned_encrypted` on `(repo, env)`; if previously pinned and changed in `.envcrew.toml`, refuse under `--force` / non-TTY (or warn + confirm interactively), while remaining zero-friction when `(repo, env)` has no prior entry.
- [x] **`N10` (`src/commands/init.rs`, `src/commands/add.rs`):** Emit a non-fatal `stderr` warning when pinning an `ssh-rsa` key (`RUSTSEC-2023-0071`), recommending `ssh-ed25519` or `age1...` and noting planned `v1.0` deprecation.

## 3. Verification Criteria

- [x] Unit & CLI tests (`TC-15-02`) verify `--yes` refusal on untrusted keys, `--trust-fingerprint` approval, `KEY CHANGED` alias-typing confirmation, external removal lockout protection, `remove` trust revocation, `unlock` path-change blocking, and `ssh-rsa` warnings.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `--trust-fingerprint` and 4-gate audit in `src/commands/lock.rs` (`KeyChanged` typed-alias prompt, `New` `[y/N]`/`--yes` refusal, `Removed` lockout warning, `PathChange` guard), `check_pinned_paths` guard in `src/commands/unlock.rs`, trust revocation in `src/commands/remove.rs`, and `ssh-rsa` `RUSTSEC-2023-0071` warnings in `init.rs`/`add.rs` with unit + CLI `TC-15-02` coverage.
* **Next Exact Resume Step:** Proceed to `TASK-15-03` (completed).
* **Last Updated:** `2026-12-17`
