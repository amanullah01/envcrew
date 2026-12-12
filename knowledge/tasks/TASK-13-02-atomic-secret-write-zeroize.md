# `TASK-13-02` — Harden `write_secret_file` (Atomic `.envlock-tmp`, `0o600`) & `zeroize::Zeroizing` Buffers

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-13-02` |
| **Parent Feature ID** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Git Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md), [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Depends On (Tasks)** | [TASK-11-03](./TASK-11-03-test-docsync-pr.md), [TASK-12-03](./TASK-12-03-test-docsync-pr.md) |
| **Blocks** | [TASK-13-04](./TASK-13-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §4](../04-DESIGN.md) |

## 1. Objective

Harden local secret file writing against crash-truncation and symlink races, and wipe decrypted plaintext and passphrase buffers on drop (`Finding 7 [Low]`).

## 2. Implementation Checklist

- [ ] Add `zeroize = "1"` to `Cargo.toml` (already present in `Cargo.lock`).
- [ ] Update `crypto::write_secret_file` to write to `<filename>.envlock-tmp` (which matches `.env.*` in `.gitignore`) using `OpenOptions::new().write(true).create_new(true)` (`0o600` on Unix; `O_CREAT | O_EXCL` never follows symlinks), `sync_all()`, and `fs::rename`, while keeping symlink rejection on `path`.
- [ ] Wrap decrypted plaintext buffers (`Zeroizing<Vec<u8>>`) and interactive passphrase buffers (`Zeroizing<String>`) across `crypto.rs`, `lock.rs`, and `unlock.rs`.

## 3. Verification Criteria

- [ ] `TC-13-02` confirms atomic `0o600` replacement, symlink refusal, zero leftover `.envlock-tmp` files, and clean compilation across Unix and Windows without `unsafe`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** `None`
* **Next Exact Resume Step:** Start after `TASK-13-01`.
* **Last Updated:** `2026-12-12`
