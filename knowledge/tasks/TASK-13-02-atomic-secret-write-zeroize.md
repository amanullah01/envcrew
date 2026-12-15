# `TASK-13-02` — Harden `write_secret_file` (Atomic `.envlock-tmp`, `0o600`) & `zeroize::Zeroizing` Buffers

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-13-02` |
| **Parent Feature ID** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Git Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md), [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Depends On (Tasks)** | [TASK-11-03](./TASK-11-03-test-docsync-pr.md), [TASK-12-03](./TASK-12-03-test-docsync-pr.md) |
| **Blocks** | [TASK-13-04](./TASK-13-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §4](../04-DESIGN.md) |

## 1. Objective

Harden local secret file writing against crash-truncation and symlink races, and wipe decrypted plaintext and passphrase buffers on drop (`Finding 7 [Low]`).

## 2. Implementation Checklist

- [x] Add `zeroize = "1"` to `Cargo.toml` (already present in `Cargo.lock`).
- [x] Update `crypto::write_secret_file` to write to `<filename>.envlock-tmp` (which matches `.env.*` in `.gitignore`) using `OpenOptions::new().write(true).create_new(true)` (`0o600` on Unix; `O_CREAT | O_EXCL` never follows symlinks), `sync_all()`, and `fs::rename`, while keeping symlink rejection on `path`.
- [x] Wrap decrypted plaintext buffers (`Zeroizing<Vec<u8>>`) and interactive passphrase buffers (`Zeroizing<String>`) across `crypto.rs`, `lock.rs`, and `unlock.rs`.

## 3. Verification Criteria

- [x] `TC-13-02` confirms atomic `0o600` replacement, symlink refusal, zero leftover `.envlock-tmp` files, and clean compilation across Unix and Windows without `unsafe`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added `zeroize = "1"` in `Cargo.toml`/`Cargo.lock`; implemented atomic symlink-safe `.envlock-tmp` `write_secret_file` (`create_new`, `0o600`, `sync_all`, `rename`) and `Zeroizing` plaintext/key/passphrase wrappers across `src/crypto.rs`, `src/commands/lock.rs`, and `src/commands/unlock.rs` plus `TC-13-02` unit tests.
* **Next Exact Resume Step:** Proceed to `TASK-13-03` / `TASK-13-04`.
* **Last Updated:** `2026-12-15`
