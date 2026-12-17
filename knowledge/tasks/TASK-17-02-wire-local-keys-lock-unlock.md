# `TASK-17-02` — Wire `local_keys` & `--strip-comments` into `lock` and `unlock`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-17-02` |
| **Parent Feature ID** | [FEAT-17](../features/FEAT-17-local-keys-hook-comment-hardening.md) |
| **Git Branch** | `feat/FEAT-17-local-keys-hook-comment-hardening` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md) |
| **Depends On (Tasks)** | [TASK-17-01](./TASK-17-01-local-keys-strict-example-parser.md) |
| **Blocks** | [TASK-17-04](./TASK-17-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.4 & §3.5](../02-PRD.md) \| [04-DESIGN.md §1 & §3](../04-DESIGN.md) |

## 1. Objective

Wire `local_keys` (`F1`) and `--strip-comments` / `strict_example` (`N8`) into `src/cli.rs`, `src/commands/lock.rs`, and `src/commands/unlock.rs`.

## 2. Implementation Checklist

- [ ] Add `--strip-comments` to `Commands::Lock` in `src/cli.rs`.
- [ ] In `src/commands/lock.rs`:
  - Generate `.env.example` with all keys (including `local_keys` as empty `KEY=`) so `envlock check --ci` stays 100% consistent, honoring `strip_comments || profile.strict_example`.
  - When `profile.local_keys` is non-empty, strip `local_keys` via `env_parser::strip_local_keys_for_encryption` into a `Zeroizing<String>` buffer before calling `crypto::encrypt_armored`, and display the excluded key names on `stdout`.
- [ ] In `src/commands/unlock.rs`:
  - When `profile.local_keys` is non-empty, merge decrypted shared keys with any existing `local_keys` in `paths.file` inside a `Zeroizing<String>` buffer.
  - Compare `existing` against the merged output so local-only DB value edits do not trigger overwrite prompts; write atomically via `crypto::write_secret_file` and print a `stderr` note listing any missing `local_keys` that were initialized empty (`KEY=`).

## 3. Verification Criteria

- [ ] CLI tests (`TC-17-01`, `TC-17-02`) verify `local_keys` never enter `.env.enc`, survive `unlock` intact, avoid false overwrite prompts, and `--strip-comments` omits prose comments from `.env.example`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Complete `TASK-17-01` first.
* **Last Updated:** `2026-12-15`
