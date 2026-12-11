# `TASK-07-02` — Implement `envlock unlock` Command (Identity Chain, Overwrite Guard & `0o600`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-07-02` |
| **Parent Feature ID** | [FEAT-07](../features/FEAT-07-lock-unlock-commands.md) |
| **Git Branch** | `feat/FEAT-07-lock-unlock-commands` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md), [TASK-04-04](./TASK-04-04-test-docsync-pr.md) |
| **Blocks** | [TASK-07-03](./TASK-07-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.5](../01-BRD.md) \| [02-PRD.md §3.5](../02-PRD.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `envlock unlock [--env <ENV>] [--identity <PATH>] [--force]` using the 5-step private identity search hierarchy, secure `rpassword` passphrase prompting, overwrite confirmation when local `.env` differs (unless `--force`), and restrictive `0o600` file permissions on Unix (`INV-SEC-05`).

## 2. Implementation Checklist

- [x] Resolve `[env.<ENV>]` paths from `.envlock.toml` (falling back to standard `.env.enc` -> `.env` conventions if config specifies them).
- [x] Discover private key via `--identity` -> `ENVLOCK_IDENTITY` -> `~/.ssh/id_ed25519` -> `~/.ssh/id_rsa` -> `<CONFIG_DIR>/envlock/key.txt`.
- [x] Decrypt `.env.enc` in memory before touching existing `.env`.
- [x] Warn/prompt before clobbering differing `.env` unless `--force` is set, then write via `crypto::write_secret_file` (`0o600` on Unix).

## 3. Verification Criteria

- [x] CLI tests confirm bit-exact decryption, non-destructive abort on unauthorized key or declined overwrite, `--force` overwrite, and `0o600` Unix mode.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `src/commands/unlock.rs` (`run`, `run_in`, `run_in_with_home`, isolated `run_in_with_env`, `ENVLOCK_IDENTITY` vs explicit `--identity` disambiguation, `IdentityPathParser` in `src/cli.rs`, symlink/repo-boundary guards, in-memory decryption, overwrite guard prompt + `--force`, `crypto::write_secret_file` `0o600`, unit tests) and wired `Commands::Unlock` in `src/lib.rs`. Gate 1 + Gate 2 verified all `88` tests passing.
* **Next Exact Resume Step:** Feature ready for PR to `main` (`TASK-07-03`).
* **Last Updated:** `2026-12-11`
