# `TASK-17-03` — Harden `PRE_COMMIT_HOOK_BLOCK` for Full `age` Armor & Value-Free `.env*.example` (`src/git.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-17-03` |
| **Parent Feature ID** | [FEAT-17](../features/FEAT-17-local-keys-hook-comment-hardening.md) |
| **Git Branch** | `feat/FEAT-17-local-keys-hook-comment-hardening` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md) |
| **Depends On (Tasks)** | [TASK-16-03](./TASK-16-03-test-docsync-pr.md) |
| **Blocks** | [TASK-17-04](./TASK-17-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.1](../02-PRD.md) \| [04-DESIGN.md §6](../04-DESIGN.md) |

## 1. Objective

Remediate **Finding N7 (Low)** by upgrading `PRE_COMMIT_HOOK_BLOCK` in `src/git.rs` to validate the full ASCII-armor structure of staged `*.enc` files (header + base64 body + footer) and reject staged `*.example` files that contain non-empty variable values.

## 2. Implementation Checklist

- [x] In `PRE_COMMIT_HOOK_BLOCK` (`src/git.rs`):
  - For `*.enc)`: inspect the staged index blob (`git show ":$file"`) with NUL-to-`?` and `\r`-stripping sanitization using POSIX `awk`, requiring line 1 == `-----BEGIN AGE ENCRYPTED FILE-----`, final non-empty line == `-----END AGE ENCRYPTED FILE-----`, at least 1 body line, and every body line matching `^[A-Za-z0-9+/=]+$`.
  - For `*.example)`: inspect the staged index blob and block any assignment matching `^[[:space:]]*(export[[:space:]]+)?[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=[[:space:]]*[^[:space:]#]` (allowing empty `KEY=` and `KEY= # inline comment`).
- [x] Ensure `envcrew init --hook` idempotently upgrades older `v0.1.0`/`v0.2.0` marker blocks to the new hook cleanly.

## 3. Verification Criteria

- [x] Unit & E2E hook tests (`TC-17-03`) verify `BEGIN AGE...` + plaintext `*.enc` and `DB_PASS=hunter2` in `*.example` are blocked (`exit 1`), while valid `*.enc`, `*.enc.sig`, and `*.example` (including `--keep-inline-comments`) pass (`exit 0`).

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Full `age` armor and empty-value checks in `PRE_COMMIT_HOOK_BLOCK`, tested with `gawk`, `mawk` and `busybox awk`. Hook tests in `tests/cli_integration.rs` and `tests/security_audit.rs`.
* **Next Exact Resume Step:** Continue with `TASK-17-04`.
* **Last Updated:** `2026-12-17`
