# `FEAT-07` — Secret Lock & Unlock Commands (`lock` / `unlock`)

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-07` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `Balanced Coding` *(e.g., Gemini Pro / Claude Sonnet — fresh session, no mid-feature switch)* |
| **Git Branch** | `feat/FEAT-07-lock-unlock-commands` |
| **PR Status** | `NOT_CREATED` (Target: `main`) |
| **Required Test Cases** | `TC-07-01` .. `TC-07-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-02](./FEAT-02-config-schema-management.md) (`TASK-02-04`), [FEAT-03](./FEAT-03-lossless-env-parser.md) (`TASK-03-03`), [FEAT-04](./FEAT-04-age-crypto-engine.md) (`TASK-04-04`) |
| **Blocks (Features)** | [FEAT-09](./FEAT-09-e2e-quality-release-docs.md) |
| **Related Specs** | [01-BRD.md §2.1.4–5, §4](../01-BRD.md) \| [02-PRD.md §3.4–3.5](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4–5](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §2–4](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Implement the core cryptographic CLI workflows:
1. `envcrew lock [--env <ENV>]`: Resolve pinned recipients strictly offline from `.envcrew.toml` (fail cleanly if `0` recipients), encrypt `.env` (or `.env.<env>`) into LF-normalized ASCII-armored `.env.enc`, and automatically synchronize a lossless, LF-normalized, value-stripped `.env.example`.
2. `envcrew unlock [--env <ENV>] [--identity <PATH>] [--force]`: Discover the user's private key via the 5-step priority hierarchy, prompt securely via `rpassword` if encrypted, warn before overwriting modified local `.env` unless `--force` is passed, and write decrypted `.env` with `0o600` Unix permissions.

---

## 2. Task Breakdown (`FEAT-07`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-07-01` | Implement `envcrew lock` command (offline pinned-key encryption & `.env.example` auto-sync) | `TASK-02-04`, `TASK-03-03`, `TASK-04-04` | `TASK-07-03` | `COMPLETED` | [TASK-07-01-lock-command-handler.md](../tasks/TASK-07-01-lock-command-handler.md) |
| `TASK-07-02` | Implement `envcrew unlock` command (identity chain, overwrite guard, `--force`, `0o600`) | `TASK-02-04`, `TASK-04-04` | `TASK-07-03` | `COMPLETED` | [TASK-07-02-unlock-command-handler.md](../tasks/TASK-07-02-unlock-command-handler.md) |
| `TASK-07-03` | Feature tests for `lock`/`unlock` across `dev` & named envs, doc sync & Git PR (`FEAT-07`) | `TASK-07-01`, `TASK-07-02` | `FEAT-09` | `COMPLETED` | [TASK-07-03-test-docsync-pr.md](../tasks/TASK-07-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] `envcrew lock` fails cleanly with actionable message when `0` recipients are configured.
- [x] `envcrew lock` makes zero network requests (`INV-SEC-03`), writes LF-only ASCII-armored `.env.enc`, and syncs LF-only `.env.example` without secret values.
- [x] `envcrew unlock` decrypts bit-for-bit identical `.env` content across all 5 identity resolution paths (`--identity`, `ENVCREW_IDENTITY`, `~/.ssh/id_ed25519`, `id_rsa`, `config/envcrew/key.txt`), protects modified local `.env` unless `--force`, and enforces `0o600` on Unix.
- [x] Multi-environment workflows (`--env prod` -> `.env.prod` / `.env.prod.enc`) pass full tests.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** `FEAT-07` (`TASK-07-01..03`) completed and verified (`88` tests passing across Gate 1 & Gate 2); PR ready to open targeting `main`.
* **PR Link:** _Pending_
