# `FEAT-06` — GitHub Key Fetcher & Recipient Management (`add` / `remove`)

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-06` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `Balanced Coding` *(e.g., Gemini Pro / Claude Sonnet — fresh session, no mid-feature switch)* |
| **Git Branch** | `feat/FEAT-06-recipient-management` |
| **PR Status** | `NOT_CREATED` (Target: `main`) |
| **Required Test Cases** | `TC-06-01` .. `TC-06-04` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-02](./FEAT-02-config-schema-management.md) (`TASK-02-04`), [FEAT-04](./FEAT-04-age-crypto-engine.md) (`TASK-04-04`) |
| **Blocks (Features)** | [FEAT-09](./FEAT-09-e2e-quality-release-docs.md) |
| **Related Specs** | [01-BRD.md §2.1.2–3, §4](../01-BRD.md) \| [02-PRD.md §3.2–3.3](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §5](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Implement `src/github.rs` (the **only** network-capable module in `envcrew` — `INV-SEC-03`, `INV-SEC-07`) using `reqwest` (`blocking` + `rustls-tls`) to fetch `https://github.com/<username>.keys`, filter for `age`-compatible SSH keys (`ssh-ed25519` and `ssh-rsa`), skip `ecdsa-*` / `sk-*` with informative notices, and compute SHA-256 fingerprints. Wire `envcrew add <TARGET> [--env <ENV>] [--name <ALIAS>] [--yes]` (supporting `@username`, `.pub` file paths, and inline `ssh-*`/`age1...` keys with TOFU confirmation and key pinning in `.envcrew.toml`) and `envcrew remove <ALIAS> [--env <ENV>] [--all]` (with the mandatory yellow/red re-lock and secret-rotation security warning).

---

## 2. Task Breakdown (`FEAT-06`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-06-01` | Implement pure-Rust `rustls` GitHub key fetcher, filter & fingerprint display (`src/github.rs`) | `TASK-02-04`, `TASK-04-04` | `TASK-06-02` | `COMPLETED` | [TASK-06-01-github-keys-fetcher.md](../tasks/TASK-06-01-github-keys-fetcher.md) |
| `TASK-06-02` | Implement `envcrew add` handler (`@username`, `.pub`, raw key, TOFU prompt, `--yes`, `--name`) | `TASK-06-01` | `TASK-06-04` | `COMPLETED` | [TASK-06-02-add-command-tofu.md](../tasks/TASK-06-02-add-command-tofu.md) |
| `TASK-06-03` | Implement `envcrew remove` handler (`--env`, `--all`) with mandatory security warning | `TASK-02-04` | `TASK-06-04` | `COMPLETED` | [TASK-06-03-remove-command-warnings.md](../tasks/TASK-06-03-remove-command-warnings.md) |
| `TASK-06-04` | Unit & CLI tests for `github.rs`, `add`, and `remove`, doc sync & Git PR (`FEAT-06`) | `TASK-06-02`, `TASK-06-03` | `FEAT-09` | `COMPLETED` | [TASK-06-04-test-docsync-pr.md](../tasks/TASK-06-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] GitHub key parser unit tests verify `ssh-ed25519` and `ssh-rsa` acceptance and emit clear skip notices for `ecdsa-*` and `sk-*` keys.
- [x] GitHub username validation rejects malformed / path-traversal handles (e.g., `../`, query strings).
- [x] `envcrew add` pins exact key strings into `.envcrew.toml` `[recipients]` + `[env.<ENV>].recipients` and prints reminder to run `envcrew lock`.
- [x] `envcrew remove` removes recipient cleanly (`--env` and `--all`) and always outputs the mandatory two-part warning (re-`lock` + rotate historical credentials).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** `FEAT-06` (`TASK-06-01..04`) complete; Gate 1 + Gate 2 verified all `80` tests passing (`TC-06-01..04` `PASSED`), living docs synced, and PR ready to open against `main`.
* **PR Link:** _Pending_
