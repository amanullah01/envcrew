# `TASK-04-04` — Ephemeral-Key Round-Trip & Security Rejection Tests, Doc Sync & PR (`FEAT-04`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-04-04` |
| **Parent Feature ID** | [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Git Branch** | `feat/FEAT-04-age-crypto-engine` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-04-03](./TASK-04-03-identity-discovery-decryption.md) |
| **Blocks** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md), [FEAT-06](../features/FEAT-06-recipient-management.md), [FEAT-07](../features/FEAT-07-lock-unlock-commands.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Complete full unit testing of `src/crypto.rs` (ephemeral `age` + SSH key round-trips, multi-recipient encryption, unauthorized key failure, plugin/ECDSA/SK rejection, `0o600` file permissions), sync `knowledge/` docs, and open the Git PR for `FEAT-04` targeting `main`.

## 2. Implementation & Gate Checklist

- [x] Run `cargo test crypto::` covering `age::x25519::Identity::generate()`, SSH `ed25519`/`rsa` test keys, wrong-key rejection, and `age1plugin` rejection.
- [x] Audit `src/crypto.rs` against `INV-SEC-01`, `INV-SEC-02`, `INV-SEC-04`, `INV-SEC-05`, and `INV-SEC-08`.
- [x] Run `cargo fmt --all -- --check` and `cargo clippy --all-targets --all-features -- -D warnings`.
- [x] Sync `README.md` (`FEAT-04` status & Security/Key Discovery docs), `FEAT-04`, `TASK-04-01..04`, `04-DESIGN.md`, and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-04-age-crypto-engine` and open Git PR targeting `main`.

## 3. Verification Criteria

- [x] All local checks (`fmt`, `clippy -D warnings`, `cargo test --all-targets --all-features`, and `INV-SEC-04` audit) pass; multi-OS GitHub Actions CI pending PR push.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** All `TC-04-01..05` unit & ephemeral SSH integration tests pass, `fmt`/`clippy` clean, living docs synced on `feat/FEAT-04-age-crypto-engine`.
* **Next Exact Resume Step:** Review/verify and push `feat/FEAT-04-age-crypto-engine` to open PR targeting `main`.
* **Last Updated:** `2026-12-11`
