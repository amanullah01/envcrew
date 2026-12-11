# `TASK-04-04` — Ephemeral-Key Round-Trip & Security Rejection Tests, Doc Sync & PR (`FEAT-04`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-04-04` |
| **Parent Feature ID** | [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Git Branch** | `feat/FEAT-04-age-crypto-engine` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-04-03](./TASK-04-03-identity-discovery-decryption.md) |
| **Blocks** | [FEAT-05](../features/FEAT-05-init-git-guardrails.md), [FEAT-06](../features/FEAT-06-recipient-management.md), [FEAT-07](../features/FEAT-07-lock-unlock-commands.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Complete full unit testing of `src/crypto.rs` (ephemeral `age` + SSH key round-trips, multi-recipient encryption, unauthorized key failure, plugin/ECDSA/SK rejection, `0o600` file permissions), sync `knowledge/` docs, and open the Git PR for `FEAT-04` targeting `main`.

## 2. Implementation & Gate Checklist

- [ ] Run `cargo test crypto::` covering `age::x25519::Identity::generate()`, SSH `ed25519`/`rsa` test keys, wrong-key rejection, and `age1plugin` rejection.
- [ ] Audit `src/crypto.rs` against `INV-SEC-01`, `INV-SEC-02`, `INV-SEC-04`, `INV-SEC-05`, and `INV-SEC-08`.
- [ ] Run `cargo fmt --all -- --check` and `cargo clippy --all-targets --all-features -- -D warnings`.
- [ ] Sync `README.md` (`FEAT-04` status & Security/Key Discovery docs), `FEAT-04`, `TASK-04-01..04`, `04-DESIGN.md`, and `OVERVIEW.md`.
- [ ] Push `feat/FEAT-04-age-crypto-engine` and open Git PR targeting `main`.

## 3. Verification Criteria

- [ ] All local checks and multi-OS GitHub Actions CI checks pass.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Run `FEAT-04` security & unit test gate, sync docs, and create PR after `TASK-04-03`.
* **Last Updated:** `2026-12-11`
