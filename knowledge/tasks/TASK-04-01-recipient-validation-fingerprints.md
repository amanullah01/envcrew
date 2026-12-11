# `TASK-04-01` — Implement Strict Recipient Validator & SHA-256 Fingerprints (`src/crypto.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-04-01` |
| **Parent Feature ID** | [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Git Branch** | `feat/FEAT-04-age-crypto-engine` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-01-04](./TASK-01-04-test-docsync-pr.md) |
| **Blocks** | [TASK-04-02](./TASK-04-02-age-armored-encryption.md), [TASK-04-04](./TASK-04-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §4.1–4.2](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `CryptoError` (`thiserror`), strict recipient parsing/validation (`INV-SEC-02`: allow only `age1...`, `ssh-ed25519`, and `ssh-rsa`; explicitly reject `age1plugin...`, `ecdsa-*`, `sk-*`, and unknown formats), and OpenSSH-compatible `SHA256:<base64>` public key fingerprint calculation (`sha2` + `base64`).

## 2. Implementation Checklist

- [ ] Create branch `feat/FEAT-04-age-crypto-engine` from `main` (after `FEAT-01` PR is merged).
- [ ] Define `CryptoError` and `ValidatedRecipient` (`Age(age::x25519::Recipient)` | `Ssh(age::ssh::Recipient)`).
- [ ] Implement `parse_recipient(raw: &str) -> Result<ValidatedRecipient, CryptoError>` blocking `age1plugin*`, `ecdsa-*`, and `sk-*`.
- [ ] Implement `compute_fingerprint(raw: &str) -> Result<String, CryptoError>` matching `ssh-keygen -lf` (`SHA256:<unpadded_b64>`).

## 3. Verification Criteria

- [ ] Unit tests confirm `age1`, `ssh-ed25519`, and `ssh-rsa` parse cleanly, `age1plugin*` / `ecdsa-*` / `sk-*` fail with distinct typed errors, and SSH SHA-256 fingerprint matches reference test vector.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Branch `feat/FEAT-04-age-crypto-engine` after `FEAT-01` merge and implement recipient validator & fingerprinting.
* **Last Updated:** `2026-12-11`
