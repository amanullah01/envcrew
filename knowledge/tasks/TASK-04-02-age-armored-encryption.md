# `TASK-04-02` — Implement Multi-Recipient ASCII-Armored `age` Encryption

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-04-02` |
| **Parent Feature ID** | [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Git Branch** | `feat/FEAT-04-age-crypto-engine` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-04-01](./TASK-04-01-recipient-validation-fingerprints.md) |
| **Blocks** | [TASK-04-03](./TASK-04-03-identity-discovery-decryption.md), [TASK-04-04](./TASK-04-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [04-DESIGN.md §4.3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement in-process multi-recipient encryption in `src/crypto.rs` using `age::Encryptor` and `age::armor::ArmoredWriter` (`Format::AsciiArmor`), normalizing the output ciphertext armor to LF (`\n`) line endings across all OSes.

## 2. Implementation Checklist

- [x] Implement `encrypt_armored(plaintext: &[u8], recipient_keys: &[String]) -> Result<String, CryptoError>`.
- [x] Fail cleanly with `CryptoError::NoRecipients` when `recipient_keys` is empty.
- [x] Validate every recipient via `parse_recipient`, box as `Box<dyn age::Recipient + Send>`, encrypt with ASCII armor, and normalize `\r\n` -> `\n`.

## 3. Verification Criteria

- [x] Encrypted output starts with `-----BEGIN AGE ENCRYPTED FILE-----\n`, ends with `-----END AGE ENCRYPTED FILE-----\n`, and contains zero `\r` bytes.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `encrypt_armored` and `encrypt_armored_for_recipients` in `src/crypto.rs` with strict `INV-SEC-02` validation, `NoRecipients` handling, and LF-normalized ASCII armor (`TC-04-02`).
* **Next Exact Resume Step:** Proceed to `TASK-04-03` (completed on same branch).
* **Last Updated:** `2026-12-11`
