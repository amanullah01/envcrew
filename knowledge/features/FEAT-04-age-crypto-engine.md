# `FEAT-04` — Audited `age` Cryptography & Key Validation Engine

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-04` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking — fresh session)* |
| **Git Branch** | `feat/FEAT-04-age-crypto-engine` |
| **PR Status** | `OPEN` ([#6](https://github.com/amanullah01/envlock/pull/6), Target: `main`) |
| **Required Test Cases** | `TC-04-01` .. `TC-04-05` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-01](./FEAT-01-project-scaffold-cli.md) (`TASK-01-04` merged) |
| **Blocks (Features)** | [FEAT-05](./FEAT-05-init-git-guardrails.md), [FEAT-06](./FEAT-06-recipient-management.md), [FEAT-07](./FEAT-07-lock-unlock-commands.md) |
| **Related Specs** | [01-BRD.md §2.1, §4](../01-BRD.md) \| [02-PRD.md §3.2, §3.4, §3.5](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4–5](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §4](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Implement `src/crypto.rs` exclusively using the audited `age` crate (`ssh` + `armor` features) in-process (`INV-SEC-01`, `INV-SEC-04`). Enforce strict recipient allowlisting (`age1...`, `ssh-ed25519`, `ssh-rsa` only; reject `age1plugin...`, `ecdsa-*`, `sk-*` — `INV-SEC-02`), compute `SHA256:<base64>` public key fingerprints, perform multi-recipient ASCII-armored encryption with LF line endings, resolve private keys via the 5-step discovery chain with `rpassword` passphrase support, and write decrypted `.env` files with `0o600` permissions on Unix (`INV-SEC-05`).

---

## 2. Task Breakdown (`FEAT-04`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-04-01` | Implement strict recipient validator (`age1`, `ssh-ed25519`, `ssh-rsa`) & SHA-256 fingerprints | `TASK-01-04` (`FEAT-01`) | `TASK-04-02`, `TASK-04-04` | `COMPLETED` | [TASK-04-01-recipient-validation-fingerprints.md](../tasks/TASK-04-01-recipient-validation-fingerprints.md) |
| `TASK-04-02` | Implement multi-recipient ASCII-armored `age` encryption with LF normalization | `TASK-04-01` | `TASK-04-03`, `TASK-04-04` | `COMPLETED` | [TASK-04-02-age-armored-encryption.md](../tasks/TASK-04-02-age-armored-encryption.md) |
| `TASK-04-03` | Implement 5-step identity discovery, `rpassword` prompt, decryption & Unix `0o600` writer | `TASK-04-02` | `TASK-04-04` | `COMPLETED` | [TASK-04-03-identity-discovery-decryption.md](../tasks/TASK-04-03-identity-discovery-decryption.md) |
| `TASK-04-04` | Ephemeral-key round-trip & security rejection unit tests, doc sync, and Git PR (`FEAT-04`) | `TASK-04-03` | `FEAT-05`, `FEAT-06`, `FEAT-07` | `COMPLETED` | [TASK-04-04-test-docsync-pr.md](../tasks/TASK-04-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Round-trip encrypt/decrypt unit tests pass with freshly generated ephemeral `age` (`x25519`) and SSH (`ed25519` / `rsa`) keys.
- [x] Unauthorized private key decryption fails cleanly without leaking plaintext.
- [x] `age1plugin...`, `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com`, and malformed strings are explicitly rejected.
- [x] SHA-256 SSH fingerprint output matches OpenSSH standard `SHA256:<unpadded-base64>`.
- [x] Unix `#[cfg(unix)]` test verifies decrypted file permissions equal `0o600`.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** `COMPLETED` on branch `feat/FEAT-04-age-crypto-engine` (`TC-04-01..05` all passing; `fmt`, `clippy`, and `cargo test` green). Ready for PR to `main`.
* **PR Link:** [#6](https://github.com/amanullah01/envlock/pull/6)
