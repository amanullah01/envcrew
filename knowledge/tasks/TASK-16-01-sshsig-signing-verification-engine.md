# `TASK-16-01` — Implement Pure-Rust OpenSSH `SSHSIG` Detached Signing & Verification Engine (`src/signing.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-16-01` |
| **Parent Feature ID** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md) |
| **Git Branch** | `feat/FEAT-16-sshsig-ciphertext-signing` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Depends On (Tasks)** | [TASK-15-04](./TASK-15-04-test-docsync-pr.md) |
| **Blocks** | [TASK-16-02](./TASK-16-02-wire-signed-lock-unlock-guardrails.md), [TASK-16-03](./TASK-16-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §2 & §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §10](../04-DESIGN.md) |

## 1. Objective

Implement `src/signing.rs` using the audited RustCrypto `ssh-key` crate (`features = ["ed25519", "encryption", "std"]`) to create and verify OpenSSH `SSHSIG` detached signatures bound to environment namespace `envlock-v1:<env>` (`Finding N2 [High]`, `INV-SEC-01`, `INV-SEC-04`).

## 2. Implementation Checklist

- [ ] Add `ssh-key` (`ed25519`, `encryption`, `std` features) to `Cargo.toml` and update `tests/security_audit.rs` (`TC-09-04`) to validate `ssh-key` alongside `age`.
- [ ] Implement `src/signing.rs` (`pub mod signing;` in `src/lib.rs`) with `SigningError` (`thiserror`):
  - Load `ssh-ed25519` OpenSSH private key (supporting passphrase decryption via `Zeroizing<String>` callback; reporting an actionable error if the user supplies an `age1...` X25519 or `ssh-rsa` key for signing).
  - Compute the signer's OpenSSH `SHA256:<unpadded_b64>` public-key fingerprint (`crypto::compute_fingerprint` bit-identical).
  - Produce LF-normalized `-----BEGIN SSH SIGNATURE-----` .. `-----END SSH SIGNATURE-----` over `ciphertext: &[u8]` using `HashAlg::Sha512` and namespace `format!("envlock-v1:{env_name}")`.
  - Verify a detached `SSHSIG` signature against `ciphertext`, `envlock-v1:{env_name}`, and a non-empty `allowed_signers: &BTreeSet<String>` fingerprint set, returning the verified signer's `SHA256:...` fingerprint.

## 3. Verification Criteria

- [ ] Unit tests (`TC-16-01`) verify unencrypted & encrypted `ssh-ed25519` signing, tampered-ciphertext rejection, untrusted-signer rejection, and cross-environment (`staging` -> `prod`) replay rejection.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** After `FEAT-15` merges to `main`, checkout `feat/FEAT-16-sshsig-ciphertext-signing` and implement `src/signing.rs`.
* **Last Updated:** `2026-12-15`
