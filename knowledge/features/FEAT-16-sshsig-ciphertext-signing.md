# `FEAT-16` — OpenSSH `SSHSIG` Ciphertext Signing & Sender Verification

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-16` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)* |
| **Git Branch** | `feat/FEAT-16-sshsig-ciphertext-signing` |
| **PR Status** | `MERGED` ([#37](https://github.com/amanullah01/envlock/pull/37)) |
| **Required Test Cases** | `TC-16-01` .. `TC-16-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-15](./FEAT-15-alias-trust-v2-lock-guards.md) |
| **Blocks (Features)** | [FEAT-17](./FEAT-17-local-keys-hook-comment-hardening.md) |
| **Related Specs** | [01-BRD.md §6](../01-BRD.md) \| [02-PRD.md §3.4–3.7](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §2 & §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §10](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Remediate **Finding N2 (High)** from the `v0.2.0` security review (`Wave 8` / `v0.3.0`):

1. **Pure-Rust OpenSSH `SSHSIG` Detached Signing & Verification (`src/signing.rs`, `INV-SEC-01`, `INV-SEC-04`):**
   * Use the audited RustCrypto `ssh-key` crate (`features = ["ed25519", "encryption", "std"]`, pure Rust, zero OpenSSL, zero shelling out) to produce and verify standard OpenSSH `SSHSIG` detached signatures (`<encrypted>.sig`, e.g., `.env.prod.enc.sig`).
   * Bind the environment name into the `SSHSIG` namespace (`envlock-v1:<env>`) so a valid signed `.env.staging.enc` + `.sig` can **never** be replayed as `.env.prod.enc` + `.sig`.
2. **Backward-Compatible Opt-In `lock --sign` & Out-of-Repo `unlock` Policy Enforcement:**
   * Keep default `envlock lock` zero-private-key for non-signed environments; trigger detached signing when `--sign` is passed or `sign = true` is configured on `[env.<name>]` in `.envlock.toml` (verifying the signer key's `SHA256:...` fingerprint belongs to the environment's recipients).
   * Support **both** stateless CI/server verification (`envlock unlock --verify-signer <SHA256:...>` repeatable flag and `ENVLOCK_ALLOWED_SIGNERS` comma-separated env var) **and** stateful out-of-repo policy (`allowed_signers` + `require_signature` in `<config_dir>/envlock/trusted.toml`, configurable via `envlock trust --require-signature --allow-signer <ALIAS_OR_FP>`).
   * Update `REQUIRED_GITIGNORE_PATTERNS` (`!.env.enc.sig`, `!.env.*.enc.sig`), `PRE_COMMIT_HOOK_BLOCK` (`*.enc.sig` `SSHSIG` armor check), and `.github/workflows/ci.yml` `.env` guardrail so `.enc.sig` files are cleanly tracked and validated in Git.

---

## 2. Task Breakdown (`FEAT-16`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-16-01` | Implement pure-Rust `SSHSIG` detached signing & verification engine (`Cargo.toml`, `src/signing.rs`) | `TASK-15-04` (`FEAT-15`) | `TASK-16-02`, `TASK-16-03` | `COMPLETED` | [TASK-16-01-sshsig-signing-verification-engine.md](../tasks/TASK-16-01-sshsig-signing-verification-engine.md) |
| `TASK-16-02` | Wire opt-in signing in `config`/`lock`/`git`/`ci.yml` and sender verification in `unlock`/`trust` | `TASK-16-01` | `TASK-16-03` | `COMPLETED` | [TASK-16-02-wire-signed-lock-unlock-guardrails.md](../tasks/TASK-16-02-wire-signed-lock-unlock-guardrails.md) |
| `TASK-16-03` | Forged-ciphertext & cross-env replay tests (`TC-16-01..03`), doc sync & Git PR (`FEAT-16`) | `TASK-16-01`, `TASK-16-02` | `FEAT-17` | `COMPLETED` | [TASK-16-03-test-docsync-pr.md](../tasks/TASK-16-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] `SSHSIG` signatures created with `ssh-ed25519` (unencrypted and passphrase-protected) verify cleanly and reject tampered ciphertext, unauthorized signers, missing `.sig` files, and cross-environment (`staging` -> `prod`) replay (`TC-16-01`, `TC-16-03`).
- [x] Production server / CI `unlock` rejects `.env.prod.enc` forged by an unauthorized repo pusher even when the attacker edits `.envlock.toml` to `sign = false` and deletes `.env.prod.enc.sig` (`TC-16-02`, `TC-16-03`).
- [x] Default unsigned `envlock lock` workflows remain 100% zero-private-key with zero regressions across `TC-01-01`..`TC-15-04`.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** Implemented and passing locally (`2026-12-17`); multi-OS CI green; merged to `main`.
* **PR Link:** [#37](https://github.com/amanullah01/envlock/pull/37)
