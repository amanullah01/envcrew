# `TASK-16-02` — Wire Opt-In Signing in `config`/`lock`/`git` & Sender Verification in `unlock`/`trust`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-16-02` |
| **Parent Feature ID** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md) |
| **Git Branch** | `feat/FEAT-16-sshsig-ciphertext-signing` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-15](../features/FEAT-15-alias-trust-v2-lock-guards.md) |
| **Depends On (Tasks)** | [TASK-16-01](./TASK-16-01-sshsig-signing-verification-engine.md) |
| **Blocks** | [TASK-16-03](./TASK-16-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.4–3.7](../02-PRD.md) \| [04-DESIGN.md §2, §6 & §10](../04-DESIGN.md) |

## 1. Objective

Wire detached `<encrypted>.sig` creation and verification across `config.rs`, `lock.rs`, `unlock.rs`, `trust.rs`, `git.rs`, and `.github/workflows/ci.yml` (`Finding N2 [High]`).

## 2. Implementation Checklist

- [x] Add `#[serde(default, skip_serializing_if = "is_false")] pub sign: bool` to `EnvProfile` in `src/config.rs`.
- [x] Add `--sign` and `--identity` to `Commands::Lock`, `--verify-signer <SHA256:...>` (repeatable) and `ENVLOCK_ALLOWED_SIGNERS` support to `Commands::Unlock`, and `--require-signature` / `--allow-signer <ALIAS_OR_FP>` to `Commands::Trust`.
- [x] When `lock --sign` or `profile.sign` is active: ensure the signer's `SHA256:...` fingerprint matches a recipient in `[env.<env>]`, sign `armored.as_bytes()` under namespace `envlock-v1:<env>`, and write `<encrypted>.sig` atomically (LF-normalized).
- [x] When `unlock` runs: enforce `<encrypted>.sig` verification before decrypting whenever `--verify-signer` / `ENVLOCK_ALLOWED_SIGNERS` is non-empty, `trusted.toml` has `require_signature` or non-empty `allowed_signers`, `profile.sign` is `true`, or `<encrypted>.sig` exists on disk.
- [x] Update `src/git.rs` (`!.env.enc.sig`, `!.env.*.enc.sig` in `REQUIRED_GITIGNORE_PATTERNS`, and `*.enc.sig` `SSHSIG` armor check in `PRE_COMMIT_HOOK_BLOCK`) and `.github/workflows/ci.yml` `.env` guardrail regex (`\.(enc|enc\.sig|example)$`).

## 3. Verification Criteria

- [x] CLI tests (`TC-16-02`) verify `lock --sign`, stateless `unlock --verify-signer` / `ENVLOCK_ALLOWED_SIGNERS`, stateful `trust --require-signature --allow-signer`, `.gitignore` `.enc.sig` tracking, and zero-private-key default unsigned `lock`.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Wired signing and verification through `config`, `cli`, `lock`, `unlock`, `trust`, `git` and `ci.yml`; added `tests/signing_cli.rs`.
* **Next Exact Resume Step:** Merge PR [#37](https://github.com/amanullah01/envlock/pull/37) after the manual reviewer checks, then start `FEAT-17` (`TASK-17-01`).
* **Last Updated:** `2026-12-17`
