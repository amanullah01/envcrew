# `TASK-04-03` — Implement 5-Step Identity Discovery, Passphrase Prompt, Decryption & Unix `0o600` Writer

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-04-03` |
| **Parent Feature ID** | [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Git Branch** | `feat/FEAT-04-age-crypto-engine` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-04-02](./TASK-04-02-age-armored-encryption.md) |
| **Blocks** | [TASK-04-04](./TASK-04-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.5](../02-PRD.md) \| [04-DESIGN.md §4.4–4.5](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement the 5-step private identity locator (`--identity` -> `ENVLOCK_IDENTITY` -> `<HOME>/.ssh/id_ed25519` -> `<HOME>/.ssh/id_rsa` -> `<CONFIG_DIR>/envlock/key.txt` via `dirs`), passphrase callback via `rpassword`, `age` armored/binary decryption, and cross-platform restrictive file writer (`0o600` on `#[cfg(unix)]` — `INV-SEC-05`).

## 2. Implementation Checklist

- [ ] Implement `resolve_identity_source(cli_identity: Option<&Path>) -> Result<IdentitySource, CryptoError>` using `dirs::home_dir()` and `dirs::config_dir()`.
- [ ] Load `age` native secret keys (`AGE-SECRET-KEY-1...`) and OpenSSH private keys (`age::ssh::Identity`), invoking an abstractable passphrase provider (`rpassword::prompt_password` in CLI, deterministic closure in unit tests).
- [ ] Implement `decrypt_bytes(ciphertext: &[u8], identity: &dyn age::Identity) -> Result<Vec<u8>, CryptoError>`.
- [ ] Implement `write_secret_file(path: &Path, contents: &[u8]) -> Result<(), CryptoError>` setting `0o600` mode under `#[cfg(unix)]`.

## 3. Verification Criteria

- [ ] Unit tests verify decryption with unencrypted + passphrase-protected keys and confirm `0o600` file mode on Unix.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Implement identity discovery, decryption, and `0o600` writer after `TASK-04-02`.
* **Last Updated:** `2026-12-11`

> **Security carry-over from FEAT-02 audit:** the config path check is lexical only. When writing `file`/`encrypted`/`example`, refuse symlinks (`symlink_metadata`/`O_NOFOLLOW`) or verify the canonical parent stays inside the repo root. Also enforce the recipient allowlist (`INV-SEC-02`) before any key is used; `config.rs` accepts any key string.
