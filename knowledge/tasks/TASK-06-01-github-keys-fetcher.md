# `TASK-06-01` — Implement Pure-Rust `rustls` GitHub Key Fetcher & Filter (`src/github.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-06-01` |
| **Parent Feature ID** | [FEAT-06](../features/FEAT-06-recipient-management.md) |
| **Git Branch** | `feat/FEAT-06-recipient-management` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-04](../features/FEAT-04-age-crypto-engine.md) |
| **Depends On (Tasks)** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md), [TASK-04-04](./TASK-04-04-test-docsync-pr.md) |
| **Blocks** | [TASK-06-02](./TASK-06-02-add-command-tofu.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [02-PRD.md §3.2](../02-PRD.md) \| [04-DESIGN.md §5](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `src/github.rs` using `reqwest::blocking` (`rustls-tls`) to validate GitHub usernames, fetch `https://github.com/<username>.keys`, filter for `ssh-ed25519` and `ssh-rsa` keys via `crypto.rs`, record clear notices for skipped `ecdsa-*` / `sk-*` keys, and compute SHA-256 fingerprints (`INV-SEC-03`, `INV-SEC-07`).

## 2. Implementation Checklist

- [x] Create branch `feat/FEAT-06-recipient-management` from `main` (after `FEAT-02` and `FEAT-04` PRs are merged).
- [x] Define `GitHubError` (`thiserror`), `FetchedKey`, and `GitHubKeysReport`.
- [x] Validate `<username>` strictly against GitHub's handle character rules (`[A-Za-z0-9-]`, max 39 chars, no leading/trailing `-`, no `/` or `..`).
- [x] Separate pure response-body parsing (`parse_github_keys_body`) from HTTP fetching so unit tests run 100% deterministically offline.

## 3. Verification Criteria

- [x] Unit tests verify mixed responses (`ssh-ed25519` + `ecdsa-sha2-nistp256` + `sk-ssh-ed25519@openssh.com` + `ssh-rsa`) keep only `ed25519`/`rsa` with exact SHA-256 fingerprints and informative skip notices.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `GitHubError`, `FetchedKey`, `GitHubKeysReport`, `validate_github_username`, `parse_github_keys_body`, `fetch_github_keys` (`reqwest::blocking` + `rustls-tls`), and deterministic offline unit tests for `TC-06-01` in `src/github.rs`. Gate 1 + Gate 2 verified all `80` tests passing.
* **Next Exact Resume Step:** Feature complete; ready for PR review and merge to `main`.
* **Last Updated:** `2026-12-11`
