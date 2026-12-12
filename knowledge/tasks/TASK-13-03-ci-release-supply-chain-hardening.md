# `TASK-13-03` — Harden `release.yml`, `ci.yml`, SHA-Pinned Actions, Provenance, `cargo audit` & `README.md`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-13-03` |
| **Parent Feature ID** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Git Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-11](../features/FEAT-11-local-recipient-trust-store.md), [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Depends On (Tasks)** | [TASK-11-03](./TASK-11-03-test-docsync-pr.md), [TASK-12-03](./TASK-12-03-test-docsync-pr.md) |
| **Blocks** | [TASK-13-04](./TASK-13-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [README.md](../../README.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Harden CI/CD and release supply-chain posture (`Finding 8 [Low]`): least-privilege workflow permissions, commit-SHA action pinning, build provenance attestation, clean uncached release builds, automated dependency auditing, and checksum-verified install snippets.

## 2. Implementation Checklist

- [ ] Update `.github/workflows/release.yml`: set top-level `permissions: contents: read`, scope `contents: write` + `id-token: write` + `attestations: write` exclusively to `publish`, remove `Swatinem/rust-cache`, and add `actions/attest-build-provenance`.
- [ ] Update `.github/workflows/ci.yml`: make tracked `.env` scan case-insensitive (`grep -iE`), add `cargo audit` security advisory check, and pin GitHub Actions to full commit SHAs across `ci.yml` and `release.yml`.
- [ ] Add `.github/dependabot.yml` covering `github-actions` and `cargo`.
- [ ] Update `README.md` installation snippets with `SHA256SUMS.txt` verification (`sha256sum` / `shasum -a 256` / `Get-FileHash`), `--tag` on `cargo install --git`, and Windows multi-user NTFS permission notes.

## 3. Verification Criteria

- [ ] Workflow YAML syntax, SHA pins, permissions checks (`TC-13-03`), and GitHub Actions CI checks pass across Linux, macOS, and Windows.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** `None`
* **Next Exact Resume Step:** Start after `TASK-13-02`.
* **Last Updated:** `2026-12-12`
