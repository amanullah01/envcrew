# `FEAT-13` — Selective Key Pinning, Atomic/Zeroized Secret I/O & Supply-Chain Hardening

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-13` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)* |
| **Git Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` |
| **PR Status** | `MERGED` [#20](https://github.com/amanullah01/envlock/pull/20) |
| **Required Test Cases** | `TC-13-01` .. `TC-13-04` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-11](./FEAT-11-local-recipient-trust-store.md), [FEAT-12](./FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Blocks (Features)** | `None` (`v0.2.0` Security Hardening Release Gate) |
| **Related Specs** | [02-PRD.md §3](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4–6](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §4](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Remediate **Findings 6, 7, and 8 (Low / Defense-in-Depth)** and finalize the `v0.2.0` security hardening audit:
1. **Selective Multi-Key Pinning (`envlock add`, Finding 6):** When `@username` or a `.pub` file yields `>1` compatible public keys, prompt interactively to select specific key indices (`1`, `1,2`, `all`, default `[1]`), and require `--all-keys` when `--yes` is used on multi-key targets so old laptop keys are not silently pinned.
2. **Atomic Secret Writes & Memory Zeroization (`src/crypto.rs`, Finding 7):** Write decrypted secret files via an atomic `.env*.envlock-tmp` sibling created with `create_new(true)` + `0o600` (`O_CREAT | O_EXCL` never follows symlinks) + `sync_all()` + `rename()`, and wrap decrypted plaintext and passphrase buffers in `zeroize::Zeroizing` so secret bytes are wiped from memory on drop.
3. **CI/Release Supply-Chain Hardening (`ci.yml`, `release.yml`, `dependabot.yml`, `README.md`, Finding 8):** Scope `contents: write` + `id-token: write` + `attestations: write` strictly to the `publish` job, remove build caching in `release.yml`, generate artifact build provenance attestations (`actions/attest-build-provenance`), pin GitHub Actions to commit SHAs with Dependabot updates, add `cargo audit` & case-insensitive `.env` checks in CI, and document `SHA256SUMS.txt` verification + `--tag` installs in `README.md`.
4. **Comprehensive Security Regression Suite (`tests/security_audit.rs`):** End-to-end regression assertions reproducing all 8 security review findings.

---

## 2. Task Breakdown (`FEAT-13`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-13-01` | Add interactive multi-key selection & `--all-keys` flag to `envlock add` | `TASK-11-03`, `TASK-12-03` | `TASK-13-04` | `COMPLETED` | [TASK-13-01-selective-multi-key-pinning.md](../tasks/TASK-13-01-selective-multi-key-pinning.md) |
| `TASK-13-02` | Harden `write_secret_file` (atomic `.envlock-tmp`, `0o600`) & `zeroize::Zeroizing` buffers | `TASK-11-03`, `TASK-12-03` | `TASK-13-04` | `COMPLETED` | [TASK-13-02-atomic-secret-write-zeroize.md](../tasks/TASK-13-02-atomic-secret-write-zeroize.md) |
| `TASK-13-03` | Harden `release.yml`, `ci.yml`, SHA-pinned actions, provenance, `cargo audit` & `README.md` | `TASK-11-03`, `TASK-12-03` | `TASK-13-04` | `COMPLETED` | [TASK-13-03-ci-release-supply-chain-hardening.md](../tasks/TASK-13-03-ci-release-supply-chain-hardening.md) |
| `TASK-13-04` | Full security review regression suite (`TC-13-01..04`), doc sync, `CHANGELOG.md` & PR (`FEAT-13`) | `TASK-13-01..03` | `v0.2.0 Release` | `COMPLETED` | [TASK-13-04-test-docsync-pr.md](../tasks/TASK-13-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Multi-key `envlock add` supports index selection (`1`, `1,3`, `all`) interactively and enforces `--all-keys` when `--yes` is used with multiple keys.
- [x] `write_secret_file` writes atomically with `0o600` via `.env*.envlock-tmp` (covered by `.env.*` gitignore), refuses symlinks, leaves zero temp files, and uses `Zeroizing` for plaintext/passphrase memory.
- [x] `ci.yml` and `release.yml` use least-privilege permissions, SHA-pinned actions, provenance attestation, and `cargo audit`.
- [x] `tests/security_audit.rs` verifies regression tests for Findings 1–8 and all static invariants (`INV-SEC-01..08`).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** All tasks (`TASK-13-01..04`), `TC-13-01..04` tests, living docs, `CHANGELOG.md`, and `fmt`/`clippy`/`test` checks completed; merged to `main` via PR #20.
* **PR Link:** [#20](https://github.com/amanullah01/envlock/pull/20)
