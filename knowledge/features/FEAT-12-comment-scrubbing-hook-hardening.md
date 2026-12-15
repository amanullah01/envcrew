# `FEAT-12` — `.env.example` Comment Sanitization & Pre-Commit Hook Hardening

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-12` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)* |
| **Git Branch** | `feat/FEAT-12-comment-scrubbing-hook-hardening` |
| **PR Status** | `OPEN` [#19](https://github.com/amanullah01/envlock/pull/19) |
| **Required Test Cases** | `TC-12-01` .. `TC-12-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-10](./FEAT-10-config-role-paths-gitignore-guard.md) |
| **Blocks (Features)** | [FEAT-13](./FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Related Specs** | [02-PRD.md §3](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Remediate **Finding 4 (Medium)** and **Finding 5 (Low–Medium)** from the `v0.1.0` security review:
1. **Commented-Secret & Inline-Comment Sanitization (`src/env_parser.rs`, `lock`):**
   - Scrub commented-out variable assignments (`# OLD_KEY=sk_live_...`, `# export OLD_KEY=secret`) to `# OLD_KEY=` / `# export OLD_KEY=` in `.env.example`.
   - Strip inline comments on `KEY=VALUE # comment` lines by default in `.env.example` so historical values in inline notes never leak, with an explicit `envlock lock --keep-inline-comments` opt-in flag.
   - Emit secret-safe line-number-only warnings (`INV-SEC-08`) when kept full-line comments match high-confidence credential prefixes (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `-----BEGIN `, etc.).
2. **Pre-Commit Hook Hardening (`src/git.rs`):**
   - Pass `-c core.quotePath=false` and `--diff-filter=ACMR` to `git diff --cached` so non-ASCII folder names and file renames cannot bypass the hook.
   - Match basenames case-insensitively (`tr '[:upper:]' '[:lower:]'`) so `.ENV` on macOS/Windows is blocked.
   - Verify staged `.env*.enc` blobs start with `-----BEGIN AGE ENCRYPTED FILE-----` so a plaintext file renamed to `.env.enc` is caught before commit.

---

## 2. Task Breakdown (`FEAT-12`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-12-01` | Scrub commented-out `KEY=VAL`, strip inline comments by default & add `--keep-inline-comments` | `TASK-10-03` (`FEAT-10`) | `TASK-12-03` | `COMPLETED` | [TASK-12-01-env-example-comment-sanitization.md](../tasks/TASK-12-01-env-example-comment-sanitization.md) |
| `TASK-12-02` | Harden `PRE_COMMIT_HOOK_BLOCK` (non-ASCII, case-insensitive `.ENV`, `ACMR`, `AGE` armor check) | `TASK-10-03` (`FEAT-10`) | `TASK-12-03` | `COMPLETED` | [TASK-12-02-precommit-hook-hardening.md](../tasks/TASK-12-02-precommit-hook-hardening.md) |
| `TASK-12-03` | Parser & Git hook security tests (`TC-12-01..03`), living doc sync & Git PR (`FEAT-12`) | `TASK-12-01`, `TASK-12-02` | `FEAT-13` | `COMPLETED` | [TASK-12-03-test-docsync-pr.md](../tasks/TASK-12-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Commented-out secrets (`# OLD_STRIPE=sk_live_...`) and inline secret comments (`API=abc # prev: sk_live_...`) never appear in `.env.example` by default, while `--keep-inline-comments` preserves descriptive inline comments when explicitly requested.
- [x] Pre-commit hook blocks `servicé/.env`, `.ENV`, renamed plaintext `.env`, and unencrypted `.env.enc` in real `git init` E2E tests.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** All tasks (`TASK-12-01..03`), `TC-12-01..03` tests, living docs, and `fmt`/`clippy`/`test` checks completed on `feat/FEAT-12-comment-scrubbing-hook-hardening`; PR #19 opened targeting `main`.
* **PR Link:** [#19](https://github.com/amanullah01/envlock/pull/19)
