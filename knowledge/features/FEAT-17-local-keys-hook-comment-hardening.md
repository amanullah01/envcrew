# `FEAT-17` — Per-Developer `.env` Exclusion (`local_keys`), Deep Hook Armor/Example Checks & Comment Modes

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-17` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)* |
| **Git Branch** | `feat/FEAT-17-local-keys-hook-comment-hardening` |
| **PR Status** | `OPEN` [#41](https://github.com/amanullah01/envlock/pull/41) |
| **Required Test Cases** | `TC-17-01` .. `TC-17-04` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-16](./FEAT-16-sshsig-ciphertext-signing.md) |
| **Blocks (Features)** | `v0.3.0 Release` |
| **Related Specs** | [01-BRD.md §3 & §5](../01-BRD.md) \| [02-PRD.md §3.1, §3.4 & §3.5](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §2, §3 & §6](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Deliver **Feature F1 (`local_keys` `.env` exclusion)** and remediate **Findings N7 (Low)** and **N8 (Low)** from the `v0.2.0` security review (completing `Wave 8` / `v0.3.0`):

1. **Per-Developer `.env` Key Exclusion (`local_keys`, `F1`):**
   * Add `local_keys: Vec<String>` to `EnvProfile` (`[A-Za-z_][A-Za-z0-9_]*`, deduplicated, max `200`; rejected on `prod` / `production` / `prod-*` / `*-prod` environments without false-positiving on `product`).
   * `envlock lock` strips `local_keys` assignments (including multiline quoted values) inside a `Zeroizing` buffer before encrypting `.env.enc` while preserving empty `KEY=` placeholders in `.env.example` so `envlock check --ci` stays consistent.
   * `envlock unlock` merges decrypted shared entries with the developer's existing `local_keys` from `.env` inside `Zeroizing` buffers (emitting `KEY=` + a `stderr` note with missing key names when unset) and suppresses redundant overwrite prompts when only `local_keys` differ.
2. **Expanded Suspicious-Comment Detection & Opt-In `strict_example` / `--strip-comments` (`N8`):**
   * Expand `SUSPICIOUS_COMMENT_PREFIXES` (`sk-proj-`, `sk-svcacct-`, `sk-ant-`, `rk_test_`, `AIza`, `SG.`, `xapp-`, `xoxa-`, `ghs_`, `ghu_`, `ghr_`, `npm_`, `pypi-`, `ASIA`, `hf_`, `dop_v1_`, `whsec_`) and add structured JWT (`eyJ...`) + URI `scheme://user:pass@` credential scanning (`INV-SEC-08`: line-number-only warnings, avoiding high-false-positive raw Shannon-entropy noise on URLs/env vars).
   * Add `strict_example: bool` in `EnvProfile` and `--strip-comments` on `envlock lock` to omit prose comments from `.env.example` (retaining only `# ---` / `## ` section headers) so free-text passwords like `# prod db password is hunter2` cannot leak.
3. **Full `age` Armor & Empty-Value `.env*.example` Pre-Commit Hook Checks (`src/git.rs`, `N7`):**
   * Upgrade `PRE_COMMIT_HOOK_BLOCK` so `*.enc` requires `-----BEGIN AGE ENCRYPTED FILE-----` on line 1, `-----END AGE ENCRYPTED FILE-----` on the last line, and strictly base64 `[A-Za-z0-9+/=]+` body lines in between, and `*.example` blocks any non-empty `KEY=VALUE` assignment (while allowing `KEY=` and `KEY= # inline comment`).

---

## 2. Task Breakdown (`FEAT-17`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-17-01` | Add `local_keys` & `strict_example` config validation and `Zeroizing` parser split/merge (`config.rs`, `env_parser.rs`) | `TASK-16-03` (`FEAT-16`) | `TASK-17-02`, `TASK-17-04` | `COMPLETED` | [TASK-17-01-local-keys-strict-example-parser.md](../tasks/TASK-17-01-local-keys-strict-example-parser.md) |
| `TASK-17-02` | Wire `local_keys` & `--strip-comments` into `lock` and `unlock` (`cli.rs`, `lock.rs`, `unlock.rs`) | `TASK-17-01` | `TASK-17-04` | `COMPLETED` | [TASK-17-02-wire-local-keys-lock-unlock.md](../tasks/TASK-17-02-wire-local-keys-lock-unlock.md) |
| `TASK-17-03` | Harden `PRE_COMMIT_HOOK_BLOCK` for full `age` armor & value-free `.env*.example` (`git.rs`) | `TASK-16-03` (`FEAT-16`) | `TASK-17-04` | `COMPLETED` | [TASK-17-03-hook-full-armor-example-value-guard.md](../tasks/TASK-17-03-hook-full-armor-example-value-guard.md) |
| `TASK-17-04` | Full Wave 7–8 regression suite (`TC-17-01..04`), doc sync, `CHANGELOG` & Git PR (`FEAT-17`) | `TASK-17-01..03` | `v0.3.0 Release` | `COMPLETED` | [TASK-17-04-test-docsync-pr.md](../tasks/TASK-17-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] `local_keys` values never appear in `.env.enc`, remain as empty `KEY=` entries in `.env.example`, survive `envlock unlock` intact, never leak in errors/`Debug` (`INV-SEC-08`), and are rejected on `prod`/`production`/`prod-*`/`*-prod` profiles (`TC-17-01`).
- [x] Expanded credential prefixes, JWTs, and `scheme://user:pass@` URIs in kept comments emit line-number-only warnings, and `--strip-comments` / `strict_example = true` strips prose comments (`TC-17-02`).
- [x] Pre-commit hook blocks `BEGIN AGE...` + plaintext `*.enc` and `KEY=hunter2` in `*.example`, while passing valid `*.enc`, `*.enc.sig`, and `*.example` (`TC-17-03`).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass across Linux, macOS, and Windows (`TC-17-04`).

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** Implemented and passing locally (`2026-12-17`); multi-OS CI green; PR awaiting review.
* **PR Link:** [#41](https://github.com/amanullah01/envlock/pull/41)
