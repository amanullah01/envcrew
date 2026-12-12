# `FEAT-11` — Local Recipient Trust Store & `lock` Recipient Auditability

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-11` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)* |
| **Git Branch** | `feat/FEAT-11-local-recipient-trust-store` |
| **PR Status** | `OPEN` [#18](https://github.com/amanullah01/envlock/pull/18) |
| **Required Test Cases** | `TC-11-01` .. `TC-11-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-10](./FEAT-10-config-role-paths-gitignore-guard.md) |
| **Blocks (Features)** | [FEAT-13](./FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Related Specs** | [02-PRD.md §3](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §4](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Remediate **Finding 1 (High)** from the `v0.1.0` security review:
1. **Local Out-of-Repo TOFU Trust Store (`src/trust.rs`):** Persist approved recipient SHA-256 fingerprints per canonical repository path and environment in `<config_dir>/envlock/trusted.toml` (outside Git control, written atomically with `0o600` on Unix, dependency-injected for isolated unit/CLI tests).
2. **Automatic Seeding on `init` & `add`:** Record local trust automatically when the user runs `envlock init` or confirms a recipient in `envlock add`.
3. **Recipient Audit Output & Untrusted Recipient Prompt in `lock`:** `envlock lock [--env <ENV>] [--yes]` always displays every recipient alias and `SHA256:...` fingerprint being encrypted to, and prompts `[y/N]` (aborting on decline or non-TTY EOF unless `--yes` is passed) whenever `.envlock.toml` contains any recipient fingerprint not previously approved on that machine.

---

## 2. Task Breakdown (`FEAT-11`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-11-01` | Implement `src/trust.rs` local fingerprint trust store (`trusted.toml`, `0o600` atomic I/O) | `TASK-10-03` (`FEAT-10`) | `TASK-11-02`, `TASK-11-03` | `COMPLETED` | [TASK-11-01-local-trust-store-module.md](../tasks/TASK-11-01-local-trust-store-module.md) |
| `TASK-11-02` | Wire trust seeding in `init`/`add`, recipient fingerprint audit & `--yes` prompt in `lock` | `TASK-11-01` | `TASK-11-03` | `COMPLETED` | [TASK-11-02-wire-trust-init-add-lock.md](../tasks/TASK-11-02-wire-trust-init-add-lock.md) |
| `TASK-11-03` | Attack-reproduction tests (`TC-11-01..03`), `CODEOWNERS` docs sync & Git PR (`FEAT-11`) | `TASK-11-02` | `FEAT-13` | `COMPLETED` | [TASK-11-03-test-docsync-pr.md](../tasks/TASK-11-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Injecting an unapproved recipient key into `.envlock.toml` causes `envlock lock` to warn with the new alias + `SHA256:...` fingerprint and abort in non-TTY / declined mode unless confirmed or `--yes` is passed.
- [x] `envlock init` and `envlock add` seed the local trust store so normal single-developer and team onboarding flows do not double-prompt on `envlock lock`.
- [x] All tests inject isolated temp `config_dir` paths and never read or mutate the developer's real `~/.config/envlock/trusted.toml`.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** All tasks and `TC-11-01..03` pass locally; CI green on PR; awaiting review and merge.
* **PR Link:** [#18](https://github.com/amanullah01/envlock/pull/18)
