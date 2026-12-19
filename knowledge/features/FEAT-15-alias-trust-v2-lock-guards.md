# `FEAT-15` — Alias-Bound Trust Store v2, `envcrew trust` & Key-Swap/Lockout Guards

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-15` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)* |
| **Git Branch** | `feat/FEAT-15-alias-trust-v2-lock-guards` |
| **PR Status** | `OPEN` ([#35](https://github.com/amanullah01/envcrew/pull/35)) |
| **Required Test Cases** | `TC-15-01` .. `TC-15-04` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-14](./FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Blocks (Features)** | [FEAT-16](./FEAT-16-sshsig-ciphertext-signing.md), [FEAT-17](./FEAT-17-local-keys-hook-comment-hardening.md) |
| **Related Specs** | [01-BRD.md §6](../01-BRD.md) \| [02-PRD.md §3.2–3.7](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §8](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Remediate **Findings N3 (Medium), N4 (Medium), N5 (Low–Medium), N9 (Low), N10 (Low), N11 (Low)**, and **N1 server path-pinning defense-in-depth** from the `v0.2.0` security review (completing the `Wave 7` / `v0.2.1` security hardening milestone):

1. **Alias-Bound Trust Store `version = 2` with Seamless `v1` Migration (`src/trust.rs`, `N1`, `N3`, `N5`):**
   * Store `recipients: BTreeMap<String /*alias*/, String /*fingerprint*/>`, `pinned_file: Option<PathBuf>`, `pinned_encrypted: Option<PathBuf>`, `allowed_signers: BTreeSet<String>`, and `require_signature: bool` per `(canonical_repo_key, env)` while migrating legacy `version = 1` flat fingerprint sets cleanly on load.
   * Classify recipient diffs into `Unchanged`, `New`, `KeyChanged { old_fingerprint, new_fingerprint }`, and `Removed { old_fingerprint }`, detect unexpected `(file, encrypted)` path mutations on already-pinned machines (`N1`), and support `revoke_trusted_recipient`.
2. **Hardened `lock`, `unlock`, `remove`, and `ssh-rsa` Notices (`N3`, `N4`, `N5`, `N10`):**
   * **`N4`:** `envcrew lock --yes` never auto-approves `New` or `KeyChanged` recipient fingerprints; non-interactive key approval requires explicit repeatable `--trust-fingerprint <SHA256:...>`.
   * **`N3`:** `KeyChanged` prints a red `KEY CHANGED` warning comparing `was` vs `now` fingerprints and requires typing the exact `<alias>` interactively (or `--trust-fingerprint <new_fp>`).
   * **`N5`:** `envcrew remove` purges the removed alias from `trusted.toml` (`--env` or `--all`); external removal of a previously trusted alias from `.envcrew.toml` triggers a prominent removal/lockout warning on `lock` gated by `[y/N]` (or `--yes`).
   * **`N1` Path Pin Check:** On `unlock`, if `(repo, env)` already has pinned `file`/`encrypted` paths in `trusted.toml` and `.envcrew.toml` diverges, refuse in `--force` / non-TTY mode (or warn + prompt interactively) while remaining zero-friction when `(repo, env)` has no prior entry (e.g., stateless CI).
   * **`N10`:** Emit a non-fatal `stderr` warning on `init`/`add` when pinning an `ssh-rsa` key (`RUSTSEC-2023-0071`), recommending `ssh-ed25519` or `age1...`.
3. **Explicit Offline `envcrew trust` Subcommand (`src/cli.rs`, `src/commands/trust.rs`, `N9`):**
   * Add `envcrew trust [--env <ENV>] [--status] [--revoke <ALIAS>] [--yes]` so fresh clones/workstations can inspect and seed recipient & path trust cleanly in one explicit step without weakening directory isolation via `remote.origin.url`.

---

## 2. Task Breakdown (`FEAT-15`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-15-01` | Upgrade `src/trust.rs` to alias-bound schema v2 with v1 migration, diffing & revocation | `TASK-14-03` (`FEAT-14`) | `TASK-15-02`, `TASK-15-03`, `TASK-15-04` | `COMPLETED` | [TASK-15-01-alias-bound-trust-store-v2.md](../tasks/TASK-15-01-alias-bound-trust-store-v2.md) |
| `TASK-15-02` | Harden `lock` (`--trust-fingerprint`, `KEY CHANGED`, removals), `unlock` path check, `remove` revocation & `ssh-rsa` notice | `TASK-15-01` | `TASK-15-03`, `TASK-15-04` | `COMPLETED` | [TASK-15-02-lock-unlock-remove-trust-guards.md](../tasks/TASK-15-02-lock-unlock-remove-trust-guards.md) |
| `TASK-15-03` | Implement offline `envcrew trust` subcommand (`src/cli.rs`, `src/commands/trust.rs`) | `TASK-15-01`, `TASK-15-02` | `TASK-15-04` | `COMPLETED` | [TASK-15-03-trust-cli-subcommand.md](../tasks/TASK-15-03-trust-cli-subcommand.md) |
| `TASK-15-04` | Attack-reproduction tests (`TC-15-01..04`), `CODEOWNERS` (`N11`) doc sync & Git PR (`FEAT-15`) | `TASK-15-02`, `TASK-15-03` | `FEAT-16`, `FEAT-17` | `COMPLETED` | [TASK-15-04-test-docsync-pr.md](../tasks/TASK-15-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Legacy `version = 1` `trusted.toml` files load seamlessly and upgrade atomically to `version = 2` (`0o600` on Unix) (`TC-15-01`).
- [x] `envcrew lock --yes` refuses `New` and `KeyChanged` fingerprints unless `--trust-fingerprint <SHA256:...>` matches (`TC-15-02`, `TC-15-04`).
- [x] Swapping a key under an existing alias prints `KEY CHANGED` (`was` vs `now`) and requires typing the alias interactively; external alias removal warns and prevents silent self-lockout; `envcrew remove` revokes trust (`TC-15-02`, `TC-15-04`).
- [x] `envcrew trust` seeds/audits trust offline and `init`/`add` warn on `ssh-rsa` keys (`TC-15-03`).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** Completed on `feat/FEAT-15-alias-trust-v2-lock-guards` (`Last Updated: 2026-12-17`). `TASK-15-01`..`TASK-15-04` implemented, `TC-15-01`..`TC-15-04` and full `fmt`/`clippy`/`test` gate (236 passed, 0 failed) + `teamwork_reviewer`/`teamwork_challenger` verified green, living docs synchronized, and PR opened to `main`.
* **PR Link:** [#35](https://github.com/amanullah01/envcrew/pull/35)
