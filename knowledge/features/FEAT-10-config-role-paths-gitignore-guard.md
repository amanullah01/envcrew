# `FEAT-10` — Config File-Role Path Enforcement & `.gitignore` Runtime Guard

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-10` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `Balanced Coding` *(e.g., Gemini Pro / Claude Sonnet)* |
| **Git Branch** | `feat/FEAT-10-config-role-paths-gitignore-guard` |
| **PR Status** | `MERGED` ([#17](https://github.com/amanullah01/envcrew/pull/17)) |
| **Required Test Cases** | `TC-10-01` .. `TC-10-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-09](./FEAT-09-e2e-quality-release-docs.md) (`v0.1.0` baseline) |
| **Blocks (Features)** | [FEAT-11](./FEAT-11-local-recipient-trust-store.md), [FEAT-12](./FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Related Specs** | [01-BRD.md §3.2](../01-BRD.md) \| [02-PRD.md §2](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §2](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Remediate **Finding 2 (High)** and **Finding 3 (Medium)** from the `v0.1.0` security review:
1. **Strict `.envcrew.toml` File-Role Naming (`src/config.rs`):** Reject arbitrary target filenames (e.g., `file = "scripts/setup.sh"`, `example = "Makefile"`, `file = "config/secrets.env"`) in `EnvcrewConfig::validate()`. Require case-insensitively:
   - `profile.file`: basename must be `.env` or `.env.<suffix>` and must not end with `.enc`, `.example`, `.tmp`, or `.envcrew-tmp`.
   - `profile.encrypted`: basename must start with `.env` and end with `.enc` (`e.g. .env.enc`, `.env.prod.enc`).
   - `profile.example`: basename must start with `.env` and end with `.example` (`e.g. .env.example`, `.env.prod.example`).
2. **Runtime `.gitignore` Secret-Coverage Guard (`src/git.rs`, `lock`, `unlock`, `check`):** Whenever operating inside a Git repository (`.git` exists at `repo_root`), verify `.gitignore` covers `.env` and `.env.*` (without negating plaintext files) before `lock` or `unlock` reads/writes plaintext secrets—instructing the user to run `envcrew init` if missing, while keeping non-Git standalone directories working seamlessly.

---

## 2. Task Breakdown (`FEAT-10`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-10-01` | Enforce strict `.env` / `.env*.enc` / `.env*.example` filename roles in `src/config.rs` | `FEAT-09` | `TASK-10-02`, `TASK-10-03` | `COMPLETED` | [TASK-10-01-config-role-filename-validation.md](../tasks/TASK-10-01-config-role-filename-validation.md) |
| `TASK-10-02` | Implement Git-repo `.gitignore` coverage guard in `src/git.rs`, `lock`, and `unlock` | `TASK-10-01` | `TASK-10-03` | `COMPLETED` | [TASK-10-02-runtime-gitignore-coverage-guard.md](../tasks/TASK-10-02-runtime-gitignore-coverage-guard.md) |
| `TASK-10-03` | Security regression tests (`TC-10-01..03`), living doc sync & Git PR (`FEAT-10`) | `TASK-10-01`, `TASK-10-02` | `FEAT-11`, `FEAT-12` | `COMPLETED` | [TASK-10-03-test-docsync-pr.md](../tasks/TASK-10-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] `EnvcrewConfig::from_toml_str` rejects `scripts/setup.sh`, `Makefile`, `config/secrets.env`, `.envrc`, `.husky/pre-commit`, and role-swapped `.enc` / `.example` paths while allowing `.env`, `.env.prod`, and `apps/api/.env.staging`.
- [x] `envcrew lock` and `envcrew unlock` refuse to proceed inside a Git repository (`.git` present) if `.gitignore` is missing `.env` or `.env.*` patterns, directing the user to `envcrew init`.
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass with zero warnings.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** Merged to `main` via PR #17 (`TASK-10-01..03`, `TC-10-01..03`, all 5 multi-OS CI checks green).
* **PR Link:** [#17](https://github.com/amanullah01/envcrew/pull/17) (merged)
