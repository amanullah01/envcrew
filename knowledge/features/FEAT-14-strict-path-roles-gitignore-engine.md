# `FEAT-14` — Strict Web-Root/Suffix Path Validation & Hierarchical `.gitignore` Engine

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-14` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `Balanced Coding` *(e.g., Gemini Pro / Claude Sonnet)* |
| **Git Branch** | `feat/FEAT-14-strict-path-roles-gitignore-engine` |
| **PR Status** | `OPEN` ([#34](https://github.com/amanullah01/envlock/pull/34)) |
| **Required Test Cases** | `TC-14-01` .. `TC-14-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | [FEAT-13](./FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Blocks (Features)** | [FEAT-15](./FEAT-15-alias-trust-v2-lock-guards.md), [FEAT-16](./FEAT-16-sshsig-ciphertext-signing.md), [FEAT-17](./FEAT-17-local-keys-hook-comment-hardening.md) |
| **Related Specs** | [01-BRD.md §6](../01-BRD.md) \| [02-PRD.md §3.4–3.5](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §2 & §6](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Remediate **Finding N1 (High)** and **Finding N6 (Low–Medium)** from the `v0.2.0` security review (`Wave 7` / `v0.2.1` security patch baseline):

1. **Strict Single-Token `.env.<suffix>` Role Validation & Web-Root Refusal (`src/config.rs`, `N1`):**
   * Restrict `<suffix>` in `.env.<suffix>` (for `file`), `.env.<suffix>.enc` (for `encrypted`), and `.env.<suffix>.example` (for `example`) to `1..=32` ASCII `[A-Za-z0-9_-]` characters (**zero dots**, defeating multi-extension Apache `mod_mime` web shells such as `.env.php.prod`) and reject dangerous executable/script/web/config extensions (`php*`, `phtml`, `phar`, `inc`, `cgi`, `fcgi`, `pl`, `py`, `pyc`, `rb`, `erb`, `sh`, `bash`, `zsh`, `ksh`, `fish`, `csh`, `js`, `mjs`, `cjs`, `jsx`, `ts`, `tsx`, `html`, `htm`, `xhtml`, `shtml`, `svg`, `xml`, `wasm`, `asp`, `aspx`, `jsp`, `jspx`, `ps1`, `psm1`, `bat`, `cmd`, `vbs`, `exe`, `dll`, `so`, `dylib`, `bin`, `jar`, `war`, `htaccess`, `htpasswd`, `conf`, `config`, `ini`, `json`, `yml`, `yaml`, `toml`, `sql`, `enc`, `example`, `sig`, `tmp`, `envlock-tmp`, `bak`, `swp`). Apply the same reserved-suffix check to `validate_env_name` so `--env php` cannot create `.env.php`.
   * Reject HTTP public static document-root directory components (`public`, `www`, `htdocs`, `wwwroot`, `webroot`, `cgi-bin`, `static`) in `profile.file` while continuing to allow monorepo application folders (`apps/web/.env`, `services/api/.env.staging`).
2. **Real Hierarchical `.gitignore` Semantics (`src/git.rs`, `N6`):**
   * Replace line-by-line string matching in `verify_gitignore_protects_secrets` with pure-Rust `ignore::gitignore::GitignoreBuilder` (`INV-SEC-04`: zero shelling out).
   * Load `.git/info/exclude`, `<repo_root>/.gitignore`, and every ancestor `.gitignore` down to `profile.file.parent()` in Git precedence order (refusing symlinks on every `.gitignore` file), verifying that `profile.file`, its sibling `<filename>.envlock-tmp`, and root `.env` / `.env.*` are all ignored—blocking `!**/.env`, anchored `/.env.*` misses on subfolders, and nested `apps/api/.gitignore` `!.env` overrides.

---

## 2. Task Breakdown (`FEAT-14`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-14-01` | Tighten `.env.<suffix>` role tokens & block web-root directories (`src/config.rs`) | `TASK-13-04` (`FEAT-13`) | `TASK-14-02`, `TASK-14-03` | `COMPLETED` | [TASK-14-01-strict-role-suffixes-webroot-guard.md](../tasks/TASK-14-01-strict-role-suffixes-webroot-guard.md) |
| `TASK-14-02` | Implement hierarchical `ignore` crate `.gitignore` matcher (`Cargo.toml`, `src/git.rs`, `lock`, `unlock`) | `TASK-14-01` | `TASK-14-03` | `COMPLETED` | [TASK-14-02-hierarchical-gitignore-engine.md](../tasks/TASK-14-02-hierarchical-gitignore-engine.md) |
| `TASK-14-03` | Security regression tests (`TC-14-01..03`), doc sync & Git PR (`FEAT-14`) | `TASK-14-01`, `TASK-14-02` | `FEAT-15` | `COMPLETED` | [TASK-14-03-test-docsync-pr.md](../tasks/TASK-14-03-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] `public/.env.php`, `.env.prod.php`, `.env.js`, `.env.sh`, `.env.html`, `www/.env`, `static/.env.prod`, and `--env php` are rejected with `ConfigError`, while `.env`, `.env.prod`, `apps/web/.env`, and `apps/api/.env.staging` pass (`TC-14-01`, `TC-14-03`).
- [x] `!**/.env`, anchored `/.env.*` with nested `apps/api/.env.staging`, and nested `apps/api/.gitignore` containing `!.env` are caught and refused by `lock` and `unlock` (`TC-14-02`, `TC-14-03`).
- [x] `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features` all pass.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** Completed on `feat/FEAT-14-strict-path-roles-gitignore-engine` (`Last Updated: 2026-12-17`). `TASK-14-01`..`TASK-14-03` implemented, `TC-14-01`..`TC-14-03` and full `fmt`/`clippy`/`test` gate verified green, living docs synchronized, and PR opened to `main`.
* **PR Link:** [#34](https://github.com/amanullah01/envlock/pull/34)
