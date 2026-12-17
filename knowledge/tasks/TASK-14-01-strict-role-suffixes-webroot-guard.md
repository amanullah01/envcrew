# `TASK-14-01` — Tighten `.env.<suffix>` Role Tokens & Block Web-Root Directories (`src/config.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-14-01` |
| **Parent Feature ID** | [FEAT-14](../features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| **Git Branch** | `feat/FEAT-14-strict-path-roles-gitignore-engine` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-13](../features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| **Depends On (Tasks)** | [TASK-13-04](./TASK-13-04-test-docsync-pr.md) |
| **Blocks** | [TASK-14-02](./TASK-14-02-hierarchical-gitignore-engine.md), [TASK-14-03](./TASK-14-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §4](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §2](../04-DESIGN.md) |

## 1. Objective

Remediate **Finding N1 (High)** by preventing a hostile `.envlock.toml` from targeting executable/web extensions (e.g., `public/.env.php`, `.env.prod.php`, `.env.js`, `.env.html`, `.env.sh`) or HTTP public document-root directories (`public/`, `www/`, `htdocs/`, `wwwroot/`, `webroot/`, `cgi-bin/`, `static/`).

## 2. Implementation Checklist

- [x] Define `is_safe_env_suffix(s: &str) -> bool` in `src/config.rs`: length `1..=32`, `[A-Za-z0-9_-]` only (**no dots**, defeating Apache `mod_mime` multi-extension attacks like `.env.php.prod`), and rejecting `FORBIDDEN_ROLE_SUFFIXES` (including `php*` prefix variants, `phtml`, `phar`, `inc`, `cgi`, `fcgi`, `pl`, `py`, `pyc`, `rb`, `erb`, `sh`, `bash`, `zsh`, `ksh`, `fish`, `csh`, `js`, `mjs`, `cjs`, `jsx`, `ts`, `tsx`, `html`, `htm`, `xhtml`, `shtml`, `svg`, `xml`, `wasm`, `asp`, `aspx`, `jsp`, `jspx`, `ps1`, `psm1`, `bat`, `cmd`, `vbs`, `exe`, `dll`, `so`, `dylib`, `bin`, `jar`, `war`, `htaccess`, `htpasswd`, `conf`, `config`, `ini`, `json`, `yml`, `yaml`, `toml`, `sql`, `enc`, `example`, `sig`, `tmp`, `envlock-tmp`, `bak`, `swp`).
- [x] Enforce `is_safe_env_suffix` across `validate_env_name` (so `envlock init --env php` fails), `profile.file` (`.env` or `.env.<suffix>`), `profile.encrypted` (`.env.enc` or `.env.<suffix>.enc`), and `profile.example` (`.env.example` or `.env.<suffix>.example`).
- [x] Reject `FORBIDDEN_WEB_ROOT_COMPONENTS` (`public`, `www`, `htdocs`, `wwwroot`, `webroot`, `cgi-bin`, `static`) in `profile.file` path components while allowing monorepo app folders (`apps/web/.env`, `services/api/.env.staging`).

## 3. Verification Criteria

- [x] Unit tests (`TC-14-01`) confirm web-shell suffixes, multi-dot `.env.prod.php`, `--env php`, and `public/.env` are rejected while `.env`, `.env.prod`, `apps/web/.env`, and `apps/api/.env.staging` succeed.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `MAX_ENV_SUFFIX_LEN`, `FORBIDDEN_ROLE_SUFFIXES`, `FORBIDDEN_WEB_ROOT_COMPONENTS`, `is_safe_env_suffix`, unified `validate_env_name` across `src/config.rs`, `src/commands/add.rs`, and `src/commands/check.rs`, updated `validate_profile_roles`, and verified unit tests (`TC-14-01`) on `feat/FEAT-14-strict-path-roles-gitignore-engine`.
* **Next Exact Resume Step:** Completed (`TASK-14-02` and `TASK-14-03` also completed locally; push/PR deferred per local-only boundary).
* **Last Updated:** `2026-12-17`
