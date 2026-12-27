# `TASK-19-01` — Scan engine: file selection, four detectors, findings without values (`src/scan.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-19-01` |
| **Parent Feature ID** | [FEAT-19](../features/FEAT-19-hardcoded-secret-scan.md) |
| **Git Branch** | `feat/FEAT-19-hardcoded-secret-scan` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-18](../features/FEAT-18-rename-envcrew.md) |
| **Depends On (Tasks)** | `TASK-18-03` |
| **Blocks** | `TASK-19-02`, `TASK-19-03` |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [05-TEST-PLAN.md §3.19](../05-TEST-PLAN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Build the in-process scan engine that reports where secrets are written directly in repository files, without ever holding a value in its findings.

## 2. Implementation Checklist

- [x] Add `git_index` listing of tracked and staged paths (no `git` process, `INV-SEC-04`).
- [x] File selection and skips from [FEAT-19 §1.3](../features/FEAT-19-hardcoded-secret-scan.md): `.env*` roles, `.envcrew.toml`, size, binary, symlinks, paths outside the repository, `.envcrewscanignore`, `envcrew:allow`.
- [x] Method 1: collect values from readable plaintext `.env*` files into `Zeroizing` buffers, drop short, low-variety and `local_keys` values, and match with `aho-corasick` (LF and CRLF files).
- [x] Method 2: names from `.env*.example` and plaintext files; assignment forms `NAME = "…"`, `NAME: …`, `"NAME": "…"`, `'NAME' => '…'`, `export NAME=…`; skip placeholders and environment lookups.
- [x] Method 3a: suspicious-name assignment (snake, kebab, camel case) with the same literal filters.
- [x] Method 3b: built-in format list (Stripe, AWS, GitHub, Slack, Google, private key blocks).
- [x] `Finding { path, line, name, method, env }` with no value field; one finding per line and name.
- [x] Unit tests `TC-19-01..03`.

## 3. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `git_index::{list_tracked_paths, list_staged_paths}`, `gitignore::is_dir_ignored`, `env_parser::extract_key_values`, and `src/scan.rs` (`scan_repo`, `ScanReport`, `Finding`, `Method`, `ScanError`), reusing `src/gitignore.rs` and `aho-corasick`/`regex` from `Cargo.lock`, with `TC-19-01..03` passing.
* **Next Exact Resume Step:** Proceed to `TASK-19-02` and `TASK-19-03`.
* **Last Updated:** `2026-12-27`
