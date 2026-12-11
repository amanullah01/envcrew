# `TASK-08-01` — Implement Key-Set Drift Analyzer & Colored Diff Formatter (`src/diff.rs`)

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-08-01` |
| **Parent Feature ID** | [FEAT-08](../features/FEAT-08-drift-checker.md) |
| **Git Branch** | `feat/FEAT-08-drift-checker` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-02](../features/FEAT-02-config-schema-management.md), [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Depends On (Tasks)** | [TASK-02-04](./TASK-02-04-test-docsync-pr.md), [TASK-03-03](./TASK-03-03-test-docsync-pr.md) |
| **Blocks** | [TASK-08-02](./TASK-08-02-check-command-ci.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.6](../01-BRD.md) \| [04-DESIGN.md §7](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `src/diff.rs` to compare extracted keys from `.env.example` and `.env` (handling LF and CRLF identically via `env_parser::extract_keys`) and render crisp colored Git-style output (`similar` + `owo-colors`) highlighting missing keys in **red** (`- KEY`) and extra keys in **yellow** (`+ KEY`) without ever exposing secret values (`INV-SEC-08`).

## 2. Implementation Checklist

- [ ] Create branch `feat/FEAT-08-drift-checker` from `main` (after `FEAT-02` and `FEAT-03` PRs are merged).
- [ ] Define `DriftReport { missing_keys: Vec<String>, extra_keys: Vec<String> }` and `compute_drift(example_str, env_str)`.
- [ ] Implement colored & `--ci` / `NO_COLOR`-friendly diff formatter rendering only key names.

## 3. Verification Criteria

- [ ] Unit tests confirm clean match, missing keys, extra keys, combined drift, CRLF vs LF parity, and zero secret-value leakage.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Branch `feat/FEAT-08-drift-checker` after `FEAT-02` + `FEAT-03` merge and implement `src/diff.rs`.
* **Last Updated:** `2026-12-11`
