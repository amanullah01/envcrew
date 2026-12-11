# `TASK-03-01` — Implement LF/CRLF-Tolerant Lossless `.env` Lexer/Parser & Key Extractor

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-03-01` |
| **Parent Feature ID** | [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Git Branch** | `feat/FEAT-03-lossless-env-parser` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-01-04](./TASK-01-04-test-docsync-pr.md) |
| **Blocks** | [TASK-03-02](./TASK-03-02-env-example-generator.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [04-DESIGN.md §3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement the lossless `.env` lexer/parser (`src/env_parser.rs`) accepting both LF (`\n`) and Windows CRLF (`\r\n`), producing structural `EnvItem` tokens (blank lines, full-line comments, assignments with optional `export` prefix, single/double-quoted multiline support, `=` inside values, and trailing inline comments) and ordered key extraction (`extract_keys`) without exposing secret values in `EnvParseError` (`INV-SEC-08`).

## 2. Implementation Checklist

- [x] Create branch `feat/FEAT-03-lossless-env-parser` from `main` (after `FEAT-01` PR is merged).
- [x] Define `EnvItem`, `ParsedEnv`, and `EnvParseError` (`thiserror` reporting line numbers only, never values).
- [x] Implement character/line scanner supporting `KEY=VAL`, `export KEY=VAL`, `'...'` (multiline literal), `"..."` (multiline with `\"` and `\\` escapes), `=` inside values, and CRLF normalization.
- [x] Implement `extract_keys(input: &str) -> Result<Vec<String>, EnvParseError>`.

## 3. Verification Criteria

- [x] Unit tests confirm identical `EnvItem` and `extract_keys` output for LF and CRLF inputs and clean error reporting on unclosed quotes without printing secrets.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Implemented `EnvItem`, `ParsedEnv`, `EnvParseError`, `parse_env`, and `extract_keys` in `src/env_parser.rs` with full LF/CRLF parity, UTF-8 BOM handling, multiline single/double quotes, inline comments, and secret-safe errors (`INV-SEC-08`).
* **Next Exact Resume Step:** Proceed to `TASK-03-02` (completed on same branch).
* **Last Updated:** `2026-12-11`
