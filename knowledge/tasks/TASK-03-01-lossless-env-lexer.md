# `TASK-03-01` — Implement LF/CRLF-Tolerant Lossless `.env` Lexer/Parser & Key Extractor

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-03-01` |
| **Parent Feature ID** | [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Git Branch** | `feat/FEAT-03-lossless-env-parser` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-01-04](./TASK-01-04-test-docsync-pr.md) |
| **Blocks** | [TASK-03-02](./TASK-03-02-env-example-generator.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [04-DESIGN.md §3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement the lossless `.env` lexer/parser (`src/env_parser.rs`) accepting both LF (`\n`) and Windows CRLF (`\r\n`), producing structural `EnvItem` tokens (blank lines, full-line comments, assignments with optional `export` prefix, single/double-quoted multiline support, `=` inside values, and trailing inline comments) and ordered key extraction (`extract_keys`) without exposing secret values in `EnvParseError` (`INV-SEC-08`).

## 2. Implementation Checklist

- [ ] Create branch `feat/FEAT-03-lossless-env-parser` from `main` (after `FEAT-01` PR is merged).
- [ ] Define `EnvItem`, `ParsedEnv`, and `EnvParseError` (`thiserror` reporting line numbers only, never values).
- [ ] Implement character/line scanner supporting `KEY=VAL`, `export KEY=VAL`, `'...'` (multiline literal), `"..."` (multiline with `\"` and `\\` escapes), `=` inside values, and CRLF normalization.
- [ ] Implement `extract_keys(input: &str) -> Result<Vec<String>, EnvParseError>`.

## 3. Verification Criteria

- [ ] Unit tests confirm identical `EnvItem` and `extract_keys` output for LF and CRLF inputs and clean error reporting on unclosed quotes without printing secrets.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Branch `feat/FEAT-03-lossless-env-parser` after `FEAT-01` merge and implement `src/env_parser.rs` lexer.
* **Last Updated:** `2026-12-11`
