# `TASK-03-02` — Implement `.env.example` Value Stripper with LF Normalization

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-03-02` |
| **Parent Feature ID** | [FEAT-03](../features/FEAT-03-lossless-env-parser.md) |
| **Git Branch** | `feat/FEAT-03-lossless-env-parser` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Depends On (Tasks)** | [TASK-03-01](./TASK-03-01-lossless-env-lexer.md) |
| **Blocks** | [TASK-03-03](./TASK-03-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [01-BRD.md §2.1.4, §5](../01-BRD.md) \| [04-DESIGN.md §3.4](../04-DESIGN.md) |

## 1. Objective

Implement `generate_example(input: &str) -> Result<String, EnvParseError>` in `src/env_parser.rs` to render a lossless `.env.example` string that preserves every comment, blank line, `export ` prefix, and key order while stripping every secret value after `=` and normalizing all line endings to LF (`\n`).

## 2. Implementation Checklist

- [ ] Implement `ParsedEnv::to_example_string(&self) -> String` and convenience `generate_example(&str)`.
- [ ] Preserve `export KEY=...` -> `export KEY=`, `# comments`, blank lines, and trailing newline consistency.
- [ ] Guarantee output contains zero `\r` characters even when input `.env` uses Windows `\r\n`.

## 3. Verification Criteria

- [ ] Unit tests confirm `DATABASE_URL=postgres://user:secret@host/db` becomes `DATABASE_URL=` and multiline quoted PEM secrets collapse cleanly to `PRIVATE_KEY=` with zero secret bytes leaked.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Implement `.env.example` renderer in `src/env_parser.rs` after `TASK-03-01`.
* **Last Updated:** `2026-12-11`
