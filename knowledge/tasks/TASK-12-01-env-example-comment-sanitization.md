# `TASK-12-01` — Scrub Commented-Out `KEY=VAL`, Strip Inline Comments by Default & Add `--keep-inline-comments`

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-12-01` |
| **Parent Feature ID** | [FEAT-12](../features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| **Git Branch** | `feat/FEAT-12-comment-scrubbing-hook-hardening` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | [FEAT-10](../features/FEAT-10-config-role-paths-gitignore-guard.md) |
| **Depends On (Tasks)** | [TASK-10-03](./TASK-10-03-test-docsync-pr.md) |
| **Blocks** | [TASK-12-03](./TASK-12-03-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [04-DESIGN.md §3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Prevent historical credentials commented out in `.env` (`# OLD_STRIPE=sk_live_...` or `API=abc # prev: sk_live_...`) from leaking into `.env.example` (`Finding 4 [Medium]`).

## 2. Implementation Checklist

- [ ] Update `ParsedEnv::to_example_string` / `to_example_string_with_options(keep_inline_comments: bool)` in `src/env_parser.rs`:
  - Rewrite commented-out `KEY=VALUE` / `export KEY=VALUE` lines to `# KEY=` / `# export KEY=`, preserving leading whitespace and `#` prefix while scrubbing the value.
  - Omit inline comments by default (`keep_inline_comments = false`), preserving them only when `keep_inline_comments = true`.
- [ ] Add `scan_suspicious_comment_lines(&self) -> Vec<usize>` returning 1-based item/line indices for full-line comments matching high-confidence token prefixes (`sk_live_`, `sk_test_`, `rk_live_`, `ghp_`, `github_pat_`, `gho_`, `glpat-`, `AKIA`, `xoxb-`, `xoxp-`, `-----BEGIN `) without storing or printing secret values (`INV-SEC-08`).
- [ ] Add `--keep-inline-comments` to `Commands::Lock` in `src/cli.rs` and print non-leaking line-number warnings on suspicious comments in `commands::lock`.

## 3. Verification Criteria

- [ ] Unit tests confirm `# OLD_STRIPE=sk_live_OLDSECRET` becomes `# OLD_STRIPE=` and `API=abc # prev: sk_live_PREV` becomes `API=` by default (and keeps safe inline notes when `--keep-inline-comments` is passed).

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** `None`
* **Next Exact Resume Step:** Start on `feat/FEAT-12-comment-scrubbing-hook-hardening`.
* **Last Updated:** `2026-12-12`
