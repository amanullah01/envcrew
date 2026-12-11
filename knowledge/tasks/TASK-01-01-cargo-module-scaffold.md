# `TASK-01-01` — Configure `Cargo.toml` Dependencies, Metadata & Module Skeleton

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-01-01` |
| **Parent Feature ID** | [FEAT-01](../features/FEAT-01-project-scaffold-cli.md) |
| **Git Branch** | `feat/FEAT-01-project-scaffold-cli` |
| **Status** | `NOT_STARTED` |
| **Depends On (Features)** | `None` |
| **Depends On (Tasks)** | `None` |
| **Blocks** | [TASK-01-02](./TASK-01-02-clap-cli-subcommands.md), [TASK-01-03](./TASK-01-03-main-entrypoint-errors.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [03-SYSTEM-ARCHITECTURE.md §2–3](../03-SYSTEM-ARCHITECTURE.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Create `Cargo.toml` with Rust MSRV `1.80+`, metadata, and the exact pure-Rust cross-platform crate stack, plus empty compiling module stubs (`src/lib.rs`, `src/cli.rs`, `src/config.rs`, `src/crypto.rs`, `src/env_parser.rs`, `src/github.rs`, `src/git.rs`, `src/diff.rs`, `src/main.rs`).

## 2. Implementation Checklist

- [ ] Checkout branch `feat/FEAT-01-project-scaffold-cli` from `main` (initialize Git `main` baseline first if not yet initialized).
- [ ] Author `Cargo.toml` (`version = "0.1.0"`, `license = "MIT OR Apache-2.0"`, `rust-version = "1.80"`) with `clap` (`derive`), `age` (`ssh`, `armor`), `serde` (`derive`), `toml`, `reqwest` (`default-features = false`, `blocking`, `rustls-tls`), `similar`, `owo-colors`, `anyhow`, `thiserror`, `dirs`, `rpassword`, `sha2`, `base64`.
- [ ] Add `[dev-dependencies]`: `tempfile`, `assert_cmd`, `predicates`.
- [ ] Create `src/lib.rs` declaring `pub mod cli; pub mod config; pub mod crypto; pub mod diff; pub mod env_parser; pub mod git; pub mod github;`.

## 3. Verification Criteria

- [ ] `cargo check --all-targets` compiles cleanly with zero OpenSSL system requirement.

## 4. Saved Progress & Session Handoff Log

* **Status:** `NOT_STARTED`
* **Completed Items:** None yet.
* **Next Exact Resume Step:** Create `feat/FEAT-01-project-scaffold-cli` branch from `main` and author `Cargo.toml` + module stubs.
* **Last Updated:** `2026-12-11` (Initial planning baseline)
