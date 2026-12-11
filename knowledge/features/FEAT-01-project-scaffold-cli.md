# `FEAT-01` — Project Scaffold & CLI Foundation

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-01` |
| **Status** | `TESTING` |
| **Recommended Model Tier** | `Fast / Efficient` *(e.g., Gemini Flash — fresh session, no mid-feature switch)* |
| **Git Branch** | `feat/FEAT-01-project-scaffold-cli` |
| **PR Status** | `OPEN` (Target: `main`) |
| **Required Test Cases** | `TC-01-01` .. `TC-01-04` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) — *Stay undone & auto-fix until 100% pass* |
| **Depends On (Features)** | `None` (Root Foundation Feature) |
| **Blocks (Features)** | [FEAT-02](./FEAT-02-config-schema-management.md), [FEAT-03](./FEAT-03-lossless-env-parser.md), [FEAT-04](./FEAT-04-age-crypto-engine.md) |
| **Related Specs** | [01-BRD.md §2.1](../01-BRD.md) \| [02-PRD.md §2](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §2–3](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §1](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

Bootstrap the `envlock` Rust crate (`Cargo.toml`, `src/lib.rs`, `src/cli.rs`, `src/main.rs`, and clean module stubs) with all required cross-platform dependencies (`clap`, `age`, `serde`, `toml`, `reqwest` with `rustls-tls`, `similar`, `owo-colors`, `anyhow`, `thiserror`, `dirs`, `rpassword`, `sha2`, `base64`, plus dev-dependencies `tempfile`, `assert_cmd`, `predicates`). Wire up all 6 CLI subcommands (`init`, `add`, `remove`, `lock`, `unlock`, `check`) with `--help`, `--version`, `-e/--env <NAME>`, and structured exit-code handling.

---

## 2. Task Breakdown (`FEAT-01`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-01-01` | Configure `Cargo.toml` dependencies, metadata, and module skeleton | `None` | `TASK-01-02`, `TASK-01-03` | `COMPLETED` | [TASK-01-01-cargo-module-scaffold.md](../tasks/TASK-01-01-cargo-module-scaffold.md) |
| `TASK-01-02` | Implement `clap` CLI definitions (`src/cli.rs`) for all 6 subcommands | `TASK-01-01` | `TASK-01-03` | `COMPLETED` | [TASK-01-02-clap-cli-subcommands.md](../tasks/TASK-01-02-clap-cli-subcommands.md) |
| `TASK-01-03` | Implement `src/main.rs` entrypoint, error formatting, and exit codes | `TASK-01-02` | `TASK-01-04` | `COMPLETED` | [TASK-01-03-main-entrypoint-errors.md](../tasks/TASK-01-03-main-entrypoint-errors.md) |
| `TASK-01-04` | Feature test verification, knowledge doc sync, and Git PR (`FEAT-01`) | `TASK-01-03` | `FEAT-02`, `FEAT-03`, `FEAT-04` | `TESTING` | [TASK-01-04-test-docsync-pr.md](../tasks/TASK-01-04-test-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] `cargo fmt --all -- --check` passes.
- [x] `cargo clippy --all-targets --all-features -- -D warnings` passes with zero warnings.
- [x] `cargo test` passes unit tests for CLI argument parsing (`init`, `add`, `remove`, `lock`, `unlock`, `check`, `--env`, `--help`, `--version`).
- [x] No OpenSSL native dependency introduced (`reqwest` strictly uses `rustls-tls` with `default-features = false`).
- [x] Zero `.unwrap()` or `.expect()` in non-test code under `src/`.

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** TASK-01-01..03 complete; fmt, clippy and 12 tests pass (TC-01-01..04 PASSED). Remaining: push branch, open PR, pass CI.
* **PR Link:** https://github.com/amanullah01/envlock/pull/1
