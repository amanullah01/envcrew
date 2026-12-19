# `envcrew` — Project Governance, Engineering, Git, Testing & Doc-Sync Rules

> **Document ID:** `DOC-RULES-00`
> **Version:** `1.2.0`
> **Enforcement Level:** **MANDATORY (Companion to root [AGENTS.md](../AGENTS.md))**
> **Related Docs:** [AGENTS.md](../AGENTS.md) | [OVERVIEW.md](./OVERVIEW.md) | [01-BRD.md](./01-BRD.md) | [02-PRD.md](./02-PRD.md) | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | [04-DESIGN.md](./04-DESIGN.md) | [ci.yml](../.github/workflows/ci.yml)

---

## Rule 1 — Git Branching & Pull Request Policy (No Direct Feature Work on `main`)

1. **Protected `main` Principle:** **Never** implement, commit, or push feature code directly on the `main` branch. `main` only receives stable baselines and reviewed Pull Requests (PRs).
   * **Status-Only Exception (maintainer-approved):** Pure progress/status bookkeeping may be committed and pushed **directly to `main`** with no branch or PR (e.g., `docs(status): ...`). This covers only: status values and checkboxes in `knowledge/OVERVIEW.md`, `knowledge/features/*`, `knowledge/tasks/*`; `TC-XX-*` status cells in `knowledge/05-TEST-PLAN.md`; the roadmap status table in `README.md`; PR links; and `Saved Progress & Session Handoff Log` entries. Anything else (source code, specs, design, workflows, rules, CI, scope or wording changes) still requires a branch and PR.
2. **One Branch Per Feature:** Every feature (`FEAT-01` through `FEAT-18`) must be developed on its own dedicated branch created from an up-to-date `main`:
   * **Branch Naming Format:** `feat/<FEATURE-ID>-<kebab-slug>`
   * Examples:
     * `feat/FEAT-01-project-scaffold-cli`
     * `feat/FEAT-02-config-schema`
     * `feat/FEAT-03-lossless-env-parser`
     * `feat/FEAT-04-age-crypto-engine`
     * `feat/FEAT-05-init-git-guardrails`
     * `feat/FEAT-06-recipient-management`
     * `feat/FEAT-07-lock-unlock-commands`
     * `feat/FEAT-08-drift-checker`
     * `feat/FEAT-09-e2e-quality-release-docs`
3. **Branch Cleanup & History Hygiene:**
   * Delete short-lived branches (`feat/*`, `fix/*`, `docs/*`, `chore/*`) after their PR merges.
   * Do **not** create `v1` or `v2` version branches unless maintaining an older major release line.
   * **Never** force-push to `main` or rewrite published history.
4. **Conventional Commits & PR Titles:** Use Conventional Commits for all commits and PR titles (scoping with `FEAT-XX/TASK-XX-YY` for tracked tasks):
   * `feat(FEAT-XX/TASK-XX-YY): <summary>` or `feat: <summary>` — new feature
   * `fix: <summary>` — bug fix
   * `docs: <summary>` — documentation changes only
   * `chore: <summary>` — tooling, CI, or dependency updates
   * `refactor: <summary>` — internal refactoring without behavior change
   * `test: <summary>` — adding or updating tests
   * Breaking changes: append `!` (e.g., `feat!: ...`) and explain migration in the commit body.
5. **Pull Request Title, Description & Merger Manual-Check Standard:** Once all tasks in a feature are implemented, 100% of `TC-XX-*` tests pass, and `README.md` + `knowledge/` docs are synchronized:
   * Push `feat/FEAT-XX-<slug>` to remote origin.
   * Open a Git Pull Request targeting `main` by completely filling out [pull_request_template.md](../.github/pull_request_template.md) (enforced by CI — never leave empty placeholders):
     1. **Proper PR Title:** Must follow Conventional Commits with Feature/module scope, e.g. `feat(FEAT-03): implement lossless LF/CRLF .env parser and .env.example generator`.
     2. **What Was Done, Changed & Updated:** Detailed breakdown of completed `FEAT-XX` / `TASK-XX-YY` items, changed/updated Rust modules, flags, or schemas, and updated `README.md` + `knowledge/` documents.
     3. **Automated Test Cases Checked:** Explicit table of every `TC-XX-YY` test case from [05-TEST-PLAN.md](./05-TEST-PLAN.md) verified `PASSED`, exact `fmt`/`clippy`/`test` results, and any defects auto-fixed during the self-healing loop.
     4. **Manual Verification Checklist for Merger:** Explicit step-by-step CLI commands and manual checks for the human who will merge the PR (e.g., interactive prompts, live GitHub `@username` key fetch, terminal colors, OS file modes, and multi-OS CI green verification).
   * Merge to `main` only after GitHub Actions CI ([ci.yml](../.github/workflows/ci.yml)) passes across Linux, macOS, and Windows and the merger's manual checks pass.

---

## Rule 2 — Mandatory Feature-End Testing, Self-Healing Fix Loop & Completion Gate

1. **Undone Until 100% Pass:** No feature (`FEAT-01`..`FEAT-18`) or feature-end gate task (`TASK-XX-NN`) may **ever** be marked `COMPLETED` while any check is failing or unexecuted. Until 100% of checks pass, the feature **must stay undone** (`IN_PROGRESS` or `TESTING`).
2. **Required Test Suite ([05-TEST-PLAN.md](./05-TEST-PLAN.md)):**
   * **Assigned Feature Test Cases (`TC-XX-*`):** Every numbered test case for `FEAT-XX` in [05-TEST-PLAN.md](./05-TEST-PLAN.md) must be implemented and `PASSED`.
   * **Formatting Check:** `cargo fmt --all -- --check` must exit `0`.
   * **Zero-Warning Static Analysis:** `cargo clippy --all-targets --all-features -- -D warnings` must exit `0`.
   * **Full Regression Suite:** `cargo test --all-targets --all-features` must exit `0` with zero regressions in prior features.
3. **Autonomous Self-Healing Fix Loop (Agent Mandate):**
   * Whenever **any** test case, clippy lint, formatting check, or GitHub Actions CI run fails, the agent **must automatically diagnose the failure, fix the underlying code bug, and re-run the test suite** (`Test -> Diagnose -> Fix -> Re-test`) until all checks pass.
   * **Prohibited Shortcuts:** Never weaken assertions, delete failing tests, add `#[ignore]`, or bypass lints to make a failing feature appear green.
   * Only after 100% pass may the agent mark `TC-XX-*` as `PASSED` in [05-TEST-PLAN.md](./05-TEST-PLAN.md) and transition `FEAT-XX` to `COMPLETED`.

---

## Rule 3 — Task Progress Persistence & Session Resume Protocol

We must never lose context between sessions. Progress must be persisted continuously on disk:

1. **Before Starting Any Work:**
   * Read [OVERVIEW.md](./OVERVIEW.md) -> `Session Resume & Current State` section.
   * Verify all upstream `Depends On` Feature IDs and Task IDs are `COMPLETED`.
   * Open the target `knowledge/tasks/TASK-XX-YY-*.md` file, set `Status` to `IN_PROGRESS`, and update `OVERVIEW.md`.
2. **During & After Every Task Step:**
   * Check off completed items (`- [x]`) in `knowledge/tasks/TASK-XX-YY-*.md`.
   * Update the `Saved Progress & Session Handoff Log` at the bottom of the task file with:
     * Timestamp / session date
     * What was completed (files created/modified, tests passing)
     * Exact next step to execute if paused mid-task
     * Any blockers or notes
   * Mirror status changes (`NOT_STARTED` -> `IN_PROGRESS` -> `TESTING` -> `COMPLETED` or `BLOCKED`) in both the parent `knowledge/features/FEAT-XX-*.md` file and [OVERVIEW.md](./OVERVIEW.md).

---

## Rule 4 — Strict ID Traceability & Dependency Enforcement

1. **Canonical ID Formats:**
   * Features: `FEAT-01` .. `FEAT-18`
   * Tasks: `TASK-<FEAT_NUM>-<SEQ_NUM>` (e.g., `TASK-04-02` belongs to `FEAT-04`)
2. **Cross-Reference Requirement:**
   * Every feature file (`knowledge/features/FEAT-XX-*.md`) must declare its `Feature ID`, `Git Branch`, `Upstream Feature Dependencies`, `Downstream Dependent Features`, `Child Task IDs`, and `Related Spec Sections`.
   * Every task file (`knowledge/tasks/TASK-XX-YY-*.md`) must declare its `Task ID`, `Parent Feature ID`, `Git Branch`, `Depends On (Feature IDs & Task IDs)`, and `Blocks (Task IDs / Feature IDs)`.
   * [OVERVIEW.md](./OVERVIEW.md) maintains the master index of all Features, Tasks, Dependencies, and Statuses.
3. **Dependency Ordering:** Never begin implementation of a Task or Feature while any of its `Depends On` IDs are incomplete.

---

## Rule 5 — Living Documentation Synchronization Rule

Whenever **any** feature, command behavior, schema, dependency, error contract, or task scope is created, modified, or completed, you **must** inspect and update all impacted files in the same feature branch before opening/merging the PR:

| Document | Update Trigger |
| :--- | :--- |
| [../README.md](../README.md) | **Always keep updated** on every feature completion or UX/flag/config/install/status change (update Roadmap status table, CLI reference, examples, or Security Model). |
| [01-BRD.md](./01-BRD.md) | Scope changes, business goals, risk mitigations, or out-of-scope boundaries change. |
| [02-PRD.md](./02-PRD.md) | CLI flags, subcommand UX, prompts, output formatting, exit codes, or acceptance criteria change. |
| [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | Crate dependencies, module boundaries, cross-platform behavior, or security invariants change. |
| [04-DESIGN.md](./04-DESIGN.md) | Rust structs/enums, `.envcrew.toml` schema fields, error types, or algorithms change. |
| [05-TEST-PLAN.md](./05-TEST-PLAN.md) | Test case execution status updates (`PENDING` -> `FAILING` -> `PASSED`), or new edge-case/regression tests are added. |
| [workflows/*.mmd](./workflows/WORKFLOWS.md) | Command workflows, crypto flows, architecture edges, or feature/task dependencies change. |
| `knowledge/features/FEAT-XX-*.md` | Feature status, branch/PR link, implementation notes, or test gate results update. |
| `knowledge/tasks/TASK-XX-YY-*.md` | Sub-step checklist, test results, status, or saved session handoff log updates. |
| [OVERVIEW.md](./OVERVIEW.md) | Task/Feature status, completion counters, PR status, or active resume pointer updates. |

---

## Rule 6 — Mandatory Security Invariants (`INV-SEC-01` .. `INV-SEC-08`)

Every line of code in `envcrew` must uphold these eight invariants without exception:

1. **`INV-SEC-01` — Zero Custom Cryptography:** Use the audited `age` crate (`ssh`, `armor`) for encryption and the audited RustCrypto `ssh-key` crate (`ed25519` OpenSSH `SSHSIG`, `FEAT-16`) for detached signatures exclusively. Never hand-roll ciphers, KDFs, signature schemes, or randomness.
2. **`INV-SEC-02` — Strict Recipient Allowlist (No Plugins):** Only accept `age1...` (native x25519), `ssh-ed25519`, and `ssh-rsa`. Explicitly reject `age1plugin...`, `ecdsa-*`, `sk-*`, and unknown key formats to prevent arbitrary binary/plugin execution.
3. **`INV-SEC-03` — Key Pinning (TOFU):** Only make network calls to `https://github.com/<user>.keys` inside `envcrew add`. Display SHA-256 fingerprints for confirmation and pin exact public keys in `.envcrew.toml`. Never perform network I/O during `lock`, `unlock`, `check`, `init`, `remove`, or `trust`.
4. **`INV-SEC-04` — No Shelling Out:** Never invoke `std::process::Command` to call external `ssh`, `age`, or `git` binaries for cryptographic or config operations.
5. **`INV-SEC-05` — Restrictive File Permissions:** On Unix (`#[cfg(unix)]`), set unlocked `.env` files to `0o600` (`rw-------`) and `.git/hooks/pre-commit` to `0o755`. Keep Windows builds free of Unix-only imports.
6. **`INV-SEC-06` — Plaintext Leak Prevention:** Ensure `.env` and `.env.*` (excluding `*.enc` and `*.example`) are in `.gitignore` on `init`, and offer an LF-normalized `pre-commit` hook blocking plaintext `.env` commits.
7. **`INV-SEC-07` — Zero Telemetry:** Never send analytics, usage metrics, logs, or metadata to any remote server.
8. **`INV-SEC-08` — Memory & Log Hygiene:** Never print, format, or log plaintext secret values in error messages, diffs, debug traits, or panic output.

---

## Rule 7 — Rust Coding & Cross-Platform Standards

1. **Zero Panics in Production Code:** **Never** use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` in non-test production code under `src/` (once a feature's command handler is implemented).
2. **Layered Error Handling:**
   * Domain modules (`config.rs`, `crypto.rs`, `env_parser.rs`, `github.rs`, `git.rs`, `diff.rs`) define typed errors via `thiserror::Error`.
   * Entrypoint and command handlers (`main.rs`, `commands`) return `anyhow::Result<T>` enriched with `.context("...")`.
3. **Cross-Platform Path Hygiene:**
   * Always use `std::path::{Path, PathBuf}` and `dirs::{home_dir, config_dir}`.
   * Never hardcode `/` path strings or `~` home expansion.
4. **Line-Ending Hygiene (LF vs CRLF):**
   * Accept both `\n` (LF) and `\r\n` (CRLF) when reading `.env`, `.env.example`, `.pub`, or `.gitignore`.
   * Always write `.env.example`, `.env.enc`, `.envcrew.toml`, and `.git/hooks/pre-commit` with LF (`\n`) line endings.
5. **Deterministic Serialization:**
   * Use ordered maps (`BTreeMap`) for `.envcrew.toml` serialization and preserve exact comment, blank-line, and key order when generating `.env.example`.

---

## Rule 8 — Versioning, Releases & Required Public Repository Files

1. **SemVer & Dual License:** Start initial public releases at `0.1.0` (`0.y.z` during pre-1.0 evolution; `1.0.0` once stable) under dual license `MIT OR Apache-2.0`.
2. **Tag-Based Releases (Immutable Tags):**
   * Bump `version` in `Cargo.toml` and update `Cargo.lock`.
   * Update `CHANGELOG.md` (*Keep a Changelog* sections: *Added*, *Changed*, *Fixed*, *Security*).
   * Commit to `main` with `chore(release): prepare vX.Y.Z` and create an annotated tag `git tag -a vX.Y.Z -m "Release vX.Y.Z"`.
   * Push commit and tags (`git push && git push --tags`) to trigger automated release builds. Never delete, move, or overwrite a published tag; ship `vX.Y.Z+1` for fixes.
   * After the GitHub release is live, `release.yml` publishes the crate to crates.io through trusted publishing, in the `crates-io` environment. Never store a crates.io token in the repository. A crates.io version can never be replaced.
3. **Required Root Repository Files:** Maintain `AGENTS.md`, `README.md`, `LICENSE-MIT`, `LICENSE-APACHE`, `CHANGELOG.md`, `SECURITY.md` (private vulnerability disclosure), and `CONTRIBUTING.md` at the repository root.

---

## Rule 9 — Antigravity Session & Model-Tier Selection Hygiene

To optimize reasoning quality, latency, and quota when developing `envcrew` in Antigravity:

1. **One Fresh Session Per Feature (`FEAT-XX`):** Start a fresh conversation at each feature boundary (`FEAT-01` .. `FEAT-18`), resuming cleanly from [OVERVIEW.md](./OVERVIEW.md).
2. **Never Switch Models Mid-Session / Mid-Feature:** Toggling models, thinking effort levels, or Plan Mode inside an active conversation invalidates the prompt cache and triggers steep latency and token-cost penalties. Pick the feature's recommended tier **before** sending the first prompt of that feature, and keep all tasks within that feature on the same model (with subagents set to `inherit`).
3. **Feature Model-Tier Mapping (Version-Agnostic Tiers):**

| Model Tier | Example Antigravity Models | Assigned Features | Rationale |
| :--- | :--- | :--- | :--- |
| **Fast / Efficient** | *Gemini Flash* | `FEAT-01`, `FEAT-08` | Well-defined `Cargo.toml` / `clap` scaffolding and straightforward key-set diffing. |
| **Balanced Coding** | *Gemini Pro*, *Claude Sonnet* | `FEAT-02`, `FEAT-05`, `FEAT-06`, `FEAT-07`, `FEAT-10`, `FEAT-14` | Multi-file Rust domain logic, TOML/path/gitignore validation, `rustls` HTTP client, and CLI orchestration. |
| **High-Reasoning** | *Gemini Pro (High)*, *Claude Opus / Sonnet Thinking* | `FEAT-03`, `FEAT-04`, `FEAT-09`, `FEAT-11`..`FEAT-13`, `FEAT-15`..`FEAT-18` | Multiline/CRLF/`local_keys` `.env` lexer, audited `age` & `SSHSIG` crypto, alias-bound TOFU trust & lockout gates, and `INV-SEC-01..08` security audits. |
