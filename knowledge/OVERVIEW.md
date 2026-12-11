# `envlock` — Master Project Overview, Dependency Matrix & Saved Progress Tracker

> **Document ID:** `DOC-OVERVIEW-00`
> **Project Version:** `v0.1 MVP`
> **Single Control Plane:** Start every development session here to see exact saved progress, dependencies, active Git branch, and the next task to resume.

---

## 1. Session Resume & Saved Progress State

| Field | Current Saved Value |
| :--- | :--- |
| **Current Phase** | `Wave 3 in progress — FEAT-05 (PR #7) & FEAT-06 (PR #10) merged; FEAT-07 (PR #8) ready; FEAT-08 in progress` |
| **Features Completed** | `7 / 9` (`78%`) — *Features stay undone (`IN_PROGRESS`/`TESTING`) until 100% of their `TC-XX-*` tests pass* |
| **Tasks Completed** | `26 / 32` (`81%`) |
| **Test Cases Passed** | `27 / 35` (`77%`) — `TC-01-01..04`, `TC-02-01..04`, `TC-03-01..04`, `TC-04-01..05`, `TC-05-01..03`, `TC-06-01..04`, `TC-07-01..03` PASSED; tracked in [05-TEST-PLAN.md](./05-TEST-PLAN.md) |
| **Current / Next Feature to Start** | [FEAT-05](./features/FEAT-05-init-git-guardrails.md), [FEAT-06](./features/FEAT-06-recipient-management.md), [FEAT-07](./features/FEAT-07-lock-unlock-commands.md), or [FEAT-08](./features/FEAT-08-drift-checker.md) *(Wave 3 unblocked)* |
| **Recommended Model Tier (Next Feature)** | `Balanced Coding` *(FEAT-05..07)* or `Fast / Efficient` *(FEAT-08)* |
| **Current / Next Task to Resume** | [TASK-05-01](./tasks/TASK-05-01-gitignore-guard.md) (FEAT-05) / [TASK-06-01](./tasks/TASK-06-01-github-keys-fetcher.md) (FEAT-06) / [TASK-07-01](./tasks/TASK-07-01-lock-command-handler.md) (FEAT-07) / [TASK-08-01](./tasks/TASK-08-01-drift-diff-engine.md) (FEAT-08) |
| **Required Feature Branch** | `feat/FEAT-05-init-git-guardrails` / `feat/FEAT-06-recipient-management` / `feat/FEAT-07-lock-unlock-commands` / `feat/FEAT-08-drift-checker` |
| **Git Repository Baseline Note** | Baseline docs, rules, test plan & CI committed on `main` (`origin` -> `amanullah01/envlock.git`). `FEAT-01` merged via PR #1. `FEAT-02` merged via PR #4. `FEAT-03` merged via PR #5. `FEAT-04` merged via PR #6. |
| **Last Updated** | `2026-12-11` |

---

## 2. Knowledge Base & Governance Map

| Category | Document / File | Purpose |
| :--- | :--- | :--- |
| **Public Project README** | [../README.md](../README.md) | Public overview, roadmap status table, quickstart, CLI reference, `.envlock.toml` guide, comparison table & Security Model (**must be kept updated on every feature PR**). |
| **Root Agent Rules** | [../AGENTS.md](../AGENTS.md) | Auto-discovered root rules for AI agents & contributors (build/test commands, trunk Git flow, Conventional Commits, SemVer tag releases, required OSS files & security invariants). |
| **Governance & Rules** | [RULES.md](./RULES.md) | Detailed project rules: Git feature branches, PRs, testing gates, progress persistence, doc-sync, security invariants & Rust standards. |
| **Business Spec (BRD)** | [01-BRD.md](./01-BRD.md) | Problem statement, business goals (`BG-01..06`), target users, MVP scope boundaries, and risk mitigations (`RSK-01..04`). |
| **Product Spec (PRD)** | [02-PRD.md](./02-PRD.md) | Personas, user stories (`US-01..07`), CLI UX conventions, and command-by-command acceptance criteria. |
| **System Architecture** | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | Pure-Rust crate stack, module dependency DAG, threat model, security invariants (`INV-SEC-01..08`), and OS compatibility matrix. |
| **Engineering Design** | [04-DESIGN.md](./04-DESIGN.md) | Low-level Rust structs/enums, `.envlock.toml` schema, lossless `.env` parser AST, `age` crypto & identity chain, and diff algorithm. |
| **Master Test Plan** | [05-TEST-PLAN.md](./05-TEST-PLAN.md) | All 35 traceable test cases (`TC-01-01`..`TC-09-05`), security invariant coverage matrix, and autonomous self-healing auto-fix rules. |
| **Visual Workflows** | [workflows/WORKFLOWS.md](./workflows/WORKFLOWS.md) | Rendered index of all 5 standalone Mermaid workflow code files (`.mmd`). |
| **Mermaid Code (`WF-01`)** | [workflows/01-system-architecture.mmd](./workflows/01-system-architecture.mmd) | Component, module, filesystem, and network boundary diagram. |
| **Mermaid Code (`WF-02`)** | [workflows/02-cli-command-workflows.mmd](./workflows/02-cli-command-workflows.mmd) | Execution flowcharts for `init`, `add`, `remove`, `lock`, `unlock`, and `check`. |
| **Mermaid Code (`WF-03`)** | [workflows/03-crypto-key-lifecycle.mmd](./workflows/03-crypto-key-lifecycle.mmd) | Sequence diagram for TOFU GitHub key pinning, offline encryption, and 5-step key discovery. |
| **Mermaid Code (`WF-04`)** | [workflows/04-feature-task-dependency-dag.mmd](./workflows/04-feature-task-dependency-dag.mmd) | Wave 1–4 Feature & Task execution dependency DAG. |
| **Mermaid Code (`WF-05`)** | [workflows/05-git-branch-test-pr-ci-workflow.mmd](./workflows/05-git-branch-test-pr-ci-workflow.mmd) | Branching, checkpointing, feature testing, doc-sync, GitHub CI, and PR workflow. |
| **CI & PR Automation** | [.github/workflows/ci.yml](../.github/workflows/ci.yml) \| [pull_request_template.md](../.github/pull_request_template.md) | Multi-OS (`Linux`, `macOS`, `Windows`) CI + automated PR title/body validator & mandatory PR template (Done/Changed, Checked `TC-XX-*`, Merger Manual Checks). |

---

## 3. Master Feature Registry & Dependency Matrix (`FEAT-01` – `FEAT-09`)

> **Antigravity Model-Tier Hygiene ([RULES.md Rule 9](./RULES.md)):** Start a **fresh session per feature** using its recommended tier below, and **never switch models mid-feature** (preserves prompt cache):
> * **`Fast / Efficient`** *(e.g., Gemini Flash)* — Scaffolding & straightforward CLI diffing
> * **`Balanced Coding`** *(e.g., Gemini Pro / Claude Sonnet)* — Standard Rust domain modules, I/O & CLI workflows
> * **`High-Reasoning`** *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)* — Lexer state machines, `age`/SSH crypto & security audits

| Wave | Feature ID | Feature Name | Recommended Model Tier | Dedicated Git Branch | Depends On | Blocks | Tasks | Test Cases ([05-TEST-PLAN](./05-TEST-PLAN.md)) | Status | PR |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **1** | [FEAT-01](./features/FEAT-01-project-scaffold-cli.md) | Project Scaffold & CLI Foundation | `Fast / Efficient` | `feat/FEAT-01-project-scaffold-cli` | `None` | `FEAT-02..04` | 4 | `TC-01-01..04` (4) | `COMPLETED` | [#1](https://github.com/amanullah01/envlock/pull/1) |
| **2** | [FEAT-02](./features/FEAT-02-config-schema-management.md) | Config Schema & Env Resolution | `Balanced Coding` | `feat/FEAT-02-config-schema` | `FEAT-01` | `FEAT-05..08` | 4 | `TC-02-01..04` (4) | `COMPLETED` | [#4](https://github.com/amanullah01/envlock/pull/4) |
| **2** | [FEAT-03](./features/FEAT-03-lossless-env-parser.md) | Lossless `.env` Parser & Example Generator | `High-Reasoning` | `feat/FEAT-03-lossless-env-parser` | `FEAT-01` | `FEAT-07..08` | 3 | `TC-03-01..04` (4) | `COMPLETED` | [#5](https://github.com/amanullah01/envlock/pull/5) |
| **2** | [FEAT-04](./features/FEAT-04-age-crypto-engine.md) | Audited `age` Crypto & Key Validation | `High-Reasoning` | `feat/FEAT-04-age-crypto-engine` | `FEAT-01` | `FEAT-05..07` | 4 | `TC-04-01..05` (5) | `COMPLETED` | [#6](https://github.com/amanullah01/envlock/pull/6) |
| **3** | [FEAT-05](./features/FEAT-05-init-git-guardrails.md) | Repo Initialization & Git Guardrails (`init`) | `Balanced Coding` | `feat/FEAT-05-init-git-guardrails` | `FEAT-02`, `FEAT-04` | `FEAT-09` | 4 | `TC-05-01..03` (3) | `COMPLETED` | [#7](https://github.com/amanullah01/envlock/pull/7) |
| **3** | [FEAT-06](./features/FEAT-06-recipient-management.md) | GitHub Key Fetcher & Recipients (`add`/`remove`) | `Balanced Coding` | `feat/FEAT-06-recipient-management` | `FEAT-02`, `FEAT-04` | `FEAT-09` | 4 | `TC-06-01..04` (4) | `COMPLETED` | [#10](https://github.com/amanullah01/envlock/pull/10) |
| **3** | [FEAT-07](./features/FEAT-07-lock-unlock-commands.md) | Secret Lock & Unlock Commands (`lock`/`unlock`) | `Balanced Coding` | `feat/FEAT-07-lock-unlock-commands` | `FEAT-02..04` | `FEAT-09` | 3 | `TC-07-01..03` (3) | `COMPLETED` | [#8](https://github.com/amanullah01/envlock/pull/8) |
| **3** | [FEAT-08](./features/FEAT-08-drift-checker.md) | Environment Drift Checker (`check`) | `Fast / Efficient` | `feat/FEAT-08-drift-checker` | `FEAT-02`, `FEAT-03` | `FEAT-09` | 3 | `TC-08-01..03` (3) | `NOT_STARTED` | `-` |
| **4** | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | E2E Integration Suite, Security Audit & Docs | `High-Reasoning` | `feat/FEAT-09-e2e-quality-release-docs` | `FEAT-05..08` | `v0.1 Release` | 3 | `TC-09-01..05` (5) | `NOT_STARTED` | `-` |

---

## 4. Complete Master Task Registry (`TASK-01-01` – `TASK-09-03`)

> **Status Legend:** `NOT_STARTED` | `IN_PROGRESS` | `BLOCKED` | `TESTING` | `COMPLETED`

| Task ID | Feature ID | Task Title | Depends On (IDs) | Blocks (IDs) | Status | Saved Checkpoint / Notes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| [TASK-01-01](./tasks/TASK-01-01-cargo-module-scaffold.md) | [FEAT-01](./features/FEAT-01-project-scaffold-cli.md) | Configure `Cargo.toml` dependencies, metadata & module skeleton | `None` | `TASK-01-02`, `TASK-01-03` | `COMPLETED` | Done on feat/FEAT-01-project-scaffold-cli |
| [TASK-01-02](./tasks/TASK-01-02-clap-cli-subcommands.md) | [FEAT-01](./features/FEAT-01-project-scaffold-cli.md) | Implement `clap` CLI definitions (`src/cli.rs`) for 6 subcommands | `TASK-01-01` | `TASK-01-03` | `COMPLETED` | Done on feat/FEAT-01-project-scaffold-cli |
| [TASK-01-03](./tasks/TASK-01-03-main-entrypoint-errors.md) | [FEAT-01](./features/FEAT-01-project-scaffold-cli.md) | Implement `src/main.rs` entrypoint, error formatting & exit codes | `TASK-01-02` | `TASK-01-04` | `COMPLETED` | Done on feat/FEAT-01-project-scaffold-cli |
| [TASK-01-04](./tasks/TASK-01-04-test-docsync-pr.md) | [FEAT-01](./features/FEAT-01-project-scaffold-cli.md) | Feature test gate, knowledge doc sync & Git PR (`FEAT-01`) | `TASK-01-03` | `FEAT-02`, `FEAT-03`, `FEAT-04` | `COMPLETED` | Merged to `main` via PR #1 |
| [TASK-02-01](./tasks/TASK-02-01-toml-schema-models.md) | [FEAT-02](./features/FEAT-02-config-schema-management.md) | Define `.envlock.toml` serde models & deterministic `BTreeMap` | `TASK-01-04` (`FEAT-01`) | `TASK-02-02`, `TASK-02-03` | `COMPLETED` | Done on feat/FEAT-02-config-schema |
| [TASK-02-02](./tasks/TASK-02-02-config-io-env-resolution.md) | [FEAT-02](./features/FEAT-02-config-schema-management.md) | Implement config load/save, LF output, env paths & `ConfigError` | `TASK-02-01` | `TASK-02-03`, `TASK-02-04` | `COMPLETED` | Done on feat/FEAT-02-config-schema |
| [TASK-02-03](./tasks/TASK-02-03-recipient-pin-remove-ops.md) | [FEAT-02](./features/FEAT-02-config-schema-management.md) | Implement recipient lookup, pinning & single-env/`--all` removal | `TASK-02-02` | `TASK-02-04` | `COMPLETED` | Done on feat/FEAT-02-config-schema |
| [TASK-02-04](./tasks/TASK-02-04-test-docsync-pr.md) | [FEAT-02](./features/FEAT-02-config-schema-management.md) | Unit tests for `src/config.rs`, doc sync & Git PR (`FEAT-02`) | `TASK-02-03` | `FEAT-05`, `FEAT-06`, `FEAT-07`, `FEAT-08` | `COMPLETED` | Merged to `main` via PR #4 |
| [TASK-03-01](./tasks/TASK-03-01-lossless-env-lexer.md) | [FEAT-03](./features/FEAT-03-lossless-env-parser.md) | Implement LF/CRLF-tolerant lossless `.env` lexer & key extractor | `TASK-01-04` (`FEAT-01`) | `TASK-03-02` | `COMPLETED` | Done on feat/FEAT-03-lossless-env-parser |
| [TASK-03-02](./tasks/TASK-03-02-env-example-generator.md) | [FEAT-03](./features/FEAT-03-lossless-env-parser.md) | Implement `.env.example` value stripper with LF normalization | `TASK-03-01` | `TASK-03-03` | `COMPLETED` | Done on feat/FEAT-03-lossless-env-parser |
| [TASK-03-03](./tasks/TASK-03-03-test-docsync-pr.md) | [FEAT-03](./features/FEAT-03-lossless-env-parser.md) | Edge-case `.env` parser tests, doc sync & Git PR (`FEAT-03`) | `TASK-03-02` | `FEAT-07`, `FEAT-08` | `COMPLETED` | Merged to `main` via PR #5 |
| [TASK-04-01](./tasks/TASK-04-01-recipient-validation-fingerprints.md) | [FEAT-04](./features/FEAT-04-age-crypto-engine.md) | Implement strict recipient validator & SHA-256 fingerprints | `TASK-01-04` (`FEAT-01`) | `TASK-04-02`, `TASK-04-04` | `COMPLETED` | Done on feat/FEAT-04-age-crypto-engine |
| [TASK-04-02](./tasks/TASK-04-02-age-armored-encryption.md) | [FEAT-04](./features/FEAT-04-age-crypto-engine.md) | Implement multi-recipient ASCII-armored `age` encryption (LF) | `TASK-04-01` | `TASK-04-03`, `TASK-04-04` | `COMPLETED` | Done on feat/FEAT-04-age-crypto-engine |
| [TASK-04-03](./tasks/TASK-04-03-identity-discovery-decryption.md) | [FEAT-04](./features/FEAT-04-age-crypto-engine.md) | Implement 5-step identity discovery, passphrase, decrypt & `0o600` | `TASK-04-02` | `TASK-04-04` | `COMPLETED` | Done on feat/FEAT-04-age-crypto-engine |
| [TASK-04-04](./tasks/TASK-04-04-test-docsync-pr.md) | [FEAT-04](./features/FEAT-04-age-crypto-engine.md) | Ephemeral-key crypto & rejection tests, doc sync & PR (`FEAT-04`) | `TASK-04-03` | `FEAT-05`, `FEAT-06`, `FEAT-07` | `COMPLETED` | Merged to `main` via PR #6 |
| [TASK-05-01](./tasks/TASK-05-01-gitignore-guard.md) | [FEAT-05](./features/FEAT-05-init-git-guardrails.md) | Implement `.gitignore` secret-pattern checker & idempotent updater | `TASK-02-04`, `TASK-04-04` | `TASK-05-02`, `TASK-05-03` | `COMPLETED` | Done on feat/FEAT-05-init-git-guardrails |
| [TASK-05-02](./tasks/TASK-05-02-precommit-hook-installer.md) | [FEAT-05](./features/FEAT-05-init-git-guardrails.md) | Implement cross-platform LF `.git/hooks/pre-commit` installer | `TASK-05-01` | `TASK-05-03` | `COMPLETED` | Done on feat/FEAT-05-init-git-guardrails |
| [TASK-05-03](./tasks/TASK-05-03-init-command-handler.md) | [FEAT-05](./features/FEAT-05-init-git-guardrails.md) | Wire `envlock init` command handler with SSH `.pub` auto-detection | `TASK-05-01`, `TASK-05-02` | `TASK-05-04` | `COMPLETED` | Done on feat/FEAT-05-init-git-guardrails |
| [TASK-05-04](./tasks/TASK-05-04-test-docsync-pr.md) | [FEAT-05](./features/FEAT-05-init-git-guardrails.md) | Unit & CLI tests for `init`, doc sync & Git PR (`FEAT-05`) | `TASK-05-03` | `FEAT-09` | `COMPLETED` | Merged to `main` via PR #7 |
| [TASK-06-01](./tasks/TASK-06-01-github-keys-fetcher.md) | [FEAT-06](./features/FEAT-06-recipient-management.md) | Implement `rustls` GitHub key fetcher & filter (`src/github.rs`) | `TASK-02-04`, `TASK-04-04` | `TASK-06-02` | `COMPLETED` | Done on feat/FEAT-06-recipient-management |
| [TASK-06-02](./tasks/TASK-06-02-add-command-tofu.md) | [FEAT-06](./features/FEAT-06-recipient-management.md) | Implement `envlock add` handler with TOFU fingerprint confirmation | `TASK-06-01` | `TASK-06-04` | `COMPLETED` | Done on feat/FEAT-06-recipient-management |
| [TASK-06-03](./tasks/TASK-06-03-remove-command-warnings.md) | [FEAT-06](./features/FEAT-06-recipient-management.md) | Implement `envlock remove` handler with mandatory security warning | `TASK-02-04` | `TASK-06-04` | `COMPLETED` | Done on feat/FEAT-06-recipient-management |
| [TASK-06-04](./tasks/TASK-06-04-test-docsync-pr.md) | [FEAT-06](./features/FEAT-06-recipient-management.md) | Unit & CLI tests for `github.rs`, `add` & `remove`, doc sync & PR | `TASK-06-02`, `TASK-06-03` | `FEAT-09` | `COMPLETED` | Merged to `main` via PR #10 |
| [TASK-07-01](./tasks/TASK-07-01-lock-command-handler.md) | [FEAT-07](./features/FEAT-07-lock-unlock-commands.md) | Implement `envlock lock` (offline encryption & `.env.example` sync) | `TASK-02-04`, `TASK-03-03`, `TASK-04-04` | `TASK-07-03` | `COMPLETED` | Done on feat/FEAT-07-lock-unlock-commands |
| [TASK-07-02](./tasks/TASK-07-02-unlock-command-handler.md) | [FEAT-07](./features/FEAT-07-lock-unlock-commands.md) | Implement `envlock unlock` (identity chain, overwrite guard, `0600`) | `TASK-02-04`, `TASK-04-04` | `TASK-07-03` | `COMPLETED` | Done on feat/FEAT-07-lock-unlock-commands |
| [TASK-07-03](./tasks/TASK-07-03-test-docsync-pr.md) | [FEAT-07](./features/FEAT-07-lock-unlock-commands.md) | Feature tests for `lock`/`unlock`, doc sync & Git PR (`FEAT-07`) | `TASK-07-01`, `TASK-07-02` | `FEAT-09` | `COMPLETED` | Gate 1+2 verified; PR #8 open |
| [TASK-08-01](./tasks/TASK-08-01-drift-diff-engine.md) | [FEAT-08](./features/FEAT-08-drift-checker.md) | Implement key-set drift analyzer & colored diff (`src/diff.rs`) | `TASK-02-04`, `TASK-03-03` | `TASK-08-02` | `NOT_STARTED` | Ready to start (`FEAT-02` & `FEAT-03` merged) |
| [TASK-08-02](./tasks/TASK-08-02-check-command-ci.md) | [FEAT-08](./features/FEAT-08-drift-checker.md) | Wire `envlock check [--env <ENV>] [--ci]` with exit codes `0` / `1` | `TASK-08-01` | `TASK-08-03` | `NOT_STARTED` | Waiting on `TASK-08-01` |
| [TASK-08-03](./tasks/TASK-08-03-test-docsync-pr.md) | [FEAT-08](./features/FEAT-08-drift-checker.md) | Unit & CLI tests for `envlock check`, doc sync & Git PR (`FEAT-08`) | `TASK-08-02` | `FEAT-09` | `NOT_STARTED` | Mandatory `FEAT-08` PR gate |
| [TASK-09-01](./tasks/TASK-09-01-e2e-cli-integration-suite.md) | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | Build full E2E CLI lifecycle & revocation tests (`cli_integration.rs`) | `TASK-05-04`, `TASK-06-04`, `TASK-07-03`, `TASK-08-03` | `TASK-09-02` | `NOT_STARTED` | Waiting on `FEAT-05..08` |
| [TASK-09-02](./tasks/TASK-09-02-security-clippy-audit.md) | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | Execute security invariant audit (`INV-SEC-01..08`) & lint scan | `TASK-09-01` | `TASK-09-03` | `NOT_STARTED` | Waiting on `TASK-09-01` |
| [TASK-09-03](./tasks/TASK-09-03-readme-license-release-pr.md) | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | Author `README.md`, dual licenses & OSS governance docs, final sync & PR | `TASK-09-02` | `v0.1 Release` | `NOT_STARTED` | Final v0.1 MVP PR gate |

---

## 5. Standard Feature Lifecycle Checklist (Quick Summary of [RULES.md](./RULES.md))

For every feature `FEAT-XX`:
1. **Verify Upstream Dependencies:** Confirm all `Depends On` features in Section 3 are `COMPLETED` and merged into `main`.
2. **Create Dedicated Branch:** `git checkout main && git pull && git checkout -b feat/FEAT-XX-<slug>` (never build features on `main`).
3. **Execute & Checkpoint Tasks:** Work through `TASK-XX-01..NN`, saving progress after each step in the task file and in Section 1 & Section 4 of this `OVERVIEW.md`.
4. **Run Mandatory Test Gate & Autonomous Self-Healing Loop ([05-TEST-PLAN.md](./05-TEST-PLAN.md)):**
   * Keep the feature status as `TESTING` (**undone**) while executing all `TC-XX-*` test cases, `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, and `cargo test --all-targets --all-features`.
   * **If any test or lint fails:** Automatically diagnose, fix the code defect, and re-run all checks until 100% pass—never mark a feature `COMPLETED` while any test fails.
5. **Synchronize Living Docs (`README.md` + `knowledge/`):** Once 100% of tests pass, mark `TC-XX-*` as `PASSED` in `05-TEST-PLAN.md` and update `README.md`, `01-BRD.md`, `02-PRD.md`, `03-SYSTEM-ARCHITECTURE.md`, `04-DESIGN.md`, `workflows/*.mmd`, `features/FEAT-XX-*.md`, `tasks/TASK-XX-YY-*.md`, and `OVERVIEW.md`.
6. **Open Detailed Pull Request, Pass CI & Complete Merger Manual Checks:** Push `feat/FEAT-XX-<slug>` and create a Git PR targeting `main` using [pull_request_template.md](../.github/pull_request_template.md) with: (a) Conventional Commit PR title, (b) full list of features/files done, changed, and updated, (c) table of checked `TC-XX-*` test cases, and (d) explicit manual verification steps for the person merging the PR. Merge only after Linux/macOS/Windows CI and manual checks pass.
