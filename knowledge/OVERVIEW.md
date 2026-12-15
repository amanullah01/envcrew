# `envlock` — Master Project Overview, Dependency Matrix & Saved Progress Tracker

> **Document ID:** `DOC-OVERVIEW-00`
> **Project Version:** `v0.2 Security Hardening (Wave 5–6)`
> **Single Control Plane:** Start every development session here to see exact saved progress, dependencies, active Git branch, and the next task to resume.

---

## 1. Session Resume & Saved Progress State

| Field | Current Saved Value |
| :--- | :--- |
| **Current Phase** | `Wave 5–6 Security Hardening Complete — FEAT-12 (PR #19 open) & FEAT-13 COMPLETED (PR Pending); ready for PR review & v0.2.0 release` |
| **Features Completed** | `13 / 13` (`100%`) — *`FEAT-01`..`FEAT-13` completed* |
| **Tasks Completed** | `45 / 45` (`100%`) |
| **Test Cases Passed** | `48 / 48` (`100%`) — `TC-01-01`..`TC-13-04` PASSED; tracked in [05-TEST-PLAN.md](./05-TEST-PLAN.md) |
| **Current / Next Feature to Start** | `None` — All tracked Wave 1–6 features (`FEAT-01`..`FEAT-13`) completed; next milestone: merge PR #19 (`FEAT-12`) & `FEAT-13` PR and prepare `v0.2.0` release |
| **Recommended Model Tier (Next Feature)** | `N/A (Release & PR Review)` |
| **Current / Next Task to Resume** | `None` (`TASK-13-04` `COMPLETED`) |
| **Required Feature Branch** | `feat/FEAT-13-key-selection-atomic-io-supply-chain` (stacked on `feat/FEAT-12-comment-scrubbing-hook-hardening`) |
| **Git Repository Baseline Note** | `v0.1.0` (`FEAT-01`..`09`) released on `main`. Post-`v0.1.0` security audit remediations completed across Wave 5 (`FEAT-10`..`12`) and Wave 6 (`FEAT-13`). |
| **Last Updated** | `2026-12-15` |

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

## 3. Master Feature Registry & Dependency Matrix (`FEAT-01` – `FEAT-13`)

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
| **3** | [FEAT-08](./features/FEAT-08-drift-checker.md) | Environment Drift Checker (`check`) | `Fast / Efficient` | `feat/FEAT-08-drift-checker` | `FEAT-02`, `FEAT-03` | `FEAT-09` | 3 | `TC-08-01..03` (3) | `COMPLETED` | [#9](https://github.com/amanullah01/envlock/pull/9) |
| **4** | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | E2E Integration Suite, Security Audit & Docs | `High-Reasoning` | `feat/FEAT-09-e2e-quality-release-docs` | `FEAT-05..08` | `v0.1 Release` | 3 | `TC-09-01..05` (5) | `COMPLETED` | [#11](https://github.com/amanullah01/envlock/pull/11) |
| **5** | [FEAT-10](./features/FEAT-10-config-role-paths-gitignore-guard.md) | Config File-Role Path Enforcement & `.gitignore` Guard | `Balanced Coding` | `feat/FEAT-10-config-role-paths-gitignore-guard` | `FEAT-09` | `FEAT-11`, `FEAT-12` | 3 | `TC-10-01..03` (3) | `COMPLETED` | [#17](https://github.com/amanullah01/envlock/pull/17) |
| **5** | [FEAT-11](./features/FEAT-11-local-recipient-trust-store.md) | Local Recipient Trust Store & `lock` Auditability | `High-Reasoning` | `feat/FEAT-11-local-recipient-trust-store` | `FEAT-10` | `FEAT-13` | 3 | `TC-11-01..03` (3) | `COMPLETED` | [#18](https://github.com/amanullah01/envlock/pull/18) |
| **5** | [FEAT-12](./features/FEAT-12-comment-scrubbing-hook-hardening.md) | `.env.example` Comment Scrubbing & Hook Hardening | `High-Reasoning` | `feat/FEAT-12-comment-scrubbing-hook-hardening` | `FEAT-10` | `FEAT-13` | 3 | `TC-12-01..03` (3) | `COMPLETED` | [#19](https://github.com/amanullah01/envlock/pull/19) *(Open)* |
| **6** | [FEAT-13](./features/FEAT-13-key-selection-atomic-io-supply-chain.md) | Selective Key Pinning, Atomic/Zeroize I/O & Supply Chain | `High-Reasoning` | `feat/FEAT-13-key-selection-atomic-io-supply-chain` | `FEAT-11`, `FEAT-12` | `v0.2 Release` | 4 | `TC-13-01..04` (4) | `COMPLETED` | `Pending` |

---

## 4. Complete Master Task Registry (`TASK-01-01` – `TASK-13-04`)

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
| [TASK-07-03](./tasks/TASK-07-03-test-docsync-pr.md) | [FEAT-07](./features/FEAT-07-lock-unlock-commands.md) | Feature tests for `lock`/`unlock`, doc sync & Git PR (`FEAT-07`) | `TASK-07-01`, `TASK-07-02` | `FEAT-09` | `COMPLETED` | Merged to `main` via PR #8 |
| [TASK-08-01](./tasks/TASK-08-01-drift-diff-engine.md) | [FEAT-08](./features/FEAT-08-drift-checker.md) | Implement key-set drift analyzer & colored diff (`src/diff.rs`) | `TASK-02-04`, `TASK-03-03` | `TASK-08-02` | `COMPLETED` | Done on `feat/FEAT-08-drift-checker` |
| [TASK-08-02](./tasks/TASK-08-02-check-command-ci.md) | [FEAT-08](./features/FEAT-08-drift-checker.md) | Wire `envlock check [--env <ENV>] [--ci]` with exit codes `0` / `1` | `TASK-08-01` | `TASK-08-03` | `COMPLETED` | Done on `feat/FEAT-08-drift-checker` |
| [TASK-08-03](./tasks/TASK-08-03-test-docsync-pr.md) | [FEAT-08](./features/FEAT-08-drift-checker.md) | Unit & CLI tests for `envlock check`, doc sync & Git PR (`FEAT-08`) | `TASK-08-02` | `FEAT-09` | `COMPLETED` | Merged to `main` via PR #9 |
| [TASK-09-01](./tasks/TASK-09-01-e2e-cli-integration-suite.md) | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | Build full E2E CLI lifecycle & revocation tests (`cli_integration.rs`) | `TASK-05-04`, `TASK-06-04`, `TASK-07-03`, `TASK-08-03` | `TASK-09-02` | `COMPLETED` | Done on `feat/FEAT-09-e2e-quality-release-docs` |
| [TASK-09-02](./tasks/TASK-09-02-security-clippy-audit.md) | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | Execute security invariant audit (`INV-SEC-01..08`) & lint scan | `TASK-09-01` | `TASK-09-03` | `COMPLETED` | Done on `feat/FEAT-09-e2e-quality-release-docs` |
| [TASK-09-03](./tasks/TASK-09-03-readme-license-release-pr.md) | [FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md) | Author `README.md`, dual licenses & OSS governance docs, final sync & PR | `TASK-09-02` | `v0.1 Release` | `COMPLETED` | Merged to `main` via PR #11 (`TC-09-05` green) |
| [TASK-10-01](./tasks/TASK-10-01-config-role-filename-validation.md) | [FEAT-10](./features/FEAT-10-config-role-paths-gitignore-guard.md) | Enforce strict `.env` / `.env*.enc` / `.env*.example` filename roles (`config.rs`) | `TASK-09-03` | `TASK-10-02`, `TASK-10-03` | `COMPLETED` | Done on `feat/FEAT-10-config-role-paths-gitignore-guard` |
| [TASK-10-02](./tasks/TASK-10-02-runtime-gitignore-coverage-guard.md) | [FEAT-10](./features/FEAT-10-config-role-paths-gitignore-guard.md) | Implement Git-repo `.gitignore` coverage guard (`git.rs`, `lock`, `unlock`) | `TASK-10-01` | `TASK-10-03` | `COMPLETED` | Done on `feat/FEAT-10-config-role-paths-gitignore-guard` |
| [TASK-10-03](./tasks/TASK-10-03-test-docsync-pr.md) | [FEAT-10](./features/FEAT-10-config-role-paths-gitignore-guard.md) | Security regression tests (`TC-10-01..03`), doc sync & Git PR (`FEAT-10`) | `TASK-10-01`, `TASK-10-02` | `FEAT-11`, `FEAT-12` | `COMPLETED` | Merged to `main` via PR #17 |
| [TASK-11-01](./tasks/TASK-11-01-local-trust-store-module.md) | [FEAT-11](./features/FEAT-11-local-recipient-trust-store.md) | Implement `src/trust.rs` local fingerprint trust store (`trusted.toml`) | `TASK-10-03` | `TASK-11-02`, `TASK-11-03` | `COMPLETED` | Merged to `main` via PR #18 |
| [TASK-11-02](./tasks/TASK-11-02-wire-trust-init-add-lock.md) | [FEAT-11](./features/FEAT-11-local-recipient-trust-store.md) | Wire trust seeding in `init`/`add`, recipient audit & `--yes` prompt in `lock` | `TASK-11-01` | `TASK-11-03` | `COMPLETED` | Merged to `main` via PR #18 |
| [TASK-11-03](./tasks/TASK-11-03-test-docsync-pr.md) | [FEAT-11](./features/FEAT-11-local-recipient-trust-store.md) | Attack-reproduction tests (`TC-11-01..03`), `CODEOWNERS` doc sync & PR (`FEAT-11`) | `TASK-11-02` | `FEAT-13` | `COMPLETED` | Merged to `main` via PR #18 |
| [TASK-12-01](./tasks/TASK-12-01-env-example-comment-sanitization.md) | [FEAT-12](./features/FEAT-12-comment-scrubbing-hook-hardening.md) | Scrub commented-out `KEY=VAL`, strip inline comments & `--keep-inline-comments` | `TASK-10-03` | `TASK-12-03` | `COMPLETED` | Done on feat/FEAT-12-comment-scrubbing-hook-hardening |
| [TASK-12-02](./tasks/TASK-12-02-precommit-hook-hardening.md) | [FEAT-12](./features/FEAT-12-comment-scrubbing-hook-hardening.md) | Harden `PRE_COMMIT_HOOK_BLOCK` (non-ASCII, `.ENV`, `ACMR`, `AGE` header) | `TASK-10-03` | `TASK-12-03` | `COMPLETED` | Done on feat/FEAT-12-comment-scrubbing-hook-hardening |
| [TASK-12-03](./tasks/TASK-12-03-test-docsync-pr.md) | [FEAT-12](./features/FEAT-12-comment-scrubbing-hook-hardening.md) | Parser & Git hook security tests (`TC-12-01..03`), doc sync & PR (`FEAT-12`) | `TASK-12-01`, `TASK-12-02` | `FEAT-13` | `COMPLETED` | Done on feat/FEAT-12-comment-scrubbing-hook-hardening |
| [TASK-13-01](./tasks/TASK-13-01-selective-multi-key-pinning.md) | [FEAT-13](./features/FEAT-13-key-selection-atomic-io-supply-chain.md) | Add interactive multi-key selection & `--all-keys` flag to `envlock add` | `TASK-11-03`, `TASK-12-03` | `TASK-13-04` | `COMPLETED` | Done on feat/FEAT-13-key-selection-atomic-io-supply-chain |
| [TASK-13-02](./tasks/TASK-13-02-atomic-secret-write-zeroize.md) | [FEAT-13](./features/FEAT-13-key-selection-atomic-io-supply-chain.md) | Harden `write_secret_file` (atomic `.envlock-tmp`, `0o600`) & `Zeroizing` | `TASK-11-03`, `TASK-12-03` | `TASK-13-04` | `COMPLETED` | Done on feat/FEAT-13-key-selection-atomic-io-supply-chain |
| [TASK-13-03](./tasks/TASK-13-03-ci-release-supply-chain-hardening.md) | [FEAT-13](./features/FEAT-13-key-selection-atomic-io-supply-chain.md) | Harden `release.yml`, `ci.yml`, SHA pins, provenance, `cargo audit` & `README` | `TASK-11-03`, `TASK-12-03` | `TASK-13-04` | `COMPLETED` | Done on feat/FEAT-13-key-selection-atomic-io-supply-chain |
| [TASK-13-04](./tasks/TASK-13-04-test-docsync-pr.md) | [FEAT-13](./features/FEAT-13-key-selection-atomic-io-supply-chain.md) | Full security regression suite (`TC-13-01..04`), doc sync, `CHANGELOG` & PR | `TASK-13-01..03` | `v0.2 Release` | `COMPLETED` | Done on feat/FEAT-13-key-selection-atomic-io-supply-chain |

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
