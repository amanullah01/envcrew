# AGENTS.md

Repository governance, engineering rules, knowledge-tracking protocol, and release workflow for **`envcrew`** — a cross-platform, zero-cloud Rust CLI that encrypts `.env` files to Git using teammates' GitHub SSH keys and `age`.

Follow these rules without exception on every task, branch, commit, Pull Request, and release.

---

## 1. Session Start & Knowledge-Base Protocol (`knowledge/`)

All specifications, architecture diagrams, feature specs, and task checkpoints live in [`knowledge/`](./knowledge/):

1. **Always start at [`knowledge/OVERVIEW.md`](./knowledge/OVERVIEW.md):** Check the **Session Resume & Saved Progress State** table to locate the active `Feature ID` (`FEAT-01`..`FEAT-19`), `Task ID` (`TASK-01-01`..`TASK-19-04`), target Git branch, and upstream dependencies.
2. **Respect Dependency Order:** Never start a feature or task until all of its `Depends On` Feature IDs and Task IDs are `COMPLETED` (and merged to `main` for cross-feature dependencies).
3. **Persist Task Progress Continuously:** As you work through a task, update its checklist and `Saved Progress & Session Handoff Log` in `knowledge/tasks/TASK-XX-YY-*.md` **and** update [`knowledge/OVERVIEW.md`](./knowledge/OVERVIEW.md) so any future session can resume cleanly from the exact stopping point.
4. **Living Documentation Sync (Mandatory on Every Feature Update):** Whenever any feature, CLI flag, config schema, architecture boundary, or task scope is added, modified, or completed, inspect and synchronously update [`README.md`](./README.md) **and** all impacted `knowledge/` files in the same branch before opening/merging the PR:
   - [`README.md`](./README.md) (keep project status table, CLI flags/examples, installation, `.envcrew.toml` schema, and security docs continuously up to date!)
   - [`knowledge/01-BRD.md`](./knowledge/01-BRD.md) (business goals, scope, risks)
   - [`knowledge/02-PRD.md`](./knowledge/02-PRD.md) (CLI UX, flags, prompts, acceptance criteria)
   - [`knowledge/03-SYSTEM-ARCHITECTURE.md`](./knowledge/03-SYSTEM-ARCHITECTURE.md) (crates, module DAG, threat model, OS matrix)
   - [`knowledge/04-DESIGN.md`](./knowledge/04-DESIGN.md) (Rust structs/enums, `.envcrew.toml` schema, algorithms)
   - [`knowledge/05-TEST-PLAN.md`](./knowledge/05-TEST-PLAN.md) (test case statuses `PENDING`/`FAILING`/`PASSED` and new regression test cases)
   - [`knowledge/workflows/*.mmd`](./knowledge/workflows/WORKFLOWS.md) (Mermaid workflow diagrams)
   - `knowledge/features/FEAT-XX-*.md` & `knowledge/tasks/TASK-XX-YY-*.md` (status, test gates, handoff logs)
   - [`knowledge/OVERVIEW.md`](./knowledge/OVERVIEW.md) (master status table & next resume pointer)
5. **Antigravity Session & Model-Tier Hygiene:**
   - **One session per feature (`FEAT-XX`):** Select the feature's **Recommended Model Tier** (listed in [`knowledge/OVERVIEW.md §3`](./knowledge/OVERVIEW.md) and each `FEAT-XX` header) *at the start* of a fresh session:
     - **Fast / Efficient** *(e.g., Gemini Flash)*: `FEAT-01`, `FEAT-08`
     - **Balanced Coding** *(e.g., Gemini Pro / Claude Sonnet)*: `FEAT-02`, `FEAT-05`, `FEAT-06`, `FEAT-07`, `FEAT-10`, `FEAT-14`
     - **High-Reasoning** *(e.g., Gemini Pro High / Claude Opus or Sonnet Thinking)*: `FEAT-03`, `FEAT-04`, `FEAT-09`, `FEAT-11`, `FEAT-12`, `FEAT-13`, `FEAT-15`, `FEAT-16`, `FEAT-17`, `FEAT-18`, `FEAT-19`
   - **No mid-session model switching:** Do not toggle models, thinking effort, or Plan Mode mid-feature, as this invalidates Antigravity's prompt cache and spikes latency/token cost. Keep subagents on `Model: "inherit"`.

---

## 2. Build, Lint & Autonomous Self-Healing Test Gate

Every feature **must** pass all assigned test cases in [`knowledge/05-TEST-PLAN.md`](./knowledge/05-TEST-PLAN.md) before it can be marked done or merged:

- **Format:** `cargo fmt --all -- --check`
- **Lint:** `cargo clippy --all-targets --all-features -- -D warnings`
- **Test:** `cargo test --all-targets --all-features`

**Mandatory Completion & Autonomous Auto-Fix Rules:**
1. **Undone Until 100% Green:** Never mark any `FEAT-XX` or feature-end gate task (`TASK-XX-NN`) as `COMPLETED` until **all** of its `TC-XX-*` test cases in [`knowledge/05-TEST-PLAN.md`](./knowledge/05-TEST-PLAN.md), all prior regression tests, `clippy`, and `fmt` pass with zero failures and zero warnings. Until all pass, the feature status **must remain undone** (`IN_PROGRESS` or `TESTING`).
2. **Automatic Self-Healing Loop:** If any unit test, CLI integration test, lint, or CI check fails, the agent **must automatically diagnose the root cause, fix the code defect, and re-run the test suite in a loop** until 100% of checks pass. Never delete, weaken, or `#[ignore]` a required test to force a pass.
3. **Testing Mandates per Module:**
   - Every domain module (`config`, `env_parser`, `crypto`, `github`, `git`, `diff`) requires unit tests covering normal paths, LF/CRLF edge cases, and security/error rejections.
   - End-to-end CLI workflows (`tests/cli_integration.rs`) must test black-box execution using `assert_cmd`, `predicates`, `tempfile`, and ephemeral keys.

---

## 3. Branching, Pull Request & CI Workflow

- **Trunk-based development (`main` is protected):** Never develop or commit feature code directly on `main`. Keep `main` always passing `cargo test` and ready to release.
- **Status-only exception:** Pure status bookkeeping (status values/checkboxes in `knowledge/OVERVIEW.md`, `features/*`, `tasks/*`, `TC-XX-*` status cells in `05-TEST-PLAN.md`, the `README.md` roadmap status table, PR links, and handoff-log entries) may be committed and pushed directly to `main` as `docs(status): ...` with no branch or PR. Everything else still needs a branch and PR. See [`knowledge/RULES.md` Rule 1](./knowledge/RULES.md).
- **Short-lived feature/work branches:** Create a dedicated branch from up-to-date `main` for every unit of work:
  - Tracked features: `feat/FEAT-XX-<slug>` (e.g., `feat/FEAT-01-project-scaffold-cli`)
  - Bug fixes: `fix/<slug>`
  - Documentation: `docs/<slug>`
  - Tooling / CI / Dependencies: `chore/<slug>`
- **Pull Request Standard & CI Gate (Mandatory Content on Every PR):** After completing all tasks in a feature, passing 100% of assigned tests (Section 2), and syncing `README.md` + `knowledge/` docs (Section 1), push the branch and open a Pull Request to `main` completely filling out [`.github/pull_request_template.md`](./.github/pull_request_template.md) (never leave blank placeholders):
  1. **Proper PR Title (Conventional Commits):** e.g., `feat(FEAT-XX): <clear summary of capability>`, `fix(<scope>): <summary>`, `docs(<scope>): <summary>`, or `chore(<scope>): <summary>`.
  2. **Features & Files Done / Changed / Updated:** Explicitly list which `FEAT-XX` and `TASK-XX-YY` items were completed, which modules/flags/schemas changed, and which `README.md` + `knowledge/` files were updated.
  3. **Automated Test Cases Checked:** Explicitly list every `TC-XX-*` test case from [`knowledge/05-TEST-PLAN.md`](./knowledge/05-TEST-PLAN.md) and verification command (`fmt`, `clippy`, `cargo test`) checked by the agent, including any failures caught and auto-fixed.
  4. **Manual Verification Checklist for Merger:** Provide concrete, copy-pasteable commands and specific checks (e.g., interactive terminal prompts, live `@github_user` fetch, colored output, OS file permissions, and multi-OS CI status) that the human reviewer must manually verify before merging.
  - Merge only after GitHub Actions CI ([`.github/workflows/ci.yml`](./.github/workflows/ci.yml)) passes on Linux, macOS, and Windows and manual merger checks are satisfied. Delete short-lived branches after merging.
- **No version branches:** Do not create `v1` or `v2` branches unless explicitly maintaining an older major release line.
- **Protected history:** Never force-push to `main` or rewrite published history.

---

## 4. Commit Messages & PR Titles (Conventional Commits)

Use **Conventional Commits** for all commits and PR titles so changelogs and release notes can be generated automatically (include `FEAT-XX/TASK-XX-YY` scope when implementing tracked tasks):

- `feat: <description>` or `feat(FEAT-XX/TASK-XX-YY): <description>` — new user-facing capability (bumps `MINOR` in `1.x`, or `0.y.z` feature release)
- `fix: <description>` — bug fix (bumps `PATCH`)
- `docs: <description>` — documentation or `knowledge/` updates only
- `chore: <description>` — tooling, CI, or dependency updates
- `refactor: <description>` — internal restructuring with no behavior change
- `test: <description>` — adding or updating unit/integration tests
- **Breaking changes:** Append `!` after the type/scope (e.g., `feat!: update .envcrew.toml schema version`) and document migration steps in the commit body.

---

## 5. Security Architecture Invariants (Non-Negotiable)

Every change in `envcrew` must uphold all eight security invariants ([`knowledge/03-SYSTEM-ARCHITECTURE.md §4`](./knowledge/03-SYSTEM-ARCHITECTURE.md)):

1. **`INV-SEC-01` — Zero Custom Cryptography:** Use the audited `age` crate (`features = ["ssh", "armor"]`) for encryption and the audited RustCrypto `ssh-key` crate (`ed25519` OpenSSH `SSHSIG`, `FEAT-16`) for detached ciphertext signatures exclusively. Never hand-roll ciphers, KDFs, or custom crypto primitives.
2. **`INV-SEC-02` — Strict Recipient Allowlist (No Plugins):** Accept only `age1...` (native x25519), `ssh-ed25519`, and `ssh-rsa` recipients. Explicitly reject `age1plugin...`, `ecdsa-*`, `sk-*`, and unknown key formats to prevent arbitrary plugin/command execution.
3. **`INV-SEC-03` — Key Pinning (TOFU):** Fetch `https://github.com/<user>.keys` **only** during `envcrew add @username`, verify SHA-256 fingerprints with the user, and pin the exact key string in `.envcrew.toml`. Never make network calls during `lock`, `unlock`, `check`, `init`, `remove`, or `trust`.
4. **`INV-SEC-04` — No Shelling Out:** Never invoke `std::process::Command` to run external `ssh`, `age`, or `git` binaries. Keep all cryptographic and file operations in-process in Rust.
5. **`INV-SEC-05` — Restrictive File Permissions:** On Unix (`#[cfg(unix)]`), enforce `0o600` (`rw-------`) on decrypted `.env` files and `0o755` on `.git/hooks/pre-commit`. Keep Windows builds clean of Unix-only imports.
6. **`INV-SEC-06` — Plaintext Leak Prevention:** Never commit plaintext `.env` files, private keys, or `.local/` planning scratchpads. Ensure `envcrew init` enforces `.gitignore` patterns and supports an LF-normalized `pre-commit` hook.
7. **`INV-SEC-07` — Zero Telemetry:** Never transmit analytics, usage metrics, crash reports, or metadata.
8. **`INV-SEC-08` — Memory & Error Hygiene:** Never log, display, or interpolate plaintext secret values in errors, warnings, diffs, `Debug` output, or panic hooks.

---

## 6. Rust Engineering & Cross-Platform Standards

- **Zero Panics in Production Code:** Never use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` in non-test production code under `src/` (once a module/command is implemented).
- **Structured Error Handling:** Use `thiserror` for typed domain errors in library modules (`config.rs`, `crypto.rs`, `env_parser.rs`, `github.rs`, `git.rs`, `diff.rs`) and `anyhow::Result` with `.context("...")` in `main.rs` and CLI command handlers.
- **Cross-Platform Compatibility (`macOS`, `Linux`, `Windows`):**
  - Use `std::path::{Path, PathBuf}` and `dirs` (`home_dir`, `config_dir`) everywhere—never hardcode `/` separators or `~`.
  - Configure `reqwest` with `default-features = false, features = ["blocking", "rustls-tls"]` (pure-Rust TLS; zero OpenSSL build dependency).
  - Accept both LF (`\n`) and Windows CRLF (`\r\n`) on input; always write `.env.example`, `.env.enc`, `.envcrew.toml`, and `.git/hooks/pre-commit` with LF (`\n`) line endings.
- **Deterministic Artifacts:** Use ordered maps (`BTreeMap`) for `.envcrew.toml` and preserve comments (`# ...`), blank lines, `export` prefixes, and exact key ordering when generating `.env.example`.

---

## 7. Versioning & Release Rules

- **Semantic Versioning (SemVer):** Start initial public releases at `0.1.0` (`license = "MIT OR Apache-2.0"` in `Cargo.toml`). Use `0.y.z` while the CLI and `.envcrew.toml` schema evolve; graduate to `1.0.0` once stabilized.
- **Releases use annotated Git tags, not branches:**
  1. Bump `version` in `Cargo.toml` and update `Cargo.lock` (`cargo check`).
  2. Update `CHANGELOG.md` under the new version heading (grouped into *Added*, *Changed*, *Fixed*, *Security*).
  3. Land on `main` with `chore(release): prepare vX.Y.Z` (with green CI).
  4. Create an annotated tag prefixed with `v`: `git tag -a vX.Y.Z -m "Release vX.Y.Z"`.
  5. Push commit and tag (`git push && git push --tags`) to trigger automated cross-platform binary builds via GitHub Actions / `cargo-dist`.
  6. After the GitHub release is live, `release.yml` publishes the crate to crates.io through trusted publishing, in the `crates-io` environment. Never store a crates.io token in the repository. A crates.io version can never be replaced.
- **Immutable tags:** Never delete, move, or overwrite a published tag. If a release contains a defect, ship the next patch release (`vX.Y.Z+1`).

---

## 8. Required Public Repository Files

Maintain these public open-source governance and documentation files at the repository root (completed and verified by `FEAT-09`):

- `AGENTS.md` — AI agent & contributor engineering rules and release workflow (this file).
- `README.md` — pitch, demo GIF/output, cross-platform install commands, CLI usage, `.envcrew.toml` reference, comparison table, and Security Model.
- `LICENSE-MIT` and `LICENSE-APACHE` — dual-licensed `MIT OR Apache-2.0` matching `Cargo.toml`.
- `CHANGELOG.md` — release history following *Keep a Changelog* format.
- `SECURITY.md` — instructions for private vulnerability disclosure (never via public GitHub issues).
- `CONTRIBUTING.md` — local Rust toolchain setup, branch/test workflow, and PR checklist.
