<!--
MANDATORY PR TITLE FORMAT (Conventional Commits):
  - Feature PR:  feat(FEAT-01): <concise summary of capability>
  - Bug Fix PR:  fix(<scope>): <concise summary of fix>
  - Docs/Chore:  docs(<scope>): <summary>  |  chore(<scope>): <summary>
-->

## 1. Summary, Motivation & Related Issues

**Motivation / Context (Why is this PR needed?):**
- 

**Related GitHub Issues & Project Tracking:**
- **Closes / Fixes Issue:** `N/A` (or `Closes #<issue-number>`)
- **Feature ID:** `FEAT-XX` (`knowledge/features/FEAT-XX-*.md` — use `N/A` for non-feature PRs)
- **Completed Task IDs:** `TASK-XX-01`, `TASK-XX-02` (use `N/A` for non-feature PRs)
- **Branch:** `feat/FEAT-XX-<slug>` -> `main`
- **Upstream Dependencies Verified on `main`:** `None` (or list `FEAT-__`)

### Type of Change
- [ ] `feat` — New user-facing feature or subcommand capability
- [ ] `fix` — Bug fix
- [ ] `docs` — Documentation or `knowledge/` specification update
- [ ] `refactor` — Internal code restructuring with no behavior change
- [ ] `test` — Adding or updating unit / integration tests
- [ ] `chore` / `ci` — Build, dependencies, or GitHub Actions CI update
- [ ] `BREAKING CHANGE` — Introduces backward-incompatible CLI or `.envlock.toml` schema change

---

## 2. What Was Done, Changed & Updated

### Features & Capabilities Completed (Done)
- 

### Modules, CLI Flags, or Schemas Changed / Updated
- 

### Living Documentation Updated (`README.md` & `knowledge/`)
- `README.md`: 
- `knowledge/`: 

### Sample CLI Output / Screenshots (If User-Facing CLI UX Changed)
```text
(Paste sample terminal output here, or write N/A for internal-only changes)
```

### Breaking Changes / Migration Notes
- `None` (or describe migration steps)

---

## 3. Automated Test Cases Checked (`knowledge/05-TEST-PLAN.md`)

> Every feature must remain **undone** until 100% of its assigned `TC-__-*` test cases and prior regression tests pass.

| Test Case ID | Layer (`Unit` / `CLI` / `E2E` / `Audit`) | Scenario Checked | Result |
| :--- | :--- | :--- | :--- |
| `TC-XX-01` | | | `PASSED` |
| `TC-XX-02` | | | `PASSED` |

### Mandatory Feature-End Test & Quality Gate (`knowledge/RULES.md` Rule 2)
- [ ] Feature developed on dedicated branch (zero direct feature commits on `main`)
- [ ] 100% of assigned test cases in `knowledge/05-TEST-PLAN.md` implemented and `PASSED` (kept undone & auto-fixed until 100% green)
- [ ] Unit tests added/updated for all touched domain modules
- [ ] Feature-level CLI / integration tests added and passing
- [ ] `cargo fmt --all -- --check` passed locally
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` passed with zero warnings
- [ ] `cargo test --all-targets --all-features` passed locally (`__` passed, `0` failed)
- **Self-Healing Auto-Fixes Applied During Testing (if any):** `None` (or summarize root cause & fix)

---

## 4. Manual Verification Required Before Merging (For Reviewer / Merger)

> **Instructions for the person merging this PR:** Automated CI runs 100% offline. Please verify the items below before merging to `main`:

### Step-by-Step Manual Smoke Check Commands
```bash
# Checkout this PR branch locally and run:
git fetch origin
git checkout <branch-name>
cargo run -- --help
```

### Reviewer Manual Checklist
- [ ] **Interactive / Terminal UX Check:** Verified terminal prompts (e.g., `[y/N]` TOFU fingerprint confirmation, hidden `rpassword` passphrase prompt, or colored diff/warning output) render cleanly. *(Mark N/A if non-interactive PR.)*
- [ ] **Live External / OS Check:** Verified live GitHub `@username` key fetch (`envlock add @<user>`) or OS file permissions (`0600` on `.env`, `0755` on `.git/hooks/pre-commit`). *(Mark N/A if offline-only PR.)*
- [ ] **Code & Documentation Review:** Confirmed implementation, `README.md`, `knowledge/OVERVIEW.md`, and `knowledge/05-TEST-PLAN.md` match.
- [ ] **Multi-OS GitHub Actions CI:** Confirmed Linux, macOS, and Windows CI checks are all green.

---

## 5. Security & Engineering Invariants (`knowledge/RULES.md` Rules 6 & 7)

- [ ] Zero `.unwrap()` or `.expect()` in non-test production `src/` code
- [ ] Zero `std::process::Command` calls (`INV-SEC-04`) and zero custom crypto (`INV-SEC-01`)
- [ ] Zero network calls outside `src/github.rs` (`envlock add`) (`INV-SEC-03`, `INV-SEC-07`)
- [ ] Zero plaintext secret values logged or interpolated in error/debug/diff output (`INV-SEC-08`)
- [ ] Cross-platform `dirs` / `PathBuf` / `#[cfg(unix)]` and LF output normalization preserved

---

## 6. Living Knowledge, `README.md` & Release Documentation Sync (`knowledge/RULES.md` Rule 5)

- [ ] Updated `README.md` (roadmap status table, CLI flags/examples, config schema, or security notes)
- [ ] Updated `knowledge/05-TEST-PLAN.md` test case statuses (`PENDING` -> `PASSED`)
- [ ] Updated `knowledge/tasks/TASK-*.md` statuses, checklists & saved handoff logs
- [ ] Updated `knowledge/features/FEAT-*.md` status & test gate checklist
- [ ] Updated `knowledge/OVERVIEW.md` master progress tables & next session resume pointer
- [ ] Checked and updated (if impacted): `01-BRD.md`, `02-PRD.md`, `03-SYSTEM-ARCHITECTURE.md`, `04-DESIGN.md`, `workflows/*.mmd`, and `CHANGELOG.md` (once initialized)
