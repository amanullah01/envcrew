## Feature & Task Traceability

- **Feature ID:** `FEAT-XX` (`knowledge/features/FEAT-XX-*.md`)
- **Completed Task IDs:** `TASK-XX-01`, `TASK-XX-02`, ...
- **Verified Test Case IDs (`knowledge/05-TEST-PLAN.md`):** `TC-XX-01`, `TC-XX-02`, ...
- **Branch Name:** `feat/FEAT-XX-<slug>` -> `main`
- **Upstream Dependencies Verified Completed:** `FEAT-__`

---

## Summary of Changes

- 

---

## Mandatory Feature-End Test & Quality Gate (`knowledge/RULES.md` Rule 2)

- [ ] Feature developed on dedicated `feat/FEAT-XX-<slug>` branch (zero direct feature commits on `main`)
- [ ] 100% of assigned `TC-XX-*` test cases in `knowledge/05-TEST-PLAN.md` implemented and `PASSED` (feature kept undone and auto-fixed until 100% green)
- [ ] Unit tests added/updated for all touched domain modules
- [ ] Feature-level CLI / integration tests added and passing
- [ ] `cargo fmt --all -- --check` passed locally
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` passed with zero warnings
- [ ] `cargo test --all-targets --all-features` passed locally

---

## Security & Engineering Invariants (`knowledge/RULES.md` Rules 6 & 7)

- [ ] Zero `.unwrap()` or `.expect()` in non-test production `src/` code
- [ ] Zero `std::process::Command` calls (`INV-SEC-04`) and zero custom crypto (`INV-SEC-01`)
- [ ] Zero network calls outside `src/github.rs` (`envlock add`) (`INV-SEC-03`, `INV-SEC-07`)
- [ ] Zero plaintext secret values logged or interpolated in error/debug output (`INV-SEC-08`)
- [ ] Cross-platform `dirs` / `PathBuf` / `#[cfg(unix)]` and LF output normalization preserved

---

## Living Knowledge & README Documentation Sync (`knowledge/RULES.md` Rule 5)

- [ ] Updated `README.md` (roadmap status table, CLI flags/examples, config schema, or security notes)
- [ ] Updated `knowledge/05-TEST-PLAN.md` test case statuses (`PENDING` -> `PASSED`)
- [ ] Updated `knowledge/tasks/TASK-XX-YY-*.md` statuses, checklists & saved handoff logs
- [ ] Updated `knowledge/features/FEAT-XX-*.md` status & test gate checklist
- [ ] Updated `knowledge/OVERVIEW.md` master progress tables & next session resume pointer
- [ ] Checked and updated (if impacted): `01-BRD.md`, `02-PRD.md`, `03-SYSTEM-ARCHITECTURE.md`, `04-DESIGN.md`, and `workflows/*.mmd`
