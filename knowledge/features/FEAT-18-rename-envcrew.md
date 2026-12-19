# `FEAT-18` — Project Rename from `envlock` to `envcrew`

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-18` |
| **Status** | `TESTING` |
| **Recommended Model Tier** | `High-Reasoning` |
| **Git Branch** | `feat/FEAT-18-rename-envcrew` |
| **PR Status** | [#49](https://github.com/amanullah01/envcrew/pull/49) |
| **Required Test Cases** | `TC-18-01` .. `TC-18-03` ([05-TEST-PLAN.md](../05-TEST-PLAN.md)) |
| **Depends On (Features)** | [FEAT-17](./FEAT-17-local-keys-hook-comment-hardening.md) |
| **Blocks (Features)** | `v0.4.0 Release` |
| **Related Specs** | [02-PRD.md §3.0](../02-PRD.md) \| [04-DESIGN.md §2.3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

The name `envlock` is taken on crates.io by another author's `.env` encryption tool, and several GitHub projects use it. Rename the project to `envcrew` before promoting it publicly.

1. **Renamed:** crate, library, command, messages, `.envcrew.toml`, `ENVCREW_*` variables, `<CONFIG_DIR>/envcrew/`, the `envcrew-v1:<env>` signature label, hook markers, temporary files, release files and all docs.
2. **No support for the old name (maintainer decision):** there is no sign of real users, and reading two configs and two trust stores would add risk. `envcrew` only detects `.envlock.toml`, stops, and links to the upgrade steps.
3. **Unchanged:** encryption, security rules and command behavior. Existing `.env*.enc` files still open.
4. **History keeps the old name:** published tags, releases, and changelog entries up to `0.3.0`.

---

## 2. Task Breakdown (`FEAT-18`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-18-01` | Rename crate, command, config, variables, signature label, hook & release files | `TASK-17-04` | `TASK-18-02` | `COMPLETED` | [TASK-18-01-rename-code-config.md](../tasks/TASK-18-01-rename-code-config.md) |
| `TASK-18-02` | Old-config message and leftover-name guard tests (`TC-18-01..02`) | `TASK-18-01` | `TASK-18-03` | `COMPLETED` | [TASK-18-02-old-config-guard-tests.md](../tasks/TASK-18-02-old-config-guard-tests.md) |
| `TASK-18-03` | Doc sync, upgrade steps & PR (`FEAT-18`) | `TASK-18-01`, `TASK-18-02` | `v0.4.0 Release` | `IN_PROGRESS` | [TASK-18-03-docsync-pr.md](../tasks/TASK-18-03-docsync-pr.md) |

---

## 3. Mandatory Feature-End Test & Quality Gate

- [x] Every command stops with the upgrade link when only `.envlock.toml` exists (`TC-18-01`).
- [x] `envlock` appears only in allowlisted files (`TC-18-02`).
- [ ] Full suite passes on Linux, macOS and Windows (`TC-18-03`).

---

## 4. Doc-Sync & PR History

* **Current Checkpoint:** implemented and passing locally (`2026-12-19`). The upgrade steps were tested with the published `envlock` `0.3.0` Linux binary on a signed repository.
* **PR Link:** [#49](https://github.com/amanullah01/envcrew/pull/49)
