# `FEAT-19` — Hardcoded Secret Scan (`envcrew scan`)

| Field | Value |
| :--- | :--- |
| **Feature ID** | `FEAT-19` |
| **Status** | `COMPLETED` |
| **Recommended Model Tier** | `High-Reasoning` |
| **Git Branch** | `feat/FEAT-19-hardcoded-secret-scan` |
| **PR Status** | `N/A` |
| **GitHub Issue** | [#117](https://github.com/amanullah01/envcrew/issues/117) |
| **Required Test Cases** | `TC-19-01` .. `TC-19-06` ([05-TEST-PLAN.md §3.19](../05-TEST-PLAN.md)) |
| **Depends On (Features)** | [FEAT-18](./FEAT-18-rename-envcrew.md) |
| **Blocks (Features)** | `None` |
| **Related Specs** | [02-PRD.md §3.8](../02-PRD.md) \| [03-SYSTEM-ARCHITECTURE.md §3](../03-SYSTEM-ARCHITECTURE.md) \| [04-DESIGN.md §11](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

---

## 1. Objective & Scope

A secret copied from `.env` into source code ("just for testing") is committed as plaintext, which defeats `envcrew`. `envcrew scan` finds secrets written directly in the repository's files, in any language, and warns before they are committed or pushed.

`envcrew` already knows the team's variable names (`.env*.example`) and, after `unlock`, their values (`.env*`). Matching against them gives near-certain results with little noise. Two guessing methods cover secrets that never went through `envcrew`.

### 1.1 Detection Methods

| # | Method | Matches | Needs | Confidence |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **Known value** | The exact value of a variable from a local plaintext `.env*` file, anywhere in a scanned file | Local plaintext file (after `unlock`) | Certain |
| 2 | **Known name with a literal** | A variable name from `.env*.example` (or the plaintext file) assigned a quoted or bare literal: `NAME = "…"`, `NAME: …`, `"NAME": "…"`, `'NAME' => '…'`, `export NAME=…` | Example or plaintext file; no private key | High |
| 3a | **Suspicious name with a literal** | Any name containing `KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PASSWD`, `PWD`, `CREDENTIAL` or `PRIVATE` (snake, kebab or camel case) assigned a literal | Nothing | Possible |
| 3b | **Known secret format** | A short built-in list of high-confidence formats: Stripe `sk_live_` / `sk_test_` / `rk_live_`, AWS `AKIA` / `ASIA` access key IDs, GitHub `ghp_` / `gho_` / `ghs_` / `github_pat_`, Slack `xox[abpr]-`, Google `AIza`, and `-----BEGIN … PRIVATE KEY-----` blocks | Nothing | Possible |

A value written only in code under a name `envcrew` does not know (for example `STRIPE_KEY = "st_key_123"` with `STRIPE_KEY` in no `.env*` file) is caught only by `3a` (or `3b` if it has a known format).

### 1.2 Decisions

1. **Warnings only (maintainer decision, `2026-12-22`).** Every finding is a warning. `envcrew scan`, the pre-commit hook and `--ci` exit `0` when findings exist. A blocking mode is a later decision, after real-world noise is known.
2. **No values in output (`INV-SEC-08`).** A finding shows the path, line, variable name (or format name), method and environment. Never the value, a prefix, a suffix, a length or a hash of it.
3. **No generic rule library and no Git history scan.** Broader pattern coverage and history scanning are out of scope; the README points to dedicated scanners (for example gitleaks) as a complement.
4. **Proposed, confirm in review:**
   * The hook runs `envcrew scan --staged` only when `envcrew` is on `PATH`; otherwise it prints one line saying the scan was skipped. The existing hook checks are unchanged.
   * `--staged` scans the working-tree copy of staged files (paths read from `.git/index` by `src/git_index.rs`). Reading staged blobs from `.git/objects` (zlib, packfiles) in process is deferred.

### 1.3 What Is Scanned

* Files tracked in the Git index (`--staged`: only staged files), read from the working tree. Outside a Git repository, files under the current folder that `.gitignore` rules do not exclude.
* Skipped: `.env*` plaintext files, `.env*.enc`, `.env*.enc.sig`, `.env*.example`, `.envcrew.toml`, files over 1 MiB, binary files (a NUL byte in the first 8 KiB), symlinks, and paths outside the repository.
* Values skipped by method 1: shorter than 8 characters, or with low variety (for example `true`, `3000`, `localhost`, `postgres`), and every `local_keys` value.
* Literals skipped by methods 2 and 3a: empty, shorter than 8 characters, placeholders (`changeme`, `xxx…`, `<…>`, `${…}`, `your_…_here`, `example`), and references to other variables or environment lookups (`process.env.X`, `os.environ[...]`, `getenv(...)`, `ENV["X"]`).
* Allowlist: a line containing `envcrew:allow` is skipped. A `.envcrewscanignore` file at the repository root lists `.gitignore`-style patterns for paths to skip (for example test fixtures).

### 1.4 Command

```text
envcrew scan [--env <ENV>]... [--staged] [--ci]
```

* `--env`: environments whose values and names are used; default every environment in `.envcrew.toml`. Works without `.envcrew.toml` for methods 3a and 3b.
* `--staged`: scan only staged files (used by the hook).
* `--ci`: no color, one finding per line.

```text
warning: possible hardcoded secrets (4); values are not shown
  src/payment.js:42         STRIPE_KEY      value of `prod`              (known value)
  config/settings.py:7      DB_PASSWORD     name from `.env.example`     (known name)
  app/Mail.php:15           mailApiKey      suspicious name              (possible)
  deploy/notes.md:3         AWS access key  known format                 (possible)
Move each value into the matching `.env` file and read it from the environment; mark a false alarm with `envcrew:allow`
```

---

## 2. Task Breakdown (`FEAT-19`)

| Task ID | Task Title | Depends On | Blocks | Status | Task File |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TASK-19-01` | Scan engine: file selection, four detectors, findings without values (`src/scan.rs`) | `TASK-18-03` | `TASK-19-02`, `TASK-19-03` | `COMPLETED` | [TASK-19-01-scan-engine.md](../tasks/TASK-19-01-scan-engine.md) |
| `TASK-19-02` | `envcrew scan` command, flags, output & allowlist | `TASK-19-01` | `TASK-19-04` | `COMPLETED` | [TASK-19-02-scan-command.md](../tasks/TASK-19-02-scan-command.md) |
| `TASK-19-03` | Pre-commit hook integration & hook upgrade | `TASK-19-01` | `TASK-19-04` | `COMPLETED` | [TASK-19-03-hook-integration.md](../tasks/TASK-19-03-hook-integration.md) |
| `TASK-19-04` | Test gate (`TC-19-01..06`), doc sync & PR (`FEAT-19`) | `TASK-19-02`, `TASK-19-03` | `Next minor release` | `COMPLETED` | [TASK-19-04-test-docsync-pr.md](../tasks/TASK-19-04-test-docsync-pr.md) |

---

## 3. Security Requirements

* `INV-SEC-08`: values are held in `Zeroizing` buffers, never written to output, `Debug`, errors or `--ci` lines. Tests search all output for every planted value.
* `INV-SEC-03` / `INV-SEC-07`: no network call.
* `INV-SEC-04`: no `git` process; tracked and staged paths come from `src/git_index.rs`.
* `INV-SEC-05`: read-only; the scan writes no file.
* Paths and names in output are escaped (`config::escape_unsafe`), so a hostile file name cannot inject terminal text.
* Matching uses `aho-corasick` and `regex`, already in `Cargo.lock` via `predicates`; adding them as direct dependencies adds no new crate, while `.gitignore` and `.envcrewscanignore` matching reuses `src/gitignore.rs` (no `ignore` crate).

---

## 4. Mandatory Feature-End Test & Quality Gate

- [x] Known values found across languages, never printed; short, common and `local_keys` values skipped (`TC-19-01`).
- [x] Known names with literals found without a private key; placeholders and lookups skipped (`TC-19-02`).
- [x] Suspicious names and the built-in formats reported as possible; false-alarm controls hold (`TC-19-03`).
- [x] `envcrew scan` flags, allowlist, exit code `0`, no output leak (`TC-19-04`).
- [x] Hook warns and lets the commit through; skips cleanly without `envcrew` on `PATH`; old hooks upgrade (`TC-19-05`).
- [x] Full suite passes locally on Linux (`fmt`, `clippy --locked`, `cargo test --all-targets --all-features --locked`, `cargo build --release --locked`); multi-OS CI runs on PR (`TC-19-06`).

---

## 5. Doc-Sync & PR History

* **Current Checkpoint:** `FEAT-19` (`TASK-19-01`..`TASK-19-04`) implemented and verified locally on `feat/FEAT-19-hardcoded-secret-scan` with documentation synchronized (`2026-12-27`); multi-OS CI runs on PR.
* **PR Link:** `N/A` (pending push/PR for issue [#117](https://github.com/amanullah01/envcrew/issues/117))
