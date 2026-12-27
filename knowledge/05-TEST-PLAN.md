# Master Test Plan & Automated Verification Matrix — `envcrew` (v0.1 – v0.7)

> **Document ID:** `DOC-TEST-05`
> **Version:** `1.3.0`
> **Total Tracked Test Cases:** `85` (`TC-01-01` – `TC-19-06` [71] + `#91` / `#106` regression cases `TC-91-01` – `TC-91-05` & `TC-106-01` – `TC-106-05` [10] + `#105` regression cases `TC-105-01` – `TC-105-04` [4])
> **Test Cases Passed:** `85 / 85` (`TC-01-01`..`TC-19-06`, `TC-91-01`..`TC-91-05`, `TC-106-01`..`TC-106-05`, and `TC-105-01`..`TC-105-04` `PASSED`; local Gate 1 & Gate 2 passed, multi-OS CI runs on PR)
> **Related Docs:** [AGENTS.md](../AGENTS.md) | [OVERVIEW.md](./OVERVIEW.md) | [RULES.md](./RULES.md) | [02-PRD.md](./02-PRD.md) | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | [04-DESIGN.md](./04-DESIGN.md)

---

## 1. Mandatory Completion & Autonomous Self-Healing Rule

1. **Undone Until 100% Green:** A feature (`FEAT-01`..`FEAT-09`) and its feature-end gate task (`TASK-XX-NN`) **must remain undone** (`IN_PROGRESS` or `TESTING` — **never** `COMPLETED`) until:
   * Every test case (`TC-XX-*`) assigned to that feature below is implemented and **PASSING**,
   * All previously completed `TC-*` regression tests continue to **PASS** (`cargo test --all-targets --all-features`),
   * `cargo fmt --all -- --check` exits `0`, and
   * `cargo clippy --all-targets --all-features -- -D warnings` exits `0` with zero warnings.
2. **Autonomous Self-Healing Fix Loop (Agent Mandate):**
   * Whenever **any** test case, regression test, clippy check, security invariant check, or GitHub Actions CI run fails, the AI agent **must automatically diagnose the root cause, fix the implementation bug, and re-run the full verification suite in a loop** until 100% of checks pass.
   * **Never weaken, skip (`#[ignore]`), or delete a required test case** to force a green build.
   * If an external blocker prevents automated completion, keep the feature status as `TESTING` or `BLOCKED` (undone), record the failing `TC-XX-YY` ID and diagnostic summary in the task's `Saved Progress & Session Handoff Log`, and report clearly.
3. **Test Environment Isolation:**
   * All filesystem tests **must** run inside isolated `tempfile::TempDir` sandboxes—never mutating the developer's real `~/.ssh`, `~/.config`, or workspace `.env` / `.gitignore`.
   * All cryptographic tests **must** generate ephemeral keys in-memory/tempdirs—never committing real private keys to fixtures.
   * All unit & integration tests **must** run 100% offline (mocking or feeding captured response bodies to `github::parse_github_keys_body`) so CI is deterministic without external network dependencies.

---

## 2. Security Invariant Traceability Matrix (`INV-SEC-01` – `INV-SEC-08`)

| Invariant ID | Security Guarantee | Verified By Test Case IDs |
| :--- | :--- | :--- |
| `INV-SEC-01` | Zero custom crypto (`age` crate with `ssh` & `armor` + RustCrypto `ssh-key` `SSHSIG` exclusively) | `TC-04-02`, `TC-04-03`, `TC-09-04`, `TC-16-01`, `TC-91-01`, `TC-106-01` |
| `INV-SEC-02` | Strict recipient allowlist (`age1`, `ssh-ed25519`, `ssh-rsa`; reject `age1plugin`, `ecdsa-*`, `sk-*`; warn on `ssh-rsa`) | `TC-04-01`, `TC-06-01`, `TC-06-03`, `TC-09-04`, `TC-15-03` |
| `INV-SEC-03` | TOFU key pinning & alias-bound out-of-repo trust (`github.com` fetched ONLY in `add`; `lock`/`unlock`/`check`/`init`/`remove`/`trust` 100% offline) | `TC-06-02`, `TC-07-01`, `TC-09-04`, `TC-11-01..03`, `TC-15-01..04`, `TC-16-02..03`, `TC-91-01..05`, `TC-106-01..05`, `TC-105-03` |
| `INV-SEC-04` | No shelling out (`std::process::Command` prohibited in `src/`) | `TC-09-04`, `TC-14-02`, `TC-16-01` + GitHub CI `rust-lint-and-security` |
| `INV-SEC-05` | Restrictive file permissions (`0o600` on unlocked `.env` & `trusted.toml` on Unix; clean Windows builds) | `TC-04-05`, `TC-07-03`, `TC-09-01`, `TC-09-05`, `TC-13-02`, `TC-15-01`, `TC-91-01`, `TC-106-01` |
| `INV-SEC-06` | Plaintext leak & web-shell prevention (strict `.env.<suffix>` & web-root refusal, hierarchical `.gitignore` guard, full-armor/empty-example LF `pre-commit` hook) | `TC-05-01`, `TC-05-02`, `TC-09-01`, `TC-10-01..03`, `TC-12-03`, `TC-14-01..03`, `TC-17-03`, `TC-91-02`, `TC-106-01` + GitHub CI `repo-guardrails` |
| `INV-SEC-07` | Zero telemetry or background network requests | `TC-09-04` |
| `INV-SEC-08` | Zero plaintext secret values leaked in errors, diffs, `Debug` output, `local_keys` merges, or `.env.example` | `TC-03-03`, `TC-03-04`, `TC-08-02`, `TC-09-04`, `TC-12-01..02`, `TC-17-01..02`, `TC-91-04` |

---

## 3. Feature-by-Feature Test Case Registry (`TC-01-01` – `TC-09-05`)

> **Status Legend:** `PENDING` | `FAILING` (Feature Must Stay Undone & Auto-Fix Triggered) | `PASSED`

### 3.1 `FEAT-01` — Project Scaffold & CLI Foundation ([FEAT-01](./features/FEAT-01-project-scaffold-cli.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-01-01` | Unit (`cli.rs`) | `Cli::command()` | Run `clap` `debug_assert()` structural validation on `Cli` definition | Zero flag conflicts, duplicate shorts, or malformed `clap` attributes | `PASSED` |
| `TC-01-02` | Unit (`cli.rs`) | Subcommand parsing | Parse `init`, `add`, `remove`, `lock`, `unlock`, `check` with default & custom `-e prod`, `--hook`, `--yes`, `--all`, `--identity`, `--force`, `--ci` | Struct fields match expected defaults (`env == "dev"`) and explicit flag overrides | `PASSED` |
| `TC-01-03` | CLI (`assert_cmd`) | `envcrew --help` & `--version` | Execute compiled binary with `--help`, `--version`, and invalid subcommand | `--help` / `--version` exit `0` with all 6 subcommands listed; invalid args exit `2` | `PASSED` |
| `TC-01-04` | Build / Audit | Pure-Rust compilation | Run `cargo check`, `cargo test`, `cargo clippy -- -D warnings` | Compiles cleanly with `rustls-tls` (zero OpenSSL C dependency) and zero `.unwrap()` in `src/` | `PASSED` |

---

### 3.2 `FEAT-02` — Configuration Schema & Environment Resolution ([FEAT-02](./features/FEAT-02-config-schema-management.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-02-01` | Unit (`config.rs`) | `.envcrew.toml` schema round-trip | Parse BRD §3.2 `.envcrew.toml` (`version = 1`, `[recipients]`, `[env.dev]`, `[env.prod]`) and re-serialize twice | Both serialized strings are byte-for-byte identical (`BTreeMap` deterministic order) and contain zero `\r` bytes (LF only) | `PASSED` |
| `TC-02-02` | Unit (`config.rs`) | Default env path conventions | Resolve `EnvProfile::for_env("dev")` vs `EnvProfile::for_env("prod")` | `dev` -> `.env`, `.env.enc`, `Some(.env.example)`; `prod` -> `.env.prod`, `.env.prod.enc`, `None` | `PASSED` |
| `TC-02-03` | Unit (`config.rs`) | Recipient pin & removal mutations | Upsert recipients across `dev` and `prod`, remove from `dev` only, then remove with `--all` | Shared global `[recipients]` entry survives single-env removal if used by `prod`, and is pruned cleanly when unreferenced or `--all` is passed | `PASSED` |
| `TC-02-04` | Unit (`config.rs`) | `ConfigError` validation | Load missing `.envcrew.toml`, newer `version = 2` (and `u32::MAX`, with new settings) and lower `version = 0`, `0` recipients in `[env.dev]`, dangling recipient alias, and unknown top-level settings (`sign`, `[envs.prod]`) | Returns typed `ConfigError::{NotFound, NewerVersion, UnsupportedVersion, NoRecipientsConfigured, UnknownRecipientAlias, ParseError}` | `PASSED` |

---

### 3.3 `FEAT-03` — Lossless `.env` Parser & `.env.example` Generator ([FEAT-03](./features/FEAT-03-lossless-env-parser.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-03-01` | Unit (`env_parser.rs`) | Structural preservation | Parse `.env` with `# comments`, blank lines, `export KEY=VAL`, `=` inside URLs (`postgres://u:p@h/db?sslmode=require`), and empty `EMPTY=` | Exact comment text, blank lines, `export` prefixes, and key sequence are preserved in order | `PASSED` |
| `TC-03-02` | Unit (`env_parser.rs`) | Quoted & multiline values | Parse single-quoted `'a\nb'`, double-quoted `"line1\nline2\"escaped\""`, and inline comments `PORT=8080 # http` | Multiline secret values collapse cleanly to `KEY=` in `.env.example` without corrupting subsequent keys | `PASSED` |
| `TC-03-03` | Unit (`env_parser.rs`) | Windows CRLF vs Unix LF parity | Feed identical `.env` content with `\r\n`, lone `\r` and `\n` to `extract_keys` and `generate_example` | Extracted keys are identical; generated `.env.example` strictly uses LF (`\n`) with zero `\r` and zero secret substrings (`INV-SEC-08`) | `PASSED` |
| `TC-03-04` | Unit (`env_parser.rs`) | Secret-safe syntax error reporting | Feed malformed `.env` (e.g., unclosed quote containing `SUPER_SECRET_TOKEN_12345`) | `EnvParseError` Display/Debug contains line number & syntax reason, and **does not** contain `SUPER_SECRET_TOKEN_12345` (`INV-SEC-08`) | `PASSED` |

---

### 3.4 `FEAT-04` — Audited `age` Cryptography & Key Validation Engine ([FEAT-04](./features/FEAT-04-age-crypto-engine.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-04-01` | Unit (`crypto.rs`) | Strict recipient allowlist (`INV-SEC-02`) | Validate `age1...`, `ssh-ed25519`, `ssh-rsa` vs `age1plugin...`, `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com`, garbage strings | Allowed 3 formats succeed; `age1plugin*`, `ecdsa-*`, `sk-*`, and invalid keys fail with explicit `CryptoError` | `PASSED` |
| `TC-04-02` | Unit (`crypto.rs`) | Ephemeral multi-recipient round-trip | Encrypt `.env` payload to ephemeral `age` (`x25519`) + ephemeral SSH (`ed25519` & `rsa`) recipients in one `.env.enc` | Output is LF-normalized ASCII armor; every authorized recipient key decrypts bit-for-bit identical bytes | `PASSED` |
| `TC-04-03` | Unit (`crypto.rs`) | Unauthorized & passphrase keys | Attempt decryption with unpinned ephemeral key; decrypt using passphrase-encrypted SSH private key via mock passphrase callback | Unpinned key fails cleanly; correct passphrase decrypts cleanly; wrong passphrase returns clear auth error | `PASSED` |
| `TC-04-04` | Unit (`crypto.rs`) | SHA-256 fingerprint accuracy & 5-step key discovery | Compute fingerprint on known OpenSSH `ed25519` test vector; test 5-step discovery order in isolated temp home/config dirs | Fingerprint matches `ssh-keygen -lf` `SHA256:<unpadded_b64>` verbatim; discovery priority strictly obeys `1..5` order | `PASSED` |
| `TC-04-05` | Unit (`crypto.rs`) | Restrictive Unix `0o600` file writer (`INV-SEC-05`) | Write decrypted secret file (both new file and overwriting pre-existing `0o644` file) on `#[cfg(unix)]` | Resulting file mode `(metadata.permissions().mode() & 0o777)` equals `0o600` | `PASSED` |

---

### 3.5 `FEAT-05` — Repository Initialization & Git Guardrails ([FEAT-05](./features/FEAT-05-init-git-guardrails.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-05-01` | Unit (`git.rs`) | Idempotent `.gitignore` updater (`INV-SEC-06`) | Run `ensure_gitignore_patterns` on missing, partial, CRLF, and complete `.gitignore` files twice, and on files where other rules, rule order or leading spaces cancel the patterns | All 8 patterns present once and in effect, custom user entries preserved, second run produces zero diff | `PASSED` |
| `TC-05-02` | Unit (`git.rs`) | LF-normalized pre-commit hook (`--hook`) | Install hook into temp `.git/hooks/pre-commit`; leave `.gitignore.tmp` and `pre-commit.tmp` as another run would | File contains zero `\r` bytes (strict LF), includes `.env`/`.env.*` block logic (allowing `.enc`/`.example`), and has `0o755` mode on Unix; another run's temporary files are left alone and none of its own remain (issue #104) | `PASSED` |
| `TC-05-03` | CLI (`assert_cmd`) | `envcrew init --hook` | Run `envcrew init --hook` with fake `HOME` containing `.ssh/id_ed25519.pub` (and re-run a second time); repeat in a subfolder and a worktree, with `core.hooksPath` set, and where the hook cannot be installed (`tests/hook_cli.rs`); create `.envcrew.toml` or initialize the same environment while `init` waits for its key (unit tests in `commands/init.rs`); run `init --hook` under `umask 000` | Creates `.envcrew.toml` with pinned key in `[env.dev]`, updates `.gitignore`, installs hook, and is safe/idempotent on re-run; warns until the hook is chained from `core.hooksPath`; writes nothing when the hook cannot be installed; `init` keeps the other command's change, as if the two ran one after the other (issue #104); `.gitignore` is `0o644` and the hook `0o755` even then | `PASSED` |

---

### 3.6 `FEAT-06` — GitHub Key Fetcher & Recipient Management ([FEAT-06](./features/FEAT-06-recipient-management.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-06-01` | Unit (`github.rs`) | GitHub `.keys` parser & handle validation | Parse payload containing `ssh-ed25519`, `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com`, `ssh-rsa`; validate `@../evil` handles; plain HTTP, redirect, oversized, endless and slow responses, too many keys, and HTTP `403`/`404`/`429`/`500` (local server only) | Keeps `ed25519` & `rsa` with SHA-256 fingerprints, emits skip notices for `ecdsa`/`sk`, rejects malformed handles; each bad response fails with its own error and no partial key list | `PASSED` |
| `TC-06-02` | CLI (`assert_cmd`) | `envcrew add` (`.pub` & raw keys + TOFU) | Add `.pub` file and inline `age1...` key with `--yes` and `--env prod --name prod-ci`; test declined `N` confirmation; reuse an alias with `--name` for a different key; add keys whose comments contain control, bidi or zero-width characters; use such characters in `--name`; add a key that differs from local trust after the config dropped or swapped the alias; remove and add other recipients while `add` waits for its confirmation; run 4 `remove --all` and 6 `add` at once, as threads and as processes (`tests/recipients_cli.rs`) | Comments are never displayed and unsafe ones are not pinned; confirmed keys pinned in `.envcrew.toml` + reminder to run `envcrew lock`; declined confirmation and alias collisions leave `.envcrew.toml` and `trusted.toml` untouched; every change is kept in `.envcrew.toml` and in the trust store, the waiting prompt blocks no other command, and no lock file is left in the repository (issue #104) | `PASSED` |
| `TC-06-03` | CLI (`assert_cmd`) | `envcrew add` security rejection | Attempt `envcrew add "age1plugin..." --yes` and `envcrew add "ecdsa-sha2-nistp256 ..." --yes` | Exits `1` with actionable error; `.envcrew.toml` is not modified (`INV-SEC-02`) | `PASSED` |
| `TC-06-04` | CLI (`assert_cmd`) | `envcrew remove` & mandatory warning | Run `envcrew remove teammate` and `envcrew remove teammate --all` (several environments, some edited out of `.envcrew.toml`); repeat with the key under other aliases, an alias only local trust knows, unusual alias and environment names, an unwritable trust store, a teammate's key listed for the alias, an environment missing from the config, an alias or environment renamed by a push, and trust records without an alias; run `remove` with a config folder that cannot be written; give environments a plaintext file with `local_keys`, only an example file, a non-UTF-8 file, an empty file, no file, and a symlink out of the repository | Alias removed from target/all envs; stdout/stderr prominently instructs BOTH (1) `envcrew lock` for every affected environment and (2) credential rotation; remaining access is reported, also when the removal is refused; suggested commands work when pasted, and none would lock out the owner of a swapped key; without the `.envcrew.toml` lock, `remove` exits `1`, names the folder and changes nothing; variable names to change are listed per affected environment without values or `local_keys`, a missing, invalid or symlinked file is reported as unreadable and does not stop the removal | `PASSED` |

---

### 3.7 `FEAT-07` — Secret Lock & Unlock Commands ([FEAT-07](./features/FEAT-07-lock-unlock-commands.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-07-01` | CLI (`assert_cmd`) | `envcrew lock` offline encryption & `.env.example` sync | Create CRLF `.env` with comments & secrets -> run `envcrew lock` (and test failure when `recipients = []`, or when an output file cannot be written); decrypt with 401 recipients | Writes LF `.env.enc` + value-stripped LF `.env.example` offline; exits `1` cleanly when `0` recipients configured; a failed write leaves the old files unchanged; decryption time stays low with many recipients | `PASSED` |
| `TC-07-02` | CLI (`assert_cmd`) | `envcrew unlock` across identity chain | Delete `.env` -> unlock using `--identity`, `ENVCREW_IDENTITY`, and temp `HOME/.ssh/id_ed25519` | Restores byte-for-byte identical `.env` across all identity sources; exits `1` cleanly for unauthorized key | `PASSED` |
| `TC-07-03` | CLI (`assert_cmd`) | Overwrite protection (`--force`) & multi-env (`-e prod`) | Modify local `.env` -> run `envcrew unlock` without `--force` (aborts) vs with `--force` (overwrites + `0o600`); test `lock/unlock -e prod` | Modified `.env` is preserved when overwrite declined, overwritten with `0o600` under `--force`, and `.env.prod.enc` works independently | `PASSED` |

---

### 3.8 `FEAT-08` — Environment Drift Checker ([FEAT-08](./features/FEAT-08-drift-checker.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-08-01` | Unit (`diff.rs`) | Clean LF vs CRLF match | Compare LF `.env.example` against Windows CRLF `.env` containing identical keys | `DriftReport::is_clean() == true`; `envcrew check --ci` exits `0` with zero false positives | `PASSED` |
| `TC-08-02` | Unit & CLI | Missing & extra key drift (`INV-SEC-08`), no colors outside a terminal in any command | `.env` missing `STRIPE_KEY` and adding `LOCAL_DEBUG=top_secret_val` -> run `envcrew check --ci` | Exits `1`; reports `- STRIPE_KEY` (missing) and `+ LOCAL_DEBUG` (extra); output **never** contains `top_secret_val` | `PASSED` |
| `TC-08-03` | CLI (`assert_cmd`) | Named environment check (`--env prod`) | Run `envcrew check --env prod --ci` against `.env.prod` and `.env.example` | Correctly validates target environment keys and returns `0` (in sync) or `1` (drift) | `PASSED` |

---

### 3.9 `FEAT-09` — End-to-End Integration Suite, Security Audit & Multi-OS CI ([FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-09-01` | E2E (`cli_integration.rs`) | Full team lifecycle (`Alice` + `Bob`) | `init --hook` (Alice) -> `add` (Bob) -> `lock` -> delete `.env` -> `unlock` (Bob) -> `check --ci`; then a `.envcrew.toml` with `version = 2` and a new setting | Bob decrypts identical `.env` (`0o600` on Unix), `.env.example` matches, `check --ci` exits `0`; with the newer config `unlock`, `lock` and `check` exit `1` with the upgrade link and leave `.env` and `.env.enc` unchanged | `PASSED` |
| `TC-09-02` | E2E (`cli_integration.rs`) | Access revocation lifecycle | `remove bob` -> verify rotation warning lists `DATABASE_URL, STRIPE_KEY, JWT_SECRET, EMPTY_VAR` without values -> Alice updates secret & runs `lock` -> Bob runs `unlock` -> Alice runs `unlock` | Bob's `unlock` fails with unauthorized recipient error; Alice's `unlock` succeeds with updated secret | `PASSED` |
| `TC-09-03` | E2E (`cli_integration.rs`) | Pre-commit hook enforcement | Initialize temporary `git init` repo -> `envcrew init --hook` -> stage `.env` vs `.env.enc` + `.env.example` -> execute `.git/hooks/pre-commit` | Hook exits `1` blocking staged `.env`, and exits `0` allowing staged `.env.enc` & `.env.example` | `PASSED` |
| `TC-09-04` | Static / Security Audit (`security_audit.rs`) | Codebase invariant scan (`INV-SEC-01..08`) | Automated scan across `src/` for `.unwrap()`, `.expect()`, `process::Command`, `reqwest` outside `github.rs`, weakened TLS, redirect or timeout settings in it, code after the unit tests of a file, and `cargo clippy -D warnings` | Zero violations across all 8 security invariants and zero panicking unwrap/expect calls in production `src/` | `PASSED` |
| `TC-09-05` | Multi-OS GitHub CI | Cross-platform matrix (`ci.yml`) | Push PR & run `cargo test --all-targets --all-features` + `cargo build --release` on `ubuntu-latest`, `macos-latest`, and `windows-latest` | 100% of unit + E2E tests and release binary builds pass across Linux, macOS, and Windows | `PASSED` |

---

### 3.10 `FEAT-10` — Config File-Role Path Enforcement & `.gitignore` Runtime Guard ([FEAT-10](./features/FEAT-10-config-role-paths-gitignore-guard.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-10-01` | Unit (`config.rs`) | Strict role filename validation | Validate `file = "scripts/setup.sh"`, `Makefile`, `.envrc`, `config/secrets.env`, `.husky/pre-commit`, and swapped `.enc` / `.example` roles vs `.env`, `.env.prod`, `apps/api/.env.staging` | Non-`.env*` or wrong-role filenames fail with `ConfigError::InvalidPath`; valid `.env` / `.env.<name>` / `.env*.enc` / `.env*.example` succeed | `PASSED` |
| `TC-10-02` | Unit & CLI (`git.rs`, `lock`, `unlock`) | Git-repo `.gitignore` coverage guard | Inside a dir with `.git` but missing `.gitignore` (or missing `.env` / `.env.*`, or negating `!.env`), run `envcrew lock` and `envcrew unlock` | Both refuse to read/write plaintext secrets and instruct running `envcrew init`; non-Git dirs and `envcrew init`-guarded repos succeed | `PASSED` |
| `TC-10-03` | E2E Security (`security_audit.rs`) | Arbitrary repo-file overwrite reproduction | Reproduce review Finding 2 (`file = "scripts/setup.sh"` or `example = "Makefile"`) and Finding 3 via black-box `envcrew` CLI | CLI exits `1` refusing malicious `.envcrew.toml`; `scripts/setup.sh` and `Makefile` remain untouched | `PASSED` |

---

### 3.11 `FEAT-11` — Local Recipient Trust Store & `lock` Auditability ([FEAT-11](./features/FEAT-11-local-recipient-trust-store.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-11-01` | Unit (`trust.rs`) & CLI (`trust_cli.rs`) | Out-of-repo fingerprint trust store | Save/load trusted fingerprints per `(canonical_repo, env)` in temp `config_dir`; detect added key and swapped key under existing alias; set a relative `ENVCREW_CONFIG_DIR` and `XDG_CONFIG_HOME`; update the store from 8 threads, and while another holder has the lock; take the `.envcrew.toml` lock of a project twice, through two paths, and for another project; symlink its lock file | Untrusted new/swapped fingerprints returned accurately; `trusted.toml` written atomically with `0o600` on Unix; the relative folders are refused and ignored, and nothing is written in the project; concurrent updates are all kept, and waiting for the lock is limited; a held project lock is not taken again and the wait is limited, other projects and the trust store are not blocked, the lock file is outside the repository, and a symlinked one is refused | `PASSED` |
| `TC-11-02` | CLI (`lock`, `init`, `add`) | Trust seeding & `lock` fingerprint display | Run `init` -> `add` -> `lock` with isolated `XDG_CONFIG_HOME` / `APPDATA` | `lock` prints each recipient alias + `SHA256:...` fingerprint and succeeds without double-prompting already-added keys | `PASSED` |
| `TC-11-03` | E2E Security (`security_audit.rs`) | Silent recipient injection reproduction | Attacker edits `.envcrew.toml` adding `lead-laptop` key -> victim runs `envcrew lock` (non-TTY / declined `n` / `--yes` without `--trust-fingerprint` vs accepted `y` / `--trust-fingerprint <fp>`); `remove` the injected recipient while `lock` or `trust` asks to trust it, then answer `y` (unit tests in `commands/lock.rs` and `commands/trust.rs`) | `lock` warns about unapproved `lead-laptop` fingerprint and aborts (`exit 1`) under non-TTY, declined `n`, and `--yes` without `--trust-fingerprint`, succeeding only when approved interactively or via `--trust-fingerprint <fp>` (and typed `<alias>` on `KeyChanged`); an alias containing terminal escapes is rejected at load; `lock` and `trust` see that `.envcrew.toml` changed, encrypt and trust nothing, and say to run again (issue #110) | `PASSED` |

---

### 3.12 `FEAT-12` — `.env.example` Comment Sanitization & Hook Hardening ([FEAT-12](./features/FEAT-12-comment-scrubbing-hook-hardening.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-12-01` | Unit (`env_parser.rs`) | Commented assignment & inline comment scrubbing | Generate `.env.example` from `.env` containing `# OLD_STRIPE=sk_live_OLDSECRET`, `# export DB_PW=hunter2`, and `API=abc # prev: sk_live_PREV` | Output scrubs to `# OLD_STRIPE=`, `# export DB_PW=`, and `API=` by default; zero old secrets leaked; `--keep-inline-comments` opt-in works | `PASSED` |
| `TC-12-02` | CLI (`lock`) | Suspicious comment token warning (`INV-SEC-08`) | Lock `.env` containing `# token sk_live_123456789` prose comment | Emits line-number warning on `stderr` without echoing `sk_live_123456789` | `PASSED` |
| `TC-12-03` | E2E (`cli_integration.rs` & `security_audit.rs`) | Pre-commit hook bypasses (`servicé/.env`, `.ENV`, rename, fake `.enc`) | Force-stage `servicé/.env`, `.ENV`, `git mv` rename, plaintext `.env.enc`, paths that Git quotes, and a plaintext file replacing a symlink in real `git init` repo and execute `.git/hooks/pre-commit` (the last two through `git commit`, `tests/hook_cli.rs`) | Hook exits `1` blocking all bypass vectors, and exits `0` for valid `age`-armored `.env.enc` | `PASSED` |

---

### 3.13 `FEAT-13` — Selective Key Pinning, Atomic/Zeroized I/O & Supply-Chain Hardening ([FEAT-13](./features/FEAT-13-key-selection-atomic-io-supply-chain.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-13-01` | Unit & CLI (`add`) | Multi-key selection & `--all-keys` guard | `envcrew add` on multi-key source: interactive `[1]`, `1,2`, `all`, `n`, and `--yes` without vs with `--all-keys`; the same key on several lines | Interactive default pins key `[1]`; `--yes` without `--all-keys` refuses multi-key over-pinning; `--yes --all-keys` pins all; repeated keys are pinned once, with a notice | `PASSED` |
| `TC-13-02` | Unit (`crypto.rs`, `fs_util.rs`) & CLI | Atomic `.envcrew-tmp` `0o600` writer & `Zeroizing` | Write new & overwrite existing `0o644` secret file, test symlink refusal, verify zero leftover `.envcrew-tmp` files; write the same file twice at once; leave old and new temporary files as a crash would; decrypt 200 KB | Target replaced atomically with `0o600` on Unix; symlinks refused; plaintext/passphrase wrapped in `Zeroizing`; writers never share a temporary file; only old leftovers are removed; the plaintext buffer never grows | `PASSED` |
| `TC-13-03` | Static Audit (`security_audit.rs`) | CI & release workflow supply-chain audit | Inspect `ci.yml`, `release.yml`, `audit.yml`, and `dependabot.yml` | `release.yml` uses top-level `contents: read`, no `rust-cache`, provenance attestation (including `SHA256SUMS.txt`), SHA-pinned actions, and publishes only after the main-ancestry check, `cargo audit` and the tests; `audit.yml` runs weekly; `ci.yml` runs a version-pinned `cargo audit` + case-insensitive `.env` check; all three pin the same `cargo-audit` version and use `--locked` | `PASSED` |
| `TC-13-04` | Multi-OS GitHub CI | Full Wave 5–6 regression matrix | Run `fmt`, `clippy -D warnings`, `cargo test --all-targets --all-features`, and `cargo build --release` across Linux, macOS, and Windows | 100% of `TC-01-01`..`TC-13-04` pass across all 3 OS targets | `PASSED` |

---

### 3.14 `FEAT-14` — Strict Web-Root/Suffix Path Validation & Hierarchical `.gitignore` Engine ([FEAT-14](./features/FEAT-14-strict-path-roles-gitignore-engine.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-14-01` | Unit (`config.rs`) | Single-token `.env.<suffix>` & web-root refusal (`N1`) | Validate `public/.env.php`, `.env.prod.php`, `.env.js`, `.env.html`, `.env.sh`, `www/.env`, `static/.env.prod`, `public./.env`, `.env.envcrew-tmp-1-2`, and `--env php` vs `.env`, `.env.prod`, `apps/web/.env`, `apps/api/.env.staging` | All executable/web suffixes, multi-dot basenames, web-root folders, and `--env php` fail with `ConfigError`; valid `.env` & monorepo app subfolders succeed | `PASSED` |
| `TC-14-02` | Unit (`git.rs`, `gitignore.rs`), `tests/gitignore_parity.rs` | Hierarchical `.gitignore` matcher (`N6`) | Compare `gitignore::evaluate` with `git check-ignore` on known edge cases and random rules, with and without `core.ignorecase`; check that hostile patterns finish quickly; repeat in subfolders, worktrees, submodules and nested repositories (`tests/git_layouts.rs`); evaluate `verify_gitignore_protects_file` against `!**/.env`, `[.]env` negation, anchored `/.env.*` with `apps/api/.env.staging`, and nested `apps/api/.gitignore` `!.env` override | All four bypasses fail with `GitError::UnprotectedPlaintextSecrets`; properly ignored root & nested `.env` paths pass | `PASSED` |
| `TC-14-03` | E2E Security (`security_audit.rs`) | Web-shell & `.gitignore` bypass reproduction (`N1`, `N6`) | Black-box CLI reproduction of `file = "public/.env.php"` on `unlock --force` and `!**/.env` / nested `.gitignore` negation on `lock`/`unlock` | CLI exits `1` refusing both attacks; `public/.env.php` is never created | `PASSED` |

---

### 3.15 `FEAT-15` — Alias-Bound Trust Store v2, `envcrew trust` & Key-Swap/Lockout Guards ([FEAT-15](./features/FEAT-15-alias-trust-v2-lock-guards.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-15-01` | Unit (`trust.rs`) | Schema `v2` alias binding, `v1` migration & revocation (`N3`, `N5`) | Load legacy `version = 1` `trusted.toml`, audit `New` vs `KeyChanged` vs `Removed` & `PathChange`, call `revoke_trusted_recipient`, and load `version = 99` and `version = 0` | `v1` migrates seamlessly; `version = 99` is `NewerVersion` with the upgrade link, `version = 0` is `UnsupportedVersion`; diffs classify `New`, `KeyChanged { old, new }`, `Removed`, and `PathChange` accurately; `0o600` atomic writes preserved | `PASSED` |
| `TC-15-02` | CLI (`lock`, `remove`, `unlock`) | `--yes` guard, typed-alias swap prompt, lockout & path-pin check (`N1`, `N3`, `N4`, `N5`) | Test `lock --yes` on untrusted key vs `--trust-fingerprint`; `KeyChanged` typed-alias prompt; external alias removal warning; `remove` revoking trust; `unlock --force` on mutated `file` path | `--yes` refuses untrusted/swapped keys; `--trust-fingerprint` approves exact key; `KeyChanged` requires `<alias>`; removal prevents silent lockout; `unlock --force` blocks mutated path | `PASSED` |
| `TC-15-03` | CLI (`trust`, `init`, `add`) | Offline `envcrew trust` & `ssh-rsa` warning (`N9`, `N10`) | Run `envcrew trust --status`, `envcrew trust`, and `envcrew trust --revoke` on fresh clone; repeat `trust` and `lock` with an alias that imitates a message; pin `ssh-rsa` key in `init` and `add` | `trust` reports & seeds local trust offline without `remote.origin.url` coupling; unusual aliases are always quoted; `init`/`add` print `stderr` `ssh-rsa` warning recommending `ssh-ed25519` / `age1...` | `PASSED` |
| `TC-15-04` | E2E Security (`security_audit.rs`) | Key-swap, `--yes` injection & self-lockout reproduction (`N3`, `N4`, `N5`) | Reproduce `prod-server` key swap, scripted `lock --yes` with injected recipient, external lead removal from `prod`, and re-injected ex-teammate key after `remove` | All four attacks are caught and blocked before writing `.env*.enc` | `PASSED` |

---

### 3.16 `FEAT-16` — OpenSSH `SSHSIG` Ciphertext Signing & Sender Verification ([FEAT-16](./features/FEAT-16-sshsig-ciphertext-signing.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-16-01` | Unit (`signing.rs`, `tests/signing_ssh.rs`) | Pure-Rust `SSHSIG` (`envcrew-v1:<env>`) sign & verify (`N2`) | Sign ciphertext with unencrypted & passphrase-protected `ssh-ed25519` keys; test tampered ciphertext, untrusted signer, `staging` -> `prod` cross-env replay, and an `ssh-keygen` signature in a newer `envcrew-v2:...` format (also end to end in `security_audit.rs`) | Valid signer passes and returns `SHA256:...`; tampered payload, wrong signer, and cross-env replay fail with typed `SigningError`; the newer format fails as `NewerFormat` with the upgrade link and `.env.prod` unchanged | `PASSED` |
| `TC-16-02` | CLI (`tests/signing_cli.rs`: `lock`, `unlock`, `trust`, `git`) | Opt-in `--sign`, stateless/stateful `unlock` verification & `.enc.sig` gitignore (`N2`) | Test `lock --sign` / `sign = true`, `unlock --verify-signer` / `ENVCREW_ALLOWED_SIGNERS`, `trust --require-signature --allow-signer`, and `init --hook` `.gitignore` / hook `.enc.sig` handling; pull a force-added plaintext `.env.prod`, then sign, recover with `unlock`, and pull its removal (also unit tests in `git_index.rs`); track plaintext in a directory with shell characters; revoke or remove an alias whose key was swapped in `.envcrew.toml`, shares a key, or exists only in a `v1` store; run four signed locks at once; `remove --all` with a signer allowed by fingerprint in an environment the config omits; remove or revoke an alias while a signer without a local recipient, a `v1` fingerprint or another local alias of the key remains, also when a push hides it or adds an alias that imitates a warning | Signed environments verify cleanly; `.enc.sig` is un-ignored and passes hook; default unsigned `lock` remains zero-private-key; concurrent locks leave a matching encrypted file and signature; plaintext tracked by Git is never signed and `unlock` restores the last locked values; revoking uses the key in `trusted.toml`, so no other signer is revoked and no command to revoke a teammate is suggested | `PASSED` |
| `TC-16-03` | E2E Security (`security_audit.rs`) | Forged `.env.prod.enc` replacement reproduction (`N2`) | Teammate `sarah` pushes (a) unsigned `.env.prod.enc`, (b) `.env.prod.enc` signed by `sarah`, (c) `.envcrew.toml` edited to `sign = false` with `.sig` deleted, and (d) replayed `aman` `staging` `.sig` | `prod-server` `envcrew unlock --env prod --force` rejects all four attacks before modifying `.env.prod` | `PASSED` |

---

### 3.17 `FEAT-17` — Per-Developer `.env` Exclusion (`local_keys`), Deep Hook & Comment Modes ([FEAT-17](./features/FEAT-17-local-keys-hook-comment-hardening.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-17-01` | Unit & CLI (`config`, `env_parser`, `lock`, `unlock`) | `local_keys` exclusion, merge & `prod` guard (`F1`, `INV-SEC-08`) | Configure `local_keys = ["DB_PASSWORD", "MULTI_LOCAL"]` on `dev`: run `lock` -> inspect decrypted `.env.enc` & `.env.example` -> modify `DB_PASSWORD` & shared `API_KEY` -> run `unlock`; repeat with a lone `\r` before a local assignment, and with local values after U+2028 / U+2029, in backticks, and in full-line, inline and commented-out multiline comments; test `local_keys` on `prod` and `file = ".env.prod"` vs `product-demo` | `local_keys` values never enter `.env.enc`, appear empty in `.env.example`, survive `unlock` intact without spurious overwrite prompts, never leak in errors/`Debug`, and fail on `prod` while passing on `product-demo` | `PASSED` |
| `TC-17-02` | Unit & CLI (`env_parser`, `lock`) | Expanded secret prefixes, JWT/URI scan & `--strip-comments` (`N8`) | Lock `.env` with `# OPENAI sk-proj-abc`, `# JWT eyJhbGciOi...`, `# postgres://u:p@h/db`, and `# prod db password is hunter2` under default vs `--strip-comments` / `strict_example = true`; a credential in a kept inline comment; `strict_example` removed after `unlock` | Prefixes, JWT, and URI emit line-number-only warnings (`INV-SEC-08`); `--strip-comments` / `strict_example` drops prose comments (`hunter2` absent from `.env.example`) while keeping `# ---` / `## ` headers; `lock` asks before publishing comments when `strict_example` was removed, and `--yes` refuses | `PASSED` |
| `TC-17-03` | E2E (`cli_integration.rs` & `security_audit.rs`) | Pre-commit hook full `age` armor & empty `.env.example` check (`N7`) | Stage `*.enc` with `BEGIN AGE...` + plaintext tail, and `*.example` with `DB_PASS=hunter2` or a value after a lone `\r` vs valid `*.enc`, `*.enc.sig`, and `KEY= # note` `*.example`; execute `.git/hooks/pre-commit` | Hook exits `1` blocking partial-armor `*.enc` and non-empty `*.example`, and exits `0` for valid `*.enc`, `*.enc.sig`, and empty-value `*.example` | `PASSED` |
| `TC-17-04` | Multi-OS GitHub CI | Full Wave 1–8 regression matrix | Run `fmt`, `clippy -D warnings`, `cargo audit`, `cargo test --all-targets --all-features`, and `cargo build --release` across Linux, macOS, and Windows | 100% of `TC-01-01`..`TC-17-04` (62 test cases) pass across all 3 OS targets | `PASSED` |

---

### 3.18 `FEAT-18` — Project Rename to `envcrew` ([FEAT-18](./features/FEAT-18-rename-envcrew.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-18-01` | CLI (`rename_guard.rs`) | Old config message | Run `init`, `add`, `remove`, `lock`, `unlock`, `check` and `trust` in a folder with only `.envlock.toml`; repeat with both config files | With only the old file: exit `1`, upgrade link shown, old file unchanged, no `.envcrew.toml` created. With both: the old file is ignored | `PASSED` |
| `TC-18-02` | Static Audit (`rename_guard.rs`) | No leftover old name | Scan every source, test, doc and workflow file for `envlock` in any case | Only files on the explicit allowlist (history, upgrade steps, this feature) contain it | `PASSED` |
| `TC-18-03` | Multi-OS GitHub CI | Full Wave 1–9 regression matrix | Run `fmt`, `clippy -D warnings`, `cargo audit`, `cargo test --all-targets --all-features` and `cargo build --release` on Linux, macOS and Windows | `TC-01-01`..`TC-18-03` pass on all 3 OS targets | `PASSED` |

### 3.19 `FEAT-19` — Hardcoded Secret Scan (`envcrew scan`) ([FEAT-19](./features/FEAT-19-hardcoded-secret-scan.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-19-01` | Unit (`scan.rs`) | Known value (method 1) | Values from `.env` and `.env.prod` (LF and CRLF) planted in tracked JS, Python, PHP, Go, YAML, JSON, Dockerfile and Markdown files; short (`3000`), common (`localhost`, `true`) and `local_keys` values also planted; a binary file, a file over 1 MiB, a symlink and `.env*` / `.env*.enc` / `.env*.example` files contain values | Each planted secret is reported once with path, line, variable name and environment; short, common and `local_keys` values, skipped files and symlinks produce no finding; no `Finding` or `Debug` output contains a value | `PASSED` |
| `TC-19-02` | Unit (`scan.rs`) | Known name with a literal (method 2) | Names from `.env.example` assigned literals as `NAME = "…"`, `NAME: …`, `"NAME": "…"`, `'NAME' => '…'`, `export NAME=…`; also empty, short and placeholder literals and environment lookups (`process.env.NAME`, `os.environ["NAME"]`, `getenv("NAME")`); no plaintext file or private key present | Literal assignments are reported as known names; empty, short, placeholder and lookup forms are not | `PASSED` |
| `TC-19-03` | Unit (`scan.rs`) | Suspicious names & known formats (methods 3a, 3b) | `STRIPE_KEY = "st_key_123"`, `const stripeKey = "…"`, `stripe-key: …` with no `.env*` file; every built-in format (Stripe, AWS, GitHub, Slack, Google, private key block) under an innocent name; false-alarm inputs `TOKEN_URL = "https://…"`, `KEY_PREFIX = "user:"`, `password = ""`, `apiKey = "changeme"` | Suspicious names and formats are reported as `possible`; false-alarm inputs are not; output names the format, never the value | `PASSED` |
| `TC-19-04` | CLI (`scan_cli.rs`) | `envcrew scan` command | Run `scan`, `scan --env prod`, `scan --staged`, `scan --ci` in a repository with planted secrets (plus untracked & `skip-worktree` files under `--staged`, and a corrupt `.git/index`); add `envcrew:allow` on one line and a `.envcrewscanignore` pattern; run outside a Git repository (plain vs `--staged`) and without `.envcrew.toml`; use a file name with control characters | Exit `0` with findings (warning only); `--staged` limits to index-staged paths (excluding untracked and `skip-worktree` entries) and exits `1` (`NotAGitRepository`) outside Git or on corrupt `.git/index`; `--env` limits values and names; allowlisted lines and paths are skipped; methods 3a/3b work without `.envcrew.toml`; hostile names are escaped; no planted value appears in `stdout` or `stderr`; no network access | `PASSED` |
| `TC-19-05` | CLI (`init_cli.rs`, `cli_integration.rs`, `hook_cli.rs`) | Pre-commit hook scan | Commit a staged file with a planted secret with `envcrew` on `PATH`, then without it; commit plaintext `.env` (existing block); upgrade a hook written by `0.6.x` | With `envcrew`: warning printed, commit succeeds; without: one skip line, commit succeeds; existing plaintext block still exits `1`; old hook upgraded idempotently, LF only, `0o755` on Unix | `PASSED` |
| `TC-19-06` | Multi-OS GitHub CI | Full Wave 1–10 regression matrix | Run `fmt`, `clippy -D warnings`, `cargo audit`, `cargo test --all-targets --all-features --locked` and `cargo build --release --locked` on Linux, macOS and Windows | `TC-01-01`..`TC-19-06` pass (Linux local gate passed; multi-OS CI verified on PR) | `PASSED` |

---

### 3.20 Issues #91 & #106 — `envcrew-v2` Repository-Bound Signatures & Rollback Protection

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-91-01` | Unit & E2E (`signing.rs`, `unlock`, `lock`) | Cross-repository replay refusal (`#91`) | Sign `.env.prod.enc` + `.sig` in Repo A with `envcrew-v2:<repoA>:prod:1`, then copy both files into Repo B (same signer & `prod` env) and run `unlock` under local `trusted.toml` and stateless `ENVCREW_REPO_ID` | `unlock` fails before decryption with `RepoIdMismatch`; plaintext `.env.prod` remains untouched; `staging` -> `prod` replay remains refused | `PASSED` |
| `TC-91-02` | E2E (`unlock`, `lock --sign`) | `.envcrew.toml` `repo_id` tampering & `lock --sign` mismatch (`#91`) | Edit `repo_id` in Repo B's `.envcrew.toml` to Repo A's `repo_id` and run `unlock` (with `trusted.toml` and `ENVCREW_REPO_ID`) and `lock --sign` | Both `unlock` and `lock --sign` refuse before decryption or signing, leaving `.env.prod` and `.env.prod.enc` unchanged | `PASSED` |
| `TC-91-03` | E2E (`unlock`) | Legacy `envcrew-v1` transition & untrusted `repo_id` warning (`#91`) | Unlock `envcrew-v1:prod` without a trusted `repo_id`, then save `repo_id` in `trusted.toml` (or set `ENVCREW_REPO_ID`) and unlock `envcrew-v1:prod` again | Without trusted `repo_id`: verifies with warning and `unlock` never writes `repo_id` to `trusted.toml`. With trusted `repo_id`: refuses `v1` signature (`LegacySignatureRefused`) before decryption | `PASSED` |
| `TC-91-04` | Unit & CLI (`config.rs`, `trust.rs`, `signing.rs`) | Strict 26-char `repo_id` format & `NewerFormat` (`v3+`) validation (`#91`) | Supply `repo_id` with `:`, `-`, whitespace, control chars, or length `25` / `27` in `.envcrew.toml`, `trusted.toml`, `ENVCREW_REPO_ID`, and `envcrew-v2:` signatures; test `envcrew-v3:...` signature | Invalid `repo_id` rejected everywhere with escaped output (`INV-SEC-08`); `envcrew-v3:...` returns `NewerFormat { found: 3, supported: 2 }` with upgrade link | `PASSED` |
| `TC-91-05` | CLI (`init --new-repo-id`, `trust`, multi-project) | Fork/template `repo_id` rotation & multi-project isolation (`#91`) | Run `init --new-repo-id`, run `trust` (`--yes` vs verbatim typed ID on `REPO ID CHANGED`/`REMOVED`), verify pre-rotation `.sig` is refused, and test two `.envcrew.toml` projects in one Git repo | `init --new-repo-id` changes only `repo_id` and prints re-sign/`trust`/`ENVCREW_REPO_ID` steps; `trust` refuses `--yes` on `Changed`/`Removed` and clears `last_verified`; multi-project dirs remain isolated | `PASSED` |
| `TC-106-01` | E2E (`lock --sign`, `unlock`) | Rollback & tampered `<n>` refusal (`#106`) | Verify `n = 2` on `unlock`, then copy `n = 1` pair and run `unlock`; tamper `<n>` in `.sig` without re-signing | Rollback (`n = 1`) and tampered `<n>` are both refused before decryption; plaintext `.env.prod` remains untouched | `PASSED` |
| `TC-106-02` | E2E (`lock --sign`, `unlock`) | First unlock & monotonic `max(local, sig) + 1` (`#106`) | Unlock `n = k` on fresh machine, pull `n = k + 1` signed by teammate, then run `lock --sign` | Fresh machine accepts `n = k` and records `last_verified`; after pulling `k + 1`, `lock --sign` writes `n = k + 2` | `PASSED` |
| `TC-106-03` | E2E (`unlock`) | Branch-collision equivocation (`n == stored` with different hash) (`#106`) | Sign two distinct ciphertexts for the same `(repo_id, env, n)`; unlock first, then attempt unlock (with and without `--allow-older`) on second; also re-unlock identical ciphertext | Same version with different `ciphertext_sha256` is refused before decryption even with `--allow-older`; identical ciphertext succeeds | `PASSED` |
| `TC-106-04` | CLI (`unlock --allow-older`, `ENVCREW_MIN_VERSION`) | Interactive `--allow-older` & CI `ENVCREW_MIN_VERSION` enforcement (`#106`) | Run `unlock --allow-older` with `--force`, with `CI=true`, with non-TTY stdin, and interactively; run `unlock` with `ENVCREW_MIN_VERSION` unset, invalid (`0`, `""`, `abc`, `u64::MAX`), `< min_v` / `v1`, and `>= min_v` | `--allow-older` fails on `--force`/CI/non-TTY and succeeds interactively without lowering `last_verified.version`; `ENVCREW_MIN_VERSION` fails closed on invalid/`v1`/`< min_v` and warns when unset | `PASSED` |
| `TC-106-05` | CLI & Unit (`trust --reset-version`, `u64::MAX`) | Interactive version reset & `u64::MAX` overflow refusal (`#106`) | Run `trust --reset-version --env prod` with `--yes`, declined `[y/N]`, and confirmed `y`; test `u64::MAX` in `lock --sign`, `.sig`, and `trusted.toml` | `--reset-version` refuses `--yes`/decline and resets `last_verified` only after verifying current `.sig` and interactive confirmation; `u64::MAX` is refused everywhere | `PASSED` |

---

### 3.21 Issue #105 — Unsigned Production Warning & Signing Offer in `init`

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-105-01` | Unit & CLI (`config.rs`, `signing_cli.rs`) | Unsigned production warning in `lock` and `unlock` (`#105`) | Run unsigned `lock` and `unlock` on `prod`, `production`, and `[env.app]` with `file = ".env.prod"` / `encrypted = ".env.prod.enc"`, plus `dev` and `product-demo` | Production profiles warn on `stderr` naming `envcrew lock --env=<env> --sign` (plus `envcrew trust --env=<env> --require-signature` on `unlock`) and `envcrew trust --env=<env> --allow-unsigned`, exiting `0`; `dev` and `product-demo` do not warn | `PASSED` |
| `TC-105-02` | CLI (`signing_cli.rs`) | No warning when signed or verified (`#105`) | Run `lock --sign`, `lock` with `sign = true`, and `unlock` verified via local trust, `--verify-signer`, `ENVCREW_ALLOWED_SIGNERS`, or `.sig` present | Zero unsigned-production warnings emitted on `stderr` | `PASSED` |
| `TC-105-03` | Unit & CLI (`trust.rs`, `signing_cli.rs`) | Per-machine `--allow-unsigned` suppression (`#105`) | Run `envcrew trust --env prod --allow-unsigned`, then `lock -e prod` and `unlock -e prod`; also run `unlock -e prod` with a separate `XDG_CONFIG_HOME` without `allow_unsigned` | Warning is suppressed on both `lock` and `unlock` on the machine with `allow_unsigned`, and still emitted on the separate `XDG_CONFIG_HOME` without `allow_unsigned`; `tighten_signer_policy` resets `allow_unsigned` | `PASSED` |
| `TC-105-04` | Unit & CLI (`commands/init.rs`, `init_cli.rs`) | Signing offer in `envcrew init` (`#105`) | Run `init --env prod` / `production` with `ssh-ed25519` (`y`, `n`, EOF, `--yes`, concurrent `init` while prompt open) vs `dev`, `age1`, and `ssh-rsa` | Interactive `y` sets `sign = true` without holding `ConfigLock`; `n`/EOF leaves `sign = false` and exits `0`; `--yes`, `dev`, `age1`, and `ssh-rsa` do not prompt and leave `sign = false` | `PASSED` |
