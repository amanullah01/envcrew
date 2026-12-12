# Master Test Plan & Automated Verification Matrix — `envlock` (v0.1 – v0.2)

> **Document ID:** `DOC-TEST-05`
> **Version:** `1.1.0`
> **Total Tracked Test Cases:** `48` (`TC-01-01` – `TC-13-04`)
> **Test Cases Passed:** `38 / 48` (`79.2%`)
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
| `INV-SEC-01` | Zero custom crypto (`age` crate with `ssh` & `armor` exclusively) | `TC-04-02`, `TC-04-03`, `TC-09-04` |
| `INV-SEC-02` | Strict recipient allowlist (`age1`, `ssh-ed25519`, `ssh-rsa`; reject `age1plugin`, `ecdsa-*`, `sk-*`) | `TC-04-01`, `TC-06-01`, `TC-06-03`, `TC-09-04` |
| `INV-SEC-03` | TOFU key pinning (`github.com` fetched ONLY in `add`; `lock`/`unlock`/`check`/`init` 100% offline) | `TC-06-02`, `TC-07-01`, `TC-09-04` |
| `INV-SEC-04` | No shelling out (`std::process::Command` prohibited in `src/`) | `TC-09-04` + GitHub CI `rust-lint-and-security` |
| `INV-SEC-05` | Restrictive file permissions (`0o600` on unlocked `.env` on Unix; clean Windows builds) | `TC-04-05`, `TC-07-03`, `TC-09-01`, `TC-09-05` |
| `INV-SEC-06` | Plaintext leak prevention (`.gitignore` guard + LF `pre-commit` hook blocking staged `.env`) | `TC-05-01`, `TC-05-02`, `TC-09-01` + GitHub CI `repo-guardrails` |
| `INV-SEC-07` | Zero telemetry or background network requests | `TC-09-04` |
| `INV-SEC-08` | Zero plaintext secret values leaked in errors, diffs, `Debug` output, or `.env.example` | `TC-03-03`, `TC-03-04`, `TC-08-02`, `TC-09-04` |

---

## 3. Feature-by-Feature Test Case Registry (`TC-01-01` – `TC-09-05`)

> **Status Legend:** `PENDING` | `FAILING` (Feature Must Stay Undone & Auto-Fix Triggered) | `PASSED`

### 3.1 `FEAT-01` — Project Scaffold & CLI Foundation ([FEAT-01](./features/FEAT-01-project-scaffold-cli.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-01-01` | Unit (`cli.rs`) | `Cli::command()` | Run `clap` `debug_assert()` structural validation on `Cli` definition | Zero flag conflicts, duplicate shorts, or malformed `clap` attributes | `PASSED` |
| `TC-01-02` | Unit (`cli.rs`) | Subcommand parsing | Parse `init`, `add`, `remove`, `lock`, `unlock`, `check` with default & custom `-e prod`, `--hook`, `--yes`, `--all`, `--identity`, `--force`, `--ci` | Struct fields match expected defaults (`env == "dev"`) and explicit flag overrides | `PASSED` |
| `TC-01-03` | CLI (`assert_cmd`) | `envlock --help` & `--version` | Execute compiled binary with `--help`, `--version`, and invalid subcommand | `--help` / `--version` exit `0` with all 6 subcommands listed; invalid args exit `2` | `PASSED` |
| `TC-01-04` | Build / Audit | Pure-Rust compilation | Run `cargo check`, `cargo test`, `cargo clippy -- -D warnings` | Compiles cleanly with `rustls-tls` (zero OpenSSL C dependency) and zero `.unwrap()` in `src/` | `PASSED` |

---

### 3.2 `FEAT-02` — Configuration Schema & Environment Resolution ([FEAT-02](./features/FEAT-02-config-schema-management.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-02-01` | Unit (`config.rs`) | `.envlock.toml` schema round-trip | Parse BRD §3.2 `.envlock.toml` (`version = 1`, `[recipients]`, `[env.dev]`, `[env.prod]`) and re-serialize twice | Both serialized strings are byte-for-byte identical (`BTreeMap` deterministic order) and contain zero `\r` bytes (LF only) | `PASSED` |
| `TC-02-02` | Unit (`config.rs`) | Default env path conventions | Resolve `EnvProfile::for_env("dev")` vs `EnvProfile::for_env("prod")` | `dev` -> `.env`, `.env.enc`, `Some(.env.example)`; `prod` -> `.env.prod`, `.env.prod.enc`, `None` | `PASSED` |
| `TC-02-03` | Unit (`config.rs`) | Recipient pin & removal mutations | Upsert recipients across `dev` and `prod`, remove from `dev` only, then remove with `--all` | Shared global `[recipients]` entry survives single-env removal if used by `prod`, and is pruned cleanly when unreferenced or `--all` is passed | `PASSED` |
| `TC-02-04` | Unit (`config.rs`) | `ConfigError` validation | Load missing `.envlock.toml`, unsupported `version = 2`, `0` recipients in `[env.dev]`, and dangling recipient alias | Returns typed `ConfigError::{NotFound, UnsupportedVersion, NoRecipientsConfigured, UnknownRecipientAlias}` | `PASSED` |

---

### 3.3 `FEAT-03` — Lossless `.env` Parser & `.env.example` Generator ([FEAT-03](./features/FEAT-03-lossless-env-parser.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-03-01` | Unit (`env_parser.rs`) | Structural preservation | Parse `.env` with `# comments`, blank lines, `export KEY=VAL`, `=` inside URLs (`postgres://u:p@h/db?sslmode=require`), and empty `EMPTY=` | Exact comment text, blank lines, `export` prefixes, and key sequence are preserved in order | `PASSED` |
| `TC-03-02` | Unit (`env_parser.rs`) | Quoted & multiline values | Parse single-quoted `'a\nb'`, double-quoted `"line1\nline2\"escaped\""`, and inline comments `PORT=8080 # http` | Multiline secret values collapse cleanly to `KEY=` in `.env.example` without corrupting subsequent keys | `PASSED` |
| `TC-03-03` | Unit (`env_parser.rs`) | Windows CRLF vs Unix LF parity | Feed identical `.env` content with `\r\n` vs `\n` to `extract_keys` and `generate_example` | Extracted keys are identical; generated `.env.example` strictly uses LF (`\n`) with zero `\r` and zero secret substrings (`INV-SEC-08`) | `PASSED` |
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
| `TC-05-01` | Unit (`git.rs`) | Idempotent `.gitignore` updater (`INV-SEC-06`) | Run `ensure_gitignore_patterns` on missing, partial, CRLF, and complete `.gitignore` files twice | All 6 patterns present once, custom user entries preserved, second run produces zero diff | `PASSED` |
| `TC-05-02` | Unit (`git.rs`) | LF-normalized pre-commit hook (`--hook`) | Install hook into temp `.git/hooks/pre-commit` | File contains zero `\r` bytes (strict LF), includes `.env`/`.env.*` block logic (allowing `.enc`/`.example`), and has `0o755` mode on Unix | `PASSED` |
| `TC-05-03` | CLI (`assert_cmd`) | `envlock init --hook` | Run `envlock init --hook` with fake `HOME` containing `.ssh/id_ed25519.pub` (and re-run a second time) | Creates `.envlock.toml` with pinned key in `[env.dev]`, updates `.gitignore`, installs hook, and is safe/idempotent on re-run | `PASSED` |

---

### 3.6 `FEAT-06` — GitHub Key Fetcher & Recipient Management ([FEAT-06](./features/FEAT-06-recipient-management.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-06-01` | Unit (`github.rs`) | GitHub `.keys` parser & handle validation | Parse payload containing `ssh-ed25519`, `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com`, `ssh-rsa`; validate `@../evil` handles | Keeps `ed25519` & `rsa` with SHA-256 fingerprints, emits skip notices for `ecdsa`/`sk`, rejects malformed handles | `PASSED` |
| `TC-06-02` | CLI (`assert_cmd`) | `envlock add` (`.pub` & raw keys + TOFU) | Add `.pub` file and inline `age1...` key with `--yes` and `--env prod --name prod-ci`; test declined `N` confirmation | Confirmed keys pinned in `.envlock.toml` + reminder to run `envlock lock`; declined confirmation leaves `.envlock.toml` untouched | `PASSED` |
| `TC-06-03` | CLI (`assert_cmd`) | `envlock add` security rejection | Attempt `envlock add "age1plugin..." --yes` and `envlock add "ecdsa-sha2-nistp256 ..." --yes` | Exits `1` with actionable error; `.envlock.toml` is not modified (`INV-SEC-02`) | `PASSED` |
| `TC-06-04` | CLI (`assert_cmd`) | `envlock remove` & mandatory warning | Run `envlock remove teammate` and `envlock remove teammate --all` | Alias removed from target/all envs; stdout/stderr prominently instructs BOTH (1) `envlock lock` and (2) credential rotation | `PASSED` |

---

### 3.7 `FEAT-07` — Secret Lock & Unlock Commands ([FEAT-07](./features/FEAT-07-lock-unlock-commands.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-07-01` | CLI (`assert_cmd`) | `envlock lock` offline encryption & `.env.example` sync | Create CRLF `.env` with comments & secrets -> run `envlock lock` (and test failure when `recipients = []`) | Writes LF `.env.enc` + value-stripped LF `.env.example` offline; exits `1` cleanly when `0` recipients configured | `PASSED` |
| `TC-07-02` | CLI (`assert_cmd`) | `envlock unlock` across identity chain | Delete `.env` -> unlock using `--identity`, `ENVLOCK_IDENTITY`, and temp `HOME/.ssh/id_ed25519` | Restores byte-for-byte identical `.env` across all identity sources; exits `1` cleanly for unauthorized key | `PASSED` |
| `TC-07-03` | CLI (`assert_cmd`) | Overwrite protection (`--force`) & multi-env (`-e prod`) | Modify local `.env` -> run `envlock unlock` without `--force` (aborts) vs with `--force` (overwrites + `0o600`); test `lock/unlock -e prod` | Modified `.env` is preserved when overwrite declined, overwritten with `0o600` under `--force`, and `.env.prod.enc` works independently | `PASSED` |

---

### 3.8 `FEAT-08` — Environment Drift Checker ([FEAT-08](./features/FEAT-08-drift-checker.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-08-01` | Unit (`diff.rs`) | Clean LF vs CRLF match | Compare LF `.env.example` against Windows CRLF `.env` containing identical keys | `DriftReport::is_clean() == true`; `envlock check --ci` exits `0` with zero false positives | `PASSED` |
| `TC-08-02` | Unit & CLI | Missing & extra key drift (`INV-SEC-08`) | `.env` missing `STRIPE_KEY` and adding `LOCAL_DEBUG=top_secret_val` -> run `envlock check --ci` | Exits `1`; reports `- STRIPE_KEY` (missing) and `+ LOCAL_DEBUG` (extra); output **never** contains `top_secret_val` | `PASSED` |
| `TC-08-03` | CLI (`assert_cmd`) | Named environment check (`--env prod`) | Run `envlock check --env prod --ci` against `.env.prod` and `.env.example` | Correctly validates target environment keys and returns `0` (in sync) or `1` (drift) | `PASSED` |

---

### 3.9 `FEAT-09` — End-to-End Integration Suite, Security Audit & Multi-OS CI ([FEAT-09](./features/FEAT-09-e2e-quality-release-docs.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-09-01` | E2E (`cli_integration.rs`) | Full team lifecycle (`Alice` + `Bob`) | `init --hook` (Alice) -> `add` (Bob) -> `lock` -> delete `.env` -> `unlock` (Bob) -> `check --ci` | Bob decrypts identical `.env` (`0o600` on Unix), `.env.example` matches, `check --ci` exits `0` | `PASSED` |
| `TC-09-02` | E2E (`cli_integration.rs`) | Access revocation lifecycle | `remove bob` -> verify rotation warning -> Alice updates secret & runs `lock` -> Bob runs `unlock` -> Alice runs `unlock` | Bob's `unlock` fails with unauthorized recipient error; Alice's `unlock` succeeds with updated secret | `PASSED` |
| `TC-09-03` | E2E (`cli_integration.rs`) | Pre-commit hook enforcement | Initialize temporary `git init` repo -> `envlock init --hook` -> stage `.env` vs `.env.enc` + `.env.example` -> execute `.git/hooks/pre-commit` | Hook exits `1` blocking staged `.env`, and exits `0` allowing staged `.env.enc` & `.env.example` | `PASSED` |
| `TC-09-04` | Static / Security Audit (`security_audit.rs`) | Codebase invariant scan (`INV-SEC-01..08`) | Automated scan across `src/` for `.unwrap()`, `.expect()`, `process::Command`, `reqwest` outside `github.rs`, and `cargo clippy -D warnings` | Zero violations across all 8 security invariants and zero panicking unwrap/expect calls in production `src/` | `PASSED` |
| `TC-09-05` | Multi-OS GitHub CI | Cross-platform matrix (`ci.yml`) | Push PR & run `cargo test --all-targets --all-features` + `cargo build --release` on `ubuntu-latest`, `macos-latest`, and `windows-latest` | 100% of unit + E2E tests and release binary builds pass across Linux, macOS, and Windows | `PASSED` |

---

### 3.10 `FEAT-10` — Config File-Role Path Enforcement & `.gitignore` Runtime Guard ([FEAT-10](./features/FEAT-10-config-role-paths-gitignore-guard.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-10-01` | Unit (`config.rs`) | Strict role filename validation | Validate `file = "scripts/setup.sh"`, `Makefile`, `.envrc`, `config/secrets.env`, `.husky/pre-commit`, and swapped `.enc` / `.example` roles vs `.env`, `.env.prod`, `apps/api/.env.staging` | Non-`.env*` or wrong-role filenames fail with `ConfigError::InvalidPath`; valid `.env` / `.env.<name>` / `.env*.enc` / `.env*.example` succeed | `PASSED` |
| `TC-10-02` | Unit & CLI (`git.rs`, `lock`, `unlock`) | Git-repo `.gitignore` coverage guard | Inside a dir with `.git` but missing `.gitignore` (or missing `.env` / `.env.*`, or negating `!.env`), run `envlock lock` and `envlock unlock` | Both refuse to read/write plaintext secrets and instruct running `envlock init`; non-Git dirs and `envlock init`-guarded repos succeed | `PASSED` |
| `TC-10-03` | E2E Security (`security_audit.rs`) | Arbitrary repo-file overwrite reproduction | Reproduce review Finding 2 (`file = "scripts/setup.sh"` or `example = "Makefile"`) and Finding 3 via black-box `envlock` CLI | CLI exits `1` refusing malicious `.envlock.toml`; `scripts/setup.sh` and `Makefile` remain untouched | `PASSED` |

---

### 3.11 `FEAT-11` — Local Recipient Trust Store & `lock` Auditability ([FEAT-11](./features/FEAT-11-local-recipient-trust-store.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-11-01` | Unit (`trust.rs`) | Out-of-repo fingerprint trust store | Save/load trusted fingerprints per `(canonical_repo, env)` in temp `config_dir`; detect added key and swapped key under existing alias | Untrusted new/swapped fingerprints returned accurately; `trusted.toml` written atomically with `0o600` on Unix | `PASSED` |
| `TC-11-02` | CLI (`lock`, `init`, `add`) | Trust seeding & `lock` fingerprint display | Run `init` -> `add` -> `lock` with isolated `XDG_CONFIG_HOME` / `APPDATA` | `lock` prints each recipient alias + `SHA256:...` fingerprint and succeeds without double-prompting already-added keys | `PASSED` |
| `TC-11-03` | E2E Security (`security_audit.rs`) | Silent recipient injection reproduction | Attacker edits `.envlock.toml` adding `lead-laptop` key -> victim runs `envlock lock` (non-TTY / declined `n` vs accepted `y` / `--yes`) | `lock` warns about unapproved `lead-laptop` fingerprint and aborts (`exit 1`) unless explicitly approved or `--yes` passed; an alias containing terminal escapes is rejected at load | `PASSED` |

---

### 3.12 `FEAT-12` — `.env.example` Comment Sanitization & Hook Hardening ([FEAT-12](./features/FEAT-12-comment-scrubbing-hook-hardening.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-12-01` | Unit (`env_parser.rs`) | Commented assignment & inline comment scrubbing | Generate `.env.example` from `.env` containing `# OLD_STRIPE=sk_live_OLDSECRET`, `# export DB_PW=hunter2`, and `API=abc # prev: sk_live_PREV` | Output scrubs to `# OLD_STRIPE=`, `# export DB_PW=`, and `API=` by default; zero old secrets leaked; `--keep-inline-comments` opt-in works | `PENDING` |
| `TC-12-02` | CLI (`lock`) | Suspicious comment token warning (`INV-SEC-08`) | Lock `.env` containing `# token sk_live_123456789` prose comment | Emits line-number warning on `stderr` without echoing `sk_live_123456789` | `PENDING` |
| `TC-12-03` | E2E (`cli_integration.rs` & `security_audit.rs`) | Pre-commit hook bypasses (`servicé/.env`, `.ENV`, rename, fake `.enc`) | Force-stage `servicé/.env`, `.ENV`, `git mv` rename, and plaintext `.env.enc` in real `git init` repo and execute `.git/hooks/pre-commit` | Hook exits `1` blocking all four bypass vectors, and exits `0` for valid `age`-armored `.env.enc` | `PENDING` |

---

### 3.13 `FEAT-13` — Selective Key Pinning, Atomic/Zeroized I/O & Supply-Chain Hardening ([FEAT-13](./features/FEAT-13-key-selection-atomic-io-supply-chain.md))

| Test ID | Layer | Target | Scenario & Input | Expected Pass Assertion | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `TC-13-01` | Unit & CLI (`add`) | Multi-key selection & `--all-keys` guard | `envlock add` on multi-key source: interactive `[1]`, `1,2`, `all`, `n`, and `--yes` without vs with `--all-keys` | Interactive default pins key `[1]`; `--yes` without `--all-keys` refuses multi-key over-pinning; `--yes --all-keys` pins all | `PENDING` |
| `TC-13-02` | Unit (`crypto.rs`) | Atomic `.envlock-tmp` `0o600` writer & `Zeroizing` | Write new & overwrite existing `0o644` secret file, test symlink refusal, verify zero leftover `.envlock-tmp` files | Target replaced atomically with `0o600` on Unix; symlinks refused; plaintext/passphrase wrapped in `Zeroizing` | `PENDING` |
| `TC-13-03` | Static Audit (`security_audit.rs`) | CI & release workflow supply-chain audit | Inspect `ci.yml`, `release.yml`, and `dependabot.yml` | `release.yml` uses top-level `contents: read`, no `rust-cache`, provenance attestation, SHA-pinned actions, and `ci.yml` runs `cargo audit` + case-insensitive `.env` check | `PENDING` |
| `TC-13-04` | Multi-OS GitHub CI | Full Wave 5–6 regression matrix | Run `fmt`, `clippy -D warnings`, `cargo test --all-targets --all-features`, and `cargo build --release` across Linux, macOS, and Windows | 100% of `TC-01-01`..`TC-13-04` pass across all 3 OS targets | `PENDING` |
