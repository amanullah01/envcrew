# Business Requirements Document (BRD) — `envcrew` (v0.1 – v0.3)

> **Document ID:** `DOC-BRD-01`
> **Version:** `1.3.0` (v0.4.0 Wave 9 rename from `envlock` to `envcrew`)
> **Status:** `APPROVED`
> **Related Docs:** [OVERVIEW.md](./OVERVIEW.md) | [02-PRD.md](./02-PRD.md) | [03-SYSTEM-ARCHITECTURE.md](./03-SYSTEM-ARCHITECTURE.md) | [04-DESIGN.md](./04-DESIGN.md) | [RULES.md](./RULES.md)

---

## 1. Executive Summary & Vision

* **Product Name:** `envcrew`
* **Tagline:** Stop pasting `.env` files in Slack. Commit encrypted secrets to Git using your team's existing GitHub SSH keys—zero cloud, zero config.
* **Vision:** Make repository-native secret sharing effortless and cryptographically sound for small engineering teams by turning existing GitHub SSH identities and Git repositories into a zero-infrastructure secret distribution layer.

---

## 2. Problem Statement

Small engineering teams and startups face an acute operational gap in managing local and environment configuration secrets:

1. **Insecure Ad-Hoc Secret Sharing:** Heavyweight secret managers (HashiCorp Vault, Doppler, AWS Secrets Manager) introduce recurring SaaS costs, cloud account dependencies, and onboarding friction. Consequently, teams share plaintext `.env` files over Slack, Discord, WhatsApp, or email—leaving permanent credential trails in third-party chat logs.
2. **Environment Drift & Broken Local Builds:** When one developer adds a required variable (e.g., `STRIPE_WEBHOOK_SECRET`) to their local `.env`, `.env.example` is rarely updated in lockstep. Teammates pull `main` and encounter runtime crashes or failing CI pipelines without clear visibility into what keys drifted.
3. **Accidental Plaintext Git Leaks:** Without automated `.gitignore` enforcement and pre-commit guardrails, developers occasionally stage and push unencrypted `.env` files to remote Git repositories.
4. **Cross-Platform Friction:** Teams mixing macOS, Linux, and Windows workstations frequently hit OpenSSL compilation failures, hardcoded Unix path assumptions, or CRLF/LF line-ending corruption in existing shell-based encryption wrappers.

---

## 3. Business Goals & Objectives (v0.1 MVP)

| Goal ID | Business Objective | Success Indicator / KPI | Mapped Features |
| :--- | :--- | :--- | :--- |
| `BG-01` | **Zero-Cloud Git-Native Secret Storage** | Encrypt `.env` into ASCII-armored `.env.enc` committed safely to Git with zero hosted servers or SaaS accounts. | `FEAT-04`, `FEAT-07` |
| `BG-02` | **Zero-Key-Ceremony Onboarding via GitHub SSH Keys** | Onboard a teammate in `< 10 seconds` via `envcrew add @username` using their existing GitHub SSH public keys (`ssh-ed25519` / `ssh-rsa`) or native `age` keys. | `FEAT-02`, `FEAT-06` |
| `BG-03` | **Eliminate `.env` / `.env.example` Drift** | Automatically sync value-stripped `.env.example` on every `lock` and detect missing/extra keys in CI/CD via `envcrew check`. | `FEAT-03`, `FEAT-07`, `FEAT-08` |
| `BG-04` | **Prevent Accidental Plaintext Leaks** | Enforce real hierarchical `.gitignore` semantics (at `init`, `lock`, and `unlock`), strict single-token `.env.<suffix>` role paths with web-root refusal, and a hardened cross-platform Git `pre-commit` hook (full `age` armor & empty-value `.env.example` checks). | `FEAT-05`, `FEAT-10`, `FEAT-12`, `FEAT-14`, `FEAT-17` |
| `BG-05` | **Single Static Cross-Platform Binary** | Deliver a pure-Rust static CLI compiling cleanly on Linux, macOS, and Windows (`x86_64` & `aarch64`) with zero external runtime binaries (`ssh`, `age`, `git`, `openssl`). | `FEAT-01`, `FEAT-04`, `FEAT-09`, `FEAT-13` |
| `BG-06` | **Auditable Security, Sender Authentication & Zero Telemetry** | Enforce TOFU key pinning, selective multi-key selection (`--all-keys`), alias-bound out-of-repo local recipient trust (`trusted.toml` v2) + `envcrew trust` CLI, detached OpenSSH `SSHSIG` ciphertext signatures (`envcrew-v1:<env>`), atomic zeroized secret writes, supply-chain-hardened CI/releases, and zero telemetry. | `FEAT-04`, `FEAT-06`, `FEAT-09`, `FEAT-11`, `FEAT-13`, `FEAT-15`, `FEAT-16` |
| `BG-07` | **Coexistence of Shared Secrets & Developer-Local `.env` Overrides** | Support `local_keys` exclusion in single-`.env` frameworks (e.g., Laravel, standard `dotenv`) so developers share API secrets via `.env.enc` without clobbering machine-local `DB_*` settings on `lock` or `unlock`. | `FEAT-17` |

---

## 4. Target Audience & Stakeholders

* **Primary Segment — Small-to-Medium Dev Teams (2–20 Engineers):** Product engineering teams collaborating on GitHub who use `.env` files across `dev`, `staging`, and `prod` environments and want deterministic Git workflows without SaaS lock-in.
* **Secondary Segment — Solo Developers & Indie Hackers:** Developers syncing secrets across multiple workstations (e.g., macOS laptop + Linux/Windows desktop) via private Git repositories.
* **Tertiary Segment — CI/CD Pipelines:** Automated GitHub Actions / CI runners validating `.env.example` parity (`envcrew check --ci`) or decrypting environment files using a dedicated `age1...` machine identity (`ENVCREW_IDENTITY`).

---

## 5. Business Scope Matrix

### 5.1 In-Scope for v0.1 MVP

| Capability Area | Business Requirement Summary | Feature ID(s) |
| :--- | :--- | :--- |
| **CLI Foundation** | Single `envcrew` binary supporting `-e, --env <NAME>` across environment-scoped commands (`dev` default -> `.env` / `.env.enc`). | `FEAT-01` |
| **Deterministic Config** | Human-readable `.envcrew.toml` at repo root storing pinned recipient public keys and per-environment file mappings. | `FEAT-02` |
| **Repository Init & Guardrails** | `envcrew init [--hook]` creating `.envcrew.toml`, auto-detecting initializer's local SSH key, updating `.gitignore`, and installing LF-normalized `pre-commit` hook. | `FEAT-05` |
| **Recipient Lifecycle** | `envcrew add` (`@github_user`, `.pub` file, raw key) with SHA-256 TOFU confirmation; `envcrew remove` with mandatory credential-rotation warning. | `FEAT-06` |
| **Secret Encryption & Sync** | `envcrew lock` encrypting `.env` -> `.env.enc` offline for pinned recipients while losslessly syncing `.env.example`. | `FEAT-03`, `FEAT-04`, `FEAT-07` |
| **Secret Decryption** | `envcrew unlock` resolving local SSH/`age` private keys (with passphrase prompt), overwrite protection, and Unix `0o600` file permissions. | `FEAT-04`, `FEAT-07` |
| **Drift Detection** | `envcrew check [--ci]` comparing `.env` vs `.env.example` keys across LF/CRLF with colored output and CI exit codes (`0` / `1`). | `FEAT-08` |
| **Verification & Docs** | Unit + E2E CLI integration tests across platforms and comprehensive user/security documentation (`README.md`). | `FEAT-09` |

### 5.2 Explicitly Out of Scope for v0.1 (Deferred to v0.2+)

1. **Web UI or Hosted Cloud Sync Server:** `envcrew` is strictly repository-native and serverless.
2. **Automatic Secret Rotation or Dynamic Cloud Credentials:** Credential rotation after member offboarding remains a manual provider operation (explicitly warned during `envcrew remove`).
3. **Kubernetes / Docker Runtime Secret Injection:** Focuses strictly on `.env` / `.env.<env>` file workflows in v0.1.
4. **Centralized Audit Logging or RBAC Dashboards:** Access auditability relies on Git commit history of `.envcrew.toml` and `.env.enc`.
5. **`ssh-agent` or Hardware Security Key (`sk-*` / YubiKey) Decryption:** v0.1 supports on-disk `ssh-ed25519`, `ssh-rsa` (including passphrase-encrypted keys), and native `age` keys.

---

## 6. Business Risks & Mitigations

| Risk ID | Risk Description | Impact | Mitigation Strategy |
| :--- | :--- | :--- | :--- |
| `RSK-01` | **Git History Retention After Member Removal:** Removing a recipient from `.envcrew.toml` prevents decrypting *future* commits, not historical `.env.enc` blobs in Git history. | High | `envcrew remove` prints a mandatory, prominent red/yellow security warning instructing immediate `envcrew lock` AND rotation of previously exposed secrets (`FEAT-06`). |
| `RSK-02` | **GitHub Key Spoofing / MITM / Silent Key Swap:** Dynamically fetching keys on every `lock` would expose teams to GitHub account compromise or network tampering. | High | Enforce **Trust-On-First-Use (TOFU)**: fetch keys *only* during `envcrew add`, display SHA-256 fingerprints for human confirmation, pin exact key strings in `.envcrew.toml`, and record approved fingerprints in `<config_dir>/envcrew/trusted.toml`. `lock` is 100% offline (`FEAT-04`, `FEAT-06`, `FEAT-07`, `FEAT-11`). |
| `RSK-03` | **Unsupported GitHub SSH Key Types (`ecdsa-*`, `sk-*`):** Developers with hardware FIDO/ECDSA keys on GitHub could cause silent failures or cryptic `age` errors. | Medium | Filter `https://github.com/<user>.keys` strictly to `ssh-ed25519` and `ssh-rsa`, emitting a clear, actionable notice when unsupported key types are skipped (`FEAT-04`, `FEAT-06`). |
| `RSK-04` | **Cross-OS Line-Ending Corruption (Windows CRLF vs Unix LF):** Mixed OS teams often see noisy Git diffs or false-positive key drift due to `\r\n` vs `\n`. | Medium | Parse both LF and CRLF transparently; always normalize generated `.env.example`, `.env.enc`, `trusted.toml`, and `.git/hooks/pre-commit` to LF (`\n`) (`FEAT-03`, `FEAT-05`, `FEAT-08`, `FEAT-11`). |
| `RSK-05` | **Silent Recipient Injection, Key Swap, Lockout or Web-Root Path Abuse via Malicious `.envcrew.toml`:** An attacker with branch write access modifies `.envcrew.toml` to inject an unauthorized recipient, swap an existing alias's key, remove the lead, or point `file` at `public/.env.php`. | High | Enforce single-token `.env.<suffix>` basename validation blocking executable/web suffixes and HTTP web-root folders (`public/`, `www/`, `htdocs/`, `static/`) (`FEAT-10`, `FEAT-14`), persist alias-bound `alias -> SHA256:...` mappings and pinned paths in `<config_dir>/envcrew/trusted.toml` v2 (`0o600`), block `--yes` auto-trust (`--trust-fingerprint` required), require typed-alias confirmation on `KEY CHANGED`, warn on external removals, revoke trust on `remove`, and pair with expanded `.github/CODEOWNERS` (`FEAT-11`, `FEAT-15`). |
| `RSK-06` | **Over-Pinned Retired Keys, Symlink/Truncated Writes & CI Supply-Chain Risks:** Automatically pinning every key on a multi-key GitHub account pins retired laptop keys; non-atomic plaintext writes risk truncation/symlink races; unpinned CI actions or cached release jobs expand supply-chain exposure. | Medium | Require interactive index selection (`[1]` default) or `--yes --all-keys` in `envcrew add` (`FEAT-13`), write secrets atomically via `<filename>.envcrew-tmp` (`create_new`, `0o600`, `sync_all`, `rename`) with `zeroize::Zeroizing` buffers (`FEAT-13`), and pin CI/release actions to verified commit SHAs with uncached release builds, `actions/attest-build-provenance`, `cargo audit`, and Dependabot (`FEAT-13`). |
| `RSK-07` | **Unauthenticated Ciphertext Replacement in Shared Repositories:** Because `age` encryption is anonymous, any contributor with repo push access (even if only authorized for `dev`) knows the public keys in `.envcrew.toml` and could encrypt forged `.env.prod.enc` values (`APP_DEBUG=true`, attacker DB URL) accepted by an automated server `unlock`. | High | Support pure-Rust OpenSSH `SSHSIG` detached signatures (`<encrypted>.sig`, bound to namespace `envcrew-v1:<env>` to prevent cross-env replay) on `envcrew lock --sign` / `sign = true`, verified before decryption on `envcrew unlock` against out-of-repo `--verify-signer` / `ENVCREW_ALLOWED_SIGNERS` or `trusted.toml` `allowed_signers` (`FEAT-16`), paired with protected-branch deployments and `CODEOWNERS` on `.env*.enc`. |
| `RSK-08` | **Developer Local Credential Clobbering in Single-File `.env` Frameworks:** Teams using frameworks without `.env.local` cascading overwrite each other's local `DB_PASSWORD` / `DB_HOST` on `lock` and `unlock`. | Medium | Provide `local_keys` in `[env.<name>]` (disallowed on `prod` profiles) so `lock` strips local-only keys before encryption (keeping empty placeholders in `.env.example`) and `unlock` preserves developer-local values inside `Zeroizing` buffers (`FEAT-17`). |

---

## 7. Feature Traceability Index

| Feature ID | Feature Name | Satisfies Business Goals | Detailed Spec |
| :--- | :--- | :--- | :--- |
| `FEAT-01` | Project Scaffold & CLI Foundation | `BG-05` | [FEAT-01-project-scaffold-cli.md](./features/FEAT-01-project-scaffold-cli.md) |
| `FEAT-02` | Configuration Schema & Environment Resolution | `BG-02` | [FEAT-02-config-schema-management.md](./features/FEAT-02-config-schema-management.md) |
| `FEAT-03` | Lossless `.env` Parser & `.env.example` Generator | `BG-03` | [FEAT-03-lossless-env-parser.md](./features/FEAT-03-lossless-env-parser.md) |
| `FEAT-04` | Audited `age` Cryptography & Key Validation Engine | `BG-01`, `BG-05`, `BG-06` | [FEAT-04-age-crypto-engine.md](./features/FEAT-04-age-crypto-engine.md) |
| `FEAT-05` | Repository Initialization & Git Guardrails | `BG-04` | [FEAT-05-init-git-guardrails.md](./features/FEAT-05-init-git-guardrails.md) |
| `FEAT-06` | GitHub Key Fetcher & Recipient Management | `BG-02`, `BG-06` | [FEAT-06-recipient-management.md](./features/FEAT-06-recipient-management.md) |
| `FEAT-07` | Secret Lock & Unlock Commands | `BG-01`, `BG-03` | [FEAT-07-lock-unlock-commands.md](./features/FEAT-07-lock-unlock-commands.md) |
| `FEAT-08` | Environment Drift Checker | `BG-03` | [FEAT-08-drift-checker.md](./features/FEAT-08-drift-checker.md) |
| `FEAT-09` | End-to-End Integration Suite, Quality Gates & Release Docs | `BG-05`, `BG-06` | [FEAT-09-e2e-quality-release-docs.md](./features/FEAT-09-e2e-quality-release-docs.md) |
| `FEAT-10` | Config File-Role Path Enforcement & `.gitignore` Runtime Guard | `BG-04`, `BG-06` | [FEAT-10-config-role-paths-gitignore-guard.md](./features/FEAT-10-config-role-paths-gitignore-guard.md) |
| `FEAT-11` | Local Recipient Trust Store & `lock` Recipient Auditability | `BG-06` | [FEAT-11-local-recipient-trust-store.md](./features/FEAT-11-local-recipient-trust-store.md) |
| `FEAT-12` | `.env.example` Comment Scrubbing & Pre-Commit Hook Hardening | `BG-03`, `BG-04` | [FEAT-12-comment-scrubbing-hook-hardening.md](./features/FEAT-12-comment-scrubbing-hook-hardening.md) |
| `FEAT-13` | Selective Multi-Key Pinning, Atomic/Zeroize I/O & Supply Chain | `BG-05`, `BG-06` | [FEAT-13-key-selection-atomic-io-supply-chain.md](./features/FEAT-13-key-selection-atomic-io-supply-chain.md) |
| `FEAT-14` | Strict Web-Root/Suffix Path Validation & Hierarchical `.gitignore` Engine | `BG-04`, `BG-06` | [FEAT-14-strict-path-roles-gitignore-engine.md](./features/FEAT-14-strict-path-roles-gitignore-engine.md) |
| `FEAT-15` | Alias-Bound Trust Store v2, `envcrew trust` & Key-Swap/Lockout Guards | `BG-06` | [FEAT-15-alias-trust-v2-lock-guards.md](./features/FEAT-15-alias-trust-v2-lock-guards.md) |
| `FEAT-16` | OpenSSH `SSHSIG` Ciphertext Signing & Sender Verification | `BG-01`, `BG-06` | [FEAT-16-sshsig-ciphertext-signing.md](./features/FEAT-16-sshsig-ciphertext-signing.md) |
| `FEAT-17` | Per-Developer `.env` Exclusion (`local_keys`), Deep Hook & Comment Modes | `BG-03`, `BG-04`, `BG-07` | [FEAT-17-local-keys-hook-comment-hardening.md](./features/FEAT-17-local-keys-hook-comment-hardening.md) |
| `FEAT-18` | Project Rename from `envlock` to `envcrew` | `BG-01` | [FEAT-18-rename-envcrew.md](./features/FEAT-18-rename-envcrew.md) |
| `FEAT-19` | Hardcoded Secret Scan (`envcrew scan`, planned) | `BG-04`, `BG-06` | [FEAT-19-hardcoded-secret-scan.md](./features/FEAT-19-hardcoded-secret-scan.md) |
