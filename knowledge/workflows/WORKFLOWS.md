# `envcrew` — Mermaid Visual Workflows & Diagram Index

> **Document ID:** `DOC-WORKFLOWS-05`
> **Version:** `1.2.0`
> **Related Docs:** [OVERVIEW.md](../OVERVIEW.md) | [RULES.md](../RULES.md) | [03-SYSTEM-ARCHITECTURE.md](../03-SYSTEM-ARCHITECTURE.md) | [04-DESIGN.md](../04-DESIGN.md)

All standalone Mermaid code files (`.mmd`) live inside `knowledge/workflows/` so they can be rendered directly by Mermaid CLI / IDE plugins or viewed inline below.

| Diagram ID | Standalone Mermaid Code File | Purpose |
| :--- | :--- | :--- |
| `WF-01` | [01-system-architecture.mmd](./01-system-architecture.mmd) | End-to-end Rust module dependency graph, storage touchpoints, and network isolation boundary. |
| `WF-02` | [02-cli-command-workflows.mmd](./02-cli-command-workflows.mmd) | Execution decision trees for `init`, `add`, `remove`, `trust`, `lock`, `unlock`, `check`, and `scan`. |
| `WF-03` | [03-crypto-key-lifecycle.mmd](./03-crypto-key-lifecycle.mmd) | Sequence diagram of TOFU GitHub key pinning, offline multi-recipient encryption, and 5-step private key discovery. |
| `WF-04` | [04-feature-task-dependency-dag.mmd](./04-feature-task-dependency-dag.mmd) | Execution dependency DAG across `FEAT-01` through `FEAT-19` (Waves 1–10). |
| `WF-05` | [05-git-branch-test-pr-ci-workflow.mmd](./05-git-branch-test-pr-ci-workflow.mmd) | Mandatory Git feature-branch, task checkpointing, feature test gate, doc-sync, CI, and PR merge workflow. |

---

## 1. System & Module Architecture (`WF-01`)

Source: [01-system-architecture.mmd](./01-system-architecture.mmd)

```mermaid
flowchart TD
    User["Developer / CI Runner"] --> Main["src/main.rs (Entrypoint & Exit Codes)"]
    Main --> CLI["src/cli.rs (Clap Subcommands & Flags)"]

    CLI --> CmdInit["Command: envcrew init"]
    CLI --> CmdAdd["Command: envcrew add"]
    CLI --> CmdRemove["Command: envcrew remove"]
    CLI --> CmdLock["Command: envcrew lock"]
    CLI --> CmdUnlock["Command: envcrew unlock"]
    CLI --> CmdCheck["Command: envcrew check"]
    CLI --> CmdTrust["Command: envcrew trust (Wave 7)"]

    subgraph Domain["Core Rust Domain Modules (In-Process, Zero Shelling Out)"]
        Config["src/config.rs (.envcrew.toml Schema, repo_id, Strict Roles & local_keys)"]
        EnvParser["src/env_parser.rs (Lossless LF/CRLF Parser, Stripper & local_keys Merge)"]
        Crypto["src/crypto.rs (age v1 Armor, SSH/age Key Validation & 0600 Writer)"]
        Signing["src/signing.rs (OpenSSH SSHSIG envcrew-v2:<repo-id>:<env>:<n> & v1)"]
        GitHub["src/github.rs (rustls HTTPS Key Fetcher & Filter)"]
        GitGuard["src/git.rs & git_index.rs (Hierarchical ignore Guard, Tracked-File Check & LF Pre-Commit Hook)"]
        Diff["src/diff.rs (Key Drift Comparison & Colored Output)"]
        Trust["src/trust.rs (Trust Store v2: Aliases, repo_ids, last_verified & Signer Policy)"]
    end

    CmdInit --> Config
    CmdInit --> Crypto
    CmdInit --> GitGuard

    CmdAdd --> GitHub
    CmdAdd --> Crypto
    CmdAdd --> Config

    CmdRemove --> Config
    CmdRemove --> Trust

    CmdInit --> Trust
    CmdAdd --> Trust
    CmdLock --> Trust
    CmdUnlock --> Trust
    CmdTrust --> Config
    CmdTrust --> Crypto
    CmdTrust --> Trust

    CmdLock --> Config
    CmdLock --> Crypto
    CmdLock --> Signing
    CmdLock --> EnvParser

    CmdUnlock --> Config
    CmdUnlock --> Crypto
    CmdUnlock --> Signing
    CmdUnlock --> EnvParser

    CmdCheck --> Config
    CmdCheck --> Diff
    Diff --> EnvParser
    GitHub --> Crypto

    subgraph Storage["Local Repository & OS Filesystem"]
        TomlFile[".envcrew.toml (Pinned Keys & Env Map)"]
        PlainEnv[".env / .env.<env> (0600 Local Plaintext)"]
        EncEnv[".env.enc / .env.<env>.enc & .sig (age Armor + SSHSIG)"]
        ExampleEnv[".env.example (LF Value-Stripped Template)"]
        GitFiles[".gitignore & .git/hooks/pre-commit"]
        LocalKeys["Local Private Keys (~/.ssh/id_ed25519, id_rsa, age key.txt)"]
    end

    subgraph UserConfig["User Config Directory (Outside the Repository)"]
        TrustFile["envcrew/trusted.toml (0600)"]
    end

    subgraph External["External Network (ONLY during envcrew add @user)"]
        GHKeys["HTTPS GET github.com/<username>.keys"]
    end

    Config <--> TomlFile
    Trust <--> TrustFile
    GitGuard --> GitFiles
    Crypto --> EncEnv
    Signing --> EncEnv
    Signing --> LocalKeys
    Crypto <--> PlainEnv
    Crypto --> LocalKeys
    EnvParser --> ExampleEnv
    EnvParser --> PlainEnv
    GitHub --> GHKeys
```

---

## 2. CLI Subcommand Execution Workflows (`WF-02`)

Source: [02-cli-command-workflows.mmd](./02-cli-command-workflows.mmd)

```mermaid
flowchart TD
    Start["Developer runs envcrew <subcommand> [-e <env>]"] --> Dispatch{"Select Subcommand"}

    Dispatch -->|"init [--hook] [--new-repo-id]"| InitNewId{"--new-repo-id passed?"}
    InitNewId -->|"Yes"| RotateRepoId["Acquire ConfigLock, Replace Only repo_id in .envcrew.toml & Print Trust/Re-Sign/CI Steps"]
    InitNewId -->|"No"| InitCheck{"Does .envcrew.toml exist?"}
    InitCheck -->|"No / New Env"| DetectKey["Detect ~/.ssh/id_ed25519.pub or id_rsa.pub (or prompt)"]
    InitCheck -->|"Already Initialized"| InitIdem["Report Existing Config (Preserve repo_id) & Check Guardrails"]
    DetectKey --> ValidateInitKey["Validate Public Key, Generate repo_id (if new) & Pin in .envcrew.toml"]
    ValidateInitKey --> SeedInitTrust["Record Fingerprint & repo_id in Out-of-Repo trusted.toml"]
    SeedInitTrust --> UpdateIgnore["Ensure .env ignore patterns in .gitignore"]
    InitIdem --> UpdateIgnore
    UpdateIgnore --> HookFlag{"--hook passed?"}
    HookFlag -->|"Yes"| InstallHook["Write/Upgrade Hardened LF .git/hooks/pre-commit (0755 on Unix)"]
    HookFlag -->|"No"| InitDone["Exit 0: Initialized"]
    InstallHook --> InitDone

    Dispatch -->|"add <target> [--all-keys]"| TargetKind{"Classify <target>"}
    TargetKind -->|"@username"| FetchGH["GET https://github.com/<user>.keys (rustls)"]
    TargetKind -->|".pub path"| ReadPub["Read Public Key File from Disk"]
    TargetKind -->|"Raw key string"| ParseRaw["Parse Inline ssh-ed25519 / ssh-rsa / age1 Key"]
    FetchGH --> FilterKeys["Filter ssh-ed25519 & ssh-rsa (Warn on ecdsa-* / sk-*)"]
    ReadPub --> ValidateAdd["Strict Allowlist Check (Reject age plugins)"]
    ParseRaw --> ValidateAdd
    FilterKeys --> ValidateAdd
    ValidateAdd --> ShowFP["Display Key(s) & SHA256 Fingerprints"]
    ShowFP --> SelectKeys{"1 Key or >1 Keys?"}
    SelectKeys -->|"1 Key"| ConfirmAdd{"--yes or User Confirms [y/N]?"}
    SelectKeys -->|">1 Keys"| MultiGate{"--yes without --all-keys?"}
    MultiGate -->|"Yes"| AbortMulti["Exit 1: Require Interactive Selection or --yes --all-keys"]
    MultiGate -->|"No"| ConfirmAdd{"Select [1] / 1,2 / all or Confirm --all-keys?"}
    ConfirmAdd -->|"No / Cancel"| AbortAdd["Exit 1: Cancelled without Modifying Config"]
    ConfirmAdd -->|"Yes / Selected"| PinKey["Pin Selected Key(s) in .envcrew.toml & [env.<env>]"]
    PinKey --> SeedAddTrust["Record Fingerprint(s) in trusted.toml"]
    SeedAddTrust --> AddRemind["Exit 0: Print Reminder to Run envcrew lock"]

    Dispatch -->|"remove <alias>"| RemoveAlias["Remove Alias from [env.<env>] (or all envs if --all)"]
    RemoveAlias --> RevokeTrust["Revoke Alias from Out-of-Repo trusted.toml"]
    RevokeTrust --> SaveRemove["Save Deterministic .envcrew.toml"]
    SaveRemove --> WarnRotate["Exit 0: Print Mandatory Red/Yellow Re-Lock & Credential Rotation Warning"]

    Dispatch -->|"trust [--status|--revoke <alias>|--reset-version] [-y]"| LoadTrust["Load .envcrew.toml & trusted.toml v2 (100% Offline)"]
    LoadTrust --> TrustAction{"--status / --revoke / --reset-version / Approve?"}
    TrustAction -->|"--status"| PrintTrustTable["Print repo_id, last_verified, TRUSTED / NEW / KEY CHANGED / REMOVED & PATH CHANGED (Exit 0 or 1)"]
    TrustAction -->|"--revoke <alias>"| RevokeOne["Revoke Alias from trusted.toml for --env & Exit 0"]
    TrustAction -->|"--reset-version"| ResetVer["Verify Current .sig Against Trusted Signers, Prompt [y/N] & Reset last_verified"]
    TrustAction -->|"Approve"| SeedClone["Type Alias on KEY CHANGED, Type ID on REPO ID CHANGED/REMOVED; [y/N] or --yes for New/Removed/Paths & Save trusted.toml v2"]

    Dispatch -->|"lock [--sign]"| LoadLockCfg["Load .envcrew.toml, Enforce Role/Web-Root Paths & Hierarchical .gitignore (Offline)"]
    LoadLockCfg --> TrackedEnv{"Signing & plaintext .env tracked by Git?"}
    TrackedEnv -->|"Yes"| RefuseTracked["Exit 1: Untrack, then envcrew unlock Restores Last Locked Values"]
    TrackedEnv -->|"No (Unsigned lock Only Warns)"| CheckRecip{"Recipients > 0?"}
    CheckRecip -->|"No (0)"| FailZero["Exit 1: Error - No Recipients Configured"]
    CheckRecip -->|"Yes"| ScanComments["Parse .env, Scrub # KEY=VAL, Strip local_keys (if set) & Scan Comments"]
    ScanComments --> AuditFP["Print Every Recipient Alias & SHA256 Fingerprint"]
    AuditFP --> Trusted{"Audit vs trusted.toml v2"}
    Trusted -->|"All Trusted"| EncryptAge
    Trusted -->|"KeyChanged / New / Removed / PathChange / Local Key Removed"| ConfirmTrust{"--trust-fingerprint or Interactive Confirm (Type Alias on KeyChanged; --yes Never Auto-Trusts)?"}
    ConfirmTrust -->|"No / EOF"| AbortLock["Exit 1: Nothing Written"]
    ConfirmTrust -->|"Approved"| EncryptAge["Encrypt Shared .env -> ASCII-Armored LF .env.enc (+ Optional SSHSIG envcrew-v2:<repo-id>:<env>:<n> .enc.sig)"]
    EncryptAge --> SyncExample["Write LF .env.example (Empty Values; Strip Prose if --strip-comments / strict_example)"]
    SyncExample --> SaveTrust["Record Approved Alias -> Fingerprint, Pinned Paths & last_verified in trusted.toml v2"]
    SaveTrust --> LockDone["Exit 0: Locked & Synced"]

    Dispatch -->|"unlock [--verify-signer] [--allow-older]"| VerifyUnlockPre["Validate --allow-older, ENVCREW_REPO_ID, ENVCREW_MIN_VERSION, Check .gitignore, Tracked Warning, repo_id & Pinned Paths"]
    VerifyUnlockPre --> SigNeeded{"Signature required? (--verify-signer / ENVCREW_ALLOWED_SIGNERS / ENVCREW_MIN_VERSION / trusted.toml / sign = true / .sig present)"}
    SigNeeded -->|"Yes"| CheckSig{"Valid .enc.sig matching repo_id, env, signer & version >= min/stored?"}
    CheckSig -->|"No (or Equivocated Same-Version Hash)"| RefuseSig["Exit 1: Nothing Decrypted or Written"]
    CheckSig -->|"Older Version (n < stored) & Interactive --allow-older"| ConfirmOlder["Prompt [y/N] (Refuse --force / CI / Non-TTY; Never Lower last_verified)"]
    ConfirmOlder -->|"Confirmed"| FindIdentity
    ConfirmOlder -->|"Declined"| RefuseSig
    CheckSig -->|"Yes (Pin Policy & Update last_verified on Success)"| FindIdentity
    SigNeeded -->|"No"| FindIdentity["Resolve Identity: --identity -> ENVCREW_IDENTITY -> id_ed25519 -> id_rsa -> key.txt"]
    FindIdentity --> PromptPass{"Encrypted SSH Key?"}
    PromptPass -->|"Yes"| RPassword["Prompt Passphrase Securely (rpassword, no echo)"]
    PromptPass -->|"No"| DecryptMem["Decrypt .env.enc in Memory via age"]
    RPassword --> DecryptMem
    DecryptMem -->|"Zeroizing + Merge local_keys"| DiffExisting{"Does .env exist & differ from merged output?"}
    DiffExisting -->|"Yes & no --force"| ConfirmOverwrite["Warn & Prompt Overwrite Confirmation"]
    DiffExisting -->|"No or --force"| Write600["Atomic .envcrew-tmp -> .env (0600 on Unix, Symlink Safe)"]
    ConfirmOverwrite -->|"Confirmed"| Write600
    ConfirmOverwrite -->|"Declined"| UnlockAbort["Exit 1: Aborted Overwrite"]
    Write600 --> UnlockDone["Exit 0: Unlocked Safely (Zeroized on Drop)"]

    Dispatch -->|"check [--ci]"| ParseBoth["Extract Keys from .env.example & .env (LF/CRLF Agnostic)"]
    ParseBoth --> CompareKeys{"Missing or Extra Keys?"}
    CompareKeys -->|"Clean Match"| CheckPass["Exit 0: In Sync"]
    CompareKeys -->|"Drift Detected"| RenderDiff["Print Red Missing (-) & Yellow Extra (+) Keys (No Secret Values)"]
    RenderDiff --> CheckFail["Exit 1: Drift Detected (Fails CI)"]

    Dispatch -->|"scan [--env <env>] [--staged] [--ci]"| ScanLoadCfg["Load .envcrew.toml if present (or run Methods 3a/3b only)"]
    ScanLoadCfg --> ScanTarget{"--staged or Tracked/Non-Ignored?"}
    ScanTarget -->|"--staged"| ScanStaged["List Staged Index Paths via git_index.rs (Exit 1 Outside Git)"]
    ScanTarget -->|"Default"| ScanTracked["List Tracked Paths via git_index.rs (or Walk Non-Ignored Outside Git)"]
    ScanStaged --> ScanFilter["Skip .env*, .envcrew.toml, Symlinks, Binary, >1 MiB & .envcrewscanignore"]
    ScanTracked --> ScanFilter
    ScanFilter --> ScanDetect["Run 4 Detectors (KnownValue, KnownName, SuspiciousName, KnownFormat); Skip envcrew:allow Lines"]
    ScanDetect --> ScanReport{"Any Findings?"}
    ScanReport -->|"No"| ScanClean["Print ok & Exit 0"]
    ScanReport -->|"Yes"| ScanWarn["Print Escaped Warnings Without Secret Values & Exit 0 (Warning-Only)"]
```

---

## 3. Cryptographic TOFU Key Pinning, Lock & Unlock Sequence (`WF-03`)

Source: [03-crypto-key-lifecycle.mmd](./03-crypto-key-lifecycle.mmd)

```mermaid
sequenceDiagram
    autonumber
    actor Lead as "Tech Lead"
    actor Dev as "Teammate"
    participant CLI as "envcrew CLI"
    participant GH as "github.com/<user>.keys"
    participant Toml as ".envcrew.toml"
    participant Crypto as "src/crypto.rs & signing.rs"
    participant Trust as "trusted.toml v2 (Out-of-Repo)"
    participant FS as "Local Disk (.env / .env.enc / .sig / .env.example)"

    Note over Lead,Toml: Phase A — Trust-On-First-Use (TOFU) Key Pinning (ONLY Network Operation)
    Lead->>CLI: envcrew add @teammate
    CLI->>GH: HTTPS GET /teammate.keys (rustls-tls)
    GH-->>CLI: Raw SSH Public Keys
    CLI->>Crypto: Filter ssh-ed25519 / ssh-rsa (Reject plugins, skip ecdsa/sk)
    Crypto-->>CLI: Validated Key + SHA256 Fingerprint
    CLI->>Lead: Show SHA256 Fingerprint(s) & Prompt [y/N] or Select [1]/1,2/all
    Lead->>CLI: Confirm / Select Key(s)
    CLI->>Toml: Pin Selected Public Key(s) under [recipients] & [env.dev]
    CLI->>Trust: Seed Approved Alias -> SHA256 Fingerprint & Pinned Paths

    Note over Lead,FS: Phase B — 100% Offline Multi-Recipient Encryption, Optional SSHSIG v2 & Example Sync
    Lead->>CLI: envcrew lock [--sign]
    CLI->>Toml: Load Pinned Recipients, repo_id, Role Paths & Optional local_keys (Zero Network Calls)
    CLI->>Trust: Audit Alias -> Fingerprint & repo_id (Block Mismatch / KeyChanged / Untrusted Unless Approved)
    CLI->>FS: Read Plaintext .env (Strip local_keys Into Zeroizing Buffer Before Encrypting)
    CLI->>Crypto: Encrypt with age v1 + ASCII Armor (+ Optional SSHSIG envcrew-v2:<repo-id>:<env>:<n> .enc.sig)
    Crypto-->>FS: Write .env.enc (+ .env.enc.sig when signed)
    CLI->>Trust: Record last_verified (version + ciphertext_sha256) on Signed Lock
    CLI->>FS: Write Lossless Value-Stripped .env.example (LF Normalized)

    Note over Dev,FS: Phase C — Repository/Rollback/Sender Verification, 5-Step Key Discovery & Restricted Decryption
    Dev->>CLI: git pull && envcrew unlock [--verify-signer SHA256:...] [--allow-older]
    CLI->>FS: Read .env.enc (+ Verify .env.enc.sig: repo_id, env, signer & n >= min/stored, SHA-256 on n == stored)
    CLI->>FS: Locate Private Key (--identity -> ENVCREW_IDENTITY -> ~/.ssh/id_ed25519 -> id_rsa -> config/envcrew/key.txt)
    alt SSH Private Key is Passphrase-Protected
        CLI->>Dev: Secure No-Echo Passphrase Prompt (Zeroizing<String>)
        Dev-->>CLI: Passphrase
    end
    CLI->>Crypto: Decrypt Payload & Merge Existing local_keys Into Zeroizing Buffer
    CLI->>FS: Check Overwrite Safety & Atomic .envcrew-tmp -> .env (0600 on Unix)
    CLI->>Trust: Update last_verified in trusted.toml (unless --allow-older)
```

---

## 4. Feature & Task Dependency DAG (`WF-04`)

Source: [04-feature-task-dependency-dag.mmd](./04-feature-task-dependency-dag.mmd)

```mermaid
flowchart TD
    subgraph Wave1["Wave 1 — Foundation"]
        F01["FEAT-01: Project Scaffold & CLI Foundation (TASK-01-01..04)"]
    end

    subgraph Wave2["Wave 2 — Core Domain Engines (Parallelizable After FEAT-01)"]
        F02["FEAT-02: Config Schema & Env Resolution (TASK-02-01..04)"]
        F03["FEAT-03: Lossless .env Parser & Example Generator (TASK-03-01..03)"]
        F04["FEAT-04: Audited age Crypto & Key Validation Engine (TASK-04-01..04)"]
    end

    subgraph Wave3["Wave 3 — User-Facing CLI Workflows"]
        F05["FEAT-05: Repo Init & Git Guardrails (TASK-05-01..04)"]
        F06["FEAT-06: GitHub Key Fetcher & Recipient Management (TASK-06-01..04)"]
        F07["FEAT-07: Secret Lock & Unlock Commands (TASK-07-01..03)"]
        F08["FEAT-08: Environment Drift Checker (TASK-08-01..03)"]
    end

    subgraph Wave4["Wave 4 — E2E Hardening & Release"]
        F09["FEAT-09: E2E Integration Suite, Security Audit & Docs (TASK-09-01..03)"]
    end

    F01 --> F02
    F01 --> F03
    F01 --> F04

    F02 --> F05
    F04 --> F05

    F02 --> F06
    F04 --> F06

    F02 --> F07
    F03 --> F07
    F04 --> F07

    F02 --> F08
    F03 --> F08

    F05 --> F09
    F06 --> F09
    F07 --> F09
    F08 --> F09

    subgraph Wave5["Wave 5 — Core Security Hardening"]
        F10["FEAT-10: Config Role Paths & .gitignore Guard (TASK-10-01..03)"]
        F11["FEAT-11: Local Recipient Trust Store & lock Audit (TASK-11-01..03)"]
        F12["FEAT-12: .env.example Scrubbing & Hook Hardening (TASK-12-01..03)"]
    end

    subgraph Wave6["Wave 6 — Defense-in-Depth & v0.2 Release"]
        F13["FEAT-13: Multi-Key Selection, Atomic/Zeroize I/O & Supply Chain (TASK-13-01..04)"]
    end

    F09 --> F10
    F10 --> F11
    F10 --> F12
    F11 --> F13
    F12 --> F13

    subgraph Wave7["Wave 7 — v0.2.1 Security Hardening v2"]
        F14["FEAT-14: Strict Role/Web-Root Paths & Hierarchical .gitignore (TASK-14-01..03)"]
        F15["FEAT-15: Alias-Bound Trust v2, trust CLI & Key-Swap/Lockout Guards (TASK-15-01..04)"]
    end

    subgraph Wave8["Wave 8 — v0.3.0 Sender Auth, local_keys & Deep Hook/Comment Guards"]
        F16["FEAT-16: OpenSSH SSHSIG Ciphertext Signing & Sender Verification (TASK-16-01..03)"]
        F17["FEAT-17: .env local_keys Exclusion, Full Armor Hook & Comment Modes (TASK-17-01..04)"]
    end

    F13 --> F14
    F14 --> F15
    F15 --> F16
    F16 --> F17

    subgraph Wave9["Wave 9 — v0.4.0 Rename to envcrew"]
        F18["FEAT-18: Project Rename from envlock to envcrew (TASK-18-01..03)"]
    end

    F17 --> F18

    subgraph Wave10["Wave 10 — Hardcoded Secret Scan (Completed)"]
        F19["FEAT-19: envcrew scan & pre-commit hook warning (TASK-19-01..04) [COMPLETED]"]
    end

    F18 --> F19
```

---

## 5. Git Feature-Branch, Testing, Doc-Sync, CI & PR Workflow (`WF-05`)

Source: [05-git-branch-test-pr-ci-workflow.mmd](./05-git-branch-test-pr-ci-workflow.mmd)

```mermaid
flowchart TD
    Resume["1. Start Fresh Feature Session with Recommended Model Tier & Read knowledge/OVERVIEW.md"] --> DepCheck{"2. Upstream Depends-On IDs COMPLETED on main?"}
    DepCheck -->|"No"| BlockState["Mark Task BLOCKED & Complete Upstream Dependency First"]
    DepCheck -->|"Yes"| CheckoutBranch["3. Checkout Feature Branch from main: git checkout -b feat/FEAT-XX-<slug>"]

    CheckoutBranch --> MarkInProgress["4. Set Feature & Task Status = IN_PROGRESS in Task File, Feature File & OVERVIEW.md"]
    MarkInProgress --> ImplementTask["5. Implement Task Code & Unit Tests (Follow RULES.md & Security Invariants)"]
    ImplementTask --> SaveCheckpoint["6. Save Progress Checkpoint in TASK-XX-YY File & OVERVIEW.md"]

    SaveCheckpoint --> MoreTasks{"7. More Implementation Tasks in FEAT-XX?"}
    MoreTasks -->|"Yes"| MarkInProgress
    MoreTasks -->|"No (Set Feature = TESTING / Undone)"| RunTestGate["8. Run All Feature TC-XX-* Cases (05-TEST-PLAN.md), cargo fmt --check, clippy -D warnings, cargo test"]

    RunTestGate --> GatePass{"9. 100% of Tests & Lints Pass?"}
    GatePass -->|"No (Keep Feature Undone)"| FixIssues["Autonomous Self-Healing Loop: Agent Diagnoses & Fixes Bug Automatically"]
    FixIssues --> RunTestGate

    GatePass -->|"Yes"| DocSync["10. Mark TC-XX-* PASSED in 05-TEST-PLAN.md & Sync README.md, BRD, PRD, Arch, Design, Feature, Task, OVERVIEW.md"]
    DocSync --> PushBranch["11. Commit & Push Branch: git push -u origin feat/FEAT-XX-<slug>"]
    PushBranch --> OpenPR["12. Open PR with Conventional Title, Done/Changed Summary, Checked TC-XX-* Table & Merger Manual Checklist"]
    OpenPR --> GitHubCI["13. GitHub Actions CI: PR Title/Body Check + Multi-OS Tests (Linux, macOS, Windows)"]

    GitHubCI --> CIPass{"14. CI Green Across All OSes?"}
    CIPass -->|"No (Keep Feature Undone)"| FixIssues
    CIPass -->|"Yes"| ManualReview["15. Merger Runs Manual Verification Checklist on PR"]
    ManualReview --> MergeMain["16. Mark FEAT-XX COMPLETED, Merge PR into main & Delete Feature Branch"]
```
