# `envlock` — Mermaid Visual Workflows & Diagram Index

> **Document ID:** `DOC-WORKFLOWS-05`
> **Version:** `1.1.0`
> **Related Docs:** [OVERVIEW.md](../OVERVIEW.md) | [RULES.md](../RULES.md) | [03-SYSTEM-ARCHITECTURE.md](../03-SYSTEM-ARCHITECTURE.md) | [04-DESIGN.md](../04-DESIGN.md)

All standalone Mermaid code files (`.mmd`) live inside `knowledge/workflows/` so they can be rendered directly by Mermaid CLI / IDE plugins or viewed inline below.

| Diagram ID | Standalone Mermaid Code File | Purpose |
| :--- | :--- | :--- |
| `WF-01` | [01-system-architecture.mmd](./01-system-architecture.mmd) | End-to-end Rust module dependency graph, storage touchpoints, and network isolation boundary. |
| `WF-02` | [02-cli-command-workflows.mmd](./02-cli-command-workflows.mmd) | Execution decision trees for `init`, `add`, `remove`, `lock`, `unlock`, and `check`. |
| `WF-03` | [03-crypto-key-lifecycle.mmd](./03-crypto-key-lifecycle.mmd) | Sequence diagram of TOFU GitHub key pinning, offline multi-recipient encryption, and 5-step private key discovery. |
| `WF-04` | [04-feature-task-dependency-dag.mmd](./04-feature-task-dependency-dag.mmd) | Execution dependency DAG across `FEAT-01` through `FEAT-13` (Waves 1–6). |
| `WF-05` | [05-git-branch-test-pr-ci-workflow.mmd](./05-git-branch-test-pr-ci-workflow.mmd) | Mandatory Git feature-branch, task checkpointing, feature test gate, doc-sync, CI, and PR merge workflow. |

---

## 1. System & Module Architecture (`WF-01`)

Source: [01-system-architecture.mmd](./01-system-architecture.mmd)

```mermaid
flowchart TD
    User["Developer / CI Runner"] --> Main["src/main.rs (Entrypoint & Exit Codes)"]
    Main --> CLI["src/cli.rs (Clap Subcommands & Flags)"]

    CLI --> CmdInit["Command: envlock init"]
    CLI --> CmdAdd["Command: envlock add"]
    CLI --> CmdRemove["Command: envlock remove"]
    CLI --> CmdLock["Command: envlock lock"]
    CLI --> CmdUnlock["Command: envlock unlock"]
    CLI --> CmdCheck["Command: envlock check"]

    subgraph Domain["Core Rust Domain Modules (In-Process, Zero Shelling Out)"]
        Config["src/config.rs (.envlock.toml Schema & Env Profiles)"]
        EnvParser["src/env_parser.rs (Lossless LF/CRLF Parser & Example Stripper)"]
        Crypto["src/crypto.rs (age v1 Armor, SSH/age Key Validation & 0600 Writer)"]
        GitHub["src/github.rs (rustls HTTPS Key Fetcher & Filter)"]
        GitGuard["src/git.rs (.gitignore Guard & LF Pre-Commit Hook)"]
        Diff["src/diff.rs (Key Drift Comparison & Colored Output)"]
        Trust["src/trust.rs (Local Recipient Fingerprint Trust Store)"]
    end

    CmdInit --> Config
    CmdInit --> Crypto
    CmdInit --> GitGuard

    CmdAdd --> GitHub
    CmdAdd --> Crypto
    CmdAdd --> Config

    CmdRemove --> Config

    CmdInit --> Trust
    CmdAdd --> Trust
    CmdLock --> Trust

    CmdLock --> Config
    CmdLock --> Crypto
    CmdLock --> EnvParser

    CmdUnlock --> Config
    CmdUnlock --> Crypto

    CmdCheck --> Config
    CmdCheck --> Diff
    Diff --> EnvParser
    GitHub --> Crypto

    subgraph Storage["Local Repository & OS Filesystem"]
        TomlFile[".envlock.toml (Pinned Keys & Env Map)"]
        PlainEnv[".env / .env.<env> (0600 Local Plaintext)"]
        EncEnv[".env.enc / .env.<env>.enc (ASCII-Armored age)"]
        ExampleEnv[".env.example (LF Value-Stripped Template)"]
        GitFiles[".gitignore & .git/hooks/pre-commit"]
        LocalKeys["Local Private Keys (~/.ssh/id_ed25519, id_rsa, age key.txt)"]
    end

    subgraph UserConfig["User Config Directory (Outside the Repository)"]
        TrustFile["envlock/trusted.toml (0600)"]
    end

    subgraph External["External Network (ONLY during envlock add @user)"]
        GHKeys["HTTPS GET github.com/<username>.keys"]
    end

    Config <--> TomlFile
    Trust <--> TrustFile
    GitGuard --> GitFiles
    Crypto --> EncEnv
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
    Start["Developer runs envlock <subcommand> [-e <env>]"] --> Dispatch{"Select Subcommand"}

    Dispatch -->|"init [--hook]"| InitCheck{"Does .envlock.toml exist?"}
    InitCheck -->|"No / New Env"| DetectKey["Detect ~/.ssh/id_ed25519.pub or id_rsa.pub (or prompt)"]
    InitCheck -->|"Already Initialized"| InitIdem["Report Existing Config & Check Guardrails"]
    DetectKey --> ValidateInitKey["Validate Public Key & Pin in [recipients] + [env.dev]"]
    ValidateInitKey --> SeedInitTrust["Record Fingerprint in Out-of-Repo trusted.toml"]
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
    ConfirmAdd -->|"Yes / Selected"| PinKey["Pin Selected Key(s) in .envlock.toml & [env.<env>]"]
    PinKey --> SeedAddTrust["Record Fingerprint(s) in trusted.toml"]
    SeedAddTrust --> AddRemind["Exit 0: Print Reminder to Run envlock lock"]

    Dispatch -->|"remove <alias>"| RemoveAlias["Remove Alias from [env.<env>] (or all envs if --all)"]
    RemoveAlias --> SaveRemove["Save Deterministic .envlock.toml"]
    SaveRemove --> WarnRotate["Exit 0: Print Mandatory Red/Yellow Re-Lock & Credential Rotation Warning"]

    Dispatch -->|"lock [--keep-inline-comments]"| LoadLockCfg["Load .envlock.toml & Resolve Pinned Recipients (100% Offline)"]
    LoadLockCfg --> CheckRecip{"Recipients > 0?"}
    CheckRecip -->|"No (0)"| FailZero["Exit 1: Error - No Recipients Configured"]
    CheckRecip -->|"Yes"| ScanComments["Parse .env, Scrub # KEY=VAL & Warn Line Numbers on Suspicious Prose Comments"]
    ScanComments --> AuditFP["Print Every Recipient Alias & SHA256 Fingerprint"]
    AuditFP --> Trusted{"All Fingerprints in trusted.toml?"}
    Trusted -->|"Yes"| EncryptAge
    Trusted -->|"No"| ConfirmTrust{"Warn: --yes or User Confirms [y/N]?"}
    ConfirmTrust -->|"No / EOF"| AbortLock["Exit 1: Nothing Written"]
    ConfirmTrust -->|"Yes"| EncryptAge["Encrypt .env -> ASCII-Armored LF .env.enc"]
    EncryptAge --> SyncExample["Write LF .env.example (Strip Values & Inline Comments Unless --keep-inline-comments)"]
    SyncExample --> SaveTrust["Record Newly Approved Fingerprints"]
    SaveTrust --> LockDone["Exit 0: Locked & Synced"]

    Dispatch -->|"unlock"| FindIdentity["Resolve Identity: --identity -> ENVLOCK_IDENTITY -> id_ed25519 -> id_rsa -> key.txt"]
    FindIdentity --> PromptPass{"Encrypted SSH Key?"}
    PromptPass -->|"Yes"| RPassword["Prompt Passphrase Securely (rpassword, no echo)"]
    PromptPass -->|"No"| DecryptMem["Decrypt .env.enc in Memory via age"]
    RPassword --> DecryptMem
    DecryptMem -->|"Zeroizing<Vec<u8>>"| DiffExisting{"Does .env exist & differ?"}
    DiffExisting -->|"Yes & no --force"| ConfirmOverwrite["Warn & Prompt Overwrite Confirmation"]
    DiffExisting -->|"No or --force"| Write600["Atomic .envlock-tmp -> .env (0600 on Unix, Symlink Safe)"]
    ConfirmOverwrite -->|"Confirmed"| Write600
    ConfirmOverwrite -->|"Declined"| UnlockAbort["Exit 1: Aborted Overwrite"]
    Write600 --> UnlockDone["Exit 0: Unlocked Safely (Zeroized on Drop)"]

    Dispatch -->|"check [--ci]"| ParseBoth["Extract Keys from .env.example & .env (LF/CRLF Agnostic)"]
    ParseBoth --> CompareKeys{"Missing or Extra Keys?"}
    CompareKeys -->|"Clean Match"| CheckPass["Exit 0: In Sync"]
    CompareKeys -->|"Drift Detected"| RenderDiff["Print Red Missing (-) & Yellow Extra (+) Keys (No Secret Values)"]
    RenderDiff --> CheckFail["Exit 1: Drift Detected (Fails CI)"]
```

---

## 3. Cryptographic TOFU Key Pinning, Lock & Unlock Sequence (`WF-03`)

Source: [03-crypto-key-lifecycle.mmd](./03-crypto-key-lifecycle.mmd)

```mermaid
sequenceDiagram
    autonumber
    actor Lead as "Tech Lead"
    actor Dev as "Teammate"
    participant CLI as "envlock CLI"
    participant GH as "github.com/<user>.keys"
    participant Toml as ".envlock.toml"
    participant Crypto as "src/crypto.rs (age)"
    participant FS as "Local Disk (.env / .env.enc / .env.example)"

    Note over Lead,Toml: Phase A — Trust-On-First-Use (TOFU) Key Pinning (ONLY Network Operation)
    Lead->>CLI: envlock add @teammate
    CLI->>GH: HTTPS GET /teammate.keys (rustls-tls)
    GH-->>CLI: Raw SSH Public Keys
    CLI->>Crypto: Filter ssh-ed25519 / ssh-rsa (Reject plugins, skip ecdsa/sk)
    Crypto-->>CLI: Validated Key + SHA256 Fingerprint
    CLI->>Lead: Show SHA256 Fingerprint(s) & Prompt [y/N] or Select [1]/1,2/all
    Lead->>CLI: Confirm / Select Key(s)
    CLI->>Toml: Pin Selected Public Key(s) under [recipients] & [env.dev]

    Note over Lead,FS: Phase B — 100% Offline Multi-Recipient Encryption & Example Sync
    Lead->>CLI: envlock lock
    CLI->>Toml: Load Pinned Recipient Strings (Zero Network Calls)
    CLI->>FS: Read Plaintext .env (LF or CRLF)
    CLI->>Crypto: Encrypt with age v1 + ASCII Armor (LF Normalized)
    Crypto-->>FS: Write .env.enc
    CLI->>FS: Write Lossless Value-Stripped .env.example (LF Normalized)

    Note over Dev,FS: Phase C — 5-Step Identity Discovery & Restricted Decryption
    Dev->>CLI: git pull && envlock unlock
    CLI->>FS: Locate Private Key (--identity -> ENVLOCK_IDENTITY -> ~/.ssh/id_ed25519 -> id_rsa -> config/envlock/key.txt)
    alt SSH Private Key is Passphrase-Protected
        CLI->>Dev: Secure No-Echo Passphrase Prompt (Zeroizing<String>)
        Dev-->>CLI: Passphrase
    end
    CLI->>FS: Read .env.enc
    CLI->>Crypto: Decrypt Payload Into Zeroizing<Vec<u8>> In-Memory
    CLI->>FS: Check Overwrite Safety & Atomic .envlock-tmp -> .env (0600 on Unix)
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
