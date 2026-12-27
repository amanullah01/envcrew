# `envcrew`

> **Stop pasting `.env` files in Slack.** Commit encrypted secrets to Git using your team's existing GitHub SSH keys—zero cloud, zero config.

[![CI](https://github.com/amanullah01/envcrew/actions/workflows/ci.yml/badge.svg)](https://github.com/amanullah01/envcrew/actions/workflows/ci.yml)
[![GitHub Release](https://img.shields.io/github/v/release/amanullah01/envcrew?label=release&color=brightgreen)](https://github.com/amanullah01/envcrew/releases/latest)
[![crates.io](https://img.shields.io/crates/v/envcrew.svg)](https://crates.io/crates/envcrew)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Rust: 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org/)
[![Platform: Linux | macOS | Windows](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-informational.svg)](#installation)

`envcrew` is a single static cross-platform Rust CLI (**macOS**, **Linux**, and **Windows**) that encrypts local `.env` files into Git-safe `.env.enc` files using modern [`age`](https://age-encryption.org/) encryption backed by your teammates' existing GitHub SSH public keys (`ssh-ed25519`, `ssh-rsa`) or native `age1...` keys. It also keeps `.env.example` automatically synchronized and catches missing or extra environment variables in CI/CD.

---

## Why `envcrew`?

Small engineering teams (2–20 developers) often skip heavy enterprise secret managers and paste `.env` files over Slack or WhatsApp—leading to leaked API keys and broken local builds whenever `.env.example` drifts out of sync.

| Capability | **`envcrew`** *(this tool)* | `git-crypt` | `SOPS` + `age` | Hosted SaaS (`Doppler` / `Vault`) |
| :--- | :--- | :--- | :--- | :--- |
| **Zero Cloud / Zero Accounts** | ✅ **Yes** | ✅ Yes | ✅ Yes | ❌ No (SaaS dependency & seat cost) |
| **Uses Existing GitHub SSH Keys** | ✅ **Yes (`@username`)** | ❌ No (GPG key ceremony) | ⚠️ Manual key distribution | ❌ N/A |
| **Auto-Syncs `.env.example`** | ✅ **Yes (lossless comments & order)** | ❌ No | ❌ No | ❌ No |
| **Built-in `.env` Drift Check (`CI`)** | ✅ **Yes (`envcrew check --ci`)** | ❌ No | ❌ No | ⚠️ External CLI wrapper |
| **Single Static Binary (Win/Mac/Linux)** | ✅ **Yes (pure Rust + `rustls`)** | ❌ Needs `gpg` + C++ build | ✅ Go binary | ⚠️ Requires network daemon/CLI |
| **Pre-Commit Plaintext Leak Guard** | ✅ **Yes (`envcrew init --hook`)** | ⚠️ Transparent filter | ⚠️ Manual hook | ⚠️ Manual hook |

*Comparison reflects default out-of-the-box behavior as of `2026-12`; PRs to keep this table accurate are welcome.*

---

## Installation

[![Download Latest Release](https://img.shields.io/badge/Download-Latest%20Release-2ea44f?style=for-the-badge&logo=github)](https://github.com/amanullah01/envcrew/releases/latest)

`envcrew` ships as a **single self-contained binary** for **Linux**, **macOS**, and **Windows**—**no Rust toolchain or OpenSSL required**. All commands below automatically download the **latest release** from [GitHub Releases](https://github.com/amanullah01/envcrew/releases/latest) (you can also verify checksums against [`SHA256SUMS.txt`](https://github.com/amanullah01/envcrew/releases/latest/download/SHA256SUMS.txt)).

### Linux (x86_64 / ARM64)

The Linux binary is fully static, so it runs on any distribution, including Alpine and older Ubuntu, Debian and RHEL releases.

```bash
# Linux x86_64 (for ARM64, replace x86_64 with aarch64)
ARCHIVE="envcrew-x86_64-unknown-linux-musl.tar.gz"
curl -fsSLO "https://github.com/amanullah01/envcrew/releases/latest/download/${ARCHIVE}"
curl -fsSLO "https://github.com/amanullah01/envcrew/releases/latest/download/SHA256SUMS.txt"
grep " ${ARCHIVE}$" SHA256SUMS.txt | sha256sum -c -
tar -xzf "${ARCHIVE}" -C /tmp envcrew
sudo install -m 755 /tmp/envcrew /usr/local/bin/envcrew
rm -f /tmp/envcrew "${ARCHIVE}" SHA256SUMS.txt

# Verify
envcrew --version
```

### Debian / Ubuntu (`.deb`)

Available from `v0.5.0`.

```bash
# x86_64 (for ARM64, replace amd64 with arm64)
DEB="envcrew-amd64.deb"
cd "$(mktemp -d)"
curl -fsSLO "https://github.com/amanullah01/envcrew/releases/latest/download/${DEB}"
curl -fsSLO "https://github.com/amanullah01/envcrew/releases/latest/download/SHA256SUMS.txt"
grep " ${DEB}$" SHA256SUMS.txt | sha256sum -c - && sudo apt install "./${DEB}"
```

`apt upgrade` does not find new versions. To update, run these commands again. If you installed `envcrew` from the archive before, remove that copy with `sudo rm /usr/local/bin/envcrew`, because it is found first.

### macOS (Apple Silicon / Intel)

```bash
# macOS Apple Silicon (for Intel Macs, replace aarch64 with x86_64)
ARCHIVE="envcrew-aarch64-apple-darwin.tar.gz"
curl -fsSLO "https://github.com/amanullah01/envcrew/releases/latest/download/${ARCHIVE}"
curl -fsSLO "https://github.com/amanullah01/envcrew/releases/latest/download/SHA256SUMS.txt"
grep " ${ARCHIVE}$" SHA256SUMS.txt | shasum -a 256 -c -
tar -xzf "${ARCHIVE}" -C /tmp envcrew
sudo install -m 755 /tmp/envcrew /usr/local/bin/envcrew
rm -f /tmp/envcrew "${ARCHIVE}" SHA256SUMS.txt

# Verify
envcrew --version
```

### Windows (PowerShell, x86_64)

```powershell
$dir = "$env:LOCALAPPDATA\envcrew"
$archive = "envcrew-x86_64-pc-windows-msvc.zip"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -Uri "https://github.com/amanullah01/envcrew/releases/latest/download/$archive" -OutFile "$dir\$archive"
Invoke-WebRequest -Uri "https://github.com/amanullah01/envcrew/releases/latest/download/SHA256SUMS.txt" -OutFile "$dir\SHA256SUMS.txt"

$expected = (Select-String -Path "$dir\SHA256SUMS.txt" -Pattern " $archive$").Line.Split(" ", [System.StringSplitOptions]::RemoveEmptyEntries)[0].ToLower()
$actual = (Get-FileHash "$dir\$archive" -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "Checksum mismatch for $archive (expected $expected, got $actual)" }

Expand-Archive -Path "$dir\$archive" -DestinationPath $dir -Force
Remove-Item "$dir\$archive", "$dir\SHA256SUMS.txt"
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$dir*") {
  [Environment]::SetEnvironmentVariable("Path", "$userPath;$dir".TrimStart(";"), "User")
}

# Open a new terminal, then verify:
envcrew --version
```

> [!NOTE]
> **Windows NTFS Permissions:** Unlike Unix (`0600` mode bits), Windows relies on per-user profile NTFS Access Control Lists (ACLs) to protect decrypted `.env` files and `%APPDATA%\envcrew\trusted.toml`. On multi-user Windows hosts, keep repositories inside your private `%USERPROFILE%` directory (or restrict directory ACLs explicitly with `icacls`) so other local accounts cannot read unlocked `.env` files.

### Cargo (Rust `1.89+`)

```bash
cargo install envcrew --locked
```

### Updating `envcrew`

Run the install commands again. The new version replaces the old one.

Coming from `0.5.2` or older? Read [Upgrading to `0.6.0`](./docs/GUIDE.md#upgrading-to-060) first, because some configurations are now refused.

### Uninstalling

Run `envcrew unlock` first in any repository whose `.env` values you still need.

```bash
# Linux / macOS
sudo rm /usr/local/bin/envcrew

# Installed from the .deb package
sudo apt remove envcrew

# Installed with Cargo
cargo uninstall envcrew
```

```powershell
# Windows (PowerShell)
$dir = "$env:LOCALAPPDATA\envcrew"
Remove-Item -Recurse -Force $dir
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$newPath = ($userPath -split ";" | Where-Object { $_ -and $_ -ne $dir }) -join ";"
[Environment]::SetEnvironmentVariable("Path", $newPath, "User")
```

To also remove the Git hook and local trust data, see [Uninstalling `envcrew`](./docs/GUIDE.md#11-uninstalling-envcrew) in the guide.

---

## 60-Second Quickstart

> [!TIP]
> **New to SSH keys, or have multiple SSH keys (e.g., personal + work)?** Read the **[Complete Setup & Team Usage Guide (`docs/GUIDE.md`)](./docs/GUIDE.md)** for step-by-step instructions on generating SSH keys, uploading to GitHub, choosing a specific key, and troubleshooting.

### 1. Initialize the repository *(Tech Lead — once per repo)*

If you don't specify a key, `envcrew init` automatically detects and uses your **default SSH public key** (`~/.ssh/id_ed25519.pub`, or falls back to `~/.ssh/id_rsa.pub`):

```bash
# Default: auto-detects ~/.ssh/id_ed25519.pub (or id_rsa.pub), creates .envcrew.toml,
# adds .env patterns to .gitignore, and installs a Git pre-commit hook:
envcrew init --hook

# Have multiple SSH keys? Pass a specific .pub key instead of the default:
envcrew init --hook --key ~/.ssh/id_ed25519_work.pub --name aman-work
```

*(No SSH key yet? Generate one first with `ssh-keygen -t ed25519`—see [`docs/GUIDE.md` §1](./docs/GUIDE.md#1-before-you-start-check-or-generate-an-ssh-key).)*

### 2. Add teammates by GitHub username *(Tech Lead — no files to exchange)*

You do **not** need to pull from your teammate or ask them to send you a key file. As long as they have an SSH key on GitHub, run `envcrew add @git-teammate-username` on your own machine:

```bash
# Syntax:
envcrew add @git-teammate-username

# Example (fetches https://github.com/sarah.keys, prints the SHA-256 fingerprint
# so you can confirm it with Sarah, and pins her public key in .envcrew.toml):
envcrew add @sarah

# Prefer to pin a single specific key (or a non-GitHub key)? Pass a .pub path or raw key:
envcrew add ./sarah_work.pub --name sarah-work
```

### 3. Encrypt `.env` & push to Git *(Tech Lead)*

```bash
# 100% offline: writes encrypted .env.enc + value-stripped .env.example
envcrew lock

# Commit only the safe files (.env stays gitignored & blocked by the hook)
git add .envcrew.toml .env.enc .env.example .gitignore
git commit -m "chore: lock dev environment secrets"
git push
```

### 4. Clone or pull & unlock secrets *(Teammate)*

- **Added via your GitHub username (`@you`) using your default SSH key?** Just run `envcrew unlock`—`envcrew` automatically finds `~/.ssh/id_ed25519` (or `~/.ssh/id_rsa`) on your machine.
- **Tech Lead pinned a specific custom key (or your GitHub key is at a non-default path)?** Pass that matching private key with `-i <path>` (or set `ENVCREW_IDENTITY`).

```bash
git pull

# Default (uses ~/.ssh/id_ed25519 or ~/.ssh/id_rsa; prompts securely if passphrase-protected):
envcrew unlock

# If a specific non-default key was pinned for you (or you have multiple SSH keys):
envcrew unlock -i ~/.ssh/id_ed25519_work
```

### 5. Catch missing or extra keys locally & in CI *(Anyone)*

```bash
envcrew check --ci
# Exits 0 when .env and .env.example keys match; prints red/yellow diff and exits 1 on drift
```

### Example session

```text
$ envcrew init --hook
ok: initialized `envcrew` for environment `dev`
  recipient: aman (ssh, SHA256:eC1wKLLOgtDH5Km46wvhlgPXw7k7g9eVYZo+zbwtB44)
  .gitignore: added 8 secret-protection pattern(s)
  pre-commit hook: installed at `.git/hooks/pre-commit`
  next: run `envcrew add @teammate` or `envcrew lock`

$ envcrew add @teammate
Candidate recipient key(s) for environment `dev`:
  [1] ssh-ed25519  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIORy...zkLzTN5 teammate  (SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY)
Add recipient(s) to environment 'dev'? [y/N]: y
added: Pinned recipient `teammate` (SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY) in environment `dev`.
Run 'envcrew lock' to re-encrypt secrets for the newly added recipient(s).

$ envcrew lock
Encrypting `dev` for 2 recipients:
  - aman (SHA256:eC1wKLLOgtDH5Km46wvhlgPXw7k7g9eVYZo+zbwtB44)
  - teammate (SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY)
Locked `dev` -> `/home/aman/app/.env.enc` (2 recipients)
Synced example -> `/home/aman/app/.env.example`

$ cat .env.example
# Database
DATABASE_URL=
export STRIPE_KEY=

$ envcrew check --ci
drift detected between .env.example and .env (0 missing, 1 extra):
+ NEW_FLAG (present in .env, missing in .env.example)
error: environment `dev` has key drift (0 missing, 1 extra)
```

---

## Multiple Environments

Each environment has its own plaintext file, ciphertext, and recipient list, so production access can be narrower than development access:

```bash
# 1. Add the team lead to `prod` by their GitHub username:
envcrew add @git-teamlead-username --env prod
# Example:
envcrew add @amanullah01 --env prod

# 2. (Optional) Add a CI/CD bot using a native `age` public key generated via `age-keygen`
#    (`--name prod-ci` sets its alias in .envcrew.toml):
envcrew add <age1-public-key> --env prod --name prod-ci

# 3. Encrypt .env.prod -> .env.prod.enc (dev .env / .env.enc are never touched):
envcrew lock --env prod
envcrew unlock --env prod
```

A recipient who is only listed under `[env.dev]` cannot decrypt `.env.prod.enc`.

## Using `envcrew` in CI/CD

Generate a dedicated `age` key for CI with [`age-keygen`](https://github.com/FiloSottile/age), pin its public key with `envcrew add age1... --env <ENV> --name ci`, and store the secret key file path in `ENVCREW_IDENTITY`. For signed production environments, also configure `ENVCREW_ALLOWED_SIGNERS`, `ENVCREW_REPO_ID`, and `ENVCREW_MIN_VERSION` from CI variables (never from the repository):

```yaml
# GitHub Actions example
- name: Decrypt secrets
  env:
    ENVCREW_IDENTITY: ${{ runner.temp }}/envcrew-key.txt
    ENVCREW_ALLOWED_SIGNERS: ${{ vars.ENVCREW_ALLOWED_SIGNERS }}
    ENVCREW_REPO_ID: ${{ vars.ENVCREW_REPO_ID }}
    ENVCREW_MIN_VERSION: ${{ vars.ENVCREW_MIN_VERSION }}
  run: |
    printf '%s\n' "${{ secrets.ENVCREW_AGE_KEY }}" > "$ENVCREW_IDENTITY"
    envcrew unlock --env prod --force
- name: Verify .env.example is in sync
  run: envcrew check --ci
```

---

## CLI Reference

Every environment-scoped command accepts `-e, --env <NAME>` (defaults to `dev`, mapping to `.env` / `.env.enc`; named environments such as `-e prod` map to `.env.prod` / `.env.prod.enc`).

| Command | Description |
| :--- | :--- |
| `envcrew init [--env <ENV>] [--hook] [--name <ALIAS>] [--key <TARGET>] [--yes] [--new-repo-id]` | Initialize `.envcrew.toml` offline (generating a 26-character `repo_id` when creating a new config and seeding local trust in `trusted.toml` v2), ensure `.gitignore` ignores plaintext `.env` files (moving its patterns to the end if other rules cancel them, and warning about files that remain exposed), and optionally install `.git/hooks/pre-commit`, also from a subfolder or worktree (warns if `core.hooksPath` makes Git ignore it, or if pinning `ssh-rsa`). When initializing an uninitialized production environment with an `ssh-ed25519` key interactively (without `--yes`), offers to set `sign = true` in `.envcrew.toml`. Pass `--new-repo-id` on forks, template copies, or opt-in upgrades to rotate only `repo_id` in `.envcrew.toml`. |
| `envcrew add <TARGET> [--env <ENV>] [--name <ALIAS>] [--yes] [--all-keys]` | Pin a recipient key from `@github_username`, a `.pub` file path, or a raw `ssh-ed25519` / `ssh-rsa` / `age1...` string after SHA-256 fingerprint confirmation, and record local trust in `trusted.toml` (warns if pinning `ssh-rsa`). When a target yields multiple keys, interactive mode prompts `Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]:`; automated `--yes` requires `--all-keys` to pin all keys. An alias that already belongs to a different key, in `.envcrew.toml` (with `--name`) or in your local `trusted.toml`, is refused. |
| `envcrew remove <ALIAS> [--env <ENV>] [--all]` | Remove a recipient from an environment (or all environments), revoke their alias in local `trusted.toml`, report any access that remains (such as the same key under another alias), and display mandatory credential-rotation guidance with the `envcrew lock` command for every affected environment. |
| `envcrew lock [--env <ENV>] [--yes] [--trust-fingerprint <SHA256:...>]... [--keep-inline-comments] [--strip-comments] [--sign] [--identity <PATH>] [--file <PATH>]` | Print every recipient's `SHA256:...` fingerprint, audit against out-of-repo `trusted.toml` v2 (requiring typed `<alias>` on `KEY CHANGED`, `[y/N]` on `New`, and acknowledging `Removed`/path changes; `--yes` **never** auto-trusts new or rotated fingerprints or an untrusted `repo_id`—pass `--trust-fingerprint` or run `envcrew trust`), encrypt `.env` -> `.env.enc` offline, and losslessly regenerate `.env.example` (scrubbing commented-out `KEY=VAL` lines and stripping inline `# comments` by default; pass `--keep-inline-comments` to retain safe inline notes, watching `stderr` for line-number-only warnings, or `--strip-comments` to drop prose comments). Variables in `local_keys` are left out of `.env.enc`. With `--sign` (or `sign = true`), verifies `repo_id` against local trust / `ENVCREW_REPO_ID` and writes an OpenSSH `SSHSIG` signature (`envcrew-v2:<repo-id>:<env>:<n>`, incrementing `<n>` monotonically, or legacy `envcrew-v1:<env>` with a warning when no `repo_id` is configured) to `<encrypted>.sig`; refused while the plaintext file is tracked by Git. When locking an unsigned production environment without `allow_unsigned`, warns on `stderr` naming `envcrew lock --env=<ENV> --sign` and `envcrew trust --env=<ENV> --allow-unsigned`. |
| `envcrew trust [--env <ENV>] [--status] [--revoke <ALIAS>] [--require-signature] [--allow-signer <ALIAS_OR_FP>]... [--allow-unsigned] [--reset-version] [--yes]` | Inspect (`--status`), seed/approve (interactive or `--yes` for non-`KeyChanged` fresh clones), or revoke (`--revoke <ALIAS>`) out-of-repo alias-bound recipient, `repo_id`, and path trust in `trusted.toml` 100% offline. `--require-signature` / `--allow-signer` make `unlock` in this clone demand a signature and `--allow-unsigned` turns that off; `--revoke` also accepts a signer's `SHA256:...` fingerprint. `REPO ID CHANGED` and `REPO ID REMOVED` always require verbatim typed confirmation (`--yes` never approves them). `--reset-version` interactively resets the remembered rollback version for `--env` to the current verified file's version (refused with `--yes` and in CI). |
| `envcrew unlock [--env <ENV>] [--identity <PATH>] [--force] [--verify-signer <SHA256:...>]... [--file <PATH>] [--allow-older]` | Verify `.envcrew.toml` paths and `repo_id` against locally pinned state in `trusted.toml` (or `ENVCREW_REPO_ID` in CI; refusing `--force` if paths diverged), verify `<encrypted>.sig` (including `ENVCREW_MIN_VERSION` and local rollback/equivocation checks) whenever a signer policy applies or the file exists (or warn on `stderr` when unlocking an unsigned production environment unless `allow_unsigned` is set), then decrypt `.env.enc` -> `.env` (`0600` on Unix), warning before overwriting local changes unless `--force` is passed. `--allow-older` interactively unlocks a signed file older than the locally remembered version without lowering the stored version (refused with `--force`, in CI, or non-TTY). |
| `envcrew check [--env <ENV>] [--ci]` | Compare keys between `.env.example` and `.env` across LF/CRLF without printing secret values; exits `1` if keys drifted. |
| `envcrew scan [--env <ENV>]... [--staged] [--ci]` | Read-only, warning-only scan of tracked (or `--staged` index, or non-ignored outside Git) files for hardcoded secrets across 4 methods (known `.env*` values, known `.env*.example` names with literals, suspicious names, built-in known formats), with `envcrew:allow` and `.envcrewscanignore` support; always exits `0` when findings exist and never prints secret values. |

### Signed Environments (`lock --sign`)

`age` encryption hides secrets but does not prove who encrypted them: anyone who can push and read `.envcrew.toml` could replace `.env.prod.enc` with their own values. Signing closes that gap, and `envcrew-v2` signatures bind every signed file to a specific repository ID and monotonically increasing version number.

```bash
# Tech lead: sign with ~/.ssh/id_ed25519 (or -i <key>), then commit both files
envcrew lock --env prod --sign
git add .env.prod.enc .env.prod.enc.sig

# Server with a persistent clone: pin the allowed signer and trust the repo_id once, outside the repository
envcrew trust --env prod --require-signature --allow-signer aman

# Stateless CI: pass the signer fingerprint, repository ID, and minimum version from CI settings
ENVCREW_ALLOWED_SIGNERS="SHA256:..." \
ENVCREW_REPO_ID="k7m9p2x4q8n3r5w1z6c8v2b4t9" \
ENVCREW_MIN_VERSION=1 \
  envcrew unlock --env prod --force
```

* **Who may sign:** `--verify-signer`, else `ENVCREW_ALLOWED_SIGNERS`, else the allowed signers in `trusted.toml`. An empty `ENVCREW_ALLOWED_SIGNERS` is an error.
* **Repository & rollback protection (`envcrew-v2:<repo-id>:<env>:<n>`):** When `.envcrew.toml` contains a `repo_id`, `lock --sign` signs with `envcrew-v2:<repo-id>:<env>:<n>` where `<n>` is `max(local_verified, current_sig) + 1`. `unlock` verifies `repo_id` against `trusted.toml` (or `ENVCREW_REPO_ID`) and verifies `<n>` against the highest version seen in `trusted.toml` (or `ENVCREW_MIN_VERSION`) before decrypting:
  * Signatures from another repository, another environment, or with a tampered `<n>` fail before decryption.
  * Older signed versions (`n < stored` or `n < ENVCREW_MIN_VERSION`) and same-version ciphertexts with a different SHA-256 (`n == stored` from conflicting branches) fail before decryption.
  * Repositories without a `repo_id` remain opt-in (`envcrew-v1:<env>` verifies with a warning until a `repo_id` is saved in `trusted.toml` or set in `ENVCREW_REPO_ID`, after which `v1` signatures are refused).
  * A machine or CI job with no trusted `repo_id` or no remembered version / `ENVCREW_MIN_VERSION` warns that cross-repo replay or rollback is not prevented. `unlock` never auto-saves `repo_id` into `trusted.toml`.
* **Forks, templates & rotating `repo_id`:** Forks and template copies inherit the original `repo_id`. Run `envcrew init --new-repo-id` to generate a fresh random `repo_id` in `.envcrew.toml`, confirm it on every machine with `envcrew trust`, update `ENVCREW_REPO_ID` in CI, and re-sign encrypted files (`envcrew lock --sign`).
* **Recovering old values or resetting a high version:** To restore old values permanently, lock them again (producing a higher `<n>`). To recover old values from Git history once without lowering your machine's minimum version, run `envcrew unlock --allow-older` interactively (refused with `--force` and in CI). If a broken or malicious signer pushed an excessively high version, reset your local floor after verifying the current file with `envcrew trust --reset-version --env <ENV>` (and update `ENVCREW_MIN_VERSION` in CI).
* **Remembered after first use:** once a machine with local trust signs or verifies an environment, it requires signatures for it from then on. The recipients it trusted at that moment become the allowed signers. Add a new teammate with `--allow-signer`; approving them as a recipient does not let them sign. A key that is rotated, removed or revoked can no longer sign.
* **Set a policy on servers before the first unlock.** Without one, an unsigned file is accepted if `.envcrew.toml` does not say `sign = true` and there is no `.sig` file, and an attacker can arrange both. If a `.sig` is present but nothing is trusted locally, it is only checked against the keys in `.envcrew.toml`, with a warning.
* **Unsigned production warning & `init` offer:** `envcrew lock` and `envcrew unlock` warn on `stderr` when a production environment (matched on the environment name or `file` / `encrypted` / `example` filenames via `is_production_profile`, e.g. `prod`, `production`, `.env.prod`) is not signed, naming `envcrew lock --env=<ENV> --sign` (and `envcrew trust --env=<ENV> --require-signature` on `unlock`) or `envcrew trust --env=<ENV> --allow-unsigned` to silence the warning on a machine that intentionally skips signing. `envcrew init --env prod` interactively offers `[y/N]` to set `sign = true` when the initializer key is `ssh-ed25519` (never enabled by `--yes`).
* **`sign = true` alone is not protection.** It makes `lock` sign, but someone with push access can delete it. Production must also use one of the out-of-repo options above.
* **Signing keys:** the signer must be an `ssh-ed25519` recipient of that environment. `ssh-rsa` and `age1...` keys cannot sign. Unsigned `envcrew lock` never reads a private key.
* **Custom paths without local trust:** when no path is pinned locally, signing with `lock`, or `unlock` with explicit signers, only accepts the default `.env` / `.env.<ENV>`. If your project uses another path, pass `--file <PATH>`.
* **Several projects in one repository:** once one project requires signatures for an environment, the others must too. Each `.envcrew.toml` has its own `repo_id`. For a project that is unsigned on purpose, run `envcrew trust --env <ENV> --allow-unsigned` in its folder.
* **Moving or copying a clone:** the local policy belongs to the directory's real path. Set it again in a new location, or use `ENVCREW_ALLOWED_SIGNERS`, `ENVCREW_REPO_ID`, and `ENVCREW_MIN_VERSION` when every release deploys to a new folder.
* **Upgrading:** upgrade all teammates and CI first, then run `envcrew init --hook` (for `.enc.sig` hook support) and `envcrew init --new-repo-id` if opting in an existing repo—see [Upgrading to `envcrew-v2`](./docs/GUIDE.md#upgrading-to-envcrew-v2).
* **Tracked plaintext is never signed:** ignoring `.env.prod` does not stop someone from force-adding their own copy, and `git pull` then replaces yours without asking. `lock` refuses to sign while the file is tracked by Git; `unlock` and unsigned `lock` only warn. To fix it:
  1. Run `git rm --cached .env.prod` and commit. This only untracks the file; the suspect values are still in it.
  2. Run `envcrew unlock --env prod` to restore your last locked values, then redo any later edits. Nothing locked yet? Check every value by hand.
  3. Lock again.

  Git cannot bring back an ignored file it has replaced, so lock after each change to keep a recoverable copy.

### Private Key Discovery Order (`envcrew unlock`)

`envcrew unlock` searches for a private key in this order:
1. `--identity <PATH>` CLI flag
2. `ENVCREW_IDENTITY` environment variable (ideal for CI/CD using a native `age` secret key)
3. `<HOME>/.ssh/id_ed25519`
4. `<HOME>/.ssh/id_rsa`
5. `<CONFIG_DIR>/envcrew/key.txt` (`~/.config/envcrew/key.txt` on Linux, `~/Library/Application Support/envcrew/key.txt` on macOS, `%APPDATA%\envcrew\key.txt` on Windows)

### Hardcoded Secret Scan (`envcrew scan`)

`envcrew scan` warns about secrets written directly in repository files before they are committed or pushed—100% offline, read-only, and without ever printing secret values (`INV-SEC-08`):

```bash
envcrew scan                      # Scan tracked files across all environments in .envcrew.toml
envcrew scan --env prod           # Limit known values/names to `prod`
envcrew scan --staged             # Scan staged paths from the Git index (requires a Git repo)
envcrew scan --ci                 # Plain, uncolored single-line output per finding
```

* **Four detection methods:** (1) exact known values from local plaintext `.env*` files (`local_keys`, short/low-variety, and common literals skipped), (2) known variable names from `.env*.example` / `.env*` assigned a non-placeholder literal, (3) suspicious variable names (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `CREDENTIAL`, `PRIVATE`, etc.) assigned a literal, and (4) built-in high-confidence formats (Stripe, AWS, GitHub, Slack, Google API keys, PEM private key blocks). Methods 3 and 4 also work without `.envcrew.toml`.
* **Warning-only exit code:** `envcrew scan` (including `--staged` and `--ci`) exits `0` even when findings exist, and exits `1` only on hard errors (such as an invalid `--env`, malformed `.envcrew.toml`, unreadable `.git/index`, or `--staged` outside a Git repository).
* **Allowlisting & ignores:** Add `envcrew:allow` in a comment on any line to suppress all four detectors on that line, and list `.gitignore`-style path patterns (e.g., test fixtures) in a repository-root `.envcrewscanignore` file.
* **Complements dedicated scanners:** `envcrew scan` focuses on fast working-tree/staged warnings powered by your `.env*` values and variable names. It does not scan Git commit history or replace large generic rule libraries—pair it with a dedicated history/rule scanner such as [Gitleaks](https://github.com/gitleaks/gitleaks) in CI.

---

## Configuration (`.envcrew.toml`)

Committed to the repository root with deterministic ordering and LF line endings:

```toml
version = 1
repo_id = "k7m9p2x4q8n3r5w1z6c8v2b4t9"

[recipients]
aman = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey1..."
teammate = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey2..."
prod-ci = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.dev]
file = ".env"
encrypted = ".env.enc"
example = ".env.example"
recipients = ["aman", "teammate"]
local_keys = ["DB_USERNAME", "DB_PASSWORD"]   # optional: each developer keeps their own values
strict_example = true                         # optional: no prose comments in .env.example

[env.prod]
file = ".env.prod"
encrypted = ".env.prod.enc"
recipients = ["aman", "prod-ci"]
sign = true   # optional: `envcrew lock --env prod` always writes .env.prod.enc.sig
```

Rules enforced on load: `version` must be `1`; optional `repo_id` (generated automatically on fresh `envcrew init` or rotated with `envcrew init --new-repo-id`) must be an exact 26-character ASCII alphanumeric `[A-Za-z0-9]` string with no `:` or whitespace; environment names and file suffixes must be single-token `1..=32` `[A-Za-z0-9_-]` strings (zero dots, blocking multi-extension names and executable/web/config suffixes such as `php*`, `phtml`, `js`, `html`, `sh`, `conf`, `enc`, `example`, `sig`, `tmp`); `file`/`encrypted`/`example` must be unique relative paths inside the repository matching `.env` / `.env.<suffix>`, `.env.enc` / `.env.<suffix>.enc`, and `.env.example` / `.env.<suffix>.example`, and `file` cannot target HTTP public web-root directories (`public`, `www`, `htdocs`, `wwwroot`, `webroot`, `cgi-bin`, `static`) while monorepo app folders (`apps/web/.env`, `services/api/.env.staging`) remain allowed; no folder or file name in a path may end in a dot or space; `.envcrew.toml` must not be a symlink; every alias in `[env.*].recipients` must exist in `[recipients]`; unknown settings are errors, at the top level and under `[env.*]`. `dev` defaults to `.env` / `.env.enc` / `.env.example`; any other `<name>` defaults to `.env.<name>` / `.env.<name>.enc`. CRLF input is accepted; output is always LF.

---

### Per-Developer Values (`local_keys`)

Frameworks that read a single `.env` file (Laravel, plain `dotenv`) mix shared secrets with machine-specific settings such as a local database password. List those variables in `local_keys`:

* **`envcrew lock`** removes them before encrypting, together with every comment that names one. If the comment after a shared value names one, `lock` stops and gives the line number. `.env.example` still lists them with empty values, so `envcrew check` works for everyone.
* **`envcrew unlock`** updates the shared values and keeps yours. A variable you have not set yet is added as `KEY=`, and a note names it.
* **Not allowed on production environments** (any name with a `prod` or `production` part, such as `prod-eu` or `eu_prod`, or whose `file` or `encrypted` is named that way, such as `.env.prod`), where every machine needs the same values. `product-demo` is fine.

After changing the list, run `envcrew lock` and commit the result. If the encrypted file still has a value for a listed key, `unlock` warns and ignores it, or refuses when the file is signed. Everyone needs a version with `local_keys` support: older ones ignore the setting and encrypt all values. Your machine remembers the list: if a key is later removed from `local_keys` and your `.env` has a value for it, `lock` asks before sharing that value. `--yes` does not skip this; approve it with `envcrew trust`. The same applies when `strict_example` is turned off and `lock` would write comments to the example file.

Adding a key to `local_keys` does not remove values already committed: older `.env.enc` versions in the Git history still contain them.

---

## Security Model

1. **Audited Cryptography (`age` v1 & `ssh-key` `SSHSIG`):** Uses the Rust [`age`](https://crates.io/crates/age) crate (`ssh` + `armor` features) for encryption and the RustCrypto [`ssh-key`](https://crates.io/crates/ssh-key) crate (`ssh-ed25519` + `sha512` `SSHSIG`, namespace `envcrew-v2:<repo-id>:<env>:<n>` and legacy `envcrew-v1:<env>`) for signatures, exclusively in-process—zero custom crypto and zero shelling out to external `ssh`, `age`, or `git` binaries.
2. **Trust-On-First-Use (TOFU) Key Pinning & Out-of-Repo Trust Store (`trusted.toml` v2):** `envcrew` fetches `https://github.com/<user>.keys` **only** during `envcrew add @user` (HTTPS only, no redirects, response size and time limited), displays the OpenSSH-compatible `SHA256:...` fingerprint for verification, pins the exact public key string in `.envcrew.toml`, and records alias-bound `alias -> SHA256:...` bindings, pinned `(file, encrypted)` paths, per-project trusted `repo_id` (`repo_ids`), and highest verified signature state (`last_verified`: `version` + `ciphertext_sha256`) per `(canonical_repo_path, env)` in `<CONFIG_DIR>/envcrew/trusted.toml` (`version = 2`, migrating `v1` stores seamlessly on load; `0600` permissions on Unix; directory overridable via `ENVCREW_CONFIG_DIR`, which must be an absolute path). `envcrew init` (on new `.envcrew.toml` creation) and `envcrew add` seed local trust automatically, `envcrew remove` revokes the removed alias from `trusted.toml`, and `envcrew trust` provides 100% offline status inspection (`--status`), fresh-clone approval, `repo_id` change confirmation, version reset (`--reset-version`), and alias revocation (`--revoke`). During `envcrew lock`, every recipient's `SHA256:...` fingerprint is printed and audited: a swapped key under an existing alias prints `KEY CHANGED` (`was` vs `now`) and requires typing the `<alias>` verbatim, a new recipient prompts `[y/N]`, an externally removed recipient warns against silent self-lockout, and `--yes` **never** auto-approves new or rotated fingerprints or an untrusted `repo_id` (automation must pass explicit `--trust-fingerprint <SHA256:...>` or pre-seed via `envcrew trust`). During `envcrew unlock`, previously pinned `(file, encrypted)` paths and trusted `repo_id` are verified before decryption (refusing `--force` if paths diverged, and never auto-saving `repo_id` during `unlock`). `lock`, `unlock`, `trust`, and `check` are **100% offline**.
3. **Strict Recipient Allowlist (Zero Plugin Execution):** Only `age1...` (native x25519), `ssh-ed25519`, and `ssh-rsa` keys are accepted. `age1plugin...`, `ecdsa-*`, and hardware `sk-*` keys are explicitly rejected or skipped to prevent arbitrary binary execution. *(`ssh-rsa` warning: `envcrew init` and `envcrew add` emit a non-fatal `stderr` warning whenever pinning an `ssh-rsa` key. Versions `0.2.x` and older decrypt `ssh-rsa` with a library affected by timing advisory `RUSTSEC-2023-0071`; newer versions use the fixed one. Prefer `ssh-ed25519` or native `age1...` keys, as `ssh-rsa` support is planned for deprecation in `v1.0`.)*
4. **Local File, Atomic `.envcrew-tmp` Writes, Zeroization & `.env.example` Hygiene:** Unlocked `.env` files and `<CONFIG_DIR>/envcrew/trusted.toml` are written atomically via an exclusive sibling temp file (`<filename>.envcrew-tmp-<pid>-<n>`, `create_new(true)`, `sync_all()`, and `rename()`) with `0600` (`rw-------`) permissions on Unix, refusing symlinks. The unique name keeps concurrent commands apart, and `lock` and `unlock` delete temp files that an earlier crash left behind. Changes to `trusted.toml` are serialized with an advisory lock (`trusted.toml.lock`), and `init`, `add` and `remove` change `.envcrew.toml` under a per-project lock kept in the same folder, never in the repository. `lock` and `trust` stop without changes if `.envcrew.toml` changed while they were asking a question. Decrypted plaintext buffers, inline secret keys, and SSH passphrases are wrapped in `zeroize::Zeroizing` so secret bytes are wiped from memory on drop, and error/diff outputs never echo plaintext secret values. When generating `.env.example`, `envcrew lock` scrubs commented-out variable assignments (`# OLD_KEY=secret` -> `# OLD_KEY=`) and strips inline `# comments` on assignments by default (opt in with `--keep-inline-comments`), while emitting an `INV-SEC-08`-safe line-number-only warning on `stderr` if any kept full-line comment matches a high-confidence credential prefix (`sk_live_`, `sk-proj-`, `ghp_`, `github_pat_`, `AKIA`, `AIza`, `-----BEGIN `, etc.), a JWT, or a `scheme://user:password@host` URI. These checks cannot recognize a password written in plain words; `--strip-comments` or `strict_example = true` removes all prose comments and keeps only `# ---` and `## ` section headers.
5. **Hardened Pre-Commit Plaintext Guard (`envcrew init --hook`):** The LF-normalized `.git/hooks/pre-commit` hook runs `git diff --cached --name-only -z --diff-filter=ACMRT` (catching non-ASCII and quoted paths, `git mv` renames and replaced symlinks), matches basenames case-insensitively (`LC_ALL=C tr`, blocking `.ENV`), inspects staged `.env*.enc` and `.env*.enc.sig` blobs to confirm they are complete `age` / `SSH SIGNATURE` armor with nothing before or after it, and blocks staged `.env*.example` files that contain anything other than comments and empty variables. After the blocking checks pass, if `envcrew` is on `PATH` it runs `envcrew scan --staged` as a non-blocking warning (never changing the commit exit code); otherwise it prints a single skip notice. Re-running `envcrew init --hook` idempotently upgrades older hooks.
6. **Offboarding & Git History Reality:** Removing a recipient via `envcrew remove` prevents them from decrypting *future* `.env.enc` commits after you run `envcrew lock`, **not** historical Git commits they already pulled. Always rotate sensitive credentials when offboarding a team member; `envcrew remove` lists the variable names to change in each affected environment, never their values.
7. **Zero Telemetry:** `envcrew` sends zero analytics, crash reports, or usage telemetry.
8. **Path, Role & Hierarchical `.gitignore` Safety:** Aliases and paths containing control, text-direction or invisible characters are rejected, and so are path parts that end in a dot or space, which Windows ignores. A symlinked `.envcrew.toml` is refused. `.envcrew.toml` enforces single-token `1..=32` `[A-Za-z0-9_-]` `.env.<suffix>` / `.env.<suffix>.enc` / `.env.<suffix>.example` filename roles (zero dots; executable/web/config suffixes refused) and blocks HTTP web-root directories (`public`, `www`, `htdocs`, `wwwroot`, `webroot`, `cgi-bin`, `static`) in `file` so ciphertext, examples, or unlocked secrets can never drop web shells or overwrite repository scripts/code. Inside Git repositories, including when the project is a subfolder of one, `lock` and `unlock` evaluate real hierarchical `gitignore(5)` precedence, with the same results as Git with and without `core.ignorecase`, across `.git/info/exclude`, root `.gitignore`, and nested ancestor `.gitignore` files (verifying the target `file`, its sibling `<filename>.envcrew-tmp-<pid>-<n>`, root `.env`, and root `.env.local`, blocking `!**/.env`, anchored misses, and nested negations), and all commands refuse symlinks or paths escaping the repository root.
9. **CI & Release Supply-Chain Hardening:** GitHub Actions workflows pin every `uses:` action to an immutable 40-character commit SHA (maintained via `.github/dependabot.yml`), run `cargo audit` in CI, every week and before each release, run case-insensitive `.env` leak checks in CI, release only tagged commits that are on `main` and pass the test suite, and publish release artifacts from uncached builds with least-privilege permissions (`contents: read` globally, write/OIDC scoped solely to `publish`), `SHA256SUMS.txt` checksums, and [`actions/attest-build-provenance`](https://github.com/actions/attest-build-provenance) attestations for every release file (releases up to `0.5.0` do not attest `SHA256SUMS.txt`).

10. **Repository-Bound & Rollback-Protected Sender Verification (`SSHSIG` `envcrew-v2`):** Signatures in repositories with `repo_id` use the unified namespace `envcrew-v2:<repo-id>:<env>:<n>` (`1 <= n < u64::MAX`, incrementing monotonically as `max(local_verified, current_sig) + 1`), binding each signature to the repository ID, environment name, and monotonic version (`#91`, `#106`). `unlock` verifies the signature, `repo_id` (against local `trusted.toml` or `ENVCREW_REPO_ID`), and version floor (against local `trusted.toml` `last_verified` or `ENVCREW_MIN_VERSION`) **before** loading your private key or decrypting, and a malformed `ENVCREW_ALLOWED_SIGNERS`, `ENVCREW_REPO_ID`, or `ENVCREW_MIN_VERSION` fails closed.
    - **Cross-repository & cross-environment replay blocked:** `unlock` and `lock --sign` refuse when `.envcrew.toml`'s `repo_id` differs from the trusted ID, `unlock` never auto-saves `repo_id`, and `envcrew-v1:<env>` signatures are accepted (with a warning) only while no `repo_id` is trusted and `ENVCREW_MIN_VERSION` is unset. Forks/templates generate an independent ID via `envcrew init --new-repo-id`, and `REPO ID CHANGED` / `REMOVED` require verbatim typed confirmation in `envcrew trust`.
    - **Rollback & branch-collision equivocation blocked:** `trusted.toml` stores the highest verified `version` and canonical `ciphertext_sha256` per environment. `unlock` refuses `n < stored` (and `n < ENVCREW_MIN_VERSION`) as well as `n == stored` with a differing ciphertext SHA-256 (even with `--allow-older`), and refuses `u64::MAX`. Recovering older values from history requires either re-locking them at a higher `<n>` or running `envcrew unlock --allow-older` interactively (refused with `--force`, in CI, or non-TTY, and never lowering the stored version); resetting a mistakenly high version locally requires interactive `envcrew trust --reset-version --env <ENV>`.
    - **First contact & stateless CI:** Machines or CI jobs without a trusted `repo_id` or version floor emit a warning on `unlock`—configure `envcrew trust` locally and set `ENVCREW_ALLOWED_SIGNERS`, `ENVCREW_REPO_ID`, and `ENVCREW_MIN_VERSION` in CI. See [Signed Environments](#signed-environments-lock---sign).

### Threat Model at a Glance

| Threat | Mitigation |
| :--- | :--- |
| Plaintext `.env` committed by accident | Hierarchical `.gitignore` evaluation (with Git's own matching rules, across `.git/info/exclude`, root `.gitignore`, and nested `.gitignore`s enforced at `init`, `lock`, and `unlock`, blocking `!**/.env`, anchored misses, and nested negations) plus the hardened `envcrew init --hook` pre-commit block (non-ASCII paths, `.ENV`, `git mv` renames, and `.env*.enc` `age` armor verification) |
| Arbitrary repo file overwrite or web-shell drop via hostile `.envcrew.toml` | Strict single-token `1..=32` `[A-Za-z0-9_-]` `.env.<suffix>` (zero dots; executable/web/config suffixes refused), HTTP web-root directory refusal (`public`, `www`, `htdocs`, `wwwroot`, `webroot`, `cgi-bin`, `static`), `.env.<suffix>.enc`, and `.env.<suffix>.example` role validation in `config.rs` |
| Silent recipient injection, key swap, or silent lockout in `.envcrew.toml` | Out-of-repo alias-bound trust store (`<CONFIG_DIR>/envcrew/trusted.toml` v2, `0600`) + `KEY CHANGED` typed-alias gate, `Removed` lockout warning, `--trust-fingerprint` explicit allowlist (`--yes` never auto-trusts keys), `unlock` pinned-path guard, and `envcrew trust` offline audit, paired with `.github/CODEOWNERS` review |
| Forged `.env*.enc` pushed by someone who only knows the public keys | `lock --sign` + out-of-repo `--verify-signer` / `ENVCREW_ALLOWED_SIGNERS` / `envcrew trust --allow-signer`; with any of these set, unsigned, wrongly signed, and cross-environment files are refused before decryption |
| Cross-repository replay, rollback to old signed files, or branch-collision equivocation | Unified `envcrew-v2:<repo-id>:<env>:<n>` `SSHSIG` namespace (`#91`, `#106`), out-of-repo `trusted.toml` `repo_ids` + `last_verified` (`version` + `ciphertext_sha256`), `ENVCREW_REPO_ID`, `ENVCREW_MIN_VERSION`, `init --new-repo-id`, and `redirected_repo_policy` symlink guards |
| Swapped or malicious GitHub key / over-pinned old keys | TOFU fingerprint confirmation + selective multi-key prompt (`[1]`, `1,2`, `all`, `--all-keys`) at `add` time; keys pinned verbatim, never re-fetched |
| Network attacker during `lock`/`unlock` | Those commands make no network calls; the only fetch (`add @user`) uses HTTPS via `rustls` |
| Malicious recipient type triggering plugin execution | `age1plugin…`, `ecdsa-*`, and `sk-*` keys rejected; no external binaries are ever spawned |
| Secret leakage via logs, diffs, memory, or `.env.example` comments | Parser AST never stores values; commented-out `KEY=VAL` lines are scrubbed and inline comments stripped by default (`--keep-inline-comments` opt-in); `zeroize::Zeroizing` wipes plaintext/passphrase buffers on drop; warnings, errors, and drift reports print key names and line numbers only |
| Other local users / symlink races on `.env` | Atomic `.envcrew-tmp` (`create_new`, `sync_all`, `rename`) + `0600` permissions on unlocked files and `trusted.toml` (Unix), symlink refusal, and per-user NTFS ACL guidance on Windows |
| CI/CD or release artifact tampering | Commit-SHA-pinned GitHub Actions, releases only from tested commits on `main`, uncached release builds, `cargo audit`, `SHA256SUMS.txt` checksums, and build provenance attestations |
| Former teammate with old Git history | Out of scope for crypto: re-`lock` after `remove` and **rotate credentials** |

### Team Best Practice: Protect `.envcrew.toml`, `.env*.enc` & `.gitignore` with `.github/CODEOWNERS`

Because `.envcrew.toml` defines recipient keys and target paths while `.env*.enc` carries encrypted environment payloads (and `age` encryption alone does not authenticate which repo contributor produced a ciphertext unless you use [signing](#signed-environments-lock---sign)), teams should pair `envcrew`'s local recipient trust store (`<CONFIG_DIR>/envcrew/trusted.toml`) with `.github/CODEOWNERS` rules and protected-branch reviews:

```text
# .github/CODEOWNERS — require lead/security review for config, ciphertexts & Git guardrails
/.envcrew.toml      @your-org/security-leads
/.env*.enc          @your-org/security-leads
**/.env*.enc        @your-org/security-leads
/.env*.enc.sig      @your-org/security-leads
**/.env*.enc.sig    @your-org/security-leads
/.gitignore         @your-org/security-leads
**/.gitignore       @your-org/security-leads
/.github/           @your-org/security-leads
```

* **At Pull Request & Deployment time (`CODEOWNERS` + Branch Protection):** GitHub requires explicit sign-off from designated owners before changes to `.envcrew.toml`, `.env*.enc`, `.gitignore`, or workflows can merge to `main`. Production servers and CI deployment jobs running `envcrew unlock --env prod --force` must deploy **only** from reviewed, protected branches or signed release tags—never from unreviewed feature branches.
* **At local encryption time (`trusted.toml`):** Even if an unreviewed branch or compromised PR injects a new recipient (or swaps an existing alias's public key) in `.envcrew.toml`, `envcrew lock` compares every recipient's `SHA256:...` fingerprint against your local out-of-repo `<CONFIG_DIR>/envcrew/trusted.toml` (`~/.config/envcrew/trusted.toml` on Linux, `~/Library/Application Support/envcrew/trusted.toml` on macOS, `%APPDATA%\envcrew\trusted.toml` on Windows; overridable via `ENVCREW_CONFIG_DIR`), prints a warning on `stderr`, and refuses to encrypt unless you confirm.

### Team Best Practice: Server-Side Secret Scanning & Push Protection in CI

If you use Husky or another tool that sets `core.hooksPath`, Git does not run `.git/hooks/pre-commit`. `envcrew init --hook` then prints a line to add to your own hook.

Client-side `.git/hooks/pre-commit` hooks can be bypassed with `git commit --no-verify` or before a developer runs `envcrew init --hook`, and `envcrew scan` only checks working-tree/staged files rather than full Git commit history or large generic rule libraries. Enable **GitHub Secret Scanning + Push Protection** in repository settings and add a dedicated server-side history/rule scanner (such as [Gitleaks](https://github.com/gitleaks/gitleaks)) on Pull Requests as a complement:

```yaml
# .github/workflows/secret-scan.yml
name: Secret Scan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  secret-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Scan commits and .env.example for leaked credentials
        uses: gitleaks/gitleaks-action@v2
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
      - name: Reject tracked plaintext .env files
        run: |
          leaked=$(git ls-files | grep -iE '(^|/)\.env(\..+)?$' | grep -ivE '\.(enc|enc\.sig|example)$' || true)
          if [ -n "$leaked" ]; then
            echo "error: tracked plaintext .env file(s) found:"
            echo "$leaked"
            exit 1
          fi
```

To report a vulnerability, see [`SECURITY.md`](./SECURITY.md).

---

## Development & Architecture Documentation

* **Complete User & Setup Guide:** [`docs/GUIDE.md`](./docs/GUIDE.md) *(SSH key setup, multiple keys, team workflows & troubleshooting)*
* **Contributing Guide:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · **Changelog:** [`CHANGELOG.md`](./CHANGELOG.md) · **Security Policy:** [`SECURITY.md`](./SECURITY.md) · **Code of Conduct:** [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)
* **Contributor & AI Agent Rules:** [`AGENTS.md`](./AGENTS.md) and [`knowledge/RULES.md`](./knowledge/RULES.md)
* **Master Feature & Task Progress Tracker:** [`knowledge/OVERVIEW.md`](./knowledge/OVERVIEW.md)
* **Specifications & Design:**
  * [`knowledge/01-BRD.md`](./knowledge/01-BRD.md) — Business Requirements
  * [`knowledge/02-PRD.md`](./knowledge/02-PRD.md) — Product & CLI UX Requirements
  * [`knowledge/03-SYSTEM-ARCHITECTURE.md`](./knowledge/03-SYSTEM-ARCHITECTURE.md) — Technical & Security Architecture
  * [`knowledge/04-DESIGN.md`](./knowledge/04-DESIGN.md) — Detailed Engineering Design
  * [`knowledge/05-TEST-PLAN.md`](./knowledge/05-TEST-PLAN.md) — Master Test Plan (`TC-01-01`–`TC-19-06`) & Autonomous Auto-Fix Gate
  * [`knowledge/workflows/WORKFLOWS.md`](./knowledge/workflows/WORKFLOWS.md) — Mermaid Architecture & Execution Diagrams

### Roadmap & Security Hardening Status

| Wave | Feature | Capability | Status | PR |
| :---: | :--- | :--- | :--- | :--- |
| **1–4** | `FEAT-01`..`FEAT-09` | Core `v0.1.0` CLI (`init`, `add`, `remove`, `lock`, `unlock`, `check`), `age` SSH/x25519 crypto & multi-OS CI | `COMPLETED` | [#1](https://github.com/amanullah01/envcrew/pull/1)–[#11](https://github.com/amanullah01/envcrew/pull/11) |
| **5** | `FEAT-10` | Config `.env*` role filename enforcement & runtime `.gitignore` coverage guard | `COMPLETED` | [#17](https://github.com/amanullah01/envcrew/pull/17) |
| **5** | `FEAT-11` | Out-of-repo local recipient trust store (`trusted.toml`), `lock` `SHA256:...` audit & `[y/N]` gate | `COMPLETED` | [#18](https://github.com/amanullah01/envcrew/pull/18) |
| **5** | `FEAT-12` | `.env.example` commented-secret scrubbing & `pre-commit` hook bypass hardening | `COMPLETED` | [#19](https://github.com/amanullah01/envcrew/pull/19) |
| **6** | `FEAT-13` | Selective multi-key pinning, atomic/zeroized secret I/O & CI/release supply-chain hardening | `COMPLETED` | [#20](https://github.com/amanullah01/envcrew/pull/20) |
| **7** | `FEAT-14` | Strict single-token `.env.<suffix>` & web-root path validation + hierarchical `ignore` `.gitignore` engine | `COMPLETED` | [#34](https://github.com/amanullah01/envcrew/pull/34) |
| **7** | `FEAT-15` | Alias-bound `trusted.toml` v2, `envcrew trust` CLI, `--trust-fingerprint` & key-swap/lockout guards | `COMPLETED` | [#35](https://github.com/amanullah01/envcrew/pull/35) |
| **8** | `FEAT-16` | Pure-Rust OpenSSH `SSHSIG` (`envcrew-v1:<env>`) detached ciphertext signing & `unlock` sender verification | `COMPLETED` | [#37](https://github.com/amanullah01/envcrew/pull/37) |
| **8** | `FEAT-17` | Per-developer `.env` exclusion (`local_keys`), full `age` armor / empty `.example` hook & strict comment modes | `COMPLETED` | [#41](https://github.com/amanullah01/envcrew/pull/41) |
| **9** | `FEAT-18` | Project renamed to `envcrew` (command, config, variables, signature label, hook & release files) | `COMPLETED` | [#49](https://github.com/amanullah01/envcrew/pull/49) |
| **10** | `FEAT-19` | `envcrew scan`: warn about secrets written directly in code (known values, known names, suspicious names, known formats), also from the pre-commit hook | `COMPLETED` | [#117](https://github.com/amanullah01/envcrew/issues/117) |

Before opening any Pull Request, ensure all checks pass cleanly:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

The suite includes black-box CLI tests per command, an end-to-end team lifecycle suite ([`tests/cli_integration.rs`](./tests/cli_integration.rs)), and a static security-invariant audit ([`tests/security_audit.rs`](./tests/security_audit.rs)). Tests use ephemeral keys only and never touch your real `~/.ssh`, `~/.config`, or the network.

---

## Author

Created and maintained by **Amanullah Aman** ([@amanullah01](https://github.com/amanullah01) · `amancse.aiub@gmail.com`).

---

## License

You may use `envcrew` under either of the following licenses, whichever you prefer:

* **MIT License** ([`LICENSE-MIT`](./LICENSE-MIT) or https://opensource.org/licenses/MIT)
* **Apache License, Version 2.0** ([`LICENSE-APACHE`](./LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without any additional terms or conditions.
