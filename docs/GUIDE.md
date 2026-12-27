# `envcrew` Complete Setup & Team Usage Guide

This guide walks you through everything you need to start using `envcrew` with your team—from generating your first SSH key and handling multiple SSH keys, to onboarding teammates, managing `dev`/`prod` environments, and troubleshooting common issues.

---

## Table of Contents

1. [Before You Start: Check or Generate an SSH Key](#1-before-you-start-check-or-generate-an-ssh-key)
2. [Using a Specific Key When You Have Multiple SSH Keys](#2-using-a-specific-key-when-you-have-multiple-ssh-keys)
3. [Tech Lead Setup: Initializing a Repository & Adding Teammates](#3-tech-lead-setup-initializing-a-repository--adding-teammates)
4. [Teammate Onboarding: Cloning & Unlocking Secrets](#4-teammate-onboarding-cloning--unlocking-secrets)
5. [Day-to-Day Team Workflow](#5-day-to-day-team-workflow)
6. [Managing Multiple Environments (`dev`, `staging`, `prod`)](#6-managing-multiple-environments-dev-staging-prod)
7. [Offboarding a Teammate Safely](#7-offboarding-a-teammate-safely)
8. [Using `envcrew` in CI/CD (Native `age` Key)](#8-using-envcrew-in-cicd-native-age-key)
9. [Troubleshooting & Common Mistakes](#9-troubleshooting--common-mistakes)
10. [Upgrading from `envlock`](#10-upgrading-from-envlock)
11. [Uninstalling `envcrew`](#11-uninstalling-envcrew)
12. [Upgrading to a New Version](#12-upgrading-to-a-new-version)

---

## 1. Before You Start: Check or Generate an SSH Key

`envcrew` uses your existing **SSH public/private key pair** (`ssh-ed25519` or `ssh-rsa`)—or a native [`age`](https://age-encryption.org/) key—so there is no account to create and no cloud vault to configure.

> **Supported key types:** `ssh-ed25519` (**recommended**), native `age1...` (**recommended for CI/servers**), and legacy `ssh-rsa` *(supported in `0.x`, though `envcrew init` and `envcrew add` emit a non-fatal warning when pinning `ssh-rsa` because its predecessor `envlock` `0.2.x` and older are affected by timing advisory `RUSTSEC-2023-0071`, and `ssh-rsa` support is planned for deprecation in `v1.0`)*.
> **Unsupported key types:** `ecdsa-*`, hardware security keys (`sk-*`), and `age1plugin...` keys are intentionally skipped/rejected for security.

### Step 1A — Check if you already have an SSH key

**Linux / macOS:**
```bash
ls -la ~/.ssh
```

**Windows (PowerShell):**
```powershell
Get-ChildItem "$HOME\.ssh"
```

If you see `id_ed25519` + `id_ed25519.pub` (or `id_rsa` + `id_rsa.pub`), you already have a compatible SSH key! Skip to **Step 1C** to make sure your public key is on GitHub.

### Step 1B — Generate a new SSH key (if you don't have one)

Run this on **Linux, macOS, or Windows (PowerShell / Git Bash)**:

```bash
ssh-keygen -t ed25519 -C "you@example.com"
```

1. When asked `Enter file in which to save the key`, press **Enter** to accept the default (`~/.ssh/id_ed25519`).
2. When asked for a **passphrase**, enter a strong passphrase (recommended) or press Enter for no passphrase. `envcrew unlock` will securely prompt you for your passphrase when decrypting.

This creates two files:
- `~/.ssh/id_ed25519` — your **private key** (**NEVER** share or commit this file).
- `~/.ssh/id_ed25519.pub` — your **public key** (safe to upload to GitHub and share with teammates).

### Step 1C — Upload your public key to GitHub (so teammates can add you with `@username`)

1. Print your public key and copy the output:
   - **Linux / macOS:** `cat ~/.ssh/id_ed25519.pub`
   - **Windows (PowerShell):** `Get-Content "$HOME\.ssh\id_ed25519.pub"`
2. Open **GitHub → Settings → SSH and GPG keys → New SSH key**.
3. Give it a title (e.g., `Work Laptop`), paste the `.pub` line, and click **Add SSH key**.
4. Verify GitHub serves your key publicly by opening `https://github.com/<your-username>.keys` in a browser (or running `curl https://github.com/<your-username>.keys`). You should see your `ssh-ed25519 ...` line.

### Alternative: Don't want to use SSH or GitHub? Use a native `age` key

If you prefer not to use SSH keys (or for a CI/CD bot):
1. Generate a native `age` key with [`age-keygen`](https://github.com/FiloSottile/age):
   ```bash
   # Linux: ~/.config/envcrew/key.txt
   # macOS: ~/Library/Application Support/envcrew/key.txt
   # Windows: %APPDATA%\envcrew\key.txt
   mkdir -p ~/.config/envcrew
   age-keygen -o ~/.config/envcrew/key.txt
   ```
2. Copy the `age1...` public key printed by `age-keygen` and use it with `envcrew init --key age1...` or `envcrew add age1... --name <alias>`.
3. `envcrew unlock` automatically checks `<CONFIG_DIR>/envcrew/key.txt` if no SSH key is used.

---

## 2. Using a Specific Key When You Have Multiple SSH Keys

Many developers have more than one SSH key (for example `~/.ssh/id_ed25519_personal` and `~/.ssh/id_ed25519_work`). Here is exactly how to control which key `envcrew` uses at every step.

### A. When running `envcrew init` (Tech Lead)

By default, `envcrew init` auto-detects `~/.ssh/id_ed25519.pub` (or `~/.ssh/id_rsa.pub`). To use a **specific** key instead, pass `--key` and `--name`:

```bash
envcrew init --hook --key ~/.ssh/id_ed25519_work.pub --name aman-work
```

### B. When running `envcrew add` (Adding a teammate with multiple keys)

- **Via GitHub (`envcrew add @sarah`):** If Sarah has multiple compatible keys on GitHub (e.g., `[1]` her current laptop and `[2]` an older desktop), `envcrew add @sarah` displays each numbered key with its `SHA256:` fingerprint and prompts:
  `Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]:`
  Pressing **Enter** selects only key `[1]` by default so forgotten keys are not silently pinned; you can also enter `1,2` (pins `sarah` and `sarah-2`) or `all`. In non-interactive automation (`--yes`), `envcrew add` requires `--all-keys` when multiple keys are present (otherwise it refuses with a clear error).
- **Pinning only ONE specific key explicitly:** Ask Sarah for that machine's public key string (`cat ~/.ssh/id_ed25519_work.pub`) or `.pub` file, and pass it directly:
  ```bash
  # Pass a .pub file path:
  envcrew add ./sarah_work.pub --name sarah-work

  # Or pass the raw public key string directly:
  envcrew add "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI..." --name sarah-work

  # Or pin every compatible key from @sarah non-interactively:
  envcrew add @sarah --yes --all-keys
  ```

### C. When running `envcrew unlock` (Decrypting with a non-default key)

`envcrew unlock` automatically searches for a private key in this order:
1. `--identity <PATH>` (or `-i <PATH>`) flag
2. `ENVCREW_IDENTITY` environment variable
3. `~/.ssh/id_ed25519`
4. `~/.ssh/id_rsa`
5. `<CONFIG_DIR>/envcrew/key.txt`

If your private key is stored at a custom path (e.g., `~/.ssh/id_ed25519_work`), you have two options:

**Option 1 — Pass `-i` per command:**
```bash
envcrew unlock -i ~/.ssh/id_ed25519_work
```

**Option 2 — Set `ENVCREW_IDENTITY` in your shell profile** (so you can just run `envcrew unlock`):
```bash
# Linux / macOS (~/.bashrc or ~/.zshrc)
export ENVCREW_IDENTITY="$HOME/.ssh/id_ed25519_work"
```
```powershell
# Windows (PowerShell profile)
$env:ENVCREW_IDENTITY = "$HOME\.ssh\id_ed25519_work"
```

---

## 3. Tech Lead Setup: Initializing a Repository & Adding Teammates

You run these steps **once** in your project's Git repository root.

### Step 1 — Initialize `envcrew` in the repo

```bash
cd /path/to/your-project
envcrew init --hook
```

What this does (100% offline):
- Detects your default SSH public key (`~/.ssh/id_ed25519.pub` or `~/.ssh/id_rsa.pub`), creates `.envcrew.toml` with a freshly generated 26-character random `repo_id`, and seeds your key's `SHA256:...` fingerprint and `repo_id` into your local out-of-repo trust store (`<CONFIG_DIR>/envcrew/trusted.toml`, `0600` on Unix). *(If you don't have a default SSH key, `envcrew` prompts you to enter a `.pub` path or public key, or you can pass `--key <PATH>`.)*
- Updates `.gitignore` so plaintext `.env` and `.env.*` files are never accidentally committed (while allowing `.env.enc` and `.env.example`). In `.gitignore` the last matching rule wins, so if other rules cancel these patterns, `init` moves them to the end. Put a deliberate exception such as `!.env.test` after them; `init` keeps it there and warns about it.
- Installs `.git/hooks/pre-commit` (`--hook`) to block any accidental `git commit` containing a staged plaintext `.env` file (covering non-ASCII paths, case-insensitive `.ENV`, `git mv` renames, and checking that staged `.env*.enc` files are complete `age` armor and that staged `.env*.example` files contain no values), and runs `envcrew scan --staged` as a non-blocking warning when `envcrew` is on `PATH` (printing a single skip notice otherwise). Re-running `envcrew init --hook` idempotently upgrades older hooks. It also works in a subfolder of the repository and in a `git worktree`, which shares the hook of its main repository.

### Step 2 — Add your teammates using their GitHub usernames

> **Important:** You do **NOT** need to pull code from your teammate or ask them to send you any key file! As long as your teammate has uploaded their SSH public key to GitHub (see [Step 1C](#step-1c--upload-your-public-key-to-github-so-teammates-can-add-you-with-username)), you simply run `envcrew add @git-teammate-username` on your own machine.

```bash
# Syntax:
envcrew add @git-teammate-username

# Example:
envcrew add @sarah
```

Example terminal output:
```text
Candidate recipient key(s) for environment `dev`:
  [1] ssh-ed25519  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIORy...zkLzTN5 sarah@laptop  (SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY)
Add recipient(s) to environment 'dev'? [y/N]: y
added: Pinned recipient `sarah` (SHA256:k6JRHUj5Qrod+jRXeETD/Wlj03IXltY7rs5B8+iwOgY) in environment `dev`.
Run 'envcrew lock' to re-encrypt secrets for the newly added recipient(s).
```

**How to verify the fingerprint (recommended for high-trust teams):**
Ask Sarah to run `ssh-keygen -lf ~/.ssh/id_ed25519.pub` and confirm her `SHA256:...` matches what `envcrew` printed before typing `y`. Once confirmed, `envcrew` pins the exact public key into `.envcrew.toml`, records her approved fingerprint in your local `<CONFIG_DIR>/envcrew/trusted.toml`, and never needs to contact GitHub again.

Repeat `envcrew add @<username>` for each teammate.

### Step 3 — Create your `.env` and encrypt it with `envcrew lock`

Make sure your local `.env` has your real development secrets:

```dotenv
# Database
DATABASE_URL=postgres://dev:super_secret_pw@localhost:5432/myapp
export STRIPE_KEY="sk_test_123456" # test mode key
```

Now run:
```bash
envcrew lock
```

What this does (100% offline):
- Prints every recipient alias and `SHA256:...` fingerprint being encrypted to, and audits both `(alias, fingerprint)` bindings and `(file, encrypted)` paths against your local out-of-repo trust store (`<CONFIG_DIR>/envcrew/trusted.toml` v2, overridable via `ENVCREW_CONFIG_DIR`, which must be an absolute path).
  - **New recipients:** Warns on `stderr` and prompts `[y/N]`.
  - **Swapped key (`KEY CHANGED`):** Prints a red `KEY CHANGED` diff (`was` vs `now`) and requires you to type the exact `<alias>` verbatim before encrypting.
  - **Externally removed recipients / changed paths:** Warns against silent self-lockout (`Removed`) or path changes and prompts `[y/N]` (acknowledged by `--yes`).
  - **Automation note:** `--yes` / `-y` **never** auto-approves `New` or `KEY CHANGED` fingerprints—in non-interactive scripts, either pre-seed trust with `envcrew trust --env <env> --yes` (for non-`KeyChanged` fresh clones) or pass explicit `--trust-fingerprint <SHA256:...>` flags to `envcrew lock`.
- Encrypts `.env` for everyone listed under `[env.dev]` in `.envcrew.toml` and writes ASCII-armored `.env.enc`.
- Automatically generates `.env.example` with all full-line prose comments, blank lines, `export` prefixes, and key ordering preserved—while **scrubbing every secret value**, scrubbing commented-out assignments (`# OLD_KEY=secret` -> `# OLD_KEY=`), and stripping inline `# comments` on variable assignments by default so historical credentials never leak:
  ```dotenv
  # Database
  DATABASE_URL=
  export STRIPE_KEY=
  ```
  *(Need to retain safe descriptive inline `# comments` in `.env.example`? Run `envcrew lock --keep-inline-comments`. If a kept full-line prose comment matches a known credential prefix like `sk_live_` or `ghp_`, `envcrew lock` prints a line-number-only warning on `stderr` without echoing any secret text. To drop prose comments entirely, run `envcrew lock --strip-comments` or set `strict_example = true` under `[env.dev]`; only section headers starting with `# ---` or `## ` are kept. If `strict_example` is later turned off, `lock` asks before it writes your comments.)*

### Step 4 — Commit and push the safe files to Git

```bash
git add .envcrew.toml .env.enc .env.example .gitignore
git commit -m "chore: set up envcrew encrypted dev secrets"
git push
```

> **Check:** `.env` is ignored by `.gitignore` and blocked by the pre-commit hook. Only `.env.enc` (encrypted), `.env.example` (no values), and `.envcrew.toml` (public keys only) go into Git.

### Step 5 — (Recommended) Protect `.envcrew.toml`, `.env*.enc` & `.gitignore` with `.github/CODEOWNERS`

For defense-in-depth alongside every developer's local `trusted.toml` check during `envcrew lock` and `envcrew unlock`, protect `.envcrew.toml`, encrypted `.env*.enc` envelopes, `.env*.enc.sig` detached signatures, `.gitignore`, and `.github/` workflows in `.github/CODEOWNERS`—and always run automated production `envcrew unlock --env prod --force` deployments exclusively from reviewed, protected branches or signed release tags:

```text
# .github/CODEOWNERS
/.envcrew.toml      @your-org/security-leads
/.env*.enc          @your-org/security-leads
**/.env*.enc        @your-org/security-leads
/.env*.enc.sig      @your-org/security-leads
**/.env*.enc.sig    @your-org/security-leads
/.gitignore         @your-org/security-leads
**/.gitignore       @your-org/security-leads
/.github/           @your-org/security-leads
```

This ensures unauthorized PRs cannot silently swap recipient keys, alter `.envcrew.toml` target paths, weaken `.gitignore`, or tamper with deployment workflows without explicit security-lead review.

---

## 4. Teammate Onboarding: Cloning & Unlocking Secrets

Once the Tech Lead has pushed `.envcrew.toml` and `.env.enc` to Git:

### Step 1 — Install `envcrew` and pull the repo

Install the `envcrew` binary (see [README Installation](../README.md#installation)), then:

```bash
git clone https://github.com/your-org/your-project.git
cd your-project
# Or if you already cloned the repo:
git pull
```

### Step 2 — Unlock `.env.enc` into your local `.env`

- **If the Tech Lead added you with your GitHub username (`@you`)** and that key is your default SSH key on this machine (`~/.ssh/id_ed25519` or `~/.ssh/id_rsa`), just run:
  ```bash
  envcrew unlock
  ```
- **If the Tech Lead pinned a specific custom key for you** (or your GitHub SSH key is saved at a non-default path like `~/.ssh/id_ed25519_work`), unlock using that exact matching private key:
  ```bash
  envcrew unlock -i ~/.ssh/id_ed25519_work
  ```

What happens:
1. If you already have pinned `(file, encrypted)` paths in your local `<CONFIG_DIR>/envcrew/trusted.toml` for this repo and environment, `envcrew unlock` checks that `.envcrew.toml` still matches them before touching disk (and refuses `--force` if paths diverged—inspect `.envcrew.toml` and run `envcrew trust --env <env>` if an authorized path change occurred; fresh clones or stateless CI runners without prior `trusted.toml` state proceed cleanly).
2. `envcrew` finds your private key locally (if it has a passphrase, it prompts you securely with hidden input and wipes the passphrase from memory on drop).
3. Decrypts `.env.enc` into a `zeroize::Zeroizing` memory buffer and writes `.env` atomically via `.env.envcrew-tmp-<pid>-<n>` (`create_new`, `sync_all`, `rename`, refusing symlinks) with `0600` (`rw-------`) permissions on Linux/macOS.
4. You are ready to run your app!

### Step 3 — Inspect or approve local trust on a fresh clone (`envcrew trust`, 100% offline)

When you clone an existing repository and want to audit or approve its `.envcrew.toml` recipients and paths locally before your first `envcrew lock`:

```bash
# Audit current .envcrew.toml against local trusted.toml (exits 1 if unapproved changes exist):
envcrew trust --status

# Review recipients & paths and approve them locally (prompts [y/N], or typed <alias> on KEY CHANGED):
envcrew trust

# Revoke trust for a specific alias locally:
envcrew trust --revoke sarah
```

Revoking uses the key recorded on your machine, not the one in `.envcrew.toml`. If other aliases share that key, it can no longer sign for any of them.

### Step 4 — (Optional) Install the pre-commit hook on your machine

Git hooks aren't cloned automatically by Git. To get the same plaintext `.env` commit protection locally, run:

```bash
envcrew init --hook
```

Because `.envcrew.toml` already exists, `envcrew init --hook` is safe and idempotent—it keeps all existing recipients untouched and simply installs `.git/hooks/pre-commit` on your machine.

---

## 5. Day-to-Day Team Workflow

### When YOU add or change a secret in `.env`

```bash
# 1. Edit your local .env
# 2. Re-encrypt .env.enc and auto-sync .env.example
envcrew lock

# 3. Verify keys are in sync (optional)
envcrew check

# 4. Commit and push the updated encrypted file + example
git add .env.enc .env.example
git commit -m "chore: add REDIS_URL to dev secrets"
git push
```

### When a TEAMMATE pushes updated secrets

```bash
git pull
envcrew unlock
```

- If your local `.env` is identical to the decrypted file, `envcrew` says it's already up to date.
- If your local `.env` differs, `envcrew` warns you and asks `Overwrite .env? [y/N]:` before replacing it (pass `--force` to skip the prompt).

### Keeping your own database password (`local_keys`)

If your framework reads only `.env` (Laravel, plain `dotenv`), list the variables that differ per developer:

```toml
[env.dev]
file = ".env"
encrypted = ".env.enc"
example = ".env.example"
recipients = ["aman", "sarah"]
local_keys = ["DB_HOST", "DB_USERNAME", "DB_PASSWORD"]
```

1. The person who adds the list runs `envcrew lock` and commits `.envcrew.toml`, `.env.enc` and `.env.example`.
2. Teammates run `git pull`, then `envcrew unlock`. Shared values are updated, and each person's own `DB_*` lines stay as they are.
3. On a fresh clone the local variables are created empty. Fill in the ones named in the note.

Changing only a local value never triggers the overwrite prompt. If your existing `.env` has a syntax error, `unlock` stops, even with `--force`, instead of losing your local values. `local_keys` is refused on production environments. Values committed before a key was listed remain in the Git history, so rotate them if they matter.

### Checking for missing/extra keys (`envcrew check`)

```bash
envcrew check        # Colored diff locally
envcrew check --ci   # Plain output for CI pipelines; exits 1 on drift
```

`envcrew check` compares **key names only** between `.env.example` and `.env` (handling both Unix LF and Windows CRLF cleanly) and **never prints secret values**.

### Scanning code for hardcoded secrets (`envcrew scan`)

```bash
envcrew scan                # Scan tracked files using all environments in .envcrew.toml
envcrew scan --env prod     # Limit known values/names to `prod`
envcrew scan --staged       # Scan only staged paths from the Git index
envcrew scan --ci           # Plain output without ANSI colors, one finding per line
```

`envcrew scan` is read-only, 100% offline, and **warning-only** (it exits `0` even when findings exist, and never prints secret values). It checks four things:
1. Exact values from your local plaintext `.env*` files (skipping short/low-variety literals, common words like `localhost`/`true`, and `local_keys`).
2. Variable names from `.env*.example` / `.env*` assigned a non-placeholder literal in source/config files.
3. Suspicious variable names (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `CREDENTIAL`, `PRIVATE`, etc.) assigned a literal.
4. Built-in high-confidence formats (Stripe, AWS, GitHub, Slack, Google API keys, PEM private key blocks).

To suppress a false alarm on a specific line, add `envcrew:allow` in a comment on that line. To skip files or folders such as test fixtures, add `.gitignore`-style patterns to `.envcrewscanignore` at the repository root. If you installed the pre-commit hook with `envcrew init --hook` (or re-ran it to upgrade an older hook), Git runs `envcrew scan --staged` automatically on commit as a non-blocking warning when `envcrew` is on `PATH` (or prints a single skip notice when it is not). For full Git commit history scanning and broad generic rule libraries, pair `envcrew scan` with a dedicated scanner such as Gitleaks in CI.

---

## 6. Managing Multiple Environments (`dev`, `staging`, `prod`)

Every environment has its own plaintext file, ciphertext file, and recipient list—so you can give everyone access to `dev` while restricting `prod` to leads and CI.

| Environment | Plaintext File | Encrypted File | Example File |
| :--- | :--- | :--- | :--- |
| `dev` *(default)* | `.env` | `.env.enc` | `.env.example` |
| `staging` | `.env.staging` | `.env.staging.enc` | `.env.staging.example` *(optional)* |
| `prod` | `.env.prod` | `.env.prod.enc` | `.env.prod.example` *(optional)* |

**Example: setting up `prod` for only one developer and a CI/CD bot:**

```bash
# Add the team lead to `prod` by their GitHub username:
envcrew add @git-teamlead-username --env prod
# Example:
envcrew add @amanullah01 --env prod

# Optional: add a native `age` public key (generated with `age-keygen`) for your CI/CD pipeline:
envcrew add <age1-public-key> --env prod --name prod-ci

# Create .env.prod locally, then encrypt it:
envcrew lock --env prod

# Commit only the encrypted file & updated config:
git add .envcrew.toml .env.prod.enc
git commit -m "chore: add encrypted prod environment"
```

Teammates who are only in `[env.dev]` cannot decrypt `.env.prod.enc`.

### Signing production secrets (recommended for servers)

Anyone who can push to the repository knows `prod`'s public keys and could encrypt their own `.env.prod.enc`. Signing lets the server reject it:

1. In a fresh repository, `envcrew init --env prod` (without `--yes`) automatically offers `[y/N]` to enable `sign = true` when using an `ssh-ed25519` key (`--yes` leaves signing off). In a repository created before signing existed, run `envcrew init --env prod --hook` once so Git tracks `.enc.sig` files.
2. Lock with your `ssh-ed25519` key and commit both files:
   ```bash
   envcrew lock --env prod --sign        # add -i <key> if it is not ~/.ssh/id_ed25519
   git add .env.prod.enc .env.prod.enc.sig
   ```
   Add `sign = true` under `[env.prod]` to sign every time without the flag.
   *(If a production environment is locked or unlocked without a signature—matched on either the environment name or filenames like `.env.prod`—`envcrew` prints a non-fatal `stderr` warning. Teams that intentionally skip signing on a machine can silence it there with `envcrew trust --env prod --allow-unsigned`.)*
3. On the server, pin who may sign (which also records the repository's `repo_id` outside the repository):
   ```bash
   envcrew trust --env prod --require-signature --allow-signer aman
   envcrew trust --env prod --status
   ```
   For stateless CI, set `ENVCREW_ALLOWED_SIGNERS` (comma-separated `SHA256:...` values from `ssh-keygen -lf key.pub`), `ENVCREW_REPO_ID` (the `repo_id` in `.envcrew.toml`), and `ENVCREW_MIN_VERSION` (for example `1`, bumping as new signed versions roll out), or pass `--verify-signer <SHA256:...>`. If `file` in `.envcrew.toml` is not the default `.env.prod`, also pass `--file <PATH>`.

Your own machine also remembers: after you sign or verify an environment once, it requires signatures for it. Then:

- **New teammate who signs:** `envcrew trust --env prod --allow-signer <alias>`. Approving them as a recipient is not enough.
- **A signer rotates their key:** approving the new key stops the old one from signing. Allow the new one with `--allow-signer <alias>`.
- **Your team stops signing on purpose:** `envcrew trust --env prod --allow-unsigned`.

When `.envcrew.toml` has a `repo_id`, signatures use the `envcrew-v2:<repo-id>:<env>:<n>` format:

- **Cross-repository replay is blocked:** `.envcrew.toml`'s `repo_id` must match your local `trusted.toml` (or `ENVCREW_REPO_ID` in CI). Legacy `envcrew-v1:<env>` signatures are refused once a `repo_id` is saved/set.
- **Forks and template copies:** a fork or template copy starts with the original repository's `repo_id`. Run `envcrew init --new-repo-id` to generate a fresh ID (changing only `repo_id`), confirm it on every machine with `envcrew trust`, set the new `ENVCREW_REPO_ID` in CI, and re-sign encrypted files with `envcrew lock --env <ENV> --sign`.
- **Rollback and branch-collision protection:** `trusted.toml` remembers the highest verified `<n>` and ciphertext SHA-256 per environment, refusing older versions and same-version differing ciphertexts before decryption. `lock --sign` automatically signs with `max(local_verified, current_sig) + 1`.
- **Recovering older values from Git history:** to revert values permanently, unlock/copy them and re-lock (`envcrew lock --env prod --sign`), which assigns a higher `<n>`. To inspect or recover an older signed commit once without lowering your machine's remembered version, run interactively (without `--force` or CI):
  ```bash
  envcrew unlock --env prod --allow-older
  ```
- **Resetting a mistakenly high version:** if a broken or untrusted signer created a very high version (note `u64::MAX` is always refused), verify the legitimate current signed file and reset your local remembered version interactively:
  ```bash
  envcrew trust --reset-version --env prod
  ```
  In stateless CI, update `ENVCREW_MIN_VERSION` to the new floor.

---

## 7. Offboarding a Teammate Safely

When someone leaves the team or should no longer have access:

```bash
# Remove from a single environment:
envcrew remove sarah --env prod

# Or remove from ALL environments and [recipients]:
envcrew remove sarah --all
```

Then immediately do **both** of the following:
1. **Rotate all sensitive credentials** Sarah previously had access to (API keys, DB passwords, tokens) in `.env` / `.env.prod`. `envcrew remove` lists the variable names of each environment she could read, without their values. It reads them from your local `.env` file, or the example file set in `.envcrew.toml`, and leaves out `local_keys`. Older versions in Git history may contain variables that are gone now; check `git log -p` on the example file if you are unsure.
2. **Re-encrypt and push.** Run every `envcrew lock` command that `envcrew remove` prints; with `--all` there can be one per environment. For `dev`:
   ```bash
   envcrew lock
   git add .envcrew.toml .env.enc .env.example
   git commit -m "chore: revoke sarah and rotate dev secrets"
   git push
   ```

> **Why rotation is mandatory:** `envcrew remove` + `envcrew lock` prevents Sarah from decrypting *new* commits, but she can still decrypt *historical* `.env.enc` commits already in Git history. Rotating the actual credentials neutralizes old commits.

### Replacing a teammate's key

`envcrew add --name sarah` refuses a new key while `sarah` still has the old one. Remove the alias first, then add the new key to each environment they need:

```bash
envcrew remove sarah --all
envcrew add ./sarah_new.pub --name sarah
envcrew add ./sarah_new.pub --name sarah --env prod
envcrew lock
envcrew lock --env prod
```

On another machine that still trusts the old key, `envcrew add` stops with `KEY CHANGED`. Check the new fingerprint, run `envcrew trust --env <ENV> --revoke sarah`, and try again.

If they sign files, also run `envcrew trust --env <ENV> --allow-signer sarah`.

---

## 8. Using `envcrew` in CI/CD (Native `age` Key)

For CI/CD pipelines (GitHub Actions, GitLab CI, etc.), use a dedicated native `age` key instead of a personal SSH key:

1. Generate a CI key locally:
   ```bash
   age-keygen -o ci-key.txt
   ```
2. Pin the `age1...` **public** key into `.envcrew.toml` and re-lock:
   ```bash
   envcrew add age1... --env prod --name prod-ci
   envcrew lock --env prod
   ```
3. Store the contents of `ci-key.txt` (`AGE-SECRET-KEY-1...`) as an encrypted CI secret (e.g., GitHub Actions secret `ENVCREW_AGE_KEY`), then delete the local `ci-key.txt`.
4. Decrypt in your workflow (for signed environments, also set `ENVCREW_ALLOWED_SIGNERS`, `ENVCREW_REPO_ID`, and `ENVCREW_MIN_VERSION` from CI variables so stateless runners reject cross-repo replays and rollbacks):
   ```yaml
   - name: Decrypt prod secrets
     env:
       ENVCREW_IDENTITY: ${{ runner.temp }}/envcrew-key.txt
       ENVCREW_ALLOWED_SIGNERS: ${{ vars.ENVCREW_ALLOWED_SIGNERS }}
       ENVCREW_REPO_ID: ${{ vars.ENVCREW_REPO_ID }}
       ENVCREW_MIN_VERSION: ${{ vars.ENVCREW_MIN_VERSION }}
     run: |
       printf '%s\n' "${{ secrets.ENVCREW_AGE_KEY }}" > "$ENVCREW_IDENTITY"
       envcrew unlock --env prod --force

   - name: Check .env.example drift
     run: envcrew check --ci
   ```

---

## 9. Troubleshooting & Common Mistakes

| Error / Situation | Cause | Fix |
| :--- | :--- | :--- |
| `decryption failed: no matching identity or incorrect passphrase` | Either your public key wasn't pinned before the last `envcrew lock`, you typed the wrong passphrase, or `envcrew` picked a different SSH key than the one on GitHub. | 1) Run `envcrew unlock -i ~/.ssh/<your-matching-key>`.<br>2) Confirm your alias is in `[env.<name>].recipients` in `.envcrew.toml`.<br>3) Ask a teammate who can unlock to run `envcrew add @you && envcrew lock` and push. |
| `no private key identity found` | No key exists at `~/.ssh/id_ed25519`, `~/.ssh/id_rsa`, or `<CONFIG_DIR>/envcrew/key.txt`. | Pass `-i <path-to-private-key>`, set `ENVCREW_IDENTITY`, or generate a key (see [Section 1](#1-before-you-start-check-or-generate-an-ssh-key)). |
| `GitHub refused to return keys for @user (HTTP 429)` (or `403`) | GitHub is probably limiting requests from your network. | Wait a few minutes and try again, or ask your teammate for their `.pub` file and run `envcrew add path/to/key.pub`. |
| `envcrew add @user` skips a key (`ecdsa-*` or `sk-*`) | GitHub account only has ECDSA or hardware-backed `sk-*` keys, which `age` SSH encryption does not support. | Generate an `ssh-ed25519` key (`ssh-keygen -t ed25519`) and add it to GitHub, or use a native `age` key. |
| ``found `.envlock.toml`, but `envlock` is now `envcrew` `` | The repository was set up with the old `envlock` version. | Follow [Upgrading from `envlock`](#10-upgrading-from-envlock). |
| `... needs a newer envcrew` or `signature uses format v2, made by a newer envcrew` | A teammate used a newer `envcrew` version, which changed the format of `.envcrew.toml`, `trusted.toml` or the signature. Nothing was decrypted or changed. | Follow [Upgrading to a New Version](#12-upgrading-to-a-new-version). If nobody on your team upgraded, treat the file as untrusted and ask who changed it. |
| `failed to parse .envcrew.toml at line ...` | The file has a syntax error, or a setting that is misspelled or in the wrong section. | Fix the line shown. `sign`, `local_keys` and `strict_example` belong in `[env.<name>]`. |
| `.envcrew.toml is a symlink` or `refusing to ... through symlink` | `envcrew` does not read or write its files through links, because a link can point outside the repository. | Replace the link with the file itself. |
| `ENVCREW_CONFIG_DIR must be an absolute path` | A relative folder would put your local trust store inside the project, where a commit could change it. | Set an absolute path. See [Upgrading to `0.6.0`](#upgrading-to-060). |
| `another envcrew process is using the trust store` | Another `envcrew` command kept the trust store locked for more than 10 seconds. | Wait for it to finish, or stop it if it hangs, then try again. Do not delete `trusted.toml.lock`; it stays there and is harmless. |
| `.envcrew.toml changed while envcrew lock was running` (or `trust`) | Another command, such as `envcrew remove` or a `git pull`, changed the recipients while `lock` or `trust` waited for your answer, so the answer may be about the wrong people. | Run the command again and answer for the current recipients. Nothing was encrypted or trusted. |
| `cannot create the lock for .envcrew.toml` | `envcrew init`, `add` and `remove` keep a small lock file in your local config folder, and it cannot be written there. | Make the folder in the message writable, or set `ENVCREW_CONFIG_DIR` to a writable absolute folder. Nothing was changed. |
| `another envcrew process is changing .envcrew.toml` | Another `envcrew init`, `add` or `remove` in the same project held its lock for more than 10 seconds. | Wait for it to finish, or stop it if it hangs, then try again. Nothing was changed. The `config-*.lock` files next to `trusted.toml` stay there and are harmless. |
| `envcrew init` says no local SSH key found | You don't have `~/.ssh/id_ed25519.pub` or `id_rsa.pub` yet. | Generate one with `ssh-keygen -t ed25519`, or pass `--key <path-or-key>` explicitly. |
| `the pre-commit hook does not protect this repository yet: core.hooksPath in ...` | Husky or another tool told Git to run hooks from a different folder, so Git ignores `.git/hooks/pre-commit`. | Add the line that `envcrew` prints to your own `pre-commit` hook (with Husky: `.husky/pre-commit`), then run `envcrew init --hook` again to check it. The line does nothing for teammates who have not installed the hook. `envcrew` reads the repository, global and `/etc/gitconfig` settings; it does not see a system file in another place or settings from environment variables. |
| `git commit` blocked by `envcrew` pre-commit hook | A plaintext `.env`/`.ENV` or `.env.*` file (including renames or non-ASCII paths) was staged, a staged `.env*.enc` file is not complete `age` armor, or a staged `.env*.example` file contains a value. | Unstage it with `git reset HEAD -- <file>`, run `envcrew lock`, and stage the encrypted `.env*.enc` + `.env*.example` instead. For a hand-written example file, empty the values (`KEY=`); defaults can go in a comment. Run `envcrew init --hook` to upgrade older hooks. |
| `plaintext file ... is not ignored: the rule ... lets Git track it` | A `!` rule, often in a nested `.gitignore`, includes the plaintext file again, so `git add` would pick it up. | Remove the named rule from the named file. `envcrew init` does not change such rules. |
| `.gitignore in ... does not protect plaintext .env ...` | The Git repository that contains the project, even if it starts in a parent folder, would let Git track the plaintext file. | Run `envcrew init` in the folder with `.envcrew.toml`. |
| `plaintext file ... is in the separate Git repository ...` | The plaintext file is inside another repository, such as a submodule, with its own rules. | Add the patterns named in the message to that repository's `.gitignore`. |
| `... is larger than 1 MiB; Git skips very large ignore files ...` | An ignore file is far larger than any real one. Git may apply none of its rules, and it could be meant to slow down `envcrew`. | Check `git log -p` for that file and remove the excess. |
| `invalid local_keys for environment ...` | The list is on a production environment (by its name, or by a file name such as `.env.prod`), repeats a name, has more than 200 entries, or contains something other than a variable name. | Fix `local_keys` in `.envcrew.toml`. List names only, never `KEY=value`. |
| `the comment after the value names a local_keys variable` | The comment could hold your own value, and it would be shared with the line. | Remove the comment, or move it to its own line. `lock` never shares a full-line comment that names a local key. |
| `contains an invisible line separator` | The file has a U+2028 or U+2029 character, often from copied text. Some loaders end a line there, which can hide a local value. | Delete the character on the line shown. |
| `value opens a backtick quote that does not close on the same line` | Loaders disagree on where such a value ends. | Put the value in single or double quotes. |
| `ignoring shared values for ...` or `refusing to unlock ...: the signed file has shared values for ...` | `.env*.enc` still holds a value for a key listed in `local_keys`. Either the list changed and nobody locked again, or someone edited `.envcrew.toml` to hide a shared value. | Check `git log -p .envcrew.toml`. If the change is intended, run `envcrew lock` again (with `--sign` for signed environments). |
| `no longer in local_keys for ...` | `.envcrew.toml` stopped listing a key that was local on your machine, so `lock` would send your own value to every recipient. | Check `git log -p .envcrew.toml`. If the change is wrong, restore the key. If it is right, put the shared value in `.env` first, then confirm, or run `envcrew trust --env <env>` for scripts. |
| `cannot keep your local_keys values` | Your existing `.env` has a syntax error on the line shown, or is not UTF-8. Nothing was changed. | Fix that line, or move the file away and copy your own values back after `envcrew unlock`. |
| `envcrew check` exits `1` with drift | You added/removed a key in `.env` without updating `.env.example` (or vice versa). | Run `envcrew lock` to sync `.env.example` from `.env`, or add the missing key to your local `.env`. |
| `target returned N compatible public keys; ...` | You passed `--yes` to `envcrew add` on a `@user` or `.pub` target with multiple keys. | Re-run interactively (`envcrew add @user`) to pick specific indices (`1`, `1,2`, `all`), or pass `envcrew add @user --yes --all-keys` to pin every compatible key intentionally. |
| `aborted — untrusted/new recipient(s) in .envcrew.toml...` or `KEY CHANGED` | `.envcrew.toml` contains a newly added recipient or a rotated/swapped key under an existing alias whose `SHA256:...` fingerprint is not approved in your local `<CONFIG_DIR>/envcrew/trusted.toml` v2 (note: `--yes` never auto-approves `New` or `KEY CHANGED` fingerprints). | 1) Inspect `git log -p .envcrew.toml` and verify the printed `SHA256:...` fingerprint (`was` vs `now`) with your teammate out-of-band.<br>2) Run `envcrew lock` (or `envcrew trust --env <env>`) interactively—type `y` for new recipients, or type the exact `<alias>` to confirm a `KEY CHANGED` rotation.<br>3) For trusted non-interactive pipelines, pass `--trust-fingerprint <SHA256:...>` to `envcrew lock --yes`, or seed a fresh clone with `envcrew trust --env <env> --yes` (for non-`KeyChanged` setups). |
| `recipient(s) previously trusted ... were externally removed` | A previously trusted recipient alias was removed from `.envcrew.toml` outside `envcrew remove`, which could silently lock out a lead/CI key on re-encryption. | Inspect `git log -p .envcrew.toml`. If intentional, confirm `[y/N]` interactively (or pass `--yes` to `envcrew lock`) and consider `envcrew trust --revoke <alias>`. |
| `refusing to unlock ... because .envcrew.toml paths diverged from locally pinned paths` | `.envcrew.toml` changed `file` or `encrypted` paths relative to what was previously pinned in your local `trusted.toml` v2 (`envcrew unlock --force` blocks silent path hijacking). | Inspect `git diff .envcrew.toml` to verify the path change is legitimate, then run `envcrew trust --env <env>` (or confirm interactively without `--force`). |
| `.envcrew.toml` lists or listed a key for an alias, `but your local trust store binds ...` | `.envcrew.toml` and your machine disagree about whose key this is. Someone may have swapped keys. | Do not remove the other alias yet. Run `git log -p .envcrew.toml` to see who changed the key, and ask the owner for the fingerprint. Correct the key if it is wrong, then run `envcrew lock`. |
| `check whose key it is before you revoke it` | `.envcrew.toml` listed a key for the alias you removed or revoked, but your machine trusts that key for someone else. Someone may have swapped keys. | Run `git log -p .envcrew.toml` to see who changed the key, and ask its owner for the fingerprint. Revoke it only if it should really not be trusted: `envcrew trust --env=<env> --revoke=<SHA256:...>`. |
| `.envcrew.toml still lists ... as a recipient of ...` | `envcrew remove` was refused because the environment is gone from `.envcrew.toml`, but the alias is a recipient of others. The environment may have been renamed. | If it was, run `envcrew remove <ALIAS> --env=<new name>`, then `envcrew lock --env=<new name>`. |
| `these keys can still sign ..., but your local trust store has no recipient for them` | `envcrew remove` or `envcrew trust --revoke` found signers that were allowed by fingerprint only, such as a CI key. One could belong to the person you removed. | Compare the listed fingerprints with the keys you know. Revoke any that should not sign: `envcrew trust --env=<env> --revoke=<SHA256:...>`. |
| `these keys are still trusted recipients of ..., but your local trust store has no alias for them` | Your trust store still has records from an old version, which name no alias. One could belong to the person you removed. | Compare the listed fingerprints with the keys you know, and revoke any that should not be trusted with the same command. |
| `a signature is required but ... is missing` or `not an allowed signer` | Your local policy (or `ENVCREW_ALLOWED_SIGNERS`) requires a signature this file does not have. It may be an unsigned lock, or a forged file. | Check `git log -p -- .env*.enc*`. If the change is legitimate, have an allowed signer run `envcrew lock --env <env> --sign`, or allow the signer with `envcrew trust --env <env> --allow-signer <ALIAS_OR_FP>`. |
| `signature does not match the ciphertext` | `.env*.enc` and `.env*.enc.sig` come from different locks, usually because only one was committed. | Re-lock with `--sign` and commit both files together. |
| `refusing legacy v1 signature` or `signature repository ID ... does not match` | Your machine (`trusted.toml`) or CI (`ENVCREW_REPO_ID`) expects a different `repo_id` or `envcrew-v2` signature, or `.envcrew.toml`'s `repo_id` was changed without re-signing. | Check `git log -p .envcrew.toml`. For an intended `repo_id` change (such as `envcrew init --new-repo-id`), confirm with `envcrew trust --env <env>`, update `ENVCREW_REPO_ID` in CI, and re-sign with `envcrew lock --env <env> --sign`. |
| `REPO ID CHANGED` or `REPO ID REMOVED` in `envcrew trust` | `.envcrew.toml`'s `repo_id` changed or was removed relative to `trusted.toml` (`--yes` never approves this). | Inspect `git log -p .envcrew.toml`. If intentional, run `envcrew trust --env <env>` interactively and type the required ID verbatim. |
| `signature version ... is older than remembered version` or `... < ENVCREW_MIN_VERSION` | An older `.env*.enc` + `.sig` pair was checked out or replayed (possible rollback). | Check `git log -p -- .env*.enc*`. To restore old values permanently, lock them again (`envcrew lock --sign`). To recover old values once interactively, run `envcrew unlock --env <env> --allow-older` (without `--force` or CI). If the stored version is mistakenly high, run `envcrew trust --reset-version --env <env>` (and update `ENVCREW_MIN_VERSION` in CI). |
| `signature version ... matches the remembered version, but the ciphertext differs` | Two branches signed the same version `<n>` with different contents (branch-collision equivocation). `--allow-older` does not bypass this. | Check `git log` for the conflicting signed commit. Merge/reconcile the plaintext values and run `envcrew lock --env <env> --sign` so the new file gets a higher version. |
| `--allow-older cannot be used in CI` / `requires an interactive terminal` / `cannot combine --allow-older with --force` | `--allow-older` is strictly interactive and never lowers the stored minimum version. | Run `envcrew unlock --allow-older` from an interactive local terminal without `--force`, or re-lock the desired values so `<n>` advances. |
| `cannot sign ... requires an ssh-ed25519 private key` | Signing found an `ssh-rsa` or `age` key. | Pass `-i <path to an ssh-ed25519 key>`; it must be a recipient of the environment. |
| `... uses ..., not the expected ...` | `.envcrew.toml` names a plaintext file other than the default path, and this machine has no pinned path to compare with. | Check `git log -p .envcrew.toml`. If the path is right, pass `--file <PATH>`. |
| `... requires signatures, but that directory is now a link to this one` | The project folder was replaced by a symlink since you set the signature policy. This can be an attempt to bypass it. | Check `git log` for the rename. If it is intended, set the policy again in the new folder with `envcrew trust --require-signature --allow-signer <SHA256:...>`, using a fingerprint you got from the signer. |
| `... in the same Git repository requires signatures, but this directory has no signer policy` | Another project in this repository is signed, and this one was never set up. A push that swaps folders looks the same. | If you expected a policy here, check `git log` first. Otherwise set one with `envcrew trust --require-signature --allow-signer <ALIAS_OR_FP>`, or run `envcrew trust --env <env> --allow-unsigned` if this project is unsigned on purpose. |
| `refusing to sign ... is tracked by Git` | The plaintext `.env` file was committed, by accident or by someone who wants you to sign their values. `git pull` replaces your ignored copy with the committed one. | 1) Run `git log -- <file>` to see who added it.<br>2) Run `git rm --cached <file>` and commit. The suspect values are still in the file.<br>3) Run `envcrew unlock --env <env>` to restore your last locked values, then redo any later edits. If nothing was locked yet, check every value by hand.<br>4) Lock again.<br>5) Rotate any real secrets that were committed; they stay in the Git history. |
| `warning: plaintext ... is tracked by Git` | Same cause, shown by `unlock` and unsigned `lock`, which still work. | Follow the steps above. |
| `failed to read the Git index` | `lock --sign` could not check whether the file is tracked. | Run `git status`; if Git reports a damaged index too, repair it first. |

---

## 10. Upgrading from `envlock`

`envcrew` was called `envlock` up to version `0.3.0`. Those versions get no more updates or security fixes.

`envcrew` does not read `.envlock.toml`, `ENVLOCK_*` variables, or the old local trust store, and stops with a link to this page when it finds an old config. Your existing `.env*.enc` files still open.

**One person, once per repository:**

1. While you still have the old version, run `envlock unlock --env <ENV>` for each environment so your local values are current. This also checks old signatures, which `envcrew` does not accept.
2. [Install `envcrew`](../README.md#installation) and rename the config:

   ```bash
   git mv .envlock.toml .envcrew.toml
   envcrew init --hook
   ```

3. For each environment, check every fingerprint, then lock again:

   ```bash
   envcrew trust --env dev
   envcrew lock --env dev          # add --sign if the environment is signed
   ```

4. Commit `.envcrew.toml` and the updated `.env*.enc`, `.env*.enc.sig` and `.env*.example` files. Tell your team to switch at the same time, because `envlock` cannot read the renamed config.

**Everyone, on each machine:**

1. Install `envcrew`, pull the change, then run `envcrew init --hook` and `envcrew trust` in each repository. If you required signatures, set that again with `envcrew trust --env <ENV> --require-signature --allow-signer <ALIAS>`.
2. In `.git/hooks/pre-commit`, delete everything from `# >>> envlock pre-commit hook >>>` to `# <<< envlock pre-commit hook <<<`.
3. Rename `ENVLOCK_IDENTITY`, `ENVLOCK_ALLOWED_SIGNERS` and `ENVLOCK_CONFIG_DIR` to `ENVCREW_*` in shells, servers and CI. If you keep a key in `<CONFIG_DIR>/envlock/key.txt`, move it to `<CONFIG_DIR>/envcrew/key.txt`.
4. Delete the old program (`/usr/local/bin/envlock`, `%LOCALAPPDATA%\envlock`, or `cargo uninstall envlock`).

> [!WARNING]
> The `envlock` package on crates.io is a different project by another author. Do not install it expecting this tool.

---

## 11. Uninstalling `envcrew`

1. **Save what you need.** Run `envcrew unlock --env <ENV>` in each repository whose values you still need. Your `.env` files stay on your machine after you uninstall.
2. **Remove the Git hook** in each repository where you ran `envcrew init --hook`. This deletes only the `envcrew` part and keeps a backup in `pre-commit.bak`:

   ```bash
   # Linux, macOS, or Git Bash on Windows
   sed -i.bak '/^# >>> envcrew pre-commit hook >>>/,/^# <<< envcrew pre-commit hook <<</d' .git/hooks/pre-commit
   ```

   Without the hook, Git no longer stops you from committing a plaintext `.env` file. Keep the `.env` rules in `.gitignore`.
3. **Remove the program** with the commands in the [README](../README.md#uninstalling).
4. **Remove local data (optional).** This folder holds the recipients, paths and signers you approved on this machine:

   | System | Folder |
   | :--- | :--- |
   | Linux | `~/.config/envcrew` |
   | macOS | `~/Library/Application Support/envcrew` |
   | Windows | `%APPDATA%\envcrew` |

   If you set `ENVCREW_CONFIG_DIR` or `XDG_CONFIG_HOME`, look for an `envcrew` folder inside that path instead. A relative `XDG_CONFIG_HOME` is ignored.

   > [!WARNING]
   > If the folder contains `key.txt`, that is a **private key**. Back it up first, or you may lose access to secrets locked for it.

Leave `.envcrew.toml`, `.env*.enc`, `.env*.enc.sig` and `.env*.example` in the repository if your team still uses `envcrew`. If you are leaving the team, ask someone to follow [Offboarding a Teammate Safely](#7-offboarding-a-teammate-safely).

---

## 12. Upgrading to a New Version

Run the [install commands](../README.md#installation) again. The new version replaces the old one. The [changelog](../CHANGELOG.md) lists all changes.

### Upgrading to `envcrew-v2`

Repositories created before `repo_id` and `envcrew-v2:<repo-id>:<env>:<n>` signatures remain opt-in and backward-compatible: existing `envcrew-v1:<env>` signatures continue to verify with a warning until a `repo_id` is saved in `trusted.toml` or set in `ENVCREW_REPO_ID`.

To upgrade an existing repository from `envcrew-v1` to repository-bound and rollback-protected `envcrew-v2` signatures:

1. **Upgrade `envcrew` everywhere first.** Every teammate and CI/deployment runner must run this version (or `v0.6.2` just to get the upgrade message; older versions treat `envcrew-v2` signatures as a replay error). Also run `envcrew init --hook` if you have not yet upgraded your pre-commit hook for `.enc.sig`.
2. **Generate a `repo_id` in `.envcrew.toml`:**
   ```bash
   envcrew init --new-repo-id
   ```
   This updates only `repo_id` in `.envcrew.toml`, leaving recipients, environments, and hooks untouched. (Use the same command after forking or copying a template repository.)
3. **Confirm the new `repo_id` locally and re-sign:**
   ```bash
   envcrew trust --env prod
   envcrew lock --env prod --sign
   git add .envcrew.toml .env.prod.enc .env.prod.enc.sig
   git commit -m "chore: upgrade prod secrets to envcrew-v2 signatures"
   git push
   ```
4. **Update teammates and CI:**
   - Teammates run `git pull` and `envcrew trust --env prod` to pin the new `repo_id` locally (if replacing an older `repo_id`, type the new ID verbatim when prompted).
   - In CI/CD, set `ENVCREW_REPO_ID` to the new `repo_id` from `.envcrew.toml` and set `ENVCREW_MIN_VERSION=1` (bumping it as new minimum versions are rolled out).

### Upgrading to `0.6.0`

Encrypted files and signatures do not change, so teammates can upgrade at different times. Check these points first:

1. **Unknown settings.** `.envcrew.toml` stops loading if it has a setting that `envcrew` does not know, such as `sign = true` at the top of the file. The error names the line. Move the setting into the right `[env.<name>]` section or delete it.
2. **Symlink.** If `.envcrew.toml` is a symlink, replace it with the file itself.
3. **Paths.** Rename folders in `.envcrew.toml` paths that end in a dot or space. Environment names cannot start with `envcrew-tmp`.
4. **Relative `ENVCREW_CONFIG_DIR`.** Use an absolute path. Delete the `envcrew` folder that the old setting created in your project. If it contains `key.txt`, that is a **private key**: move it somewhere safe outside the project first. Then run `envcrew trust --env <ENV>` again for each environment. For signed environments, also allow the signers again with `--require-signature --allow-signer <ALIAS_OR_FP>`. A relative `XDG_CONFIG_HOME` is ignored, so the same steps apply.
