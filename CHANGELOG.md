# Changelog

All notable changes to `envcrew` (called `envlock` up to `0.3.0`) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2026-12-28

**Before you upgrade (`envcrew-v2` signatures):** upgrade every teammate and CI runner to this version before adopting `repo_id` and `envcrew-v2` signatures (older versions up to `0.6.1` report a bad-signature replay error on `envcrew-v2`, while `0.6.2` prompts to upgrade). Existing repositories remain opt-in and backward-compatible: repositories without `repo_id` continue accepting `envcrew-v1` signatures with a warning until a `repo_id` is saved locally or set via `ENVCREW_REPO_ID`. To opt an existing repository in, run `envcrew init --new-repo-id`, confirm the new ID on every machine with `envcrew trust`, set `ENVCREW_REPO_ID` and `ENVCREW_MIN_VERSION` in CI, and re-sign encrypted environments with `envcrew lock --sign`. See [Upgrading to `envcrew-v2`](./docs/GUIDE.md#upgrading-to-envcrew-v2).

### Added

- Unsigned-production warnings in `envcrew lock` and `envcrew unlock`: when a production environment (matched by environment name or file name) is not signed, both commands now warn on `stderr` with the signing command and the `envcrew trust --allow-unsigned` opt-out, and `envcrew init` now offers an interactive `[y/N]` prompt to enable `sign = true` for production environments initialized with an `ssh-ed25519` key (never auto-enabled by `--yes`) ([#105](https://github.com/amanullah01/envcrew/issues/105)).

- Optional `repo_id` field (26-character ASCII alphanumeric `[A-Za-z0-9]`, generated automatically on fresh `envcrew init`) in `.envcrew.toml` and `envcrew init --new-repo-id` to generate a fresh `repo_id` for forks, template copies, and opt-in upgrades without altering recipients, environments, or hooks ([#91](https://github.com/amanullah01/envcrew/issues/91)).
- `ENVCREW_REPO_ID` and `ENVCREW_MIN_VERSION` environment variables for stateless CI runners to enforce repository binding and minimum signature version floors ([#91](https://github.com/amanullah01/envcrew/issues/91), [#106](https://github.com/amanullah01/envcrew/issues/106)).
- `envcrew unlock --allow-older` (interactive-only; refused with `--force`, in CI, or without a terminal, and never lowers the locally remembered version) to inspect or recover older signed values from Git history ([#106](https://github.com/amanullah01/envcrew/issues/106)).
- `envcrew trust --reset-version --env <ENV>` (interactive-only; refused with `--yes` and in CI) to reset a mistakenly high remembered version in `trusted.toml` to the current verified file's version ([#106](https://github.com/amanullah01/envcrew/issues/106)).
- `envcrew scan [--env <ENV>]... [--staged] [--ci]` (`#117` / `FEAT-19`): read-only, warning-only in-process scanner for hardcoded secrets in tracked (or `--staged` index, or non-ignored outside Git) files across four methods (known `.env*` values, known `.env*.example` / `.env*` names with literals, suspicious names with literals, and built-in known secret formats), supporting `envcrew:allow` inline suppression and `.envcrewscanignore` exclusions while never printing secret values (`INV-SEC-08`) and always exiting `0` when findings exist.
- Pre-commit hook scan integration (`FEAT-19`): `envcrew init --hook` updates `.git/hooks/pre-commit` idempotently to run `envcrew scan --staged` as a non-blocking warning when `envcrew` is on `PATH` (printing a single skip notice otherwise) while keeping all existing blocking checks intact.
- `envcrew remove` now lists the variables to change in each environment the removed teammate could read, for example `` `prod` (from `.env.prod`): DB_PASSWORD, API_KEY ``. It prints names only, never values, and reads them from the local plaintext file or the configured example file. `local_keys` are left out, since they are never shared. When neither file can be read, it says so, and the removal still completes. The list shows current names; older versions in Git history may contain others ([#107](https://github.com/amanullah01/envcrew/issues/107)).

### Changed

- Signed locks in repositories with a `repo_id` now use the unified OpenSSH `SSHSIG` namespace `envcrew-v2:<repo-id>:<env>:<n>`, incrementing `<n>` monotonically as `max(local_verified, current_sig) + 1` (refusing `u64::MAX`) ([#91](https://github.com/amanullah01/envcrew/issues/91), [#106](https://github.com/amanullah01/envcrew/issues/106)).
- `envcrew trust` and `envcrew trust --status` now audit `repo_id` changes (`NEW`, `REPO ID CHANGED` requiring verbatim typed confirmation and never auto-approved by `--yes`, and `REPO ID REMOVED`) and display the last verified signature version ([#91](https://github.com/amanullah01/envcrew/issues/91), [#106](https://github.com/amanullah01/envcrew/issues/106)).

### Security

- Repository-bound `envcrew-v2` signatures stop cross-repository ciphertext replay: `envcrew unlock` and `envcrew lock --sign` refuse before decryption or signing if `.envcrew.toml`'s `repo_id` disagrees with local `trusted.toml` or `ENVCREW_REPO_ID`, `unlock` never auto-saves a `repo_id`, and legacy `envcrew-v1:<env>` signatures are refused once a `repo_id` is trusted or `ENVCREW_MIN_VERSION` is set ([#91](https://github.com/amanullah01/envcrew/issues/91)).
- Rollback and branch-equivocation protection: `trusted.toml` records each environment's highest verified `version` and canonical `ciphertext_sha256`. `envcrew unlock` refuses older versions (`n < stored`), `n < ENVCREW_MIN_VERSION`, and same-version ciphertexts with a different SHA-256 (`n == stored` with mismatched hash, not bypassed by `--allow-older`) before decryption, and `u64::MAX` versions are refused everywhere ([#106](https://github.com/amanullah01/envcrew/issues/106)).
- Redirected symlink-directory checks (`redirected_repo_policy`) now cover `repo_ids` and `last_verified` alongside `requires_signature` ([#91](https://github.com/amanullah01/envcrew/issues/91), [#106](https://github.com/amanullah01/envcrew/issues/106)).

## [0.6.2] - 2026-12-23

**Before you upgrade:** nothing in `.envcrew.toml`, encrypted files or signatures changes, so teammates can upgrade at different times. Upgrade everyone to this version before a later release changes the format: versions up to `0.6.1` cannot tell a newer file from a bad one.

### Fixed

- A file made by a newer `envcrew` now says to upgrade, with a link to the upgrade steps. Before, a signature in a newer format failed as a `possible replay from another environment`, and a newer `.envcrew.toml` or `trusted.toml` failed with `unsupported ... version`. This lets a later release change the signature or config format without old versions reporting an attack. The file is still refused, and nothing is decrypted or changed ([#114](https://github.com/amanullah01/envcrew/issues/114)).

## [0.6.1] - 2026-12-21

**Before you upgrade:** nothing in `.envcrew.toml`, encrypted files or signatures changes, so teammates can upgrade at different times. `envcrew init`, `add` and `remove` now need a writable local config folder (the folder of `trusted.toml`, or `ENVCREW_CONFIG_DIR`).

### Fixed

- `envcrew lock` and `envcrew trust` no longer act on recipients that changed while they waited for an answer. Before, a teammate removed with `envcrew remove` during a `lock` or `trust` prompt was encrypted for and trusted again on this machine. Both commands now stop without changes and ask you to run them again ([#110](https://github.com/amanullah01/envcrew/issues/110)).
- `envcrew init`, `add` and `remove` that run at the same time in one project no longer undo each other's changes to `.envcrew.toml`. Before, a lost `remove` could leave a removed teammate listed, so the next `lock` encrypted for them again. Each command now applies its change to the file as it is when it saves, under a lock kept in the local config folder, never in the repository. Questions and GitHub lookups do not hold the lock, so a command waiting for an answer blocks no other ([#104](https://github.com/amanullah01/envcrew/issues/104)).
- `envcrew init` no longer uses fixed temporary names for `.gitignore` and the pre-commit hook, so two runs cannot write to the same temporary file. Both files are created with their final permissions (`0o644` and `0o755`), so under a permissive umask no other user can open them for writing first ([#104](https://github.com/amanullah01/envcrew/issues/104)).
- Without a writable local config folder, `envcrew init`, `add` and `remove` now stop before changing anything, and say which folder to fix. Before, `remove` could succeed there when it had no local trust to revoke ([#104](https://github.com/amanullah01/envcrew/issues/104)).

## [0.6.0] - 2026-12-20

**Before you upgrade:** some setups that worked with `0.5.2` are now refused: unknown settings and some paths in `.envcrew.toml`, a symlinked `.envcrew.toml`, and a relative `ENVCREW_CONFIG_DIR`. See [Upgrading to `0.6.0`](https://github.com/amanullah01/envcrew/blob/main/docs/GUIDE.md#upgrading-to-060). Encrypted files and signatures do not change, so teammates can upgrade at different times.

### Fixed

- Errors, warnings and other messages have no color codes when the output is not a terminal, such as in CI logs, or when `NO_COLOR` is set ([#64](https://github.com/amanullah01/envcrew/issues/64)).
- Commands that run at the same time no longer lose each other's changes to the local trust store. If another command keeps it busy for more than 10 seconds, the command stops with an error ([#64](https://github.com/amanullah01/envcrew/issues/64)).

### Security

- Commands that run at the same time no longer share a temporary file. Before, two `envcrew lock --sign` commands could leave an encrypted file and a signature that did not match. `lock` and `unlock` also delete temporary files with secrets that an earlier crash left behind ([#64](https://github.com/amanullah01/envcrew/issues/64)).
- Private keys and decrypted values are no longer copied to memory that is not wiped while `envcrew` recognizes a key or decrypts a file ([#64](https://github.com/amanullah01/envcrew/issues/64)).
- `.envcrew.toml` is refused when it is a symlink, also for reading. Replace the link with the file itself ([#64](https://github.com/amanullah01/envcrew/issues/64)).
- Paths in `.envcrew.toml` with a folder or file name that ends in a dot or space are refused. Windows ignores these characters, so `public./.env` could write secrets to `public`. Environment names that start with `envcrew-tmp` are refused too, because temporary files use them ([#64](https://github.com/amanullah01/envcrew/issues/64)).
- `.envcrew.toml` with an unknown setting outside `[env.<name>]` is refused, with the line number. Before, `sign = true` at the top of the file or a misspelled `[envs.prod]` was ignored, so a protection could be off without notice. If your file stops loading, move the setting into the right `[env.<name>]` section or delete it ([#96](https://github.com/amanullah01/envcrew/issues/96)).
- A relative `ENVCREW_CONFIG_DIR` is refused and a relative `XDG_CONFIG_HOME` is ignored. Before, the local trust store was written inside the project, where a commit could change who is trusted. If you used a relative path, delete the `envcrew` folder it created in your project, then run `envcrew trust` again. Approved recipients, allowed signers and remembered protections do not move to the new folder ([#96](https://github.com/amanullah01/envcrew/issues/96)).
- `cargo audit` also runs every week and before each release. Before, a new advisory was noticed only on the next push or pull request ([#96](https://github.com/amanullah01/envcrew/issues/96)).
- `envcrew lock`, `envcrew trust` and `envcrew trust --status` quote an alias with unusual characters. Before, a pushed alias could contain text that looked like a part of the message, such as "already trusted". To confirm a changed key, type the alias or its quoted form ([#90](https://github.com/amanullah01/envcrew/issues/90)).
- When `envcrew remove` refuses because the alias or the environment is gone from `.envcrew.toml`, it says where the key is still listed. Before, a push that renamed either one could leave the key in place unnoticed ([#90](https://github.com/amanullah01/envcrew/issues/90)).
- `envcrew remove` and `envcrew trust --revoke` no longer suggest revoking a teammate when a changed `.envcrew.toml` lists the teammate's key for the removed alias. They also no longer revoke a trust record from an old version that belongs to the teammate in another environment. Both could lock the teammate out on your machine ([#90](https://github.com/amanullah01/envcrew/issues/90)).

## [0.5.2] - 2026-12-20

### Fixed

- `envcrew unlock` is much faster with hundreds of recipients. Its time grew with the square of their number ([#85](https://github.com/amanullah01/envcrew/issues/85)).
- `envcrew add` offers and pins a key once, even if a `.pub` file or GitHub lists it several times. Before, each copy got its own alias, so removing one left the others ([#85](https://github.com/amanullah01/envcrew/issues/85)).
- `envcrew remove` points to `envcrew trust --revoke` when an alias is gone from `.envcrew.toml` but your machine still trusts it. Before, `--all` failed with a confusing error about an environment called "all" ([#74](https://github.com/amanullah01/envcrew/issues/74)).
- When the local trust store cannot be written, `envcrew add`, `init` and `remove` say that `.envcrew.toml` was already changed and print the commands that finish the job ([#74](https://github.com/amanullah01/envcrew/issues/74)).
- `envcrew remove <ALIAS> --env <ENV>` points to `envcrew trust --revoke` when the environment is gone from `.envcrew.toml` but your machine still trusts the alias for it ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- `envcrew remove <ALIAS> --all` also names environments that only a trust record from an old version links to the alias ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- `envcrew remove` and `envcrew trust --revoke` no longer read the trust store again after saving. An error there could hide the instructions to re-encrypt and rotate ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- `envcrew add --name` and `envcrew init --name` refuse names with invisible or control characters. Before, they saved a `.envcrew.toml` that could not be loaded again ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- Suggested commands can be pasted safely when an alias has unusual characters or an environment name starts with `-` ([#74](https://github.com/amanullah01/envcrew/issues/74)).
- `envcrew init --hook` works in a subfolder of a repository, in a `git worktree` and in a submodule. If the hook cannot be installed, it stops before writing any file ([#95](https://github.com/amanullah01/envcrew/issues/95)).

### Security

- Suggested commands never contain unusual characters from a path in `.envcrew.toml`, such as `;` or `$(...)`. They show `<PATH>` instead ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- `envcrew remove` no longer suggests removing a teammate when a changed `.envcrew.toml` lists the teammate's key for the removed alias, or swaps the two keys. It explains what your local trust store says instead ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- `envcrew remove` and `envcrew trust --revoke` no longer revoke a teammate's trust record from an old version when a changed `.envcrew.toml` lists the teammate's key for that alias ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- Paths in `.envcrew.toml` with a backtick are refused, because they could forge a suggested command in a message ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- Aliases and paths in `.envcrew.toml` with more kinds of invisible characters are refused, such as U+2060, U+3164 and U+FEFF. Aliases also cannot contain emoji variation selectors or unusual spaces. A configuration that uses one stops loading until it is removed ([#88](https://github.com/amanullah01/envcrew/issues/88)).
- `envcrew remove` warns when the same key is still a recipient under another alias ([#74](https://github.com/amanullah01/envcrew/issues/74)).
- `envcrew remove` and `envcrew trust --revoke` list allowed signers that match no recipient your machine trusts, so a changed or unreadable `.envcrew.toml` cannot hide a key that can still sign. They also warn when your machine still trusts the same key under another alias, and list keys still trusted through a record from an old version. Text in a pushed alias is quoted, so it cannot pass for a part of the warning ([#74](https://github.com/amanullah01/envcrew/issues/74)).
- The signing instructions in `README.md` and `docs/GUIDE.md` explain that a signed file from another repository with the same signer and environment name is accepted, and how to limit this ([#60](https://github.com/amanullah01/envcrew/issues/60)).
- A lone carriage return (`\r`) in a `.env` file now ends a line, as it does for common `.env` loaders. Before, `envcrew lock` did not see an assignment after one, so it could encrypt and share a `local_keys` value. A file with text after a lone `\r` that is not an assignment is now refused, with the line number. If your `.env` had such line endings and you use `local_keys`, lock again and rotate any local secret that was shared. With `local_keys`, a lone `\r` inside a quoted value becomes `\n` in the encrypted file ([#64](https://github.com/amanullah01/envcrew/issues/64)).
- With `local_keys`, `envcrew lock` leaves out every comment that names a listed variable, such as `# old: DB_PASSWORD=...`, from both the encrypted and the example file, and prints the line numbers. The comment stays in your own `.env`. If the name is in a comment after a shared value, `lock` stops and gives the line number. Before, such comments could share your local value. If you had one, lock again and rotate that secret ([#94](https://github.com/amanullah01/envcrew/issues/94)).
- With `local_keys`, `envcrew lock` refuses a file that contains U+2028 or U+2029. Some loaders end a line there, so an assignment after one could be shared unnoticed ([#94](https://github.com/amanullah01/envcrew/issues/94)).
- A value that opens a backtick quote must close it on the same line. Other files are refused with the line number, also by `check` and, with `local_keys`, by `unlock`. Before, the rest of the value could end up in `.env.example` or be shared. Use single or double quotes for values with several lines or a single backtick ([#94](https://github.com/amanullah01/envcrew/issues/94)).
- Commented-out values in quotes are recognized when they contain blank lines or follow another unclosed quote ([#94](https://github.com/amanullah01/envcrew/issues/94)).
- `envcrew lock --keep-inline-comments` also warns about comments after a value that look like they contain a credential ([#94](https://github.com/amanullah01/envcrew/issues/94)).
- Your machine remembers `strict_example`. If it is later turned off in `.envcrew.toml`, `lock` asks before it writes your comments to the example file. `--yes` does not skip this; approve it with `envcrew trust`, or pass `--strip-comments` ([#94](https://github.com/amanullah01/envcrew/issues/94)).
- **Run `envcrew init --hook` again in every repository** to get the fixes below. The installed hook does not update itself ([#95](https://github.com/amanullah01/envcrew/issues/95)).
- The pre-commit hook checks files whose path contains `"`, `\`, a tab or another control character. Before, a plaintext `.env` in such a folder could be committed ([#95](https://github.com/amanullah01/envcrew/issues/95)).
- The pre-commit hook checks a plaintext file that replaces a tracked symlink ([#95](https://github.com/amanullah01/envcrew/issues/95)).
- The pre-commit hook treats a lone `\r` in an example file as a line break, so it can no longer hide a value after a comment ([#95](https://github.com/amanullah01/envcrew/issues/95)).
- `envcrew init --hook` warns when `core.hooksPath` makes Git ignore the hook, as with Husky, and prints the line to add to your own hook. Before, it reported success ([#95](https://github.com/amanullah01/envcrew/issues/95)).

## [0.5.1] - 2026-12-20

### Changed

- `envcrew add --name <ALIAS>` refuses an alias that already belongs to a different key. To replace a key, run `envcrew remove <ALIAS> --all` and add the new one to each environment ([#56](https://github.com/amanullah01/envcrew/issues/56)).
- `local_keys` is refused when `file` or `encrypted` has a production name, such as `.env.prod`, whatever the environment is called. A configuration that did this stops loading until `local_keys` is removed ([#59](https://github.com/amanullah01/envcrew/issues/59)).

### Fixed

- `envcrew add @username` explains that GitHub is probably limiting requests when it answers with HTTP `403` or `429` ([#57](https://github.com/amanullah01/envcrew/issues/57)).
- `envcrew lock --sign` no longer fails after writing all files when it cannot check whether Git ignores the signature; it warns instead ([#79](https://github.com/amanullah01/envcrew/issues/79)).
- `envcrew init` keeps the meaning of `.gitignore` lines that end in several carriage returns, and explains why it cannot update a file that is not valid UTF-8 ([#77](https://github.com/amanullah01/envcrew/issues/77)).
- When a `!` rule exposes a plaintext file, the error names the rule and its file instead of suggesting `envcrew init`, which could not help. An invalid pattern in `.gitignore` no longer blocks `lock` and `unlock` ([#77](https://github.com/amanullah01/envcrew/issues/77)).
- `envcrew init` moves its `.gitignore` patterns to the end of the file when other rules cancel them. Before, a `.gitignore` with `.env` and `!.env.example` ended up ignoring `.env.example` ([#62](https://github.com/amanullah01/envcrew/issues/62)).
- `envcrew lock` prepares all output files before replacing any, so a failed write no longer leaves a new encrypted file next to an old signature ([#63](https://github.com/amanullah01/envcrew/issues/63)).
- `envcrew remove <ALIAS> --all` lists the `envcrew lock` command for every affected environment instead of only `dev` ([#61](https://github.com/amanullah01/envcrew/issues/61)).
- `envcrew remove <ALIAS> --all` also uses your local `trusted.toml` to find affected environments, so one that was edited out of `.envcrew.toml` is not missed ([#73](https://github.com/amanullah01/envcrew/issues/73)).
- `envcrew add --name` rejects aliases that contain whitespace, as `envcrew init` does.

### Security

- `envcrew add` no longer shows key comments. Before, control characters in the comment of a crafted public key could overwrite the fingerprint you were asked to confirm. A comment with such characters is also left out of `.envcrew.toml`.
- `envcrew add @username` uses HTTPS only, does not follow redirects, and refuses a response over 256 KiB, with more than 1000 keys, or that takes too long to arrive. Before, a hostile proxy or server could exhaust memory ([#57](https://github.com/amanullah01/envcrew/issues/57)).
- `envcrew add --name <ALIAS>` no longer silently replaces a teammate's key in every environment ([#56](https://github.com/amanullah01/envcrew/issues/56)).
- `envcrew trust --revoke <ALIAS>` and `envcrew remove` take the key to revoke from your local `trusted.toml`, so an edited `.envcrew.toml` can no longer make them revoke another signer ([#58](https://github.com/amanullah01/envcrew/issues/58)).
- `envcrew remove` warns about every environment where the key in `.envcrew.toml` can still sign ([#73](https://github.com/amanullah01/envcrew/issues/73)).
- `envcrew add` and `envcrew init` refuse a key that differs from the one your machine already trusts for that alias and environment ([#73](https://github.com/amanullah01/envcrew/issues/73)).
- Control characters in an unsupported key type from `.envcrew.toml`, or in a `.gitignore` rule or folder name, are escaped before printing ([#73](https://github.com/amanullah01/envcrew/issues/73)).
- `.gitignore` rules are matched exactly as Git does. Before, a crafted rule with braces or different letter case could let Git track `.env` while `envcrew init` and `envcrew lock` accepted the file ([#77](https://github.com/amanullah01/envcrew/issues/77)).
- `envcrew lock` and `envcrew unlock` check `.gitignore` when the project is a subfolder of a Git repository. Before, they skipped the check, so a missing `.gitignore` left `.env` unprotected. Run `envcrew init` if they now refuse ([#79](https://github.com/amanullah01/envcrew/issues/79)).
- A plaintext file inside a nested Git repository is checked against that repository's rules ([#79](https://github.com/amanullah01/envcrew/issues/79)).
- Ignore files over 1 MiB are refused. Git skips very large ones, which left `.env` unprotected, and a hostile one could hang `envcrew` ([#77](https://github.com/amanullah01/envcrew/issues/77)).
- `envcrew init` reads `.gitignore` spaces as Git does, and warns when a rule still lets Git track a plaintext `.env` file, including wildcard and nested paths ([#62](https://github.com/amanullah01/envcrew/issues/62)).
- `envcrew lock` checks again for symlinks right before replacing each file ([#63](https://github.com/amanullah01/envcrew/issues/63)).
- Releases are published only if the tagged commit is on `main` and the test suite passes, and the build provenance attestation also covers `SHA256SUMS.txt` ([#65](https://github.com/amanullah01/envcrew/issues/65)).
- The security model documents that signatures are not bound to a repository or a version ([#60](https://github.com/amanullah01/envcrew/issues/60)).

## [0.5.0] - 2026-12-19

### Added

- Releases include `.deb` packages for Debian and Ubuntu: `envcrew-amd64.deb` and `envcrew-arm64.deb` ([#69](https://github.com/amanullah01/envcrew/issues/69)).

## [0.4.1] - 2026-12-19

### Added

- `envcrew` is on [crates.io](https://crates.io/crates/envcrew): `cargo install envcrew --locked`.

### Changed

- The Linux release archives are now `envcrew-x86_64-unknown-linux-musl.tar.gz` and `envcrew-aarch64-unknown-linux-musl.tar.gz`. Scripts that download the old `-linux-gnu` names must be updated.

### Fixed

- The Linux release binaries are static and no longer need glibc 2.34, so they run on Alpine, Ubuntu 20.04, Debian 11 and RHEL 8 ([#54](https://github.com/amanullah01/envcrew/issues/54)).

## [0.4.0] - 2026-12-19

`envlock` is now `envcrew` (`FEAT-18`). `envlock` `0.3.0` and older get no more updates or security fixes. Entries for those versions below keep the old name.

### Added

- Uninstall steps in the README and `docs/GUIDE.md`.

### Changed

- **Breaking:** the project, crate, command and release files are renamed from `envlock` to `envcrew`. Follow [Upgrading from `envlock`](./docs/GUIDE.md#10-upgrading-from-envlock). Encrypted `.env*.enc` files still open.
- **Breaking:** the config file is `.envcrew.toml`, the variables are `ENVCREW_IDENTITY`, `ENVCREW_ALLOWED_SIGNERS` and `ENVCREW_CONFIG_DIR`, and local trust and keys live in `<CONFIG_DIR>/envcrew/`. The old names are not read.
- **Breaking:** signatures use the label `envcrew-v1:<env>`. Signed environments must be locked again with `--sign`.
- Commands stop with a link to the upgrade steps when a repository has `.envlock.toml` but no `.envcrew.toml`.
- Updated `thiserror` to 2 and `similar` to 3.3.

## [0.3.0] - 2026-12-17

Wave 8 release (`FEAT-16`–`FEAT-17`): signed ciphertext, per-developer `local_keys`, and the `ssh-rsa` timing fix. After upgrading, re-run `envlock init --hook` in each repository.

### Added

- `envlock lock --sign [--identity <PATH>]` and `sign = true` on `[env.<name>]` (`FEAT-16`) write an OpenSSH `SSHSIG` signature to `<encrypted>.sig`. Unsigned `lock` still never reads a private key.
- `envlock unlock --verify-signer <SHA256:...>` and `ENVLOCK_ALLOWED_SIGNERS` (`FEAT-16`) require a signature from a listed key.
- `envlock trust --require-signature` / `--allow-signer <ALIAS_OR_FP>` (`FEAT-16`) store the same policy outside the repository; `--status` shows it, `--revoke` also accepts a signer fingerprint, and `--allow-unsigned` turns it off. Signing or verifying an environment once sets this policy automatically on machines with local trust.
- `--file <PATH>` on `envlock lock` and `envlock unlock` (`FEAT-16`) states the expected plaintext path. It is needed when signing, or unlocking with explicit signers, if `.envlock.toml` uses a non-default path and nothing is pinned locally.
- `local_keys = [...]` on `[env.<name>]` (`FEAT-17`) lists per-developer variables. `envlock lock` never encrypts them and lists them empty in `.env.example`; `envlock unlock` keeps each developer's own values. Refused on production environments. If a key is later removed from the list, `envlock lock` asks before encrypting your own value; `--yes` does not approve it, `envlock trust` does.
- `envlock lock --strip-comments` and `strict_example = true` (`FEAT-17`) drop prose comments from `.env.example`, keeping only `# ---` and `## ` section headers.

### Changed

- Unknown settings under `[env.<name>]` in `.envlock.toml` are errors, so a misspelled `sign` or `local_keys` is not silently ignored (`FEAT-17`).
- The pre-commit hook blocks `.env*.example` files that contain a non-empty value, such as `PORT=3000`, or a line that is neither a comment nor a variable (`FEAT-17`). `KEY=`, `KEY=""` and `KEY= # note` are accepted. Re-run `envlock init --hook` in existing repositories to get the new checks.
- In a repository with several projects, once one requires signatures for an environment on your machine, `unlock` refuses that environment in projects with no signer policy. Run `envlock trust --env <ENV> --allow-unsigned` there if that is intended (`FEAT-16`).
- `envlock init` adds `!.env.enc.sig` and `!.env.*.enc.sig` to `.gitignore`, and the pre-commit hook validates staged `.enc.sig` files. Re-run `envlock init --hook` in existing repositories.
- Minimum supported Rust version is now `1.89`. The declared `1.80` was already out of date (locked dependencies needed `1.88`).

### Security

- Updated `age` from `0.11` to `0.13`, which fixes timing advisory `RUSTSEC-2023-0071` (`CVE-2023-49092`, `ssh-rsa` decryption) and `RUSTSEC-2026-0620` (`curve25519-dalek`). Existing `.env*.enc` files keep working, and older envlock versions can read files written by this one.
- `envlock lock` scrubs commented-out values that span several lines, such as private keys, and lines commented out twice (`# # KEY=value`). Earlier versions copied them into `.env.example` (`FEAT-17`).
- The pre-commit hook checks that staged `.env*.enc` files are complete `age` armor, so plaintext after a valid first line is blocked (`FEAT-17`, finding `N7`).
- `envlock lock` warns about more credential formats in comments kept in `.env.example`: OpenAI, Anthropic, Google, SendGrid, Slack, GitHub, npm, PyPI, Hugging Face, DigitalOcean, Stripe and AWS tokens, JWTs, and URIs containing a password (`FEAT-17`, finding `N8`).
- Forged `.env*.enc` files can now be refused before decryption (`FEAT-16`, finding `N2`). Signatures are bound to the environment name, so a signed `staging` file cannot be replayed as `prod`. Older files signed for the same environment still verify.
- `envlock lock --yes` refuses to sign after a path change in `.envlock.toml` (`FEAT-16`).
- A private key put in `ENVLOCK_IDENTITY` or `--identity` in place of a path, encoded or not, is no longer printed in the error message.
- `envlock lock` refuses to sign while the plaintext `.env` file is tracked by Git, because a pull may have replaced your values, and explains how to restore the last locked ones. `unlock` and unsigned `lock` warn.
- Paths containing `\` in `.envlock.toml` are rejected, because on Unix they name a different folder than they appear to.
- `envlock unlock --help` no longer prints the value of `ENVLOCK_IDENTITY`, which can be an inline `AGE-SECRET-KEY-...` private key.

## [0.2.1] - 2026-12-17

Wave 7 security hardening release (`FEAT-14`–`FEAT-15`).

### Added

- Offline `envlock trust [--env <ENV>] [--status] [--revoke <ALIAS>] [--yes]` subcommand (`FEAT-15`) to inspect, seed/approve, and revoke local alias-bound recipient and path trust in `<CONFIG_DIR>/envlock/trusted.toml` without touching `.envlock.toml` or Git remotes.
- `envlock lock --trust-fingerprint <SHA256:...>` (`FEAT-15`) repeatable flag for explicit non-interactive approval of new or rotated recipient fingerprints in CI/scripts.

### Security

- Strict single-token `.env.<suffix>` role validation and HTTP web-root refusal (`FEAT-14`): `file`, `encrypted`, and `example` suffixes are restricted to `1..=32` ASCII `[A-Za-z0-9_-]` characters (zero dots; blocking multi-extension names like `.env.php.prod` and executable/web/config suffixes such as `php*`, `phtml`, `js`, `html`, `sh`, `conf`, etc.), and `file` refuses HTTP document-root directories (`public`, `www`, `htdocs`, `wwwroot`, `webroot`, `cgi-bin`, `static`) while keeping monorepo app folders (`apps/web/.env`) allowed.
- Hierarchical `gitignore(5)` matching engine (`FEAT-14`): `envlock lock` and `envlock unlock` evaluate `.git/info/exclude`, root `.gitignore`, and nested ancestor `.gitignore` files via the pure-Rust `ignore` crate (refusing symlinked `.gitignore`s), blocking `!**/.env`, anchored misses (`/.env.*`), and nested `!.env` negations.
- Alias-bound trust store `version = 2` with seamless `v1` migration (`FEAT-15`): `<CONFIG_DIR>/envlock/trusted.toml` (`0o600` on Unix, atomic symlink-safe writes) now binds `alias -> SHA256:...` fingerprints and pins `(file, encrypted)` relative paths per `(canonical_repo_path, env)` while migrating `v0.2.0` `version = 1` files cleanly on load.
- Key-swap, lockout, and pinned-path guards (`FEAT-15`): `envlock lock --yes` refuses `New` and `KeyChanged` recipients unless `--trust-fingerprint` matches; a swapped key under an existing alias prints `KEY CHANGED` (`was` vs `now`) and requires typing `<alias>` verbatim; external alias removal from `.envlock.toml` triggers a self-lockout warning; `envlock remove` revokes local trust; and `envlock unlock` verifies pinned `(file, encrypted)` paths before decryption (refusing `--force` on divergence while staying zero-friction in stateless CI).
- Non-fatal `ssh-rsa` deprecation warning (`FEAT-15`): `envlock init` and `envlock add` emit a `stderr` warning when pinning an `ssh-rsa` key (`RUSTSEC-2023-0071`), recommending `ssh-ed25519` or `age1...` keys.

### Changed

- Updated `README.md` (`FEAT-15`, `v0.2.1`) with `envlock trust` CLI reference, `--trust-fingerprint` usage, `.github/CODEOWNERS` guidance for `.envlock.toml` / `.env*.enc` / `.gitignore`, and `--tag v0.2.1 --locked` source install instructions.

## [0.2.0] - 2026-12-15

Wave 5–6 security hardening release (`FEAT-10`–`FEAT-13`) and dependency upgrades.

### Added

- `envlock lock --keep-inline-comments` (`FEAT-12`) to explicitly opt into retaining safe inline `# comments` on variable assignments in `.env.example` (stripped by default).
- Interactive multi-key selection (`Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]:`) and `--all-keys` flag on `envlock add` (`FEAT-13`) when `@username` or a `.pub` file yields multiple compatible public keys.
- `.github/dependabot.yml` (`FEAT-13`, tuned in PR #31) for grouped weekly `github-actions` and `cargo` security/dependency updates.

### Security

- Strict `.envlock.toml` file-role path enforcement (`FEAT-10`): `file`, `encrypted`, and `example` basenames are strictly constrained to `.env`/`.env.<name>`, `.env*.enc`, and `.env*.example`, preventing malicious `.envlock.toml` configs from targeting arbitrary repository files.
- Runtime `.gitignore` coverage guard (`FEAT-10`): `envlock lock` and `envlock unlock` verify that configured plaintext `.env` paths are covered by `.gitignore` inside Git repositories before reading or writing secrets.
- `envlock lock` now checks every recipient fingerprint against a local trust store outside the repository (`<CONFIG_DIR>/envlock/trusted.toml`, override with `ENVLOCK_CONFIG_DIR`), so a recipient injected or swapped in `.envlock.toml` needs `[y/N]` approval (`FEAT-11`).
- `.envlock.toml` aliases and paths containing control or text-direction characters are rejected, so they cannot hide that warning (`FEAT-11`).
- `envlock lock` (`FEAT-12`) scrubs commented-out variable assignments (`# OLD_KEY=secret` -> `# OLD_KEY=`) and strips inline `# comments` on assignments by default in `.env.example`, while emitting an `INV-SEC-08`-safe line-number-only warning on `stderr` if any kept full-line comment matches a high-confidence credential prefix (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`, `-----BEGIN `, etc.).
- Hardened `.git/hooks/pre-commit` (`FEAT-12`) with `git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR` (catching non-ASCII paths and `git mv` renames), case-insensitive basename matching (`LC_ALL=C tr`, blocking `.ENV`), and `-----BEGIN AGE ENCRYPTED FILE-----` armor header verification on staged `.env*.enc` blobs (translating NUL bytes via `LC_ALL=C tr '\000' '?'` to prevent NUL-prefixed spoofing). Re-running `envlock init --hook` idempotently upgrades older hooks.
- Atomic symlink-safe secret writes and memory zeroization (`FEAT-13`): `crypto::write_secret_file` now writes through an exclusive `<filename>.envlock-tmp` sibling (`create_new(true)`, `0o600` on Unix, `sync_all`, symlink refusal, and `rename`), and `zeroize::Zeroizing` wipes decrypted plaintext, inline identity keys, and passphrases on drop across `crypto.rs`, `lock.rs`, and `unlock.rs`.
- CI and release supply-chain hardening (`FEAT-13`): scoped `.github/workflows/release.yml` write/OIDC permissions (`contents: write`, `id-token: write`, `attestations: write`) exclusively to `publish` under top-level `contents: read`, removed `Swatinem/rust-cache` from release builds, added `actions/attest-build-provenance`, pinned all GitHub Actions across `ci.yml` and `release.yml` to verified 40-character commit SHAs, added `cargo audit` to CI, and made CI's tracked-`.env` check case-insensitive (`grep -iE`).

### Changed

- `envlock lock` prints every recipient's `SHA256:` fingerprint and accepts `--yes` / `-y`. **Upgrade note:** the first `lock` on each machine asks for approval once; non-interactive scripts and CI that run `lock` must pass `--yes`.
- `envlock add --yes` (`FEAT-13`) now requires `--all-keys` when a target returns multiple compatible public keys instead of silently pinning every key.
- Updated `README.md` installation instructions (`FEAT-13`) with `SHA256SUMS.txt` checksum verification, `--tag v0.2.0 --locked` source build commands, Windows NTFS permission guidance, and a recommended server-side GitHub Actions secret-scanning workflow (`FEAT-12`).
- Upgraded Rust dependencies (`base64` `0.23`, `dirs` `7`, `sha2` `0.11`, `similar` `3`, `toml` `1.2`) and pinned GitHub Actions to their latest major versions.

## [0.1.0] - 2026-12-12

First public MVP release.

### Added

- `envlock init [--env <ENV>] [--hook] [--name <ALIAS>] [--key <TARGET>] [--yes]` — creates `.envlock.toml` offline, auto-detects `~/.ssh/id_ed25519.pub` / `id_rsa.pub`, adds plaintext `.env` patterns to `.gitignore`, and optionally installs an LF-normalized `.git/hooks/pre-commit` that blocks staged plaintext `.env*` files (chains safely with existing POSIX hooks).
- `envlock add <@user | path.pub | key> [--env <ENV>] [--name <ALIAS>] [--yes]` — fetches `https://github.com/<user>.keys` over `rustls` (only network call in the tool), shows OpenSSH-compatible `SHA256:` fingerprints, and pins the exact key in `.envlock.toml` after Trust-On-First-Use confirmation.
- `envlock remove <ALIAS> [--env <ENV>] [--all]` — unpins a recipient and prints a mandatory re-encryption and credential-rotation warning.
- `envlock lock [--env <ENV>]` — 100% offline multi-recipient ASCII-armored `age` encryption to `.env.enc` plus lossless `.env.example` regeneration (comments, blank lines, `export` prefixes and key order preserved; values stripped).
- `envlock unlock [--env <ENV>] [--identity <PATH>] [--force]` — 5-step identity discovery (`--identity`, `ENVLOCK_IDENTITY`, `~/.ssh/id_ed25519`, `~/.ssh/id_rsa`, `<config>/envlock/key.txt`), hidden passphrase prompt for encrypted SSH keys, overwrite guard, and `0600` output on Unix.
- `envlock check [--env <ENV>] [--ci]` — LF/CRLF-tolerant key drift detection between `.env.example` and `.env`, colored locally, plain in CI, exit code `1` on drift.
- Deterministic `.envlock.toml` schema (`version = 1`) with named environment profiles (`dev`, `prod`, …) and LF output.
- Cross-platform support for Linux, macOS and Windows with a pure-Rust TLS stack (no OpenSSL).
- End-to-end CLI integration suite (`tests/cli_integration.rs`) and automated static security audit (`tests/security_audit.rs`).
- Automated cross-platform GitHub Release workflow (`.github/workflows/release.yml`) publishing pre-built Linux (`x86_64`, `aarch64`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`) archives plus `SHA256SUMS.txt`.
- Comprehensive end-user setup & team workflow guide (`docs/GUIDE.md`).
- Dual `MIT OR Apache-2.0` licensing, `SECURITY.md` and `CONTRIBUTING.md`.

### Security

- Cryptography delegated exclusively to the audited `age` crate (`ssh` + `armor`); no custom primitives.
- Strict recipient allowlist: `age1…`, `ssh-ed25519`, `ssh-rsa` only; `age1plugin…`, `ecdsa-*` and `sk-*` keys are rejected to prevent plugin/binary execution.
- No shelling out to `ssh`, `age` or `git`; no telemetry; plaintext secret values never appear in errors, diffs, `Debug` output or `.env.example`.
- Symlinked or repository-escaping secret paths are refused.

[Unreleased]: https://github.com/amanullah01/envcrew/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/amanullah01/envcrew/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/amanullah01/envcrew/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/amanullah01/envcrew/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/amanullah01/envcrew/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/amanullah01/envcrew/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/amanullah01/envcrew/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/amanullah01/envcrew/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/amanullah01/envcrew/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/amanullah01/envcrew/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/amanullah01/envcrew/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/amanullah01/envcrew/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/amanullah01/envcrew/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/amanullah01/envcrew/releases/tag/v0.1.0
