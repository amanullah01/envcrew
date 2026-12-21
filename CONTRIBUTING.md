# Contributing to `envcrew`

Thanks for helping improve `envcrew`. This guide covers local setup, the branch and commit workflow, and what every Pull Request needs. AI agents and maintainers should also follow [`AGENTS.md`](./AGENTS.md) and [`knowledge/RULES.md`](./knowledge/RULES.md).

By taking part in this project you agree to follow the [Code of Conduct](./CODE_OF_CONDUCT.md).

## Local Development Setup

1. Install Rust `1.89+` via [rustup](https://rustup.rs/) with `rustfmt` and `clippy`:

   ```bash
   rustup toolchain install stable --component rustfmt clippy
   ```

2. Install `git` and OpenSSH's `ssh-keygen` (used only by the test suite to generate throwaway keys; `envcrew` itself never shells out).
3. Fork [`amanullah01/envcrew`](https://github.com/amanullah01/envcrew) on GitHub (the **Fork** button), then clone your fork and add the original repository as `upstream`:

   ```bash
   git clone https://github.com/<your-username>/envcrew.git
   cd envcrew
   git remote add upstream https://github.com/amanullah01/envcrew.git
   ```

   Only maintainers can push branches to `amanullah01/envcrew` itself, so contributors push to their fork and open the Pull Request from there.
4. Build:

   ```bash
   cargo build
   cargo run -- --help
   ```

No OpenSSL or C toolchain is needed: TLS uses `rustls`.

## Project Layout

| Path | Purpose |
| :--- | :--- |
| `src/cli.rs` | `clap` command definitions |
| `src/commands/` | One handler per subcommand (`init`, `add`, `remove`, `lock`, `unlock`, `check`) |
| `src/config.rs` | `.envcrew.toml` schema and environment profiles |
| `src/env_parser.rs` | Lossless `.env` parser and `.env.example` generator |
| `src/crypto.rs` | `age` encryption, recipient allowlist, identity discovery, `0600` writer |
| `src/github.rs` | GitHub `.keys` fetcher (the only module allowed to use the network) |
| `src/git.rs` | `.gitignore` guard and pre-commit hook installer |
| `src/git_config.rs` | Finds `core.hooksPath` in Git configuration files |
| `src/trust.rs` | Out-of-repo local recipient fingerprint trust store (`trusted.toml`) |
| `src/diff.rs` | Key drift analysis |
| `tests/` | Black-box CLI tests, E2E lifecycle suite, and static security audit |
| `knowledge/` | Specs, design, test plan, and progress tracker |

## Workflow

1. Sync your fork's `main` with `upstream`, then branch from it:

   ```bash
   git checkout main
   git pull upstream main
   git push origin main
   git checkout -b fix/<slug>
   ```

   Branch names:
   - `feat/<slug>` (or `feat/FEAT-XX-<slug>` for tracked features)
   - `fix/<slug>`, `docs/<slug>`, `chore/<slug>`
2. Commit using [Conventional Commits](https://www.conventionalcommits.org/): `feat: …`, `fix: …`, `docs: …`, `test: …`, `refactor: …`, `chore: …`. Mark breaking changes with `!` (for example `feat!: …`) and describe the migration in the commit body.
3. Keep `README.md` and the relevant `knowledge/` docs in sync with any change to flags, config schema, behavior, or tests.
4. Push the branch to your fork (`git push -u origin fix/<slug>`), then open a Pull Request from it into `amanullah01/envcrew:main` and fill out every section of [`.github/pull_request_template.md`](./.github/pull_request_template.md). GitHub offers a **Compare & pull request** button right after the push.
5. If your branch falls behind `main` during review, update it with `git pull upstream main` and push again. Do not force-push over review history unless a maintainer asks.

A maintainer may need to approve the CI run on your first Pull Request before the Linux, macOS, and Windows checks start.

Never commit directly to `main` (status-only bookkeeping is the one documented exception in `AGENTS.md`), and never force-push to `main`.

## Required Checks

Every PR must pass these locally and on CI (Linux, macOS, Windows):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

Do not delete, weaken, or `#[ignore]` a test to make it pass. Fix the underlying defect.

## Engineering Rules

- No `.unwrap()`, `.expect()`, `panic!`, `todo!`, or `unimplemented!` in production `src/` code. Use `thiserror` in library modules and `anyhow` with `.context(…)` in command handlers. `tests/security_audit.rs` enforces this.
- No `std::process::Command`: crypto, file, and Git-hook work stays in-process.
- Network I/O only in `src/github.rs`, and only for `envcrew add @user`.
- Never log, print, or interpolate plaintext secret values, including in `Debug` output and test failure messages.
- Accept LF and CRLF input; always write LF. Use `Path`/`PathBuf` and `dirs`, and guard Unix-only code with `#[cfg(unix)]`.
- New behavior needs unit tests in the module plus CLI tests under `tests/` that use `assert_cmd`, `tempfile`, and ephemeral keys. Tests must not touch your real `~/.ssh` or network.

## Reporting Bugs and Requesting Features

[Open an issue](https://github.com/amanullah01/envcrew/issues/new/choose) and pick a template. Issues are public, so never paste real secret values, private keys, or a real `.env` file.

## Reporting Security Issues

Do not open public issues for vulnerabilities. Follow [`SECURITY.md`](./SECURITY.md).

## License

By contributing, you agree that your contributions will be dual-licensed under `MIT OR Apache-2.0`, matching the project, without any additional terms or conditions.
