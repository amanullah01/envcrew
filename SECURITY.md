# Security Policy

`envlock` protects application secrets, so we take vulnerability reports seriously.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `0.2.x` | No (upgrade to `>= 0.3.0`) |
| `0.1.x` | No (upgrade to `>= 0.3.0`) |
| `< 0.1` | No (pre-release development builds) |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report privately through one of these channels:

1. **GitHub Private Vulnerability Reporting (preferred):** open the repository's **Security** tab and choose **Report a vulnerability** (https://github.com/amanullah01/envlock/security/advisories/new).
2. **Email:** `amancse.aiub@gmail.com` with the subject line `envlock security report`.

Please include:

- the `envlock` version (`envlock --version`) and your OS,
- a description of the issue and its impact,
- step-by-step reproduction instructions or a proof of concept,
- any suggested fix or mitigation.

Never include real secrets, private keys, or production `.env` files in a report. Use throwaway keys generated with `ssh-keygen` or `age-keygen`.

## What to Expect

- **Acknowledgement:** within 3 business days.
- **Initial assessment:** within 7 days, including severity and whether the report is accepted.
- **Fix and disclosure:** we aim to ship a patch release within 30 days of confirmation and coordinate a public GitHub Security Advisory with you. We are happy to credit reporters who want to be named.

## Scope

In scope:

- encryption, decryption, or identity discovery flaws in `envlock`,
- bypasses of the recipient allowlist (for example, getting `age1plugin…`, `ecdsa-*`, or `sk-*` keys accepted),
- network access outside `envlock add @user`,
- plaintext secret leakage through errors, logs, diffs, `.env.example`, file permissions, or the pre-commit hook,
- path traversal or symlink attacks against files `envlock` writes.

Out of scope:

- compromise of a recipient's own private key or machine,
- secrets already present in Git history before `envlock remove` and re-locking (see the *Offboarding* note in the README; rotate those credentials),
- vulnerabilities in upstream crates that should be reported upstream (we still welcome a heads-up).

## Security Design

The security invariants (`INV-SEC-01`..`INV-SEC-08`) and threat model are documented in [`knowledge/03-SYSTEM-ARCHITECTURE.md`](./knowledge/03-SYSTEM-ARCHITECTURE.md) and summarized in the README's [Security Model](./README.md#security-model).
