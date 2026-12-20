# Security Policy

`envcrew` protects application secrets, so we take vulnerability reports seriously.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `envcrew` `0.6.x` | Yes |
| `envcrew` `0.4.x` and `0.5.x` | No ([upgrade to `0.6.x`](./docs/GUIDE.md#upgrading-to-060)) |
| `envlock` `0.3.x` and older | No ([upgrade to `envcrew`](./docs/GUIDE.md#10-upgrading-from-envlock)) |

`envlock` is the old name of this project. It gets no more updates or security fixes.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report privately through one of these channels:

1. **GitHub Private Vulnerability Reporting (preferred):** open the repository's **Security** tab and choose **Report a vulnerability** (https://github.com/amanullah01/envcrew/security/advisories/new).
2. **Email:** `amancse.aiub@gmail.com` with the subject line `envcrew security report`.

Please include:

- the `envcrew` version (`envcrew --version`) and your OS,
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

- encryption, decryption, or identity discovery flaws in `envcrew`,
- bypasses of the recipient allowlist (for example, getting `age1plugin…`, `ecdsa-*`, or `sk-*` keys accepted),
- network access outside `envcrew add @user`,
- plaintext secret leakage through errors, logs, diffs, `.env.example`, file permissions, or the pre-commit hook,
- path traversal or symlink attacks against files `envcrew` writes.

Out of scope:

- compromise of a recipient's own private key or machine,
- secrets already present in Git history before `envcrew remove` and re-locking (see the *Offboarding* note in the README; rotate those credentials),
- vulnerabilities in upstream crates that should be reported upstream (we still welcome a heads-up).

## Security Design

The security invariants (`INV-SEC-01`..`INV-SEC-08`) and threat model are documented in [`knowledge/03-SYSTEM-ARCHITECTURE.md`](./knowledge/03-SYSTEM-ARCHITECTURE.md) and summarized in the README's [Security Model](./README.md#security-model).
