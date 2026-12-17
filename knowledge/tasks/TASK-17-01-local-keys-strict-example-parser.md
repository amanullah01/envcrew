# `TASK-17-01` — Add `local_keys` & `strict_example` Config Validation and `Zeroizing` Parser Split/Merge

| Field | Value |
| :--- | :--- |
| **Task ID** | `TASK-17-01` |
| **Parent Feature ID** | [FEAT-17](../features/FEAT-17-local-keys-hook-comment-hardening.md) |
| **Git Branch** | `feat/FEAT-17-local-keys-hook-comment-hardening` |
| **Status** | `COMPLETED` |
| **Depends On (Features)** | [FEAT-16](../features/FEAT-16-sshsig-ciphertext-signing.md) |
| **Depends On (Tasks)** | [TASK-16-03](./TASK-16-03-test-docsync-pr.md) |
| **Blocks** | [TASK-17-02](./TASK-17-02-wire-local-keys-lock-unlock.md), [TASK-17-04](./TASK-17-04-test-docsync-pr.md) |
| **Related Docs** | [OVERVIEW.md](../OVERVIEW.md) \| [04-DESIGN.md §2 & §3](../04-DESIGN.md) \| [RULES.md](../RULES.md) |

## 1. Objective

Implement `local_keys` and `strict_example` schema validation in `src/config.rs` (`F1`, `N8`) and `Zeroizing`-safe lossless `.env` entry filtering, merging, expanded credential-prefix/JWT/URI comment scanning, and `strict_example` rendering in `src/env_parser.rs` (`INV-SEC-08`).

## 2. Implementation Checklist

- [x] Add `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub local_keys: Vec<String>` and `#[serde(default, skip_serializing_if = "is_false")] pub strict_example: bool` to `EnvProfile` in `src/config.rs`.
- [x] Validate `local_keys`: each entry matches `[A-Za-z_][A-Za-z0-9_]*`, no duplicates, max `200`, and reject non-empty `local_keys` on production environment names (`prod`, `production`, `prod-*`, `prod_*`, `*-prod`, `*_prod`, case-insensitive — allowing `product*`).
- [x] In `src/env_parser.rs`:
  - Implement `strip_local_keys_for_encryption(input: &str, local_keys: &BTreeSet<&str>) -> Result<Zeroizing<String>, EnvParseError>` (preserving multiline quoted boundaries and structural fidelity while stripping `local_keys` assignments).
  - Implement `merge_decrypted_with_local_keys(decrypted: &str, existing_local: Option<&str>, local_keys: &[String]) -> Result<(Zeroizing<String>, Vec<String> /*missing*/), MergeError>` (preserving developer's existing raw `local_keys` assignments or appending `KEY=` when unset, with zero secret values in errors or `Debug`).
  - Expand `SUSPICIOUS_COMMENT_PREFIXES` (`sk-proj-`, `sk-svcacct-`, `sk-ant-`, `rk_test_`, `AIza`, `SG.`, `xapp-`, `xoxa-`, `ghs_`, `ghu_`, `ghr_`, `npm_`, `pypi-`, `ASIA`, `hf_`, `dop_v1_`, `whsec_`) + structured JWT (`eyJ...`) and URI `scheme://user:pass@` detection (`N8`).
  - Add `strip_prose_comments: bool` option to `.env.example` generation (retaining `# ---` and `## ` section headers only).

## 3. Verification Criteria

- [x] Unit tests (`TC-17-01`, `TC-17-02`) cover multiline `local_keys` stripping/merging, `prod` rejection vs `product` allowance, expanded prefixes/JWT/URI detection, and `strict_example` comment stripping.

## 4. Saved Progress & Session Handoff Log

* **Status:** `COMPLETED`
* **Completed Items:** Added `local_keys` / `strict_example` with validation to `src/config.rs`; split `parse_env` into a shared lexer and added strip, merge, strict rendering and wider credential detection in `src/env_parser.rs`.
* **Next Exact Resume Step:** Continue with `TASK-17-02`.
* **Last Updated:** `2026-12-17`
