//! GitHub `.keys` fetcher — the only network module (`FEAT-06`).
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-02`: Strict recipient allowlist (`ssh-ed25519`, `ssh-rsa` only for
//!   GitHub `.keys`; rejects/skips `ecdsa-*`, `sk-*`, `ssh-dss`, `age1plugin*`).
//! - `INV-SEC-03`: Outbound HTTP (`https://github.com/<username>.keys`) is
//!   isolated exclusively to this module during `envlock add @username`.
//! - `INV-SEC-07`: Zero telemetry; only fetches public `.keys` endpoint with a
//!   short timeout and static user-agent.

use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::StatusCode;
use thiserror::Error;

use crate::crypto::{self, CryptoError, ValidatedRecipient};

/// Typed errors for GitHub handle validation, HTTP fetching, and key parsing.
#[derive(Debug, Error)]
pub enum GitHubError {
    #[error("invalid GitHub username `@{0}` (must be 1..=39 ASCII alphanumeric characters or hyphens, and cannot start or end with `-`)")]
    InvalidUsername(String),
    #[error("GitHub user `@{0}` not found")]
    UserNotFound(String),
    #[error("GitHub returned HTTP {status} while fetching keys for `@{username}`")]
    HttpStatus { status: u16, username: String },
    #[error("failed to fetch GitHub keys: {0}")]
    Request(#[from] reqwest::Error),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("{}", format_no_compatible_keys(.username, .skipped_types))]
    NoCompatibleKeys {
        username: String,
        skipped_types: Vec<String>,
    },
}

fn format_no_compatible_keys(username: &str, skipped_types: &[String]) -> String {
    if skipped_types.is_empty() {
        format!(
            "no compatible SSH public keys found for GitHub user `@{username}` \
             (user has no `ssh-ed25519` or `ssh-rsa` keys; add a local `.pub` or `age1...` key instead)"
        )
    } else {
        format!(
            "no compatible SSH public keys found for GitHub user `@{username}` \
             (found unsupported types: {}; only `ssh-ed25519` and `ssh-rsa` are supported, or add an `age1...` key manually)",
            skipped_types.join(", ")
        )
    }
}

/// A validated SSH public key fetched from GitHub with its SHA-256 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedKey {
    pub key_type: String,
    pub raw_key: String,
    pub fingerprint: String,
}

/// Parsed result of a `https://github.com/<username>.keys` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitHubKeysReport {
    pub username: String,
    pub keys: Vec<FetchedKey>,
    pub skipped_notices: Vec<String>,
}

/// Validate a GitHub handle (without leading `@`) against GitHub's username rules.
///
/// Exact rule: `1..=39` characters, all ASCII alphanumeric or `-`, and first and
/// last characters must be ASCII alphanumeric. Rejects `@`, `/`, `..`, `?`, `#`,
/// spaces, empty strings, leading/trailing `-`, and non-ASCII characters.
pub fn validate_github_username(raw: &str) -> Result<&str, GitHubError> {
    let len = raw.len();
    if !(1..=39).contains(&len) {
        return Err(GitHubError::InvalidUsername(raw.to_string()));
    }
    let bytes = raw.as_bytes();
    let valid_chars = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-');
    let valid_edges = bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric);
    if !valid_chars || !valid_edges {
        return Err(GitHubError::InvalidUsername(raw.to_string()));
    }
    Ok(raw)
}

/// Parse and filter a GitHub `.keys` HTTP response body offline (`TC-06-01`).
///
/// Accepts LF or CRLF line endings, skips blank/comment lines, keeps valid
/// `ssh-ed25519` and `ssh-rsa` keys with SHA-256 fingerprints, and records
/// human-readable skip notices for unsupported key types (e.g. `ecdsa-*`, `sk-*`).
pub fn parse_github_keys_body(username: &str, body: &str) -> Result<GitHubKeysReport, GitHubError> {
    let username = validate_github_username(username)?;
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");

    let mut keys = Vec::new();
    let mut skipped_types = Vec::new();
    let mut skipped_notices = Vec::new();

    for raw_line in normalized.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        match crypto::parse_recipient(line) {
            Ok(ValidatedRecipient::Ssh(_)) => {
                let key_type = line.split_whitespace().next().unwrap_or("ssh").to_string();
                let fingerprint = crypto::compute_fingerprint(line)?;
                keys.push(FetchedKey {
                    key_type,
                    raw_key: line.to_string(),
                    fingerprint,
                });
            }
            Ok(ValidatedRecipient::Age(_)) => {
                skipped_types.push("age1".to_string());
                skipped_notices.push(format!(
                    "ignored unexpected native age key line for @{username} (expected OpenSSH keys)"
                ));
            }
            Err(CryptoError::UnsupportedSshKeyType(kind)) => {
                skipped_types.push(kind.clone());
                skipped_notices.push(format!(
                    "ignored unsupported SSH key `{kind}` for @{username} (only ssh-ed25519 and ssh-rsa are supported)"
                ));
            }
            Err(CryptoError::UnsupportedKeyType(reason)) => {
                skipped_types.push("unsupported".to_string());
                skipped_notices.push(format!(
                    "ignored unsupported key line for @{username}: {reason}"
                ));
            }
            Err(CryptoError::InvalidRecipientFormat(reason)) => {
                skipped_notices.push(format!(
                    "ignored unrecognized key line for @{username}: {reason}"
                ));
            }
            Err(CryptoError::EmptyRecipient) => {}
            Err(err) => {
                skipped_notices.push(format!("ignored key line for @{username}: {err}"));
            }
        }
    }

    if keys.is_empty() {
        return Err(GitHubError::NoCompatibleKeys {
            username: username.to_string(),
            skipped_types,
        });
    }

    Ok(GitHubKeysReport {
        username: username.to_string(),
        keys,
        skipped_notices,
    })
}

/// Fetch and filter public SSH keys from `https://github.com/<username>.keys`.
pub fn fetch_github_keys(username: &str) -> Result<GitHubKeysReport, GitHubError> {
    let username = validate_github_username(username)?;
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("envlock/", env!("CARGO_PKG_VERSION")))
        .build()?;

    let url = format!("https://github.com/{username}.keys");
    let response = client.get(&url).send()?;
    let status = response.status();

    if status == StatusCode::NOT_FOUND {
        return Err(GitHubError::UserNotFound(username.to_string()));
    }
    if !status.is_success() {
        return Err(GitHubError::HttpStatus {
            status: status.as_u16(),
            username: username.to_string(),
        });
    }

    let body = response.text()?;
    parse_github_keys_body(username, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop";
    const SAMPLE_RSA: &str =
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCWB53803clZItTkHr2BQs9DfNsBRsfl2FuYBGKRN/Mj7Ec6E1blVDX992YK+/zKSafYrxJvQZC+N32j25GnWmhBIicakmTr+U+a7OiX7JRg6vb5LjmxBQKaT/7jG5d2h50WZ8qJizi7A61WI5cu4MVwf/blVA95mT4p6ssi6GW5Nc5kblIVVFtozMWy0jzvOVsD4/8XXi5cU78Kdf033MaDaaUcmhnC33h95DxaTEl9f0gNTNEL2hP/cIXRXGkqOfasT0DXJNHKw0BJWbgKElaxntBG+cVODWq2ZYUrHOXFe7UzZ5qA6tFUqEqWN7PMV54/n/3XQW+zez8ugyHdh3X alice@workstation";
    const SAMPLE_ECDSA: &str =
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@phone";
    const SAMPLE_SK: &str =
        "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJlAAAABHNzaDo= alice@yubikey";

    // TC-06-01
    #[test]
    fn tc_06_01_validates_github_usernames_strictly() {
        assert_eq!(validate_github_username("a").expect("1 char"), "a");
        assert_eq!(
            validate_github_username("alice-dev-01").expect("valid handle"),
            "alice-dev-01"
        );
        assert_eq!(
            validate_github_username(&"a".repeat(39)).expect("39 chars"),
            "a".repeat(39)
        );

        let invalid = [
            "",
            "-alice",
            "alice-",
            "@alice",
            "../evil",
            "alice/bob",
            "alice?foo=bar",
            "alice#frag",
            "alice smith",
            "alice_underscore",
            "alíce",
            &"a".repeat(40),
        ];
        for bad in invalid {
            let err = validate_github_username(bad).expect_err("must reject invalid username");
            assert!(
                matches!(err, GitHubError::InvalidUsername(_)),
                "unexpected error for {bad:?}: {err:?}"
            );
        }
    }

    // TC-06-01
    #[test]
    fn tc_06_01_parses_mixed_keys_and_emits_skip_notices() {
        let body = format!(
            "# comment line\r\n\r\n{SAMPLE_ED25519}\r\n{SAMPLE_ECDSA}\r\n{SAMPLE_SK}\r\n{SAMPLE_RSA}\r\nage1pluginyubikey1qqqqqqqqqq\r\n"
        );

        let report = parse_github_keys_body("alice", &body).expect("should parse compatible keys");
        assert_eq!(report.username, "alice");
        assert_eq!(report.keys.len(), 2);

        assert_eq!(report.keys[0].key_type, "ssh-ed25519");
        assert_eq!(report.keys[0].raw_key, SAMPLE_ED25519);
        assert_eq!(
            report.keys[0].fingerprint,
            crypto::compute_fingerprint(SAMPLE_ED25519).expect("fp")
        );
        assert!(report.keys[0].fingerprint.starts_with("SHA256:"));

        assert_eq!(report.keys[1].key_type, "ssh-rsa");
        assert_eq!(report.keys[1].raw_key, SAMPLE_RSA);
        assert_eq!(
            report.keys[1].fingerprint,
            crypto::compute_fingerprint(SAMPLE_RSA).expect("fp")
        );

        assert_eq!(report.skipped_notices.len(), 3);
        assert!(report.skipped_notices[0].contains("ecdsa-sha2-nistp256"));
        assert!(report.skipped_notices[1].contains("sk-ssh-ed25519@openssh.com"));
        assert!(report.skipped_notices[2].contains("age plugins are disabled"));
    }

    // TC-06-01
    #[test]
    fn tc_06_01_fails_when_only_unsupported_or_empty_keys() {
        let empty_err =
            parse_github_keys_body("bob", "\n# no keys\n").expect_err("empty body must fail");
        assert!(matches!(
            empty_err,
            GitHubError::NoCompatibleKeys { ref skipped_types, .. } if skipped_types.is_empty()
        ));

        let unsupported_body = format!("{SAMPLE_ECDSA}\n{SAMPLE_SK}\n");
        let unsupported_err = parse_github_keys_body("bob", &unsupported_body)
            .expect_err("only unsupported keys must fail");
        match unsupported_err {
            GitHubError::NoCompatibleKeys {
                username,
                skipped_types,
            } => {
                assert_eq!(username, "bob");
                assert_eq!(
                    skipped_types,
                    vec!["ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com"]
                );
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
