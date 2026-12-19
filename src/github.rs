//! GitHub `.keys` fetcher — the only network module (`FEAT-06`).
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-02`: Strict recipient allowlist (`ssh-ed25519`, `ssh-rsa` only for
//!   GitHub `.keys`; rejects/skips `ecdsa-*`, `sk-*`, `ssh-dss`, `age1plugin*`).
//! - `INV-SEC-03`: Outbound HTTP (`https://github.com/<username>.keys`) is
//!   isolated exclusively to this module during `envcrew add @username`.
//! - `INV-SEC-07`: Zero telemetry; only fetches public `.keys` endpoint with a
//!   short timeout and static user-agent.
//!
//! The response is untrusted: only HTTPS is used, redirects are not followed, and
//! the body size, number of keys and total time are limited.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use reqwest::blocking::{Client, ClientBuilder};
use reqwest::{redirect, StatusCode};
use thiserror::Error;

use crate::crypto::{self, CryptoError, ValidatedRecipient};

/// Largest `.keys` response accepted. Real ones are a few KiB at most.
const MAX_KEYS_BODY_BYTES: usize = 256 * 1024;

/// Most key lines accepted in one response, including unsupported ones.
const MAX_KEY_LINES: usize = 1000;

/// Limit for connecting and receiving headers, and again for the whole body.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Typed errors for GitHub handle validation, HTTP fetching, and key parsing.
#[derive(Debug, Error)]
pub enum GitHubError {
    #[error("invalid GitHub username `@{0}` (must be 1..=39 ASCII alphanumeric characters or hyphens, and cannot start or end with `-`)")]
    InvalidUsername(String),
    #[error("GitHub user `@{0}` not found")]
    UserNotFound(String),
    #[error("GitHub returned HTTP {status} while fetching keys for `@{username}`")]
    HttpStatus { status: u16, username: String },
    #[error("GitHub refused to return keys for `@{username}` (HTTP {status}), probably because of rate limiting; wait a few minutes and try again, or add the teammate's `.pub` file instead")]
    RateLimited { status: u16, username: String },
    #[error("refused to follow a redirect (HTTP {status}) while fetching keys for `@{username}`; check your network or proxy, or add the teammate's `.pub` file instead")]
    UnexpectedRedirect { status: u16, username: String },
    #[error("the key list for `@{username}` is larger than {} KiB; add the teammate's `.pub` file instead", MAX_KEYS_BODY_BYTES / 1024)]
    BodyTooLarge { username: String },
    #[error("the key list for `@{username}` has more than {MAX_KEY_LINES} keys; add the teammate's `.pub` file instead")]
    TooManyKeys { username: String },
    #[error("failed to fetch GitHub keys: {0}")]
    Request(#[from] reqwest::Error),
    #[error("failed to read the GitHub key list: {0}")]
    ReadBody(#[source] io::Error),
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
///
/// Fails, rather than returning a partial list, if `body` is over
/// `MAX_KEYS_BODY_BYTES` or has more than `MAX_KEY_LINES` key lines.
pub fn parse_github_keys_body(username: &str, body: &str) -> Result<GitHubKeysReport, GitHubError> {
    let username = validate_github_username(username)?;
    if body.len() > MAX_KEYS_BODY_BYTES {
        return Err(GitHubError::BodyTooLarge {
            username: username.to_string(),
        });
    }
    let normalized = body.replace("\r\n", "\n").replace('\r', "\n");

    let mut keys = Vec::new();
    let mut skipped_types = Vec::new();
    let mut skipped_notices = Vec::new();
    let mut key_lines = 0_usize;

    for raw_line in normalized.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        key_lines += 1;
        if key_lines > MAX_KEY_LINES {
            return Err(GitHubError::TooManyKeys {
                username: username.to_string(),
            });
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

/// HTTP client settings for GitHub: HTTPS only and no redirects, so the keys can
/// only come from the requested address.
fn client_builder() -> ClientBuilder {
    Client::builder()
        .timeout(FETCH_TIMEOUT)
        .https_only(true)
        .redirect(redirect::Policy::none())
        .user_agent(concat!("envcrew/", env!("CARGO_PKG_VERSION")))
}

/// Turn every status other than success into an error, without reading the body.
fn check_status(status: StatusCode, username: &str) -> Result<(), GitHubError> {
    if status.is_success() {
        return Ok(());
    }
    let username = username.to_string();
    let code = status.as_u16();
    Err(match status {
        StatusCode::NOT_FOUND => GitHubError::UserNotFound(username),
        StatusCode::TOO_MANY_REQUESTS | StatusCode::FORBIDDEN => GitHubError::RateLimited {
            status: code,
            username,
        },
        _ if status.is_redirection() => GitHubError::UnexpectedRedirect {
            status: code,
            username,
        },
        _ => GitHubError::HttpStatus {
            status: code,
            username,
        },
    })
}

/// Read a response body of at most `MAX_KEYS_BODY_BYTES`.
///
/// `deadline` is needed because the client timeout applies to each read on its
/// own, so a server that sends one byte at a time could hold the command open.
fn read_body(
    mut reader: impl Read,
    username: &str,
    deadline: Instant,
) -> Result<String, GitHubError> {
    let mut body = Vec::new();
    let mut chunk = [0_u8; 8 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(GitHubError::ReadBody(io::Error::new(
                io::ErrorKind::TimedOut,
                "the server took too long to send it",
            )));
        }
        let read = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(GitHubError::ReadBody(err)),
        };
        if body.len() + read > MAX_KEYS_BODY_BYTES {
            return Err(GitHubError::BodyTooLarge {
                username: username.to_string(),
            });
        }
        body.extend(chunk.iter().take(read));
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Fetch and filter public SSH keys from `https://github.com/<username>.keys`.
pub fn fetch_github_keys(username: &str) -> Result<GitHubKeysReport, GitHubError> {
    let username = validate_github_username(username)?;
    let client = client_builder().build()?;
    let url = format!("https://github.com/{username}.keys");
    fetch_keys_from(&client, &url, username)
}

fn fetch_keys_from(
    client: &Client,
    url: &str,
    username: &str,
) -> Result<GitHubKeysReport, GitHubError> {
    let response = client.get(url).send()?;
    check_status(response.status(), username)?;
    let body = read_body(response, username, Instant::now() + FETCH_TIMEOUT)?;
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

    /// Serve `response` once on a local port, and return the URL.
    fn serve_once(response: Vec<u8>) -> String {
        use std::io::Write;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}/alice.keys", listener.local_addr().expect("addr"));
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).expect("read") == 1 {
                request.push(byte[0]);
            }
            // The client may hang up early, for example when the body is too large.
            let _ = stream.write_all(&response);
        });
        url
    }

    /// The real client settings, except that plain HTTP to a local port is allowed.
    fn local_client() -> Client {
        client_builder()
            .https_only(false)
            .no_proxy()
            .build()
            .expect("client")
    }

    // TC-06-01
    #[test]
    fn tc_06_01_client_refuses_plain_http() {
        let url = serve_once(format!("HTTP/1.1 200 OK\r\n\r\n{SAMPLE_ED25519}\n").into_bytes());
        let client = client_builder().no_proxy().build().expect("client");
        let err = fetch_keys_from(&client, &url, "alice").expect_err("must refuse http://");
        assert!(
            matches!(&err, GitHubError::Request(e) if e.is_builder()),
            "unexpected error: {err:?}"
        );
    }

    // TC-06-01
    #[test]
    fn tc_06_01_fetches_keys_but_does_not_follow_redirects() {
        let keys = format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{SAMPLE_ED25519}\n");
        let target = serve_once(keys.clone().into_bytes());
        let redirect = serve_once(
            format!("HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n")
                .into_bytes(),
        );

        let err = fetch_keys_from(&local_client(), &redirect, "alice")
            .expect_err("must not follow the redirect");
        assert!(
            matches!(err, GitHubError::UnexpectedRedirect { status: 302, .. }),
            "unexpected error: {err:?}"
        );

        let report = fetch_keys_from(&local_client(), &serve_once(keys.into_bytes()), "alice")
            .expect("a direct response works");
        assert_eq!(report.keys.len(), 1);
    }

    // TC-06-01
    #[test]
    fn tc_06_01_rejects_oversized_response() {
        let mut response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        response.resize(response.len() + 4 * MAX_KEYS_BODY_BYTES, b'#');
        let err = fetch_keys_from(&local_client(), &serve_once(response), "alice")
            .expect_err("must reject oversized body");
        assert!(
            matches!(err, GitHubError::BodyTooLarge { .. }),
            "unexpected error: {err:?}"
        );
        assert!(err.to_string().contains("256 KiB"), "{err}");
    }

    // TC-06-01
    #[test]
    fn tc_06_01_read_body_stops_at_size_limit_and_deadline() {
        let later = Instant::now() + Duration::from_secs(60);
        let max = MAX_KEYS_BODY_BYTES as u64;

        let body = read_body(io::repeat(b'a').take(max), "alice", later).expect("exactly max");
        assert_eq!(body.len(), MAX_KEYS_BODY_BYTES);
        for endless_or_one_over in [u64::MAX, max + 1] {
            assert!(matches!(
                read_body(io::repeat(b'a').take(endless_or_one_over), "alice", later),
                Err(GitHubError::BodyTooLarge { .. })
            ));
        }

        assert!(matches!(
            read_body(io::repeat(b'a'), "alice", Instant::now()),
            Err(GitHubError::ReadBody(err)) if err.kind() == io::ErrorKind::TimedOut
        ));
    }

    // TC-06-01
    #[test]
    fn tc_06_01_parser_limits_body_size_and_key_count() {
        let oversized = "#".repeat(MAX_KEYS_BODY_BYTES + 1);
        assert!(matches!(
            parse_github_keys_body("alice", &oversized),
            Err(GitHubError::BodyTooLarge { .. })
        ));

        let mut body = format!("{SAMPLE_ED25519}\n").repeat(MAX_KEY_LINES);
        let report = parse_github_keys_body("alice", &body).expect("exactly the limit");
        assert_eq!(report.keys.len(), MAX_KEY_LINES);

        // Unsupported lines count too, because each one prints a notice.
        body.push_str("ssh-dss AAAA\n");
        assert!(matches!(
            parse_github_keys_body("alice", &body),
            Err(GitHubError::TooManyKeys { .. })
        ));
    }

    // TC-06-01
    #[test]
    fn tc_06_01_classifies_http_status() {
        let check = |code: u16| check_status(StatusCode::from_u16(code).expect("code"), "alice");

        assert!(check(200).is_ok());
        assert!(matches!(check(404), Err(GitHubError::UserNotFound(_))));
        assert!(matches!(
            check(500),
            Err(GitHubError::HttpStatus { status: 500, .. })
        ));
        for code in [403, 429] {
            let err = check(code).expect_err("must fail");
            assert!(matches!(err, GitHubError::RateLimited { .. }), "{err:?}");
            assert!(err.to_string().contains("rate limiting"), "{err}");
        }
    }
}
