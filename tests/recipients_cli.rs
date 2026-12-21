//! Offline integration & black-box CLI acceptance tests for `FEAT-06`
//! (`TC-06-01`..`TC-06-04`): GitHub `.keys` parsing/validation, `envcrew add`
//! (with `.pub` files, inline keys, TOFU confirmation, and `INV-SEC-02`
//! rejections), and `envcrew remove` (scoping, pruning, and security warnings).
//!
//! 100% offline: uses `github::parse_github_keys_body`, `.pub` files, inline
//! keys, and ephemeral `age` + `ssh-keygen` keys inside isolated `TempDir`s.

#![allow(deprecated)] // `age::x25519::Identity::generate`

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use assert_cmd::Command;
use envcrew::config::EnvcrewConfig;
use envcrew::crypto::compute_fingerprint;
use envcrew::github::{parse_github_keys_body, validate_github_username, GitHubError};
use predicates::prelude::*;
use tempfile::TempDir;

const SAMPLE_ECDSA: &str =
    "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@phone";
const SAMPLE_SK: &str =
    "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJlAAAABHNzaDo= alice@yubikey";
const SAMPLE_AGE_PLUGIN: &str = "age1pluginyubikey1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

fn envcrew_in(dir: &Path) -> Command {
    let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
    cmd.current_dir(dir);
    cmd.env("ENVCREW_CONFIG_DIR", dir.join(".test-config"));
    cmd
}

fn init_empty_config(dir: &Path) -> String {
    let cfg = EnvcrewConfig::default();
    cfg.save_to_dir(dir).expect("save empty config");
    fs::read_to_string(EnvcrewConfig::path_in(dir)).expect("read saved config")
}

fn generate_ephemeral_ssh_pub(
    dir: &Path,
    name: &str,
    key_type: &str,
    bits: Option<&str>,
) -> String {
    let priv_path = dir.join(name);
    let mut cmd = StdCommand::new("ssh-keygen");
    cmd.args([
        "-q",
        "-t",
        key_type,
        "-N",
        "",
        "-C",
        &format!("{name}@test"),
        "-f",
    ]);
    cmd.arg(&priv_path);
    if let Some(b) = bits {
        cmd.args(["-b", b]);
    }
    let out = cmd.output().expect("ssh-keygen must be available on PATH");
    assert!(
        out.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_path = dir.join(format!("{name}.pub"));
    fs::read_to_string(pub_path)
        .expect("read generated .pub")
        .trim()
        .to_string()
}

fn ssh_keygen_lf_fingerprint(pub_path: &Path) -> String {
    let out = StdCommand::new("ssh-keygen")
        .args(["-lf"])
        .arg(pub_path)
        .output()
        .expect("ssh-keygen -lf");
    assert!(
        out.status.success(),
        "ssh-keygen -lf failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    stdout
        .split_whitespace()
        .nth(1)
        .expect("fingerprint field")
        .to_string()
}

fn generate_ephemeral_age_pub() -> String {
    age::x25519::Identity::generate().to_public().to_string()
}

#[test]
fn tc_06_01_github_keys_parser_and_username_validation() {
    let key_dir = TempDir::new().expect("tempdir");
    let ed_pub = generate_ephemeral_ssh_pub(key_dir.path(), "alice_ed", "ed25519", None);
    let rsa_pub = generate_ephemeral_ssh_pub(key_dir.path(), "alice_rsa", "rsa", Some("2048"));

    let expected_ed_fp = ssh_keygen_lf_fingerprint(&key_dir.path().join("alice_ed.pub"));
    let expected_rsa_fp = ssh_keygen_lf_fingerprint(&key_dir.path().join("alice_rsa.pub"));

    let payload = format!(
        "# GitHub keys export\r\n\
         {ed_pub}\r\n\
         {SAMPLE_ECDSA}\r\n\
         {SAMPLE_SK}\r\n\
         {rsa_pub}\r\n"
    );

    let report = parse_github_keys_body("alice-dev", &payload).expect("valid mixed keys");
    assert_eq!(report.username, "alice-dev");
    assert_eq!(report.keys.len(), 2);

    assert_eq!(report.keys[0].key_type, "ssh-ed25519");
    assert_eq!(report.keys[0].raw_key, ed_pub);
    assert_eq!(report.keys[0].fingerprint, expected_ed_fp);
    assert_eq!(
        report.keys[0].fingerprint,
        compute_fingerprint(&ed_pub).expect("ed fp")
    );

    assert_eq!(report.keys[1].key_type, "ssh-rsa");
    assert_eq!(report.keys[1].raw_key, rsa_pub);
    assert_eq!(report.keys[1].fingerprint, expected_rsa_fp);
    assert_eq!(
        report.keys[1].fingerprint,
        compute_fingerprint(&rsa_pub).expect("rsa fp")
    );

    assert_eq!(report.skipped_notices.len(), 2);
    assert!(report.skipped_notices[0].contains("ecdsa-sha2-nistp256"));
    assert!(report.skipped_notices[1].contains("sk-ssh-ed25519@openssh.com"));

    // Reject malformed handles (including @../evil, leading/trailing '-', >39 chars, query strings)
    let too_long = "a".repeat(40);
    for bad_handle in [
        "@../evil",
        "../evil",
        "-alice",
        "alice-",
        too_long.as_str(),
        "alice?tab=keys",
        "alice/bob",
        "alice#frag",
        "",
    ] {
        let err = validate_github_username(bad_handle).expect_err("must reject invalid handle");
        assert!(
            matches!(err, GitHubError::InvalidUsername(_)),
            "expected InvalidUsername for {bad_handle:?}, got {err:?}"
        );
    }

    // Reject payloads with 0 compatible keys
    let zero_compat_err = parse_github_keys_body("bob", &format!("{SAMPLE_ECDSA}\n{SAMPLE_SK}\n"))
        .expect_err("must reject 0 compatible keys");
    assert!(matches!(
        zero_compat_err,
        GitHubError::NoCompatibleKeys {
            ref skipped_types,
            ..
        } if skipped_types == &vec![
            "ecdsa-sha2-nistp256".to_string(),
            "sk-ssh-ed25519@openssh.com".to_string()
        ]
    ));

    let empty_err = parse_github_keys_body("bob", "\n# empty\n").expect_err("empty must fail");
    assert!(matches!(
        empty_err,
        GitHubError::NoCompatibleKeys {
            ref skipped_types,
            ..
        } if skipped_types.is_empty()
    ));

    // CLI offline rejection of malformed @handle before any network call
    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());
    envcrew_in(repo.path())
        .args(["add", "@../evil", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("invalid GitHub username"));
}

#[test]
fn tc_06_02_add_pub_files_inline_keys_multi_key_and_tofu_confirmation() {
    let repo = TempDir::new().expect("repo");
    let keys = TempDir::new().expect("keys");
    init_empty_config(repo.path());

    let ed_pub = generate_ephemeral_ssh_pub(keys.path(), "teammate", "ed25519", None);
    let rsa_pub = generate_ephemeral_ssh_pub(keys.path(), "backup", "rsa", Some("2048"));
    let age_pub_ci = generate_ephemeral_age_pub();
    let age_pub_inline = generate_ephemeral_age_pub();

    // 1. Spaced .pub filename with --yes
    let spaced_pub_path = repo.path().join("alice key.pub");
    fs::write(&spaced_pub_path, format!("{ed_pub}\n")).expect("write spaced pub");
    envcrew_in(repo.path())
        .args(["add", "alice key.pub", "--yes"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("SHA256:")
                .and(predicate::str::contains("alice-key"))
                .and(predicate::str::contains("Run 'envcrew lock'")),
        );

    // 2. Filename starting with `age1` (`age1_ci.pub`) must resolve as file, not inline key
    let age_file_path = repo.path().join("age1_ci.pub");
    fs::write(&age_file_path, format!("{age_pub_ci}\r\n")).expect("write age1_ci.pub");
    envcrew_in(repo.path())
        .args(["add", "age1_ci.pub", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("age1_ci"));

    // 3. Inline age1... key with `--env prod --name prod-ci --yes`
    envcrew_in(repo.path())
        .args([
            "add",
            &age_pub_inline,
            "--env",
            "prod",
            "--name",
            "prod-ci",
            "--yes",
        ])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("prod-ci")
                .and(predicate::str::contains("Run 'envcrew lock --env=prod'")),
        );

    // 4. Inline ssh-ed25519 key with interactive `y\n` TOFU confirmation
    let interactive_ed = generate_ephemeral_ssh_pub(keys.path(), "carol", "ed25519", None);
    envcrew_in(repo.path())
        .args(["add", &interactive_ed, "--name", "carol"])
        .write_stdin("y\n")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("[y/N]:")
                .and(predicate::str::contains("carol"))
                .and(predicate::str::contains("Run 'envcrew lock'")),
        );

    // 5. Declined `n\n` and EOF leave `.envcrew.toml` byte-for-byte untouched
    let before_decline =
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read config before");
    let declined_age = generate_ephemeral_age_pub();

    envcrew_in(repo.path())
        .args(["add", &declined_age, "--name", "declined"])
        .write_stdin("n\n")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cancelled"));

    envcrew_in(repo.path())
        .args(["add", &declined_age, "--name", "eof-declined"])
        .write_stdin("")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cancelled"));

    let after_decline =
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read config after");
    assert_eq!(before_decline, after_decline);

    // 6. Multi-key `.pub` file produces `<base>` and `<base>-2`
    let multi_pub_path = repo.path().join("team.pub");
    fs::write(
        &multi_pub_path,
        format!("# team keys\n{ed_pub}\n{SAMPLE_ECDSA}\n{rsa_pub}\n"),
    )
    .expect("write multi pub");
    envcrew_in(repo.path())
        .args(["add", "team.pub", "--yes", "--all-keys"])
        .assert()
        .success()
        .stderr(predicate::str::contains("ecdsa-sha2-nistp256"))
        .stdout(predicate::str::contains("team").and(predicate::str::contains("team-2")));

    let raw_toml =
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read final config");
    assert!(!raw_toml.contains('\r'), ".envcrew.toml must use LF only");

    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load final config");
    assert_eq!(cfg.recipients.get("alice-key"), Some(&ed_pub));
    assert_eq!(cfg.recipients.get("age1_ci"), Some(&age_pub_ci));
    assert_eq!(cfg.recipients.get("prod-ci"), Some(&age_pub_inline));
    assert_eq!(cfg.recipients.get("carol"), Some(&interactive_ed));
    assert_eq!(cfg.recipients.get("team"), Some(&ed_pub));
    assert_eq!(cfg.recipients.get("team-2"), Some(&rsa_pub));
    assert!(!cfg.recipients.contains_key("declined"));
    assert!(!cfg.recipients.contains_key("eof-declined"));
    assert_eq!(cfg.env["prod"].recipients, vec!["prod-ci"]);
    assert!(cfg.env["dev"].recipients.contains(&"team".to_string()));
    assert!(cfg.env["dev"].recipients.contains(&"team-2".to_string()));
}

#[test]
fn tc_06_03_add_security_rejections_and_missing_files() {
    // 1. Missing `.envcrew.toml` fails cleanly without creating one
    let no_cfg_dir = TempDir::new().expect("no_cfg_dir");
    let valid_age = generate_ephemeral_age_pub();
    envcrew_in(no_cfg_dir.path())
        .args(["add", &valid_age, "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(".envcrew.toml"));
    assert!(!EnvcrewConfig::path_in(no_cfg_dir.path()).exists());

    // 2. Unsupported key formats (`INV-SEC-02`) and missing `.pub` file leave `.envcrew.toml` untouched
    let repo = TempDir::new().expect("repo");
    let before = init_empty_config(repo.path());

    for bad_inline in [SAMPLE_AGE_PLUGIN, SAMPLE_ECDSA, SAMPLE_SK] {
        envcrew_in(repo.path())
            .args(["add", bad_inline, "--yes"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("error:"));
    }

    // Single-key `.pub` containing unsupported SSH key or plugin key must also be rejected
    let plugin_pub = repo.path().join("plugin.pub");
    fs::write(&plugin_pub, format!("{SAMPLE_AGE_PLUGIN}\n")).expect("write plugin.pub");
    envcrew_in(repo.path())
        .args(["add", "plugin.pub", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("age plugins are disabled"));

    let ecdsa_pub = repo.path().join("ecdsa.pub");
    fs::write(&ecdsa_pub, format!("{SAMPLE_ECDSA}\n")).expect("write ecdsa.pub");
    envcrew_in(repo.path())
        .args(["add", "ecdsa.pub", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("ecdsa-sha2-nistp256"));

    // Missing `.pub` file must report file error rather than InvalidRecipientFormat
    let missing_path: PathBuf = repo.path().join("missing.pub");
    assert!(!missing_path.exists());
    envcrew_in(repo.path())
        .args(["add", "missing.pub", "--yes"])
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("failed to read public key file")
                .and(predicate::str::contains("invalid recipient public key format").not()),
        );

    let after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read config after");
    assert_eq!(before, after);
}

#[test]
fn tc_06_04_remove_scoping_pruning_and_mandatory_warnings() {
    let repo = TempDir::new().expect("repo");
    let alice_key = generate_ephemeral_age_pub();
    let teammate_key = generate_ephemeral_age_pub();
    let dev_only_key = generate_ephemeral_age_pub();

    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", &alice_key)
        .expect("alice dev");
    cfg.upsert_recipient("dev", "teammate", &teammate_key)
        .expect("teammate dev");
    cfg.upsert_recipient("prod", "teammate", &teammate_key)
        .expect("teammate prod");
    cfg.upsert_recipient("dev", "dev-only", &dev_only_key)
        .expect("dev-only");
    cfg.save_to_dir(repo.path()).expect("save config");

    // 1. Single-env removal (`dev`) preserves global `[recipients].teammate` since `prod` still uses it
    envcrew_in(repo.path())
        .args(["remove", "teammate"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed recipient `teammate`"))
        .stderr(
            predicate::str::contains("envcrew lock")
                .and(predicate::str::is_match("(?i)rotate").expect("regex"))
                .and(predicate::str::contains("Git history")),
        );

    let after_single = EnvcrewConfig::load_from_dir(repo.path()).expect("load after single");
    assert!(!after_single.env["dev"]
        .recipients
        .contains(&"teammate".to_string()));
    assert!(after_single.env["prod"]
        .recipients
        .contains(&"teammate".to_string()));
    assert_eq!(after_single.recipients.get("teammate"), Some(&teammate_key));

    // 2. Single-env removal of `dev-only` prunes global `[recipients]` since unreferenced
    envcrew_in(repo.path())
        .args(["remove", "dev-only", "--env", "dev"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed recipient `dev-only`"))
        .stderr(
            predicate::str::contains("envcrew lock")
                .and(predicate::str::is_match("(?i)rotate").expect("regex")),
        );

    let after_prune = EnvcrewConfig::load_from_dir(repo.path()).expect("load after prune");
    assert!(!after_prune.recipients.contains_key("dev-only"));

    // 3. `envcrew remove teammate --all` removes across all environments and prunes `[recipients]`
    envcrew_in(repo.path())
        .args(["remove", "teammate", "--all"])
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Removed recipient `teammate`")
                .and(predicate::str::contains("all environments")),
        )
        .stderr(
            predicate::str::contains("envcrew lock")
                .and(predicate::str::is_match("(?i)rotate").expect("regex"))
                .and(predicate::str::contains("Git history")),
        );

    let after_all = EnvcrewConfig::load_from_dir(repo.path()).expect("load after all");
    assert!(!after_all.recipients.contains_key("teammate"));
    assert!(!after_all.env["prod"]
        .recipients
        .contains(&"teammate".to_string()));
    assert_eq!(after_all.recipients.get("alice"), Some(&alice_key));

    // 4. Removing an absent alias exits `1` without modifying `.envcrew.toml`
    let before_absent =
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read before absent");
    envcrew_in(repo.path())
        .args(["remove", "absent-alias"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("error:"));
    envcrew_in(repo.path())
        .args(["remove", "absent-alias", "--all"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("error:"));
    let after_absent =
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read after absent");
    assert_eq!(before_absent, after_absent);
}

#[test]
fn boundary_github_handles_and_keys_body_edge_cases() {
    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());

    // Bare `@` and invalid handles must fail offline before any HTTP request.
    let too_long_handle = format!("@{}", "a".repeat(40));
    for bad_cli_handle in [
        "@",
        "@alice/keys",
        "@../evil",
        "@-alice",
        "@alice-",
        too_long_handle.as_str(),
        "@alice?x=1",
        "@alice#frag",
        "@@alice",
    ] {
        envcrew_in(repo.path())
            .args(["add", bad_cli_handle, "--yes"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("invalid GitHub username"));
    }

    // Consecutive hyphens (`a--b`) match SPEC §3.3 rule (1..=39 ASCII alphanumeric or `-`,
    // alphanumeric edges).
    assert_eq!(
        validate_github_username("a--b").expect("double hyphen allowed per spec"),
        "a--b"
    );

    // `parse_github_keys_body` with CRLF, trailing comments, age1plugin*, and native age1...
    let key_dir = TempDir::new().expect("keys");
    let ed_pub = generate_ephemeral_ssh_pub(key_dir.path(), "ed_comment", "ed25519", None);
    let ed_with_extra_comment = format!("{ed_pub} extra trailing comment");
    let expected_ed_fp = ssh_keygen_lf_fingerprint(&key_dir.path().join("ed_comment.pub"));
    let age_pub = generate_ephemeral_age_pub();

    let mixed_body = format!(
        "# header\r\n{ed_with_extra_comment}\r\n{SAMPLE_AGE_PLUGIN}\r\n{age_pub}\r\n{SAMPLE_ECDSA}\r\n"
    );
    let report = parse_github_keys_body("alice", &mixed_body).expect("should keep valid ssh key");
    assert_eq!(report.keys.len(), 1);
    assert_eq!(report.keys[0].fingerprint, expected_ed_fp);
    assert_eq!(report.skipped_notices.len(), 3);
    assert!(report.skipped_notices[0].contains("age plugins are disabled"));
    assert!(report.skipped_notices[1].contains("native age key"));
    assert!(report.skipped_notices[2].contains("ecdsa-sha2-nistp256"));

    // Body containing only age1plugin* fails with NoCompatibleKeys
    let plugin_only_err =
        parse_github_keys_body("bob", &format!("{SAMPLE_AGE_PLUGIN}\r\n")).expect_err("must fail");
    assert!(matches!(
        plugin_only_err,
        GitHubError::NoCompatibleKeys { .. }
    ));
}

#[test]
fn boundary_add_multikey_plugin_rejection_and_alias_collisions() {
    let repo = TempDir::new().expect("repo");
    let keys = TempDir::new().expect("keys");
    init_empty_config(repo.path());

    let key1 = generate_ephemeral_ssh_pub(keys.path(), "alice1", "ed25519", None);
    let key2 = generate_ephemeral_ssh_pub(keys.path(), "alice2", "ed25519", None);
    let key3 = generate_ephemeral_ssh_pub(keys.path(), "alice3", "ed25519", None);

    // 1. Multi-key .pub containing ssh-ed25519 + ecdsa-* + age1plugin* must reject immediately
    // (INV-SEC-02) without modifying `.envcrew.toml`.
    let before = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read before");
    let mixed_plugin_pub = repo.path().join("mixed_plugin.pub");
    fs::write(
        &mixed_plugin_pub,
        format!("{key1}\n{SAMPLE_ECDSA}\n{SAMPLE_AGE_PLUGIN}\n"),
    )
    .expect("write mixed_plugin.pub");
    envcrew_in(repo.path())
        .args(["add", "mixed_plugin.pub", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("age plugins are disabled"));
    let after_plugin = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read after");
    assert_eq!(before, after_plugin);

    // 2. Multi-key .pub with only ecdsa-* and sk-* must fail cleanly without modifying config.
    let unsupported_pub = repo.path().join("only_unsupported.pub");
    fs::write(&unsupported_pub, format!("{SAMPLE_ECDSA}\n{SAMPLE_SK}\n"))
        .expect("write only_unsupported.pub");
    envcrew_in(repo.path())
        .args(["add", "only_unsupported.pub", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no compatible public keys found"));
    assert_eq!(
        before,
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read after unsupported")
    );

    // 3. Target filenames `age1_team.pub` and `"my team key.pub"` work cleanly.
    let age1_team_pub = repo.path().join("age1_team.pub");
    fs::write(&age1_team_pub, format!("{key1}\n")).expect("write age1_team.pub");
    envcrew_in(repo.path())
        .args(["add", "age1_team.pub", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("age1_team"));

    let spaced_team_pub = repo.path().join("my team key.pub");
    fs::write(&spaced_team_pub, format!("{key2}\n")).expect("write my team key.pub");
    envcrew_in(repo.path())
        .args(["add", "my team key.pub", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("my-team-key"));

    // 4. Alias collision: [recipients] has `alice -> key1`; adding `key2` WITHOUT `--name`
    // (derived from `alice.pub` stem) must disambiguate to `alice-2` without clobbering `alice`.
    envcrew_in(repo.path())
        .args(["add", &key1, "--name", "alice", "--yes"])
        .assert()
        .success();

    let alice_pub = repo.path().join("alice.pub");
    fs::write(&alice_pub, format!("{key2}\n")).expect("write alice.pub");
    envcrew_in(repo.path())
        .args(["add", "alice.pub", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("alice-2"));

    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load after auto disambiguate");
    assert_eq!(cfg.recipients.get("alice"), Some(&key1));
    assert_eq!(cfg.recipients.get("alice-2"), Some(&key2));

    // Adding the SAME `key1` to `--env prod` without `--name` (via `alice_same.pub` -> no,
    // via inline key with `alice@laptop` comment or explicit same key) reuses existing alias
    // when derived base matches.
    fs::write(&alice_pub, format!("{key1}\n")).expect("write alice.pub with key1");
    envcrew_in(repo.path())
        .args(["add", "alice.pub", "--env", "prod", "--yes"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Pinned recipient `alice`"));

    // Adding `key3` WITH explicit `--name alice` is refused and changes nothing.
    let trust_path = envcrew::trust::trust_store_path(Some(&repo.path().join(".test-config")))
        .expect("trust path");
    let read_both = || {
        (
            fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read config"),
            fs::read_to_string(&trust_path).expect("read trust store"),
        )
    };
    let before_collision = read_both();
    for env in ["dev", "staging"] {
        envcrew_in(repo.path())
            .args(["add", &key3, "--env", env, "--name", "alice", "--yes"])
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains("`alice` already exists")
                    .and(predicate::str::contains("envcrew remove alice --all")),
            );
        assert_eq!(read_both(), before_collision);
    }

    // With several keys, a collision on a numbered alias is refused as well.
    let two_keys = repo.path().join("two.pub");
    fs::write(&two_keys, format!("{key1}\n{key3}\n")).expect("write two.pub");
    envcrew_in(repo.path())
        .args(["add", "two.pub", "--name", "alice", "--yes", "--all-keys"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("`alice-2` already exists"));
    assert_eq!(read_both(), before_collision);

    // The same key is not a collision, even if its comment differs.
    let blob: Vec<&str> = key1.split_whitespace().take(2).collect();
    envcrew_in(repo.path())
        .args(["add", &format!("{} other@host", blob.join(" "))])
        .args(["--env", "staging", "--name", "alice", "--yes"])
        .assert()
        .success();

    // Following the advice in the error replaces the key.
    envcrew_in(repo.path())
        .args(["remove", "alice", "--all"])
        .assert()
        .success();
    envcrew_in(repo.path())
        .args(["add", &key3, "--name", "alice", "--yes"])
        .assert()
        .success();
    let replaced = EnvcrewConfig::load_from_dir(repo.path()).expect("load after replace");
    assert_eq!(replaced.recipients.get("alice"), Some(&key3));
}

#[test]
fn add_name_rejects_whitespace() {
    let repo = TempDir::new().expect("repo");
    let before = init_empty_config(repo.path());
    for bad in ["  ", "my laptop"] {
        envcrew_in(repo.path())
            .args(["add", &generate_ephemeral_age_pub(), "--yes"])
            .args(["--name", bad])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("empty or contain whitespace"));
    }
    let after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read");
    assert_eq!(before, after);
}

#[test]
fn remove_all_names_every_environment_to_re_encrypt() {
    let repo = TempDir::new().expect("repo");
    let (alice, bob) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    let mut cfg = EnvcrewConfig::default();
    for (env, alias, key) in [
        ("dev", "alice", &alice),
        ("dev", "bob", &bob),
        ("prod", "bob", &bob),
        ("staging", "alice", &alice),
        ("qa", "alice", &alice),
        ("qa", "carol", &bob),
    ] {
        cfg.upsert_recipient(env, alias, key).expect("upsert");
    }
    cfg.save_to_dir(repo.path()).expect("save");
    let lock_lines = |alias: &str| -> Vec<String> {
        let out = envcrew_in(repo.path())
            .args(["remove", alias, "--all"])
            .assert()
            .success();
        String::from_utf8_lossy(&out.get_output().stderr)
            .lines()
            .filter_map(|line| line.find("envcrew lock").map(|at| line[at..].to_string()))
            .collect()
    };

    let bob_lines = lock_lines("bob");
    assert_eq!(bob_lines.len(), 2, "{bob_lines:?}");
    assert!(!bob_lines[0].contains("--env"), "{bob_lines:?}");
    assert!(bob_lines[1].contains("--env=prod"), "{bob_lines:?}");

    // One affected environment that is not `dev` must be named.
    let carol_lines = lock_lines("carol");
    assert_eq!(carol_lines.len(), 1, "{carol_lines:?}");
    assert!(carol_lines[0].contains("--env=qa"), "{carol_lines:?}");
}

#[test]
fn boundary_remove_nonexistent_env_and_named_env_warning() {
    let repo = TempDir::new().expect("repo");
    let alice_key = generate_ephemeral_age_pub();
    let bob_key = generate_ephemeral_age_pub();

    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", &alice_key)
        .expect("alice dev");
    cfg.upsert_recipient("prod", "alice", &alice_key)
        .expect("alice prod");
    cfg.upsert_recipient("prod", "bob", &bob_key)
        .expect("bob prod");
    cfg.save_to_dir(repo.path()).expect("save config");

    // 1. Removing from a nonexistent env exits 1 without touching `.envcrew.toml`.
    let before = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read before");
    envcrew_in(repo.path())
        .args(["remove", "alice", "--env", "staging"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("staging"));
    let after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read after");
    assert_eq!(before, after);

    // 2. Removing `alice` from `prod` prints confirmation on stdout AND warns with
    // `envcrew lock --env prod` + rotation on stderr, while keeping `alice` in `dev`.
    envcrew_in(repo.path())
        .args(["remove", "alice", "--env", "prod"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Removed recipient `alice` from environment `prod`",
        ))
        .stderr(
            predicate::str::contains("envcrew lock --env=prod")
                .and(predicate::str::is_match("(?i)rotate").expect("regex"))
                .and(predicate::str::contains("Git history")),
        );

    let after_prod_rm = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    assert!(after_prod_rm.env["dev"]
        .recipients
        .contains(&"alice".to_string()));
    assert!(!after_prod_rm.env["prod"]
        .recipients
        .contains(&"alice".to_string()));
    assert_eq!(after_prod_rm.recipients.get("alice"), Some(&alice_key));
}

#[cfg(unix)]
#[test]
fn boundary_symlinked_config_and_broken_pub_fail_without_corruption() {
    use std::os::unix::fs::symlink;

    // 1. Symlinked `.envcrew.toml` must fail cleanly on `add` and `remove` without corrupting target.
    let repo = TempDir::new().expect("repo");
    let target_cfg = repo.path().join("real_config.toml");
    let mut cfg = EnvcrewConfig::default();
    let alice_key = generate_ephemeral_age_pub();
    let bob_key = generate_ephemeral_age_pub();
    cfg.upsert_recipient("dev", "alice", &alice_key)
        .expect("upsert");
    let serialized = cfg.to_toml_string().expect("serialize");
    fs::write(&target_cfg, &serialized).expect("write target config");
    symlink(&target_cfg, EnvcrewConfig::path_in(repo.path())).expect("symlink .envcrew.toml");

    envcrew_in(repo.path())
        .args(["add", &bob_key, "--name", "bob", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));
    assert_eq!(
        fs::read_to_string(&target_cfg).expect("read target after add"),
        serialized
    );

    envcrew_in(repo.path())
        .args(["remove", "alice"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("symlink"));
    assert_eq!(
        fs::read_to_string(&target_cfg).expect("read target after remove"),
        serialized
    );

    // 2. Broken symlinked `.pub` file fails cleanly without touching a regular `.envcrew.toml`.
    let clean_repo = TempDir::new().expect("clean_repo");
    let before_clean = init_empty_config(clean_repo.path());
    symlink(
        clean_repo.path().join("does_not_exist.pub"),
        clean_repo.path().join("broken.pub"),
    )
    .expect("symlink broken.pub");

    envcrew_in(clean_repo.path())
        .args(["add", "broken.pub", "--yes"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("failed to read public key file"));
    assert_eq!(
        fs::read_to_string(EnvcrewConfig::path_in(clean_repo.path())).expect("read clean config"),
        before_clean
    );
}

#[test]
fn tc_13_01_multi_key_selection_and_all_keys_guard() {
    let repo = TempDir::new().expect("repo");
    let keys = TempDir::new().expect("keys");
    let before_cfg = init_empty_config(repo.path());
    let trust_file = repo.path().join(".test-config").join("trusted.toml");

    let k1 = generate_ephemeral_ssh_pub(keys.path(), "k1", "ed25519", None);
    let k2 = generate_ephemeral_ssh_pub(keys.path(), "k2", "ed25519", None);
    let k3 = generate_ephemeral_ssh_pub(keys.path(), "k3", "rsa", Some("2048"));

    // 1. Single-key source keeps `[y/N]: ` confirmation unchanged.
    let single_pub = repo.path().join("solo.pub");
    fs::write(&single_pub, format!("{k1}\n")).expect("write solo.pub");
    envcrew_in(repo.path())
        .args(["add", "solo.pub"])
        .write_stdin("y\n")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("Add recipient(s) to environment 'dev'? [y/N]:")
                .and(predicate::str::contains("Select key(s)").not()),
        );
    let cfg_after_single = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    assert_eq!(cfg_after_single.recipients.get("solo"), Some(&k1));

    // Reset to clean config for multi-key scenarios.
    fs::write(EnvcrewConfig::path_in(repo.path()), &before_cfg).expect("reset config");
    if trust_file.exists() {
        fs::remove_file(&trust_file).expect("remove trust file");
    }

    let multi_pub = repo.path().join("org.pub");
    fs::write(
        &multi_pub,
        format!("# multi-key bundle\n{k1}\n{SAMPLE_ECDSA}\n{k2}\n{k3}\n"),
    )
    .expect("write org.pub");

    // 2. `--yes` without `--all-keys` exits 1 with actionable error and does not modify config/trust.
    envcrew_in(repo.path())
        .args(["add", "org.pub", "--yes"])
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("3 compatible public keys")
                .and(predicate::str::contains("--all-keys")),
        );
    assert_eq!(
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read"),
        before_cfg
    );
    assert!(!trust_file.exists());

    // 3. Invalid / out-of-range selections and cancel/EOF leave config & trust untouched.
    for bad_input in ["n\n", "", "0\n", "99\n", "abc\n", "1,,2\n"] {
        envcrew_in(repo.path())
            .args(["add", "org.pub"])
            .write_stdin(bad_input)
            .assert()
            .code(1);
        assert_eq!(
            fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read"),
            before_cfg,
            "input {bad_input:?} must not modify .envcrew.toml"
        );
        assert!(
            !trust_file.exists(),
            "input {bad_input:?} must not write trusted.toml"
        );
    }

    // 4. `!yes && --all-keys` prompts `Add all 3 recipient(s) to environment 'dev'? [y/N]: `.
    envcrew_in(repo.path())
        .args(["add", "org.pub", "--all-keys"])
        .write_stdin("n\n")
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "Add all 3 recipient(s) to environment 'dev'? [y/N]:",
        ))
        .stderr(predicate::str::contains("cancelled"));
    assert_eq!(
        fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("read"),
        before_cfg
    );

    // 5. Empty Enter (`"\n"`) selects key `[1]` only (alias `org`, no `org-2`).
    envcrew_in(repo.path())
        .args(["add", "org.pub"])
        .write_stdin("\n")
        .assert()
        .success()
        .stdout(
            predicate::str::contains(
                "Select key(s) to add (e.g. 1, 1,2, all, or n to cancel) [1]:",
            )
            .and(predicate::str::contains("Pinned recipient `org`")),
        );
    let cfg_default = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    assert_eq!(cfg_default.recipients.get("org"), Some(&k1));
    assert!(!cfg_default.recipients.contains_key("org-2"));
    assert!(!cfg_default.recipients.contains_key("org-3"));

    // 6. `"1,2"` pins keys 1 and 2 (`pair`, `pair-2`) without key 3.
    fs::write(EnvcrewConfig::path_in(repo.path()), &before_cfg).expect("reset config");
    envcrew_in(repo.path())
        .args(["add", "org.pub", "--name", "pair"])
        .write_stdin("1,2\n")
        .assert()
        .success();
    let cfg_pair = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    assert_eq!(cfg_pair.recipients.get("pair"), Some(&k1));
    assert_eq!(cfg_pair.recipients.get("pair-2"), Some(&k2));
    assert!(!cfg_pair.recipients.contains_key("pair-3"));

    // 7. Interactive `"all"` pins all 3 compatible keys.
    fs::write(EnvcrewConfig::path_in(repo.path()), &before_cfg).expect("reset config");
    envcrew_in(repo.path())
        .args(["add", "org.pub", "--name", "allint"])
        .write_stdin("all\n")
        .assert()
        .success();
    let cfg_all_int = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    assert_eq!(cfg_all_int.recipients.get("allint"), Some(&k1));
    assert_eq!(cfg_all_int.recipients.get("allint-2"), Some(&k2));
    assert_eq!(cfg_all_int.recipients.get("allint-3"), Some(&k3));

    // 8. `--yes --all-keys` pins all 3 compatible keys without prompting.
    fs::write(EnvcrewConfig::path_in(repo.path()), &before_cfg).expect("reset config");
    envcrew_in(repo.path())
        .args(["add", "org.pub", "--name", "allyes", "--yes", "--all-keys"])
        .assert()
        .success();
    let cfg_all_yes = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    assert_eq!(cfg_all_yes.recipients.get("allyes"), Some(&k1));
    assert_eq!(cfg_all_yes.recipients.get("allyes-2"), Some(&k2));
    assert_eq!(cfg_all_yes.recipients.get("allyes-3"), Some(&k3));
}

#[test]
fn tc_15_03_add_ssh_rsa_warning_only_when_selected() {
    let repo = TempDir::new().expect("repo");
    let keys = TempDir::new().expect("keys");
    init_empty_config(repo.path());

    let ed_pub = generate_ephemeral_ssh_pub(keys.path(), "ed", "ed25519", None);
    let rsa_pub = generate_ephemeral_ssh_pub(keys.path(), "rsa", "rsa", Some("2048"));

    // 1. Single ssh-rsa key succeeds with non-fatal deprecation/RUSTSEC stderr warning.
    let rsa_file = repo.path().join("only_rsa.pub");
    fs::write(&rsa_file, format!("{rsa_pub}\n")).expect("write only_rsa.pub");
    envcrew_in(repo.path())
        .env("NO_COLOR", "1")
        .args(["add", "only_rsa.pub", "--name", "rsa-solo", "--yes"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("ssh-rsa")
                .and(predicate::str::contains("RUSTSEC-2023-0071"))
                .and(predicate::str::contains("ssh-ed25519"))
                .and(predicate::str::contains("age1..."))
                .and(predicate::str::contains("v1.0")),
        );

    // 2. Multi-key file with [ed25519, rsa]: selecting only [1] (ed25519) must NOT emit ssh-rsa warning.
    let mixed = repo.path().join("mixed.pub");
    fs::write(&mixed, format!("{ed_pub}\n{rsa_pub}\n")).expect("write mixed.pub");
    envcrew_in(repo.path())
        .env("NO_COLOR", "1")
        .args(["add", "mixed.pub", "--name", "ed-only"])
        .write_stdin("1\n")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("RUSTSEC-2023-0071")
                .not()
                .and(predicate::str::contains("ssh-rsa").not()),
        );

    // 3. Selecting [2] (ssh-rsa) from the same multi-key file DOES emit the warning.
    envcrew_in(repo.path())
        .env("NO_COLOR", "1")
        .args(["add", "mixed.pub", "--name", "rsa-picked"])
        .write_stdin("2\n")
        .assert()
        .success()
        .stderr(
            predicate::str::contains("ssh-rsa").and(predicate::str::contains("RUSTSEC-2023-0071")),
        );
}

#[test]
fn tc_15_02_remove_revokes_local_trust_for_env_and_all() {
    let repo = TempDir::new().expect("repo");
    let alice = generate_ephemeral_age_pub();
    let bob = generate_ephemeral_age_pub();

    envcrew_in(repo.path())
        .args(["init", "--key", &alice, "--name", "alice", "--yes"])
        .assert()
        .success();
    envcrew_in(repo.path())
        .args(["add", &bob, "--name", "bob", "--yes"])
        .assert()
        .success();
    envcrew_in(repo.path())
        .args(["add", &alice, "--env", "prod", "--name", "alice", "--yes"])
        .assert()
        .success();
    envcrew_in(repo.path())
        .args(["add", &bob, "--env", "prod", "--name", "bob", "--yes"])
        .assert()
        .success();

    fs::write(repo.path().join(".env"), "DEV_SECRET=1\n").expect("write .env");
    fs::write(repo.path().join(".env.prod"), "PROD_SECRET=2\n").expect("write .env.prod");
    envcrew_in(repo.path()).arg("lock").assert().success();
    envcrew_in(repo.path())
        .args(["lock", "--env", "prod"])
        .assert()
        .success();

    // 1. `remove bob --env dev` revokes local trust for `dev` only, keeping `prod`.
    envcrew_in(repo.path())
        .args(["remove", "bob", "--env", "dev"])
        .assert()
        .success();

    // Re-inject `bob` into `dev` in `.envcrew.toml` (simulating stale/re-added key).
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.upsert_recipient("dev", "bob", &bob)
        .expect("re-inject bob in dev");
    cfg.save_to_dir(repo.path()).expect("save");

    envcrew_in(repo.path())
        .args(["trust", "--status", "--env", "dev"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("NEW").and(predicate::str::contains("bob")));
    envcrew_in(repo.path())
        .args(["lock", "--env", "dev", "--yes"])
        .assert()
        .code(1);

    // `prod` still trusts `bob` and locks without prompt.
    envcrew_in(repo.path())
        .args(["lock", "--env", "prod", "--yes"])
        .assert()
        .success();

    // 2. `remove bob --all` revokes local trust across all environments (`prod` included).
    envcrew_in(repo.path())
        .args(["remove", "bob", "--all"])
        .assert()
        .success();
    let mut cfg2 = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg2.upsert_recipient("prod", "bob", &bob)
        .expect("re-inject bob in prod");
    cfg2.save_to_dir(repo.path()).expect("save");

    envcrew_in(repo.path())
        .args(["lock", "--env", "prod", "--yes"])
        .assert()
        .code(1);
}

/// A push can drop an alias or a whole environment without re-encrypting.
#[test]
fn remove_all_uses_local_trust_to_find_environments() {
    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());
    let (alice, bob) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    for env in ["dev", "prod", "qa"] {
        for (alias, key) in [("alice", &alice), ("bob", &bob)] {
            envcrew_in(repo.path())
                .args(["add", key, "--name", alias, "--env", env, "--yes"])
                .assert()
                .success();
        }
    }
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.remove_recipient("alice", "prod", false).expect("drop");
    cfg.env.remove("qa");
    cfg.save_to_dir(repo.path()).expect("save");

    envcrew_in(repo.path())
        .args(["remove", "alice", "--all"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("envcrew lock --env=prod")
                .and(predicate::str::contains("trusted recipient of `qa`"))
                .and(predicate::str::contains("lock --env=qa").not()),
        );
}

#[test]
fn add_and_init_refuse_to_replace_a_locally_trusted_key() {
    let mallory = generate_ephemeral_age_pub();
    for swapped in [false, true] {
        let repo = TempDir::new().expect("repo");
        init_empty_config(repo.path());
        envcrew_in(repo.path())
            .args(["add", &generate_ephemeral_age_pub()])
            .args(["--name", "alice", "--yes"])
            .assert()
            .success();
        let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        cfg.remove_recipient("alice", "dev", true).expect("drop");
        if swapped {
            cfg.recipients.insert("alice".to_string(), mallory.clone());
        }
        cfg.save_to_dir(repo.path()).expect("save");

        let trust_path = envcrew::trust::trust_store_path(Some(&repo.path().join(".test-config")))
            .expect("trust path");
        let read_both = || {
            (
                fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("config"),
                fs::read_to_string(&trust_path).expect("trust store"),
            )
        };
        let before = read_both();
        let add = ["add", &mallory, "--name", "alice", "--yes"];
        let init = ["init", "--key", &mallory, "--name", "alice", "--yes"];
        for args in [add.as_slice(), init.as_slice()] {
            envcrew_in(repo.path()).args(args).assert().code(1).stderr(
                predicate::str::contains("KEY CHANGED")
                    .and(predicate::str::contains("trust --env=dev --revoke=alice")),
            );
            assert_eq!(read_both(), before, "{args:?}");
        }

        // Following the advice in the error replaces the key.
        envcrew_in(repo.path())
            .args(["trust", "--env", "dev", "--revoke", "alice"])
            .assert()
            .success();
        envcrew_in(repo.path()).args(add).assert().success();
    }
}

#[test]
fn unsupported_key_types_from_the_config_are_escaped() {
    let repo = TempDir::new().expect("repo");
    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", "ecdsa-\u{1b}]0;pwn\u{202e} AAAA")
        .expect("upsert");
    cfg.save_to_dir(repo.path()).expect("save");
    for args in [&["trust", "--status"][..], &["lock"], &["remove", "alice"]] {
        let out = envcrew_in(repo.path())
            .env("NO_COLOR", "1")
            .args(args)
            .output()
            .expect("run");
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!text.contains("\u{1b}]0;pwn"), "{args:?}: {text:?}");
        assert!(!text.contains('\u{202e}'), "{args:?}: {text:?}");
    }
}

#[test]
fn remove_reports_the_same_key_under_other_aliases() {
    let bob = generate_ephemeral_age_pub();
    let repo = TempDir::new().expect("repo");
    let mut cfg = EnvcrewConfig::default();
    for (env, alias) in [
        ("dev", "bob"),
        ("dev", "bob-ci"),
        ("dev", "bob-laptop"),
        ("prod", "bob"),
        ("prod", "bob-ci"),
    ] {
        cfg.upsert_recipient(env, alias, &bob).expect("upsert");
    }
    cfg.upsert_recipient("dev", "alice", &generate_ephemeral_age_pub())
        .expect("alice");
    cfg.save_to_dir(repo.path()).expect("save");

    // Only the environment in scope is reported, and every alias in it.
    envcrew_in(repo.path())
        .args(["remove", "bob"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("envcrew remove bob-ci --env=dev")
                .and(predicate::str::contains(
                    "envcrew remove bob-laptop --env=dev",
                ))
                .and(predicate::str::contains("--env=prod").not())
                .and(predicate::str::contains("alice").not()),
        );
    envcrew_in(repo.path())
        .args(["remove", "bob", "--all"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("envcrew remove bob-ci --env=dev")
                .and(predicate::str::contains("envcrew remove bob-ci --env=prod")),
        );
}

#[test]
fn remove_points_to_revoke_when_only_local_trust_is_left() {
    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());
    envcrew_in(repo.path())
        .args(["add", &generate_ephemeral_age_pub()])
        .args(["--name", "alice", "--yes"])
        .assert()
        .success();
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.remove_recipient("alice", "dev", true).expect("drop");
    cfg.save_to_dir(repo.path()).expect("save");
    for args in [&["remove", "alice", "--all"][..], &["remove", "alice"]] {
        envcrew_in(repo.path()).args(args).assert().code(1).stderr(
            predicate::str::contains("envcrew trust --env=dev --revoke=alice")
                .and(predicate::str::contains("environment \"all\"").not()),
        );
    }
    envcrew_in(repo.path())
        .args(["trust", "--env=dev", "--revoke=alice"])
        .assert()
        .success();
    envcrew_in(repo.path())
        .args(["remove", "alice", "--all"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("\"alice\" is not in"));
}

/// Suggested commands must work when pasted, whatever the names are.
#[test]
fn suggested_commands_are_safe_for_unusual_names() {
    let (old, new) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    let old_fp = envcrew::crypto::compute_fingerprint(&old).expect("fp");
    for (alias, remove, revoke) in [
        ("-x", "envcrew remove --all -- -x", "--revoke=-x"),
        ("a;$(id)", "envcrew remove --all <ALIAS>", old_fp.as_str()),
    ] {
        let repo = TempDir::new().expect("repo");
        init_empty_config(repo.path());
        let name = format!("--name={alias}");
        envcrew_in(repo.path())
            .args(["add", &old, "--env=-qa", &name, "--yes"])
            .assert()
            .success()
            .stdout(predicate::str::contains("envcrew lock --env=-qa"));
        envcrew_in(repo.path())
            .args(["add", &new, "--env=-qa", &name, "--yes"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains(format!("`{remove}`")));

        let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        cfg.remove_recipient(alias, "-qa", true).expect("drop");
        cfg.save_to_dir(repo.path()).expect("save");
        envcrew_in(repo.path())
            .args(["add", &new, "--env=-qa", &name, "--yes"])
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains("envcrew trust --env=-qa --revoke=")
                    .and(predicate::str::contains(format!("{revoke}`"))),
            );
        envcrew_in(repo.path())
            .args(["trust", "--env=-qa"])
            .arg(format!(
                "--revoke={}",
                revoke.trim_start_matches("--revoke=")
            ))
            .assert()
            .success();
    }

    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());
    envcrew_in(repo.path())
        .args(["add", &old, "--name=-x", "--yes"])
        .assert()
        .success();
    envcrew_in(repo.path())
        .args(["remove", "--all", "--", "-x"])
        .assert()
        .success();
}

/// A push can list a teammate's key for the alias that is being removed.
#[test]
fn remove_does_not_suggest_locking_out_the_owner_of_a_swapped_key() {
    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());
    let (alice, bob) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    for (alias, key) in [("alice", &alice), ("bob", &bob)] {
        envcrew_in(repo.path())
            .args(["add", key, "--name", alias, "--yes"])
            .assert()
            .success();
    }
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.recipients.insert("bob".to_string(), alice.clone());
    cfg.save_to_dir(repo.path()).expect("save");

    envcrew_in(repo.path())
        .args(["remove", "bob"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("binds that key to `alice`, not to `bob`")
                .and(predicate::str::contains("Do not remove that alias"))
                .and(predicate::str::contains("envcrew remove alice").not()),
        );
}

/// Same attack, when local trust does not know the teammate or the keys are swapped.
#[test]
fn remove_gives_no_command_against_a_teammate_with_an_unknown_or_swapped_key() {
    let (alice, bob) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    let carol = generate_ephemeral_age_pub();
    for (entries, other) in [
        ([("bob", &carol), ("carol", &carol)], "carol"),
        ([("bob", &alice), ("alice", &bob)], "alice"),
    ] {
        let repo = TempDir::new().expect("repo");
        init_empty_config(repo.path());
        for (alias, key) in [("alice", &alice), ("bob", &bob)] {
            envcrew_in(repo.path())
                .args(["add", key, "--name", alias, "--yes"])
                .assert()
                .success();
        }
        let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        for (alias, key) in entries {
            cfg.upsert_recipient("dev", alias, key).expect("upsert");
        }
        cfg.save_to_dir(repo.path()).expect("save");
        envcrew_in(repo.path())
            .args(["remove", "bob"])
            .assert()
            .success()
            .stderr(
                predicate::str::contains("to a different key")
                    .and(predicate::str::contains(format!("of `dev` as `{other}`")))
                    .and(predicate::str::contains(format!("envcrew remove {other}")).not())
                    .and(predicate::str::contains(format!("--revoke={other}")).not()),
            );
    }
}

/// An old trust record has no alias, so a push can make it look like anyone's.
#[test]
fn remove_never_revokes_an_old_record_of_another_key() {
    let (bob, carol) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    let carol_fp = compute_fingerprint(&carol).expect("fp");
    for args in [
        &["remove", "bob", "--env", "prod"][..],
        &["remove", "bob", "--all"],
    ] {
        let repo = TempDir::new().expect("repo");
        let config_dir = repo.path().join(".test-config");
        init_empty_config(repo.path());
        envcrew_in(repo.path())
            .args(["add", &bob, "--name", "bob", "--yes"])
            .assert()
            .success();
        envcrew::trust::record_trusted_recipients(
            repo.path(),
            "prod",
            std::slice::from_ref(&carol_fp),
            Some(&config_dir),
        )
        .expect("old record");
        let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
        cfg.recipients.insert("bob".to_string(), carol.clone());
        cfg.save_to_dir(repo.path()).expect("save");

        envcrew_in(repo.path()).args(args).assert().stderr(
            predicate::str::contains("still trusts `bob`")
                .not()
                .and(predicate::str::contains("`bob` was a trusted recipient").not())
                .and(predicate::str::contains(format!(
                    "lists {carol_fp} for `bob`, but your local trust store does not"
                ))),
        );
        let records =
            envcrew::trust::load_local_records(repo.path(), Some(&config_dir)).expect("records");
        assert!(records["prod"].legacy_fingerprints.contains(&carol_fp));
    }
}

#[test]
fn remove_explains_trust_left_for_an_environment_missing_from_the_config() {
    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());
    for env in ["dev", "qa"] {
        envcrew_in(repo.path())
            .args(["add", &generate_ephemeral_age_pub()])
            .args(["--name", &format!("alice-{env}"), "--env", env, "--yes"])
            .assert()
            .success();
    }
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.env.remove("qa");
    cfg.save_to_dir(repo.path()).expect("save");
    let before = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("before");

    envcrew_in(repo.path())
        .args(["remove", "alice-qa", "--env", "qa"])
        .assert()
        .code(1)
        .stderr(
            predicate::str::contains("still trusts `alice-qa`")
                .and(predicate::str::contains("nothing was changed"))
                .and(predicate::str::contains(
                    "`envcrew trust --env=qa --revoke=alice-qa`",
                )),
        );
    let after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("after");
    assert_eq!(before, after);

    // The suggested command works, and then nothing is left to explain.
    envcrew_in(repo.path())
        .args(["trust", "--env=qa", "--revoke=alice-qa"])
        .assert()
        .success();
    envcrew_in(repo.path())
        .args(["remove", "alice-qa", "--env", "qa"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("is not defined"));
}

/// Trust stores from old versions hold fingerprints without an alias.
#[test]
fn remove_all_finds_environments_through_old_trust_records() {
    let repo = TempDir::new().expect("repo");
    let (alice, bob) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    let mut cfg = EnvcrewConfig::default();
    for env in ["dev", "prod", "staging"] {
        cfg.upsert_recipient(env, "alice", &alice).expect("alice");
    }
    cfg.upsert_recipient("dev", "bob", &bob).expect("bob");
    cfg.save_to_dir(repo.path()).expect("save");
    let bob_fp = compute_fingerprint(&bob).expect("fp");
    for env in ["prod", "qa"] {
        envcrew::trust::record_trusted_recipients(
            repo.path(),
            env,
            std::slice::from_ref(&bob_fp),
            Some(&repo.path().join(".test-config")),
        )
        .expect("old record");
    }

    envcrew_in(repo.path())
        .args(["remove", "bob", "--all"])
        .assert()
        .success()
        .stderr(
            predicate::str::contains("envcrew lock --env=prod")
                .and(predicate::str::contains(
                    "a key that `.envcrew.toml` lists for `bob` was a trusted recipient of `qa`",
                ))
                .and(predicate::str::contains("--env=staging").not()),
        );
}

/// Such an alias looks like another one, and the config would not load again.
#[test]
fn add_and_init_reject_invisible_characters_in_names() {
    let key = generate_ephemeral_age_pub();
    for c in ['\u{200b}', '\u{2060}', '\u{3164}', '\u{feff}'] {
        let name = format!("--name=bo{c}b");
        let repo = TempDir::new().expect("repo");
        envcrew_in(repo.path())
            .args(["init", "--key", &key, &name, "--yes"])
            .assert()
            .code(1);
        assert!(!EnvcrewConfig::path_in(repo.path()).exists());

        let before = init_empty_config(repo.path());
        envcrew_in(repo.path())
            .args(["add", &key, &name, "--yes"])
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains(format!("\\u{{{:x}}}", u32::from(c)))
                    .and(predicate::str::contains(c).not()),
            );
        let after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("after");
        assert_eq!(before, after);
    }
}

#[cfg(unix)]
#[test]
fn unwritable_trust_store_is_explained() {
    use std::os::unix::fs::PermissionsExt;

    let repo = TempDir::new().expect("repo");
    init_empty_config(repo.path());
    let (alice, bob) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    for env in ["dev", "prod"] {
        envcrew_in(repo.path())
            .args(["add", &alice, "--name", "alice", "--env", env, "--yes"])
            .assert()
            .success();
    }
    let store = envcrew::trust::trust_store_path(Some(&repo.path().join(".test-config")))
        .expect("trust path");
    let dir = store.parent().expect("parent");
    let set_mode = |mode| {
        fs::set_permissions(dir, fs::Permissions::from_mode(mode)).expect("chmod");
    };
    set_mode(0o500);
    if fs::write(dir.join("probe"), "").is_ok() {
        set_mode(0o700);
        return; // Running as root, so permissions do not apply.
    }
    let add = envcrew_in(repo.path())
        .args(["add", &bob, "--name", "bob", "--env", "prod", "--yes"])
        .output()
        .expect("add");
    let remove = envcrew_in(repo.path())
        .args(["remove", "alice", "--all"])
        .output()
        .expect("remove");
    set_mode(0o700);

    let add_err = String::from_utf8_lossy(&add.stderr);
    assert_eq!(add.status.code(), Some(1), "{add_err}");
    assert!(add_err.contains("was already changed"), "{add_err}");
    assert!(add_err.contains("envcrew trust --env=prod`"), "{add_err}");
    let cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    assert!(cfg.recipients.contains_key("bob"));

    let remove_err = String::from_utf8_lossy(&remove.stderr);
    assert_eq!(remove.status.code(), Some(1), "{remove_err}");
    for command in [
        "envcrew trust --env=dev --revoke=alice",
        "envcrew trust --env=prod --revoke=alice",
        "envcrew lock --env=prod",
    ] {
        assert!(remove_err.contains(command), "{command}: {remove_err}");
    }
}

/// A push can rename the alias or the environment. Revoking local trust would then
/// leave the key in `.envcrew.toml`, so the refusal says where it is still listed.
#[test]
fn refused_remove_names_where_the_key_is_still_listed() {
    let setup = |env: &str| {
        let repo = TempDir::new().expect("repo");
        init_empty_config(repo.path());
        let key = generate_ephemeral_age_pub();
        envcrew_in(repo.path())
            .args(["add", &key, "--name", "bob", "--env", env, "--yes"])
            .assert()
            .success();
        (repo, key)
    };

    // `bob` became `carol`, with the same key.
    let (repo, key) = setup("dev");
    let mut cfg = EnvcrewConfig::load_from_dir(repo.path()).expect("load");
    cfg.remove_recipient("bob", "dev", true).expect("drop");
    cfg.upsert_recipient("dev", "carol", &key).expect("carol");
    cfg.save_to_dir(repo.path()).expect("save");
    for args in [&["remove", "bob"][..], &["remove", "bob", "--all"]] {
        envcrew_in(repo.path()).args(args).assert().code(1).stderr(
            predicate::str::contains("is still a recipient of `dev` as `carol`")
                .and(predicate::str::contains("`envcrew remove carol --env=dev`"))
                .and(predicate::str::contains(
                    "`envcrew trust --env=dev --revoke=bob`",
                )),
        );
    }

    // `prod` became `production`, alone or together with the alias.
    for (alias, expected) in [
        ("bob", "still lists `bob` as a recipient of `production`"),
        ("carol", "is still a recipient of `production` as `carol`"),
    ] {
        let (repo, key) = setup("prod");
        let mut cfg = EnvcrewConfig::default();
        cfg.upsert_recipient("production", alias, &key)
            .expect("renamed");
        cfg.save_to_dir(repo.path()).expect("save");
        let before = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("before");
        envcrew_in(repo.path())
            .args(["remove", "bob", "--env", "prod"])
            .assert()
            .code(1)
            .stderr(
                predicate::str::contains(expected).and(predicate::str::contains(
                    "`envcrew trust --env=prod --revoke=bob`",
                )),
            );
        let after = fs::read_to_string(EnvcrewConfig::path_in(repo.path())).expect("after");
        assert_eq!(before, after);
    }
}

/// The rename can be hidden by a new environment under the old name, or combined
/// with a key swap. Then the command would remove a teammate's key.
#[test]
fn refused_remove_handles_a_decoy_environment_and_swapped_keys() {
    let (alice, bob) = (generate_ephemeral_age_pub(), generate_ephemeral_age_pub());
    for (is_swapped, has_decoy) in [(false, true), (true, false), (true, true)] {
        let repo = TempDir::new().expect("repo");
        init_empty_config(repo.path());
        for (alias, key) in [("alice", &alice), ("bob", &bob)] {
            envcrew_in(repo.path())
                .args(["add", key, "--name", alias, "--env", "prod", "--yes"])
                .assert()
                .success();
        }
        let (alice_key, bob_key) = if is_swapped {
            (&bob, &alice)
        } else {
            (&alice, &bob)
        };
        let mut cfg = EnvcrewConfig::default();
        for (alias, key) in [("alice", alice_key), ("bob", bob_key)] {
            cfg.upsert_recipient("production", alias, key)
                .expect("renamed");
        }
        if has_decoy {
            cfg.upsert_recipient("prod", "alice", alice_key)
                .expect("decoy");
        }
        cfg.save_to_dir(repo.path()).expect("save");
        let out = envcrew_in(repo.path())
            .args(["remove", "bob", "--env", "prod"])
            .output()
            .expect("remove");
        let text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{text}");
        assert!(
            text.contains("still lists `bob` as a recipient of `production`"),
            "{text}"
        );
        assert_eq!(text.contains("envcrew remove"), !is_swapped, "{text}");
        assert!(!text.contains("--revoke=alice"), "{text}");
    }
}

/// Issue #104: `add` and `remove` processes that run at once keep every change
/// to `.envcrew.toml` and to the trust store, and leave no lock file in the repo.
#[test]
fn concurrent_add_and_remove_processes_keep_every_change() {
    let dir = TempDir::new().expect("tempdir");
    init_empty_config(dir.path());
    let leaving: Vec<String> = (0..3).map(|i| format!("old{i}")).collect();
    for alias in &leaving {
        envcrew_in(dir.path())
            .args([
                "add",
                &generate_ephemeral_age_pub(),
                "--name",
                alias,
                "--yes",
            ])
            .assert()
            .success();
    }
    let joining: Vec<String> = (0..5).map(|i| format!("new{i}")).collect();

    let binary = assert_cmd::cargo::cargo_bin("envcrew");
    let spawn = |args: Vec<String>| {
        StdCommand::new(&binary)
            .args(args)
            .current_dir(dir.path())
            .env("ENVCREW_CONFIG_DIR", dir.path().join(".test-config"))
            .env("NO_COLOR", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn envcrew")
    };
    let mut children = Vec::new();
    for alias in &leaving {
        children.push(spawn(vec!["remove".into(), alias.clone(), "--all".into()]));
    }
    for alias in &joining {
        let key = generate_ephemeral_age_pub();
        children.push(spawn(vec![
            "add".into(),
            key,
            "--name".into(),
            alias.clone(),
            "--yes".into(),
        ]));
    }
    for child in children {
        let output = child.wait_with_output().expect("wait for envcrew");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let config = EnvcrewConfig::load_from_dir(dir.path()).expect("load");
    let mut dev = config.env["dev"].recipients.clone();
    dev.sort();
    assert_eq!(dev, joining);
    assert_eq!(
        config.recipients.keys().cloned().collect::<Vec<_>>(),
        joining
    );

    // The trust store matches: no new/untrusted key and no removed one left.
    envcrew_in(dir.path())
        .args(["trust", "--status", "--env", "dev"])
        .env("NO_COLOR", "1")
        .assert()
        .success()
        .stderr(predicate::str::contains("warning:").not());

    let mut in_repo: Vec<String> = fs::read_dir(dir.path())
        .expect("read repo")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    in_repo.sort();
    assert_eq!(in_repo, [".envcrew.toml", ".test-config"]);
}

/// Without a writable config folder, `remove` cannot take the `.envcrew.toml`
/// lock. It changes nothing and says how to fix it (issue #104 security review).
#[cfg(unix)]
#[test]
fn remove_without_a_writable_config_folder_changes_nothing() {
    use std::os::unix::fs::PermissionsExt;

    let repo = TempDir::new().expect("repo");
    let mut cfg = EnvcrewConfig::default();
    cfg.upsert_recipient("dev", "alice", &generate_ephemeral_age_pub())
        .expect("upsert");
    cfg.save_to_dir(repo.path()).expect("save");
    let before = fs::read(EnvcrewConfig::path_in(repo.path())).expect("read");

    let locked = TempDir::new().expect("config folder");
    fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o500)).expect("chmod");
    let root = fs::write(locked.path().join("probe"), "").is_ok();
    let output = envcrew_in(repo.path())
        .env("ENVCREW_CONFIG_DIR", locked.path())
        .env("NO_COLOR", "1")
        .args(["remove", "alice"])
        .output()
        .expect("remove");
    fs::set_permissions(locked.path(), fs::Permissions::from_mode(0o700)).expect("chmod back");
    if root {
        return; // Permissions do not apply to root.
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("cannot create the lock for `.envcrew.toml`"),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was changed"), "{stderr}");
    assert!(stderr.contains("ENVCREW_CONFIG_DIR"), "{stderr}");
    assert_eq!(
        fs::read(EnvcrewConfig::path_in(repo.path())).expect("read"),
        before
    );
}
