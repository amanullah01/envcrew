use std::fs;
use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn check_cmd(dir: &Path, args: &[&str]) -> assert_cmd::assert::Assert {
    let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
    cmd.current_dir(dir)
        .env_remove("NO_COLOR")
        .arg("check")
        .args(args)
        .assert()
}

fn write_file(dir: &Path, rel: &str, contents: &str) {
    fs::write(dir.join(rel), contents).expect("write fixture file");
}

// TC-08-01: Clean LF .env.example vs Windows CRLF .env exits 0 with zero false positives.
#[test]
fn tc_08_01_clean_lf_example_vs_crlf_env_exits_zero() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        ".env.example",
        concat!(
            "# App configuration\n",
            "DATABASE_URL=\n",
            "\n",
            "export PORT= # http port\n",
            "API_KEY=\n",
        ),
    );
    write_file(
        dir.path(),
        ".env",
        concat!(
            "# Local secrets (Windows CRLF)\r\n",
            "DATABASE_URL=\"postgres://user:super_secret_pw@localhost/db?sslmode=require\"\r\n",
            "\r\n",
            "export PORT=8080 # local\r\n",
            "API_KEY='sk_live_secret_value_001'\r\n",
        ),
    );

    check_cmd(dir.path(), &["--ci"])
        .success()
        .stdout(
            predicate::str::contains("in sync")
                .and(predicate::str::contains("\x1b[").not())
                .and(predicate::str::contains("super_secret_pw").not())
                .and(predicate::str::contains("sk_live_secret_value_001").not()),
        )
        .stderr(predicate::str::is_empty());
}

// TC-08-02: Missing & extra key drift exits 1, no ANSI under --ci, never leaks secrets (INV-SEC-08).
#[test]
fn tc_08_02_drift_exits_1_reports_keys_without_ansi_or_secret_values() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), ".env.example", "DATABASE_URL=\nSTRIPE_KEY=\n");
    write_file(
        dir.path(),
        ".env",
        "DATABASE_URL=db_secret_xyz\nLOCAL_DEBUG=top_secret_val_987\n",
    );

    check_cmd(dir.path(), &["--ci"])
        .code(1)
        .stdout(
            predicate::str::contains("- STRIPE_KEY")
                .and(predicate::str::contains("+ LOCAL_DEBUG"))
                .and(predicate::str::contains("\x1b[").not())
                .and(predicate::str::contains("top_secret_val_987").not())
                .and(predicate::str::contains("db_secret_xyz").not()),
        )
        .stderr(
            predicate::str::contains("error:")
                .and(predicate::str::contains("top_secret_val_987").not())
                .and(predicate::str::contains("db_secret_xyz").not()),
        );
}

#[test]
fn tc_08_02_malformed_env_exits_1_without_leaking_secret_values() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), ".env.example", "API_KEY=\n");
    write_file(
        dir.path(),
        ".env",
        "API_KEY=\"unclosed_top_secret_val_987\n",
    );

    check_cmd(dir.path(), &["--ci"])
        .code(1)
        .stdout(predicate::str::contains("unclosed_top_secret_val_987").not())
        .stderr(
            predicate::str::contains("error:")
                .and(predicate::str::contains("unclosed_top_secret_val_987").not()),
        );
}

// TC-08-03: Named environment (--env prod) against .env.example, .env.prod.example, and .envcrew.toml.
#[test]
fn tc_08_03_named_env_prod_sync_and_drift_across_examples_and_toml() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), ".env.example", "SHARED_KEY=\nPROD_URL=\n");
    write_file(
        dir.path(),
        ".env.prod",
        "SHARED_KEY=prod_shared_secret\r\nPROD_URL=https://prod.example.com\r\n",
    );

    // 1. Default fallback to .env.example when .env.prod.example is absent -> exit 0.
    check_cmd(dir.path(), &["--env", "prod", "--ci"])
        .success()
        .stdout(
            predicate::str::contains(".env.prod")
                .and(predicate::str::contains(".env.example"))
                .and(predicate::str::contains("in sync"))
                .and(predicate::str::contains("\x1b[").not())
                .and(predicate::str::contains("prod_shared_secret").not()),
        );

    // 2. When .env.prod.example is present, it takes precedence over .env.example.
    write_file(
        dir.path(),
        ".env.prod.example",
        "SHARED_KEY=\nPROD_URL=\nPROD_SIGNING_KEY=\n",
    );
    check_cmd(dir.path(), &["--env", "prod", "--ci"])
        .code(1)
        .stdout(
            predicate::str::contains("- PROD_SIGNING_KEY")
                .and(predicate::str::contains(".env.prod.example"))
                .and(predicate::str::contains("\x1b[").not())
                .and(predicate::str::contains("prod_shared_secret").not()),
        );

    write_file(
        dir.path(),
        ".env.prod",
        "SHARED_KEY=prod_shared_secret\nPROD_URL=https://prod.example.com\nPROD_SIGNING_KEY=sig_secret_456\n",
    );
    check_cmd(dir.path(), &["--env", "prod", "--ci"])
        .success()
        .stdout(
            predicate::str::contains("in sync")
                .and(predicate::str::contains(".env.prod.example"))
                .and(predicate::str::contains("sig_secret_456").not()),
        );

    // 3. Configured .envcrew.toml profile path resolution for --env prod.
    write_file(
        dir.path(),
        ".envcrew.toml",
        r#"version = 1

[recipients]
ci = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.prod]
file = "deploy/.env.prod"
encrypted = "deploy/.env.prod.enc"
example = "deploy/.env.prod.example"
recipients = ["ci"]
"#,
    );
    fs::create_dir_all(dir.path().join("deploy")).expect("create deploy dir");
    write_file(dir.path(), "deploy/.env.prod.example", "DEPLOY_TOKEN=\n");
    write_file(
        dir.path(),
        "deploy/.env.prod",
        "DEPLOY_TOKEN=deploy_secret_789\n",
    );

    check_cmd(dir.path(), &["--env", "prod", "--ci"])
        .success()
        .stdout(
            predicate::str::contains("deploy/.env.prod")
                .and(predicate::str::contains("in sync"))
                .and(predicate::str::contains("deploy_secret_789").not()),
        );

    // Drift under configured .envcrew.toml profile -> exit 1.
    write_file(
        dir.path(),
        "deploy/.env.prod",
        "EXTRA_DEPLOY=deploy_secret_789\n",
    );
    check_cmd(dir.path(), &["--env", "prod", "--ci"])
        .code(1)
        .stdout(
            predicate::str::contains("- DEPLOY_TOKEN")
                .and(predicate::str::contains("+ EXTRA_DEPLOY"))
                .and(predicate::str::contains("deploy_secret_789").not()),
        );

    // Undefined env in .envcrew.toml -> exit 1.
    check_cmd(dir.path(), &["--env", "staging", "--ci"])
        .code(1)
        .stderr(
            predicate::str::contains("error:")
                .and(predicate::str::contains("deploy_secret_789").not()),
        );
}

#[test]
fn tc_08_03_missing_env_and_invalid_env_name_exit_1_without_leaking_secrets() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), ".env.example", "SECRET_KEY=\n");

    // Missing .env file -> exit 1.
    check_cmd(dir.path(), &["--ci"])
        .code(1)
        .stderr(predicate::str::contains("error:").and(predicate::str::contains(".env")));

    // Invalid/reserved --env names -> exit 1 without leaking secrets from existing files.
    write_file(dir.path(), ".env", "SECRET_KEY=must_never_leak_999\n");
    for invalid_env in ["../evil", "enc", "example", "bad env"] {
        check_cmd(dir.path(), &["--env", invalid_env, "--ci"])
            .code(1)
            .stdout(predicate::str::contains("must_never_leak_999").not())
            .stderr(
                predicate::str::contains("error:")
                    .and(predicate::str::contains("must_never_leak_999").not()),
            );
    }
}

#[test]
fn boundary_bom_crlf_duplicate_keys_multiline_and_export_parity() {
    let dir = TempDir::new().expect("tempdir");
    // UTF-8 BOM + LF + duplicate key + export asymmetry
    write_file(
        dir.path(),
        ".env.example",
        "\u{FEFF}FOO=\nBAR=\nFOO=\nexport BAZ=\nPEM=\n",
    );
    // UTF-8 BOM + CRLF + reordered + multiline single/double quoted values containing `KEY=val`
    write_file(
        dir.path(),
        ".env",
        concat!(
            "\u{FEFF}BAZ=plain_secret_baz\r\n",
            "export FOO=secret_foo_val\r\n",
            "BAR='line1\r\nFAKE_INNER_KEY=inner_single_secret\r\nline3'\r\n",
            "PEM=\"-----BEGIN KEY-----\r\nFAKE_DOUBLE=inner_double_secret\r\n-----END KEY-----\" # comment\r\n",
        ),
    );

    check_cmd(dir.path(), &["--ci"])
        .success()
        .stdout(
            predicate::str::contains("in sync")
                .and(predicate::str::contains("\x1b[").not())
                .and(predicate::str::contains("plain_secret_baz").not())
                .and(predicate::str::contains("secret_foo_val").not())
                .and(predicate::str::contains("inner_single_secret").not())
                .and(predicate::str::contains("inner_double_secret").not()),
        )
        .stderr(predicate::str::is_empty());
}

#[test]
fn boundary_no_color_and_non_utf8_and_syntax_errors_never_leak_secrets() {
    let dir = TempDir::new().expect("tempdir");
    write_file(dir.path(), ".env.example", "API_KEY=\n");
    write_file(dir.path(), ".env", "EXTRA_KEY=secret_no_color_val\n");

    // NO_COLOR suppresses ANSI without --ci
    let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
    cmd.current_dir(dir.path())
        .env("NO_COLOR", "1")
        .arg("check")
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("- API_KEY")
                .and(predicate::str::contains("+ EXTRA_KEY"))
                .and(predicate::str::contains("\x1b[").not())
                .and(predicate::str::contains("secret_no_color_val").not()),
        );

    // Non-UTF-8 .env must fail cleanly without leaking raw bytes (`INV-SEC-08`)
    fs::write(
        dir.path().join(".env"),
        b"API_KEY=\xff\xfeNON_UTF8_SECRET_999\n",
    )
    .expect("write non-utf8 .env");
    check_cmd(dir.path(), &["--ci"])
        .code(1)
        .stdout(predicate::str::contains("NON_UTF8_SECRET_999").not())
        .stderr(
            predicate::str::contains("not valid UTF-8")
                .and(predicate::str::contains("NON_UTF8_SECRET_999").not()),
        );

    // Malformed .env variants never leak secret tokens
    for malformed in [
        "MALFORMED_SECRET_TOKEN_111\n",
        "=MALFORMED_SECRET_TOKEN_111\n",
        "123INVALID=MALFORMED_SECRET_TOKEN_111\n",
        "API_KEY=\"ok\" MALFORMED_SECRET_TOKEN_111\n",
    ] {
        write_file(dir.path(), ".env", malformed);
        check_cmd(dir.path(), &["--ci"])
            .code(1)
            .stdout(predicate::str::contains("MALFORMED_SECRET_TOKEN_111").not())
            .stderr(
                predicate::str::contains("error:")
                    .and(predicate::str::contains("MALFORMED_SECRET_TOKEN_111").not()),
            );
    }

    // Non-UTF-8 .envcrew.toml must not leak secret bytes
    fs::write(
        dir.path().join(".envcrew.toml"),
        b"version = 1\n# \xff\xfeTOML_SECRET_888\n",
    )
    .expect("write non-utf8 toml");
    write_file(dir.path(), ".env", "API_KEY=ok\n");
    check_cmd(dir.path(), &["--ci"])
        .code(1)
        .stdout(predicate::str::contains("TOML_SECRET_888").not())
        .stderr(
            predicate::str::contains("error:")
                .and(predicate::str::contains("TOML_SECRET_888").not()),
        );
}

#[test]
fn boundary_custom_profile_omitted_example_fallback_and_named_precedence() {
    let dir = TempDir::new().expect("tempdir");
    write_file(
        dir.path(),
        ".envcrew.toml",
        r#"version = 1

[recipients]
ci = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.prod]
file = "deploy/.env.prod"
encrypted = "deploy/.env.prod.enc"
recipients = ["ci"]
"#,
    );
    fs::create_dir_all(dir.path().join("deploy")).expect("create deploy dir");
    write_file(
        dir.path(),
        "deploy/.env.prod",
        "SHARED_KEY=prod_secret_abc\n",
    );
    write_file(dir.path(), ".env.example", "SHARED_KEY=\n");

    // Falls back to .env.example when `example` is omitted in [env.prod]
    check_cmd(dir.path(), &["--env", "prod", "--ci"])
        .success()
        .stdout(
            predicate::str::contains("in sync")
                .and(predicate::str::contains(".env.example"))
                .and(predicate::str::contains("prod_secret_abc").not()),
        );

    // .env.prod.example takes precedence over .env.example
    write_file(
        dir.path(),
        ".env.prod.example",
        "SHARED_KEY=\nPROD_REQUIRED=\n",
    );
    check_cmd(dir.path(), &["--env", "prod", "--ci"])
        .code(1)
        .stdout(
            predicate::str::contains("- PROD_REQUIRED")
                .and(predicate::str::contains(".env.prod.example"))
                .and(predicate::str::contains("prod_secret_abc").not()),
        );
}

#[cfg(unix)]
#[test]
fn boundary_rejects_symlinks_for_env_example_named_example_config_and_parent_dir() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().expect("outside");
    let outside_secret = outside.path().join("outside.secret");
    write_file(
        outside.path(),
        "outside.secret",
        "OUTSIDE_KEY=outside_secret_val_555\n",
    );

    // 1. Symlinked .env
    {
        let dir = TempDir::new().expect("tempdir");
        write_file(dir.path(), ".env.example", "OUTSIDE_KEY=\n");
        symlink(&outside_secret, dir.path().join(".env")).expect("symlink .env");
        check_cmd(dir.path(), &["--ci"]).code(1).stderr(
            predicate::str::contains("unsafe env file path")
                .and(predicate::str::contains("outside_secret_val_555").not()),
        );
    }

    // 2. Symlinked .env.example
    {
        let dir = TempDir::new().expect("tempdir");
        write_file(dir.path(), ".env", "OUTSIDE_KEY=local\n");
        symlink(&outside_secret, dir.path().join(".env.example")).expect("symlink .env.example");
        check_cmd(dir.path(), &["--ci"]).code(1).stderr(
            predicate::str::contains("unsafe example file path")
                .and(predicate::str::contains("outside_secret_val_555").not()),
        );
    }

    // 3. Symlinked .env.prod.example (must be rejected rather than silently falling back)
    {
        let dir = TempDir::new().expect("tempdir");
        write_file(dir.path(), ".env.example", "OUTSIDE_KEY=\n");
        write_file(dir.path(), ".env.prod", "OUTSIDE_KEY=local\n");
        symlink(&outside_secret, dir.path().join(".env.prod.example"))
            .expect("symlink .env.prod.example");
        check_cmd(dir.path(), &["--env", "prod", "--ci"])
            .code(1)
            .stderr(
                predicate::str::contains("unsafe example file path")
                    .and(predicate::str::contains("outside_secret_val_555").not()),
            );
    }

    // 4. Symlinked .envcrew.toml
    {
        let dir = TempDir::new().expect("tempdir");
        let outside_toml = outside.path().join("outside.toml");
        write_file(outside.path(), "outside.toml", "version = 1\n");
        symlink(&outside_toml, dir.path().join(".envcrew.toml")).expect("symlink .envcrew.toml");
        check_cmd(dir.path(), &["--ci"])
            .code(1)
            .stderr(predicate::str::contains("unsafe `.envcrew.toml` path"));
    }

    // 5. Symlinked parent directory escaping repo root
    {
        let dir = TempDir::new().expect("tempdir");
        write_file(
            outside.path(),
            ".env.prod",
            "OUTSIDE_KEY=outside_secret_val_555\n",
        );
        write_file(
            dir.path(),
            ".envcrew.toml",
            r#"version = 1

[recipients]
ci = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"

[env.prod]
file = "deploy/.env.prod"
encrypted = "deploy/.env.prod.enc"
example = ".env.example"
recipients = ["ci"]
"#,
        );
        write_file(dir.path(), ".env.example", "OUTSIDE_KEY=\n");
        symlink(outside.path(), dir.path().join("deploy")).expect("symlink deploy dir");
        check_cmd(dir.path(), &["--env", "prod", "--ci"])
            .code(1)
            .stderr(
                predicate::str::contains("unsafe env file path")
                    .and(predicate::str::contains("outside_secret_val_555").not()),
            );
    }
}

#[allow(deprecated)] // `age::x25519::Identity::generate`
#[test]
fn errors_and_warnings_have_color_only_where_it_is_wanted() {
    let dir = TempDir::new().expect("tempdir");
    let run = |args: &[&str], var: Option<(&str, &str)>| {
        let mut cmd = Command::cargo_bin("envcrew").expect("envcrew binary built");
        cmd.current_dir(dir.path())
            .env_remove("NO_COLOR")
            .env_remove("CLICOLOR_FORCE")
            .env("HOME", dir.path())
            .env("ENVCREW_CONFIG_DIR", dir.path().join("cfg"))
            .envs(var)
            .args(args);
        let output = cmd.output().expect("run");
        String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned()
    };
    let key = age::x25519::Identity::generate().to_public().to_string();

    // `lock` fails in `main`, while `init` and `add` print their own styled lines.
    for args in [
        &["lock"][..],
        &["init", "--yes", "--name", "me", "--key", &key],
        &["add", &key, "--yes", "--name", "me"],
    ] {
        let piped = run(args, None);
        assert!(!piped.is_empty() && !piped.contains('\x1b'), "{piped:?}");
        let off = run(args, Some(("NO_COLOR", "1")));
        assert!(!off.contains('\x1b'), "{off:?}");
        let forced = run(args, Some(("CLICOLOR_FORCE", "1")));
        assert!(forced.contains("\x1b["), "{forced:?}");
    }
}
