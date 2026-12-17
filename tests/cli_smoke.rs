use assert_cmd::Command;
use predicates::prelude::*;

fn envlock() -> Command {
    Command::cargo_bin("envlock").expect("binary built")
}

#[test]
fn help_lists_all_subcommands() {
    envlock().arg("--help").assert().success().stdout(
        predicate::str::contains("init")
            .and(predicate::str::contains("add"))
            .and(predicate::str::contains("remove"))
            .and(predicate::str::contains("lock"))
            .and(predicate::str::contains("unlock"))
            .and(predicate::str::contains("check"))
            .and(predicate::str::contains("trust")),
    );
}

#[test]
fn version_succeeds() {
    envlock()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("envlock"));
}

#[test]
fn invalid_subcommand_exits_2() {
    envlock().arg("bogus").assert().code(2);
}

#[test]
fn lock_without_config_exits_1() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    envlock()
        .current_dir(dir.path())
        .arg("lock")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("error:"));
}

/// `INV-SEC-08`: `ENVLOCK_IDENTITY` may hold an inline private key, so help
/// output must name the variable without printing its value.
#[test]
fn unlock_help_never_prints_envlock_identity_value() {
    for flag in ["--help", "-h"] {
        Command::cargo_bin("envlock")
            .expect("envlock binary built")
            .args(["unlock", flag])
            .env("ENVLOCK_IDENTITY", "AGE-SECRET-KEY-1CANARY")
            .assert()
            .success()
            .stdout(
                predicates::str::contains("ENVLOCK_IDENTITY")
                    .and(predicates::str::contains("AGE-SECRET-KEY").not()),
            );
    }
}
