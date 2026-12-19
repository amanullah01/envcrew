use assert_cmd::Command;
use predicates::prelude::*;

fn envcrew() -> Command {
    Command::cargo_bin("envcrew").expect("binary built")
}

#[test]
fn help_lists_all_subcommands() {
    envcrew().arg("--help").assert().success().stdout(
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
    envcrew()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains("envcrew"));
}

#[test]
fn invalid_subcommand_exits_2() {
    envcrew().arg("bogus").assert().code(2);
}

#[test]
fn lock_without_config_exits_1() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    envcrew()
        .current_dir(dir.path())
        .arg("lock")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("error:"));
}

/// `INV-SEC-08`: `ENVCREW_IDENTITY` may hold an inline private key, so help
/// output must name the variable without printing its value.
#[test]
fn unlock_help_never_prints_envcrew_identity_value() {
    for flag in ["--help", "-h"] {
        Command::cargo_bin("envcrew")
            .expect("envcrew binary built")
            .args(["unlock", flag])
            .env("ENVCREW_IDENTITY", "AGE-SECRET-KEY-1CANARY")
            .assert()
            .success()
            .stdout(
                predicates::str::contains("ENVCREW_IDENTITY")
                    .and(predicates::str::contains("AGE-SECRET-KEY").not()),
            );
    }
}
