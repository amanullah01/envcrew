//! Rename from `envlock` to `envcrew` (`FEAT-18`): old-config message and
//! leftover-name guard (`TC-18-01`, `TC-18-02`).

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

const OLD_CONFIG: &str = "version = 1\n";
const UPGRADE_LINK: &str =
    "https://github.com/amanullah01/envcrew/blob/main/docs/GUIDE.md#10-upgrading-from-envlock";

/// Files that may mention the old name: history, upgrade help and this feature.
const ALLOWED: [&str; 17] = [
    "CHANGELOG.md",
    "SECURITY.md",
    "docs/GUIDE.md",
    "knowledge/01-BRD.md",
    "knowledge/02-PRD.md",
    "knowledge/03-SYSTEM-ARCHITECTURE.md",
    "knowledge/04-DESIGN.md",
    "knowledge/05-TEST-PLAN.md",
    "knowledge/OVERVIEW.md",
    "knowledge/features/FEAT-18-rename-envcrew.md",
    "knowledge/tasks/TASK-18-03-docsync-pr.md",
    "knowledge/workflows/04-feature-task-dependency-dag.mmd",
    "knowledge/workflows/WORKFLOWS.md",
    "src/commands/add.rs",
    "src/commands/init.rs",
    "src/config.rs",
    "tests/rename_guard.rs",
];

fn envcrew(dir: &TempDir) -> Command {
    let mut cmd = Command::cargo_bin("envcrew").expect("binary built");
    cmd.current_dir(dir.path())
        .env("ENVCREW_CONFIG_DIR", dir.path().join("cfg"));
    cmd
}

#[test]
fn tc_18_01_old_config_stops_every_command_with_upgrade_link() {
    let commands: [&[&str]; 7] = [
        &["init", "--yes"],
        &["add", "age1example", "--yes"],
        &["remove", "alice"],
        &["lock"],
        &["unlock"],
        &["check"],
        &["trust", "--status"],
    ];
    for args in commands {
        let dir = TempDir::new().expect("tempdir");
        let old = dir.path().join(".envlock.toml");
        fs::write(&old, OLD_CONFIG).expect("write old config");

        envcrew(&dir)
            .args(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains(UPGRADE_LINK));

        assert_eq!(fs::read_to_string(&old).expect("read"), OLD_CONFIG);
        assert!(
            !dir.path().join(".envcrew.toml").exists(),
            "{args:?} must not create a second config"
        );
    }
}

#[test]
fn tc_18_01_old_config_is_ignored_next_to_a_new_one() {
    let dir = TempDir::new().expect("tempdir");
    fs::write(dir.path().join(".envlock.toml"), "not toml [").expect("write old config");
    fs::write(dir.path().join(".envcrew.toml"), "version = 1\n[env.dev]\nfile = \".env\"\nencrypted = \".env.enc\"\nexample = \".env.example\"\nrecipients = []\n")
        .expect("write new config");
    fs::write(dir.path().join(".env"), "A=1\n").expect("write .env");
    fs::write(dir.path().join(".env.example"), "A=\n").expect("write example");

    envcrew(&dir).arg("check").assert().success();
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[test]
fn tc_18_02_old_name_only_in_allowlisted_files() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in ["src", "tests", "docs", "knowledge", ".github"] {
        collect_files(&root.join(dir), &mut files);
    }
    for entry in fs::read_dir(root).expect("read root") {
        let path = entry.expect("dir entry").path();
        let is_doc = path
            .extension()
            .is_some_and(|ext| ext == "md" || ext == "toml" || ext == "lock");
        let is_license = path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with("LICENSE"));
        if path.is_file() && (is_doc || is_license) {
            files.push(path);
        }
    }
    assert!(files.len() > 50, "scan found too few files");

    let offenders: Vec<String> = files
        .iter()
        .filter(|path| {
            String::from_utf8_lossy(&fs::read(path).expect("read file"))
                .to_lowercase()
                .contains("envlock")
        })
        .map(|path| {
            path.strip_prefix(root)
                .expect("inside repo")
                .to_string_lossy()
                .replace('\\', "/")
        })
        .filter(|rel| !ALLOWED.contains(&rel.as_str()))
        .collect();
    assert!(offenders.is_empty(), "old name found in: {offenders:?}");
}
