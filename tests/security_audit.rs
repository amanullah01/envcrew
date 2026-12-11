//! Static security-invariant audit (`FEAT-09` / `TASK-09-02`, `TC-09-04`).
//!
//! Scans production code under `src/` (everything before each file's
//! `#[cfg(test)] mod tests` block) and `Cargo.toml` to enforce:
//! * zero panicking calls (`.unwrap()`, `.expect(`, `panic!`, `todo!`, `unimplemented!`, `dbg!`),
//! * `INV-SEC-04` no shelling out (`std::process::Command`),
//! * `INV-SEC-03` / `INV-SEC-07` network I/O confined to `src/github.rs`,
//! * `INV-SEC-01` audited `age` crate with `ssh` + `armor` and pure-Rust `rustls` TLS,
//! * no `unsafe` blocks.

use std::fs;
use std::path::{Path, PathBuf};

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Production portion of a source file: lines before the unit-test module,
/// with `//` comment lines removed.
fn production_lines(path: &Path) -> Vec<(usize, String)> {
    let text = fs::read_to_string(path).expect("read source file");
    let mut lines = Vec::new();
    let mut prev_cfg_test = false;
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if prev_cfg_test && trimmed.starts_with("mod tests") {
            break;
        }
        prev_cfg_test = trimmed.starts_with("#[cfg(test)]");
        if trimmed.starts_with("//") {
            continue;
        }
        lines.push((idx + 1, line.to_string()));
    }
    lines
}

fn all_sources() -> Vec<PathBuf> {
    let mut files = Vec::new();
    rust_sources(&manifest_dir().join("src"), &mut files);
    files.sort();
    assert!(!files.is_empty(), "no Rust sources found under src/");
    files
}

fn rel(path: &Path) -> String {
    path.strip_prefix(manifest_dir())
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

#[test]
fn tc_09_04_zero_panics_shelling_out_or_unsafe_in_production_src() {
    const FORBIDDEN: &[&str] = &[
        ".unwrap()",
        ".expect(",
        "panic!(",
        "todo!(",
        "unimplemented!(",
        "dbg!(",
        "process::Command",
        "Command::new(",
        "unsafe {",
        "unsafe fn",
    ];

    let mut violations = Vec::new();
    for file in all_sources() {
        for (line_no, line) in production_lines(&file) {
            for pattern in FORBIDDEN {
                if line.contains(pattern) {
                    violations.push(format!(
                        "{}:{line_no}: `{pattern}` -> {}",
                        rel(&file),
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "production src/ violates zero-panic / INV-SEC-04 rules:\n{}",
        violations.join("\n")
    );
}

#[test]
fn tc_09_04_network_io_confined_to_github_module() {
    const NETWORK: &[&str] = &["reqwest", "TcpStream", "UdpSocket", "std::net"];

    let mut violations = Vec::new();
    for file in all_sources() {
        if rel(&file) == "src/github.rs" {
            continue;
        }
        for (line_no, line) in production_lines(&file) {
            for pattern in NETWORK {
                if line.contains(pattern) {
                    violations.push(format!("{}:{line_no}: `{pattern}`", rel(&file)));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "INV-SEC-03/07: network I/O outside src/github.rs:\n{}",
        violations.join("\n")
    );

    let github = fs::read_to_string(manifest_dir().join("src/github.rs")).expect("read github.rs");
    assert!(
        github.contains("https://github.com/"),
        "github.rs must fetch keys over HTTPS from github.com only"
    );
    assert!(
        !github.contains("http://"),
        "github.rs must never use plain HTTP"
    );
}

#[test]
fn tc_09_04_cargo_manifest_pins_audited_crypto_and_rustls() {
    let manifest = fs::read_to_string(manifest_dir().join("Cargo.toml")).expect("read Cargo.toml");
    let dep_line = |name: &str| -> String {
        manifest
            .lines()
            .find(|l| l.trim_start().starts_with(&format!("{name} ")))
            .unwrap_or_else(|| panic!("dependency `{name}` missing from Cargo.toml"))
            .to_string()
    };

    let age = dep_line("age");
    assert!(
        age.contains("\"ssh\"") && age.contains("\"armor\""),
        "INV-SEC-01: {age}"
    );

    let reqwest = dep_line("reqwest");
    assert!(reqwest.contains("default-features = false"), "{reqwest}");
    assert!(reqwest.contains("rustls-tls"), "{reqwest}");
    assert!(
        !manifest.contains("openssl"),
        "OpenSSL must not be a dependency"
    );

    assert!(manifest.contains("license = \"MIT OR Apache-2.0\""));
    for forbidden in ["sentry", "opentelemetry", "segment", "posthog"] {
        assert!(
            !manifest.contains(forbidden),
            "INV-SEC-07: telemetry crate `{forbidden}` must not be a dependency"
        );
    }
}
