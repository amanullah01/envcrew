//! Key-set drift analysis and colored Git-style diff formatting (`FEAT-08`).
//!
//! Compares variable key sets between `.env.example` and `.env` across LF
//! (`\n`) and CRLF (`\r\n`) inputs without ever storing, logging, or printing
//! plaintext secret values (`INV-SEC-08`). Performs zero network I/O
//! (`INV-SEC-03`).

use std::collections::HashSet;

use owo_colors::OwoColorize;
use similar::{ChangeTag, TextDiff};
use thiserror::Error;

use crate::env_parser::{self, EnvParseError};

/// Typed errors produced during drift analysis.
///
/// Security (`INV-SEC-08`): Neither `label` nor `EnvParseError` ever contains
/// secret values or raw assignment lines.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DiffError {
    /// Failed to parse one of the input `.env*` documents.
    #[error("failed to parse `{label}`: {source}")]
    Parse {
        /// Human-readable file label (path relative to repo root).
        label: String,
        /// Underlying secret-safe parser error.
        #[source]
        source: EnvParseError,
    },
}

/// Summary of key-set drift between an example template and a target `.env` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftReport {
    /// Keys defined in `.env.example` that are absent from `.env` (in `.env.example` order).
    pub missing_keys: Vec<String>,
    /// Keys defined in `.env` that are absent from `.env.example` (in `.env` order).
    pub extra_keys: Vec<String>,
}

impl DriftReport {
    /// Returns `true` when there are zero missing keys and zero extra keys.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.missing_keys.is_empty() && self.extra_keys.is_empty()
    }

    /// Renders a human- or CI-readable drift summary.
    ///
    /// - Clean sync renders a green summary line (when `use_color` is `true`).
    /// - Missing keys render as `- KEY (...)` in **red** (when `use_color` is `true`).
    /// - Extra keys render as `+ KEY (...)` in **yellow** (when `use_color` is `true`).
    /// - Never prints secret values (`INV-SEC-08`).
    #[must_use]
    pub fn format_report(&self, example_label: &str, env_label: &str, use_color: bool) -> String {
        if self.is_clean() {
            let summary =
                format!("ok: {env_label} is in sync with {example_label} (0 missing, 0 extra)");
            return if use_color {
                format!("{}", summary.green())
            } else {
                summary
            };
        }

        let missing_slices: Vec<&str> = self.missing_keys.iter().map(String::as_str).collect();
        let extra_slices: Vec<&str> = self.extra_keys.iter().map(String::as_str).collect();
        let diff = TextDiff::from_slices(&missing_slices, &extra_slices);

        let mut lines = Vec::with_capacity(1 + self.missing_keys.len() + self.extra_keys.len());
        let header = format!(
            "drift detected between {example_label} and {env_label} ({} missing, {} extra):",
            self.missing_keys.len(),
            self.extra_keys.len()
        );
        lines.push(if use_color {
            format!("{}", header.bold())
        } else {
            header
        });

        for change in diff.iter_all_changes() {
            let key = change.value();
            match change.tag() {
                ChangeTag::Delete => {
                    let line =
                        format!("- {key} (present in {example_label}, missing in {env_label})");
                    lines.push(if use_color {
                        format!("{}", line.red())
                    } else {
                        line
                    });
                }
                ChangeTag::Insert => {
                    let line =
                        format!("+ {key} (present in {env_label}, missing in {example_label})");
                    lines.push(if use_color {
                        format!("{}", line.yellow())
                    } else {
                        line
                    });
                }
                ChangeTag::Equal => {}
            }
        }

        lines.join("\n")
    }
}

/// Computes key-set drift between `.env.example` and `.env` contents.
pub fn compute_drift(example_content: &str, env_content: &str) -> Result<DriftReport, DiffError> {
    compute_drift_with_labels(".env.example", example_content, ".env", env_content)
}

/// Computes key-set drift with explicit labels for parse error diagnostics.
pub fn compute_drift_with_labels(
    example_label: &str,
    example_content: &str,
    env_label: &str,
    env_content: &str,
) -> Result<DriftReport, DiffError> {
    let expected_keys =
        env_parser::extract_keys(example_content).map_err(|source| DiffError::Parse {
            label: example_label.to_string(),
            source,
        })?;
    let actual_keys = env_parser::extract_keys(env_content).map_err(|source| DiffError::Parse {
        label: env_label.to_string(),
        source,
    })?;

    let actual_set: HashSet<&str> = actual_keys.iter().map(String::as_str).collect();
    let expected_set: HashSet<&str> = expected_keys.iter().map(String::as_str).collect();

    let missing_keys = expected_keys
        .iter()
        .filter(|key| !actual_set.contains(key.as_str()))
        .cloned()
        .collect();
    let extra_keys = actual_keys
        .iter()
        .filter(|key| !expected_set.contains(key.as_str()))
        .cloned()
        .collect();

    Ok(DriftReport {
        missing_keys,
        extra_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // TC-08-01: Clean LF vs CRLF match without false positives
    // -----------------------------------------------------------------------

    #[test]
    fn tc_08_01_clean_match_across_lf_and_crlf() {
        let example_lf = "# App config\nDATABASE_URL=\nexport PORT= # http\n\nAPI_KEY=\n";
        let env_crlf = concat!(
            "# Local secrets\r\n",
            "DATABASE_URL=\"postgres://user:super_secret_pw@localhost/app?sslmode=require\"\r\n",
            "export PORT=8080 # local\r\n",
            "API_KEY='sk_live_secret_value_123'\r\n",
        );

        let report = compute_drift(example_lf, env_crlf).expect("drift analysis should succeed");
        assert!(report.is_clean());
        assert!(report.missing_keys.is_empty());
        assert!(report.extra_keys.is_empty());

        let plain = report.format_report(".env.example", ".env", false);
        assert!(plain.contains("in sync"));
        assert!(!plain.contains("\x1b["));
        assert!(!plain.contains("super_secret_pw"));
        assert!(!plain.contains("sk_live_secret_value_123"));

        let colored = report.format_report(".env.example", ".env", true);
        assert!(
            colored.contains("\x1b[32m"),
            "clean summary should be green"
        );
    }

    #[test]
    fn tc_08_01_reordered_and_duplicate_keys_produce_no_false_positive() {
        let example = "ALPHA=\nBETA=\nALPHA=\n";
        let env = "BETA=1\nALPHA=2\n";

        let report = compute_drift(example, env).expect("drift analysis");
        assert!(report.is_clean());
    }

    // -----------------------------------------------------------------------
    // TC-08-02: Missing & extra key drift + color + INV-SEC-08
    // -----------------------------------------------------------------------

    #[test]
    fn tc_08_02_detects_missing_and_extra_keys_without_leaking_secrets() {
        let example = "DATABASE_URL=\nSTRIPE_KEY=\nREDIS_URL=\n";
        let env = concat!(
            "DATABASE_URL=postgres://u:secret_db_pw@host/db\n",
            "REDIS_URL=redis://:secret_redis_pw@localhost:6379\n",
            "LOCAL_DEBUG=top_secret_val\n",
            "EXTRA_TWO=\"another_secret_value\"\n",
        );

        let report = compute_drift(example, env).expect("drift analysis");
        assert!(!report.is_clean());
        assert_eq!(report.missing_keys, vec!["STRIPE_KEY"]);
        assert_eq!(report.extra_keys, vec!["LOCAL_DEBUG", "EXTRA_TWO"]);

        let plain = report.format_report(".env.example", ".env", false);
        assert!(plain.contains("- STRIPE_KEY (present in .env.example, missing in .env)"));
        assert!(plain.contains("+ LOCAL_DEBUG (present in .env, missing in .env.example)"));
        assert!(plain.contains("+ EXTRA_TWO (present in .env, missing in .env.example)"));
        assert!(!plain.contains("\x1b["));

        // INV-SEC-08: never print secret values in diff output
        assert!(!plain.contains("secret_db_pw"));
        assert!(!plain.contains("secret_redis_pw"));
        assert!(!plain.contains("top_secret_val"));
        assert!(!plain.contains("another_secret_value"));

        let colored = report.format_report(".env.example", ".env", true);
        assert!(colored.contains("\x1b[31m"), "missing key must be red");
        assert!(colored.contains("\x1b[33m"), "extra key must be yellow");
        assert!(colored.contains("- STRIPE_KEY"));
        assert!(colored.contains("+ LOCAL_DEBUG"));
        assert!(!colored.contains("top_secret_val"));
    }

    #[test]
    fn tc_08_02_parse_error_never_leaks_secret_values() {
        let example = "API_KEY=\n";
        let malformed_env = "API_KEY=\"unclosed_top_secret_999\n";

        let err = compute_drift_with_labels(".env.example", example, ".env", malformed_env)
            .expect_err("unclosed quote must fail");
        let display = err.to_string();
        let debug = format!("{err:?}");
        assert!(display.contains(".env"));
        assert!(display.contains("line 1"));
        assert!(!display.contains("unclosed_top_secret_999"));
        assert!(!debug.contains("unclosed_top_secret_999"));
    }
}
