//! `.gitignore` guard and pre-commit hook installer (`FEAT-05`).
//!
//! Security invariants enforced in this module:
//! - `INV-SEC-03`: Zero network I/O.
//! - `INV-SEC-04`: Zero shelling out to external binaries.
//! - `INV-SEC-05`: `.git/hooks/pre-commit` is marked `0o755` on Unix (`#[cfg(unix)]`)
//!   with zero Unix-only imports on non-Unix targets.
//! - `INV-SEC-06`: Protects plaintext `.env` / `.env.*` files via `.gitignore`
//!   and an LF-normalized POSIX `pre-commit` hook while allowing `*.enc` and
//!   `*.example`.

use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::crypto::{self, CryptoError};

/// Patterns required in `.gitignore` to keep plaintext secrets out of Git
/// while keeping encrypted envelopes and example templates tracked.
pub const REQUIRED_GITIGNORE_PATTERNS: [&str; 6] = [
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.*.example",
    "!.env.enc",
    "!.env.*.enc",
];

const GITIGNORE_HEADER: &str = "# envlock — protect plaintext secrets";
const HOOK_START_MARKER: &str = "# >>> envlock pre-commit hook >>>";
const HOOK_END_MARKER: &str = "# <<< envlock pre-commit hook <<<";

const PRE_COMMIT_HOOK_BLOCK: &str = concat!(
    "# >>> envlock pre-commit hook >>>\n",
    "# Managed by envlock — blocks committing unencrypted .env files (INV-SEC-06).\n",
    "git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR | (\n",
    "    blocked=0\n",
    "    while IFS= read -r file; do\n",
    "        [ -z \"$file\" ] && continue\n",
    "        base=\"${file##*/}\"\n",
    "        lower_base=$(printf '%s' \"$base\" | LC_ALL=C tr '[:upper:]' '[:lower:]')\n",
    "        case \"$lower_base\" in\n",
    "            .env|.env.*)\n",
    "                case \"$lower_base\" in\n",
    "                    *.example) ;;\n",
    "                    *.enc)\n",
    "                        first_line=$(git show \":$file\" 2>/dev/null | head -c 64 | LC_ALL=C tr '\\000' '?' | LC_ALL=C tr -d '\\r' | head -n 1)\n",
    "                        if [ \"$first_line\" != \"-----BEGIN AGE ENCRYPTED FILE-----\" ]; then\n",
    "                            printf 'error: refusing to commit unencrypted .enc file (missing age armor header): %s\\n' \"$file\" >&2\n",
    "                            blocked=1\n",
    "                        fi\n",
    "                        ;;\n",
    "                    *)\n",
    "                        printf 'error: refusing to commit plaintext secret file: %s\\n' \"$file\" >&2\n",
    "                        blocked=1\n",
    "                        ;;\n",
    "                esac\n",
    "                ;;\n",
    "        esac\n",
    "    done\n",
    "    if [ \"$blocked\" -ne 0 ]; then\n",
    "        printf \"hint: encrypt secrets with 'envlock lock' and commit '*.enc' / '*.example' instead.\\n\" >&2\n",
    "        exit 1\n",
    "    fi\n",
    ") || exit 1\n",
    "# <<< envlock pre-commit hook <<<",
);

/// Typed errors for `.gitignore` and Git hook guardrails.
#[derive(Debug, Error)]
pub enum GitError {
    #[error("`{}` is not a Git repository (missing `.git` directory)", .0.display())]
    NotAGitRepository(PathBuf),
    #[error("refusing to operate on symlink `{}`", .0.display())]
    SymlinkNotAllowed(PathBuf),
    #[error("target path `{}` escapes repository root `{}`", .path.display(), .repo_root.display())]
    PathEscapesRepo { path: PathBuf, repo_root: PathBuf },
    #[error(
        "existing pre-commit hook `{}` does not use a recognized POSIX sh/bash shebang; chain `envlock` manually to avoid overwriting your hook",
        .0.display()
    )]
    UnsupportedExistingHook(PathBuf),
    #[error(
        "`.gitignore` in `{}` does not protect plaintext `.env` / `.env.*` secrets ({reason}) — run `envlock init` to restore secret-protection patterns",
        .repo_root.display()
    )]
    UnprotectedPlaintextSecrets { repo_root: PathBuf, reason: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Summary of an idempotent `.gitignore` update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitignoreUpdate {
    pub changed: bool,
    pub added_patterns: Vec<&'static str>,
}

/// Summary of a `.git/hooks/pre-commit` installation or update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookInstallStatus {
    pub created: bool,
    pub updated_existing: bool,
}

/// Defense-in-depth runtime check (`FEAT-10` / `TASK-10-02`, `INV-SEC-06`):
/// when `repo_root` is a Git repository (`.git` exists), verify `<repo_root>/.gitignore`
/// ignores `.env` and `.env.*` and does not re-include plaintext `.env` files.
///
/// Standalone non-Git directories (no `.git` entry) return `Ok(())` without
/// requiring `.gitignore`.
pub fn verify_gitignore_protects_secrets(repo_root: &Path) -> Result<(), GitError> {
    let git_entry = repo_root.join(".git");
    if fs::symlink_metadata(&git_entry).is_err() {
        return Ok(());
    }

    let gitignore_path = repo_root.join(".gitignore");
    reject_symlink(&gitignore_path)?;
    crypto::ensure_path_within_repo(repo_root, &gitignore_path).map_err(map_path_check)?;

    let raw = match fs::read_to_string(&gitignore_path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(GitError::UnprotectedPlaintextSecrets {
                repo_root: repo_root.to_path_buf(),
                reason: "missing `.gitignore`".to_string(),
            });
        }
        Err(err) => return Err(GitError::Io(err)),
    };

    let normalized = normalize_lf(&raw);
    let mut covers_dot_env = false;
    let mut covers_dot_env_glob = false;

    for raw_line in normalized.split('\n') {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cleaned = line.strip_prefix('/').unwrap_or(line);
        match cleaned {
            ".env" | ".env*" => {
                covers_dot_env = true;
                if cleaned == ".env*" {
                    covers_dot_env_glob = true;
                }
            }
            ".env.*" => {
                covers_dot_env_glob = true;
            }
            _ => {}
        }

        if let Some(negated) = line.strip_prefix('!') {
            let neg_clean = negated.trim().strip_prefix('/').unwrap_or(negated.trim());
            let neg_lower = neg_clean.to_ascii_lowercase();
            let safe_negation = neg_lower.ends_with(".enc") || neg_lower.ends_with(".example");
            let targets_env = neg_lower == ".env"
                || neg_lower.starts_with(".env.")
                || neg_lower.starts_with(".env*");
            if targets_env && !safe_negation {
                return Err(GitError::UnprotectedPlaintextSecrets {
                    repo_root: repo_root.to_path_buf(),
                    reason: format!("negation rule `!{neg_clean}` exposes plaintext `.env` files"),
                });
            }
        }
    }

    if !covers_dot_env || !covers_dot_env_glob {
        let missing = match (covers_dot_env, covers_dot_env_glob) {
            (false, false) => "missing `.env` and `.env.*`",
            (false, true) => "missing `.env`",
            (true, false) => "missing `.env.*`",
            (true, true) => "",
        };
        return Err(GitError::UnprotectedPlaintextSecrets {
            repo_root: repo_root.to_path_buf(),
            reason: missing.to_string(),
        });
    }

    Ok(())
}

/// Ensure all required `envlock` secret-protection patterns are present in
/// `<repo_root>/.gitignore`.
///
/// Preserves existing entries, supports LF and CRLF inputs, writes LF-only
/// output atomically, refuses symlinked `.gitignore` / `.gitignore.tmp`, and
/// performs zero disk writes when all patterns are already present.
pub fn ensure_gitignore_patterns(repo_root: &Path) -> Result<GitignoreUpdate, GitError> {
    let gitignore_path = repo_root.join(".gitignore");
    reject_symlink(&gitignore_path)?;
    crypto::ensure_path_within_repo(repo_root, &gitignore_path).map_err(map_path_check)?;

    let existing = match fs::read_to_string(&gitignore_path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(GitError::Io(err)),
    };

    let existing_normalized = existing.as_deref().map(normalize_lf).unwrap_or_default();
    let existing_entries: BTreeSet<&str> = existing_normalized
        .split('\n')
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();

    let missing: Vec<&'static str> = REQUIRED_GITIGNORE_PATTERNS
        .iter()
        .copied()
        .filter(|pattern| !existing_entries.contains(pattern))
        .collect();

    if missing.is_empty() {
        return Ok(GitignoreUpdate {
            changed: false,
            added_patterns: Vec::new(),
        });
    }

    let has_header = existing_entries.contains(GITIGNORE_HEADER);

    let mut out = existing_normalized;
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !has_header {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(GITIGNORE_HEADER);
        out.push('\n');
    }
    for pattern in &missing {
        out.push_str(pattern);
        out.push('\n');
    }

    let tmp_path = repo_root.join(".gitignore.tmp");
    write_atomic(&tmp_path, &gitignore_path, out.as_bytes(), false)?;

    Ok(GitignoreUpdate {
        changed: true,
        added_patterns: missing,
    })
}

/// Install or idempotently update `<repo_root>/.git/hooks/pre-commit` with an
/// LF-normalized POSIX `#!/bin/sh` hook blocking staged plaintext `.env` files.
///
/// On Unix (`#[cfg(unix)]`), sets exact mode `0o755`.
pub fn install_pre_commit_hook(repo_root: &Path) -> Result<HookInstallStatus, GitError> {
    let git_dir = repo_root.join(".git");
    match fs::symlink_metadata(&git_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GitError::SymlinkNotAllowed(git_dir));
            }
            if !meta.is_dir() {
                return Err(GitError::NotAGitRepository(repo_root.to_path_buf()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(GitError::NotAGitRepository(repo_root.to_path_buf()));
        }
        Err(err) => return Err(GitError::Io(err)),
    }
    crypto::ensure_path_within_repo(repo_root, &git_dir).map_err(map_path_check)?;

    let hooks_dir = git_dir.join("hooks");
    match fs::symlink_metadata(&hooks_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GitError::SymlinkNotAllowed(hooks_dir));
            }
            if !meta.is_dir() {
                return Err(GitError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("`{}` exists and is not a directory", hooks_dir.display()),
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(&hooks_dir)?;
        }
        Err(err) => return Err(GitError::Io(err)),
    }

    let hook_path = hooks_dir.join("pre-commit");
    reject_symlink(&hook_path)?;
    crypto::ensure_path_within_repo(repo_root, &hook_path).map_err(map_path_check)?;

    let existing = match fs::read_to_string(&hook_path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(GitError::Io(err)),
    };

    let (created, new_content) = match existing.as_deref() {
        None => (true, format!("#!/bin/sh\n\n{PRE_COMMIT_HOOK_BLOCK}\n")),
        Some(raw) => {
            let normalized = normalize_lf(raw);
            if normalized.trim().is_empty() {
                (false, format!("#!/bin/sh\n\n{PRE_COMMIT_HOOK_BLOCK}\n"))
            } else if let Some(replaced) = replace_hook_marker_block(&normalized) {
                (false, replaced)
            } else {
                let first_line = normalized.lines().next().unwrap_or("");
                if !is_recognized_shell_shebang(first_line) {
                    return Err(GitError::UnsupportedExistingHook(hook_path));
                }
                let rest_of_hook = normalized
                    .split_once('\n')
                    .map(|(_, rest)| rest)
                    .unwrap_or("");
                let mut combined = String::new();
                combined.push_str(first_line.trim_end());
                combined.push_str("\n\n");
                combined.push_str(PRE_COMMIT_HOOK_BLOCK);
                combined.push('\n');
                let trimmed_rest = rest_of_hook.trim_start_matches('\n');
                if !trimmed_rest.is_empty() {
                    combined.push('\n');
                    combined.push_str(trimmed_rest);
                    if !combined.ends_with('\n') {
                        combined.push('\n');
                    }
                }
                (false, combined)
            }
        }
    };

    let content_changed = existing.as_deref() != Some(new_content.as_str());
    if content_changed {
        let tmp_path = hooks_dir.join("pre-commit.tmp");
        write_atomic(&tmp_path, &hook_path, new_content.as_bytes(), true)?;
    } else {
        ensure_executable_mode(&hook_path)?;
    }

    Ok(HookInstallStatus {
        created,
        updated_existing: !created && content_changed,
    })
}

fn replace_hook_marker_block(normalized: &str) -> Option<String> {
    let start_idx = normalized.find(HOOK_START_MARKER)?;
    let end_marker_idx = normalized.find(HOOK_END_MARKER)?;
    if end_marker_idx < start_idx {
        return None;
    }
    let after_end = end_marker_idx + HOOK_END_MARKER.len();
    let line_end = normalized[after_end..]
        .find('\n')
        .map(|offset| after_end + offset)
        .unwrap_or(normalized.len());

    let mut out = String::with_capacity(normalized.len());
    out.push_str(&normalized[..start_idx]);
    out.push_str(PRE_COMMIT_HOOK_BLOCK);
    out.push_str(&normalized[line_end..]);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    Some(out)
}

fn is_recognized_shell_shebang(first_line: &str) -> bool {
    let Some(rest) = first_line.trim_end().strip_prefix("#!") else {
        return false;
    };
    let mut parts = rest.split_whitespace();
    match parts.next() {
        Some("/bin/sh" | "/bin/bash") => true,
        Some("/usr/bin/env") => matches!(parts.next(), Some("sh" | "bash")),
        _ => false,
    }
}

fn reject_symlink(path: &Path) -> Result<(), GitError> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(GitError::SymlinkNotAllowed(path.to_path_buf()));
        }
    }
    Ok(())
}

fn write_atomic(
    tmp_path: &Path,
    dest_path: &Path,
    bytes: &[u8],
    executable: bool,
) -> Result<(), GitError> {
    match fs::symlink_metadata(tmp_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(GitError::SymlinkNotAllowed(tmp_path.to_path_buf()));
        }
        Ok(_) => fs::remove_file(tmp_path)?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(GitError::Io(err)),
    }

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        let mode = if executable { 0o755 } else { 0o644 };
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(tmp_path)?
    };
    #[cfg(not(unix))]
    let mut file = {
        let _ = executable;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp_path)?
    };

    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(tmp_path);
        return Err(GitError::Io(err));
    }

    #[cfg(unix)]
    if executable {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file.set_permissions(fs::Permissions::from_mode(0o755)) {
            drop(file);
            let _ = fs::remove_file(tmp_path);
            return Err(GitError::Io(err));
        }
    }

    drop(file);

    if let Err(err) = fs::rename(tmp_path, dest_path) {
        let _ = fs::remove_file(tmp_path);
        return Err(GitError::Io(err));
    }
    Ok(())
}

fn ensure_executable_mode(path: &Path) -> Result<(), GitError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path)?;
        if meta.permissions().mode() & 0o777 != 0o755 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn normalize_lf(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

fn map_path_check(err: CryptoError) -> GitError {
    match err {
        CryptoError::SymlinkNotAllowed(path) => GitError::SymlinkNotAllowed(path),
        CryptoError::PathEscapesRepo { path, repo_root } => {
            GitError::PathEscapesRepo { path, repo_root }
        }
        CryptoError::Io(io) => GitError::Io(io),
        other => GitError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            other.to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn init_fake_git_repo() -> TempDir {
        let dir = TempDir::new().expect("tempdir");
        fs::create_dir_all(dir.path().join(".git")).expect("create .git");
        dir
    }

    // TC-05-01
    #[test]
    fn gitignore_creates_completes_handles_crlf_and_is_idempotent() {
        // Missing .gitignore
        let missing_dir = TempDir::new().expect("tempdir");
        let first = ensure_gitignore_patterns(missing_dir.path()).expect("create .gitignore");
        assert!(first.changed);
        assert_eq!(first.added_patterns, REQUIRED_GITIGNORE_PATTERNS.to_vec());

        let content = fs::read_to_string(missing_dir.path().join(".gitignore")).expect("read");
        assert!(!content.contains('\r'));
        for pattern in REQUIRED_GITIGNORE_PATTERNS {
            assert!(content.lines().any(|line| line.trim() == pattern));
        }

        let second = ensure_gitignore_patterns(missing_dir.path()).expect("idempotent");
        assert!(!second.changed);
        assert!(second.added_patterns.is_empty());
        assert_eq!(
            fs::read_to_string(missing_dir.path().join(".gitignore")).expect("read again"),
            content
        );

        // Partial CRLF .gitignore preserves custom entries and normalizes on update
        let partial_dir = TempDir::new().expect("tempdir");
        let existing_crlf = "target/\r\n.env\r\n!.env.example\r\n";
        fs::write(partial_dir.path().join(".gitignore"), existing_crlf).expect("write");

        let partial_update = ensure_gitignore_patterns(partial_dir.path()).expect("update");
        assert!(partial_update.changed);
        assert_eq!(
            partial_update.added_patterns,
            vec![".env.*", "!.env.*.example", "!.env.enc", "!.env.*.enc"]
        );

        let updated = fs::read_to_string(partial_dir.path().join(".gitignore")).expect("read");
        assert!(!updated.contains('\r'));
        assert!(updated.contains("target/\n"));
        assert_eq!(updated.matches("\n.env\n").count(), 1);
        for pattern in REQUIRED_GITIGNORE_PATTERNS {
            assert_eq!(
                updated
                    .lines()
                    .filter(|line| line.trim() == pattern)
                    .count(),
                1,
                "pattern {pattern} should appear once"
            );
        }

        // Complete CRLF .gitignore is untouched (zero diff)
        let complete_dir = TempDir::new().expect("tempdir");
        let complete_crlf = "node_modules/\r\n.env\r\n.env.*\r\n!.env.example\r\n!.env.*.example\r\n!.env.enc\r\n!.env.*.enc\r\n";
        fs::write(complete_dir.path().join(".gitignore"), complete_crlf).expect("write");
        let noop = ensure_gitignore_patterns(complete_dir.path()).expect("noop");
        assert!(!noop.changed);
        assert!(noop.added_patterns.is_empty());
        assert_eq!(
            fs::read_to_string(complete_dir.path().join(".gitignore")).expect("read"),
            complete_crlf
        );
    }

    #[cfg(unix)]
    #[test]
    fn gitignore_rejects_symlink() {
        let dir = TempDir::new().expect("tempdir");
        let outside = dir.path().join("outside");
        fs::write(&outside, "").expect("write");
        std::os::unix::fs::symlink(&outside, dir.path().join(".gitignore")).expect("symlink");

        let err = ensure_gitignore_patterns(dir.path()).expect_err("must reject symlink");
        assert!(matches!(err, GitError::SymlinkNotAllowed(_)));
    }

    // TC-05-02
    #[test]
    fn pre_commit_hook_installs_lf_only_and_is_idempotent() {
        let dir = init_fake_git_repo();
        let status1 = install_pre_commit_hook(dir.path()).expect("install hook");
        assert!(status1.created);
        assert!(!status1.updated_existing);

        let hook_path = dir.path().join(".git").join("hooks").join("pre-commit");
        let bytes = fs::read(&hook_path).expect("read hook");
        assert!(
            !bytes.contains(&b'\r'),
            "hook must be strictly LF without CR bytes"
        );
        let text = String::from_utf8(bytes).expect("utf-8");
        assert!(text.starts_with("#!/bin/sh\n"));
        assert!(text.contains(HOOK_START_MARKER));
        assert!(text.contains(HOOK_END_MARKER));
        assert!(text
            .contains("git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR"));
        assert!(text.contains("LC_ALL=C tr '[:upper:]' '[:lower:]'"));
        assert!(text.contains("case \"$lower_base\" in"));
        assert!(text.contains(".env|.env.*)"));
        assert!(text.contains("*.example)"));
        assert!(text.contains("*.enc)"));
        assert!(text.contains("LC_ALL=C tr '\\000' '?'"));
        assert!(text.contains("-----BEGIN AGE ENCRYPTED FILE-----"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&hook_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // Second run is idempotent
        let status2 = install_pre_commit_hook(dir.path()).expect("idempotent");
        assert!(!status2.created);
        assert!(!status2.updated_existing);
        assert_eq!(fs::read_to_string(&hook_path).expect("read"), text);
    }

    // TC-12-03
    #[test]
    fn tc_12_03_pre_commit_hook_upgrades_v010_marker_block_idempotently() {
        let dir = init_fake_git_repo();
        let hooks_dir = dir.path().join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).expect("hooks");
        let hook_path = hooks_dir.join("pre-commit");

        let legacy_hook = concat!(
            "#!/bin/sh\r\n\r\n",
            "# >>> envlock pre-commit hook >>>\r\n",
            "# Managed by envlock — blocks committing unencrypted .env files (INV-SEC-06).\r\n",
            "git diff --cached --name-only --diff-filter=ACM | (\r\n",
            "    blocked=0\r\n",
            "    while IFS= read -r file; do\r\n",
            "        [ -z \"$file\" ] && continue\r\n",
            "        base=\"${file##*/}\"\r\n",
            "        case \"$base\" in\r\n",
            "            .env|.env.*)\r\n",
            "                case \"$base\" in\r\n",
            "                    *.enc|*.example) ;;\r\n",
            "                    *)\r\n",
            "                        printf 'error: refusing to commit plaintext secret file: %s\\n' \"$file\" >&2\r\n",
            "                        blocked=1\r\n",
            "                        ;;\r\n",
            "                esac\r\n",
            "                ;;\r\n",
            "        esac\r\n",
            "    done\r\n",
            "    if [ \"$blocked\" -ne 0 ]; then\n",
            "        exit 1\r\n",
            "    fi\r\n",
            ") || exit 1\r\n",
            "# <<< envlock pre-commit hook <<<\r\n\r\n",
            "echo \"custom post-envlock check\"\r\n",
        );
        fs::write(&hook_path, legacy_hook).expect("write legacy hook");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o644))
                .expect("loosen hook mode");
        }

        let upgrade = install_pre_commit_hook(dir.path()).expect("upgrade legacy hook");
        assert!(!upgrade.created);
        assert!(upgrade.updated_existing);

        let bytes = fs::read(&hook_path).expect("read upgraded hook");
        assert!(
            !bytes.contains(&b'\r'),
            "upgraded hook must be strictly LF without CR bytes"
        );
        let text = String::from_utf8(bytes).expect("utf-8");
        assert!(text
            .contains("git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR"));
        assert!(text.contains("LC_ALL=C tr '[:upper:]' '[:lower:]'"));
        assert!(text.contains("LC_ALL=C tr '\\000' '?'"));
        assert!(text.contains("-----BEGIN AGE ENCRYPTED FILE-----"));
        assert!(!text.contains("--diff-filter=ACM |"));
        assert_eq!(text.matches(HOOK_START_MARKER).count(), 1);
        assert_eq!(text.matches(HOOK_END_MARKER).count(), 1);
        assert_eq!(
            text.matches("echo \"custom post-envlock check\"").count(),
            1
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&hook_path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        let rerun = install_pre_commit_hook(dir.path()).expect("idempotent re-run");
        assert!(!rerun.created);
        assert!(!rerun.updated_existing);
        assert_eq!(fs::read_to_string(&hook_path).expect("read"), text);
    }

    #[test]
    fn pre_commit_hook_fails_without_git_directory() {
        let dir = TempDir::new().expect("tempdir");
        let err = install_pre_commit_hook(dir.path()).expect_err("not a git repo");
        assert!(matches!(err, GitError::NotAGitRepository(_)));
    }

    #[test]
    fn pre_commit_hook_inserts_after_shell_shebang_and_rejects_python_hook() {
        let dir = init_fake_git_repo();
        let hooks_dir = dir.path().join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).expect("hooks");
        let hook_path = hooks_dir.join("pre-commit");

        // Existing bash hook with CRLF and trailing `exit 0`
        fs::write(
            &hook_path,
            "#!/usr/bin/env bash\r\necho \"custom check\"\r\nexit 0\r\n",
        )
        .expect("write");

        let status = install_pre_commit_hook(dir.path()).expect("update existing shell hook");
        assert!(!status.created);
        assert!(status.updated_existing);

        let content = fs::read_to_string(&hook_path).expect("read");
        assert!(!content.contains('\r'));
        let shebang_pos = content.find("#!/usr/bin/env bash\n").expect("shebang");
        let marker_pos = content.find(HOOK_START_MARKER).expect("marker");
        let custom_pos = content.find("echo \"custom check\"").expect("custom");
        let exit0_pos = content.find("exit 0").expect("exit 0");
        assert!(shebang_pos < marker_pos);
        assert!(marker_pos < custom_pos);
        assert!(custom_pos < exit0_pos);

        // Re-running updates idempotently without duplicating user hook
        let status2 = install_pre_commit_hook(dir.path()).expect("re-run");
        assert!(!status2.created);
        assert!(!status2.updated_existing);
        assert_eq!(content.matches("echo \"custom check\"").count(), 1);

        // Existing Python hook is refused rather than corrupted
        let py_dir = init_fake_git_repo();
        let py_hooks = py_dir.path().join(".git").join("hooks");
        fs::create_dir_all(&py_hooks).expect("hooks");
        fs::write(
            py_hooks.join("pre-commit"),
            "#!/usr/bin/env python3\nprint('hi')\n",
        )
        .expect("write py hook");
        let err = install_pre_commit_hook(py_dir.path()).expect_err("must reject python hook");
        assert!(matches!(err, GitError::UnsupportedExistingHook(_)));
    }

    // TC-10-02
    #[test]
    fn tc_10_02_verify_gitignore_protects_secrets_in_git_repos() {
        // Non-Git directory (no .git) passes without requiring .gitignore
        let standalone = TempDir::new().expect("tempdir");
        verify_gitignore_protects_secrets(standalone.path())
            .expect("non-git dir does not require .gitignore");

        // Git repo missing .gitignore fails
        let repo = init_fake_git_repo();
        let err = verify_gitignore_protects_secrets(repo.path())
            .expect_err("git repo without .gitignore must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // Git repo missing `.env.*` fails
        fs::write(repo.path().join(".gitignore"), ".env\n").expect("write partial");
        let err = verify_gitignore_protects_secrets(repo.path())
            .expect_err("git repo missing .env.* must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // Git repo with `envlock init` patterns passes
        ensure_gitignore_patterns(repo.path()).expect("ensure patterns");
        verify_gitignore_protects_secrets(repo.path()).expect("guarded git repo passes");

        // Git repo with dangerous negation `!.env.prod` fails
        fs::write(
            repo.path().join(".gitignore"),
            ".env\n.env.*\n!.env.enc\n!.env.prod\n",
        )
        .expect("write unsafe negation");
        let err = verify_gitignore_protects_secrets(repo.path())
            .expect_err("negated plaintext .env.prod must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));
    }
}
