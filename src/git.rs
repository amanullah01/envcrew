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
use std::path::{Component, Path, PathBuf};

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use thiserror::Error;

use crate::config::escape_unsafe;
use crate::crypto::{self, CryptoError};

/// Patterns required in `.gitignore` to keep plaintext secrets out of Git
/// while keeping encrypted envelopes and example templates tracked.
pub const REQUIRED_GITIGNORE_PATTERNS: [&str; 8] = [
    ".env",
    ".env.*",
    "!.env.example",
    "!.env.*.example",
    "!.env.enc",
    "!.env.*.enc",
    "!.env.enc.sig",
    "!.env.*.enc.sig",
];

const GITIGNORE_HEADER: &str = "# envcrew — protect plaintext secrets";
const HOOK_START_MARKER: &str = "# >>> envcrew pre-commit hook >>>";
const HOOK_END_MARKER: &str = "# <<< envcrew pre-commit hook <<<";

const PRE_COMMIT_HOOK_BLOCK: &str = concat!(
    "# >>> envcrew pre-commit hook >>>\n",
    "# Managed by envcrew — blocks committing unencrypted .env files (INV-SEC-06).\n",
    "git -c core.quotePath=false diff --cached --name-only --diff-filter=ACMR | (\n",
    "    blocked=0\n",
    "    while IFS= read -r file; do\n",
    "        [ -z \"$file\" ] && continue\n",
    "        base=\"${file##*/}\"\n",
    "        lower_base=$(printf '%s' \"$base\" | LC_ALL=C tr '[:upper:]' '[:lower:]')\n",
    "        case \"$lower_base\" in\n",
    "            .env|.env.*)\n",
    "                case \"$lower_base\" in\n",
    "                    *.example)\n",
    "                        if ! git show \":0:$file\" 2>/dev/null | LC_ALL=C tr '\\000' '\\001' | LC_ALL=C tr -d '\\r' | LC_ALL=C awk '\n",
    "                            /\\001/ { bad = 1 }\n",
    "                            NR == 1 { sub(/^\\357\\273\\277/, \"\") }\n",
    "                            /^[ \\t]*(#|$)/ { next }\n",
    "                            !match($0, /^[ \\t]*(export[ \\t]+)?[A-Za-z_][A-Za-z0-9_]*[ \\t]*=/) { bad = 1; next }\n",
    "                            {\n",
    "                                value = substr($0, RLENGTH + 1)\n",
    "                                sub(/^[ \\t]*(\"\"|\\047\\047)/, \" \", value)\n",
    "                                if (value !~ /^[ \\t]*$/ && value !~ /^[ \\t]+#/) bad = 1\n",
    "                            }\n",
    "                            END { if (bad) exit 1 }\n",
    "                        '; then\n",
    "                            printf 'error: refusing to commit example file with non-empty values or invalid lines: %s\\n' \"$file\" >&2\n",
    "                            blocked=1\n",
    "                        fi\n",
    "                        ;;\n",
    "                    *.enc)\n",
    "                        if ! git show \":0:$file\" 2>/dev/null | LC_ALL=C tr '\\000' '?' | LC_ALL=C tr -d '\\r' | LC_ALL=C awk '\n",
    "                            NR == 1 { if ($0 != \"-----BEGIN AGE ENCRYPTED FILE-----\") bad = 1; next }\n",
    "                            ended { if ($0 != \"\") bad = 1; next }\n",
    "                            $0 == \"-----END AGE ENCRYPTED FILE-----\" { ended = 1; next }\n",
    "                            NR == 2 && !/^YWdlLWVuY3J5cHRpb24ub3JnL3Yx/ { bad = 1 }\n",
    "                            !/^[A-Za-z0-9+\\/]+=*$/ { bad = 1 }\n",
    "                            { body++ }\n",
    "                            END { if (bad || !ended || !body) exit 1 }\n",
    "                        '; then\n",
    "                            printf 'error: refusing to commit unencrypted .enc file (missing age armor header, body or footer): %s\\n' \"$file\" >&2\n",
    "                            blocked=1\n",
    "                        fi\n",
    "                        ;;\n",
    "                    *.enc.sig)\n",
    "                        if ! git show \":0:$file\" 2>/dev/null | LC_ALL=C tr '\\000' '?' | LC_ALL=C tr -d '\\r' | LC_ALL=C awk '\n",
    "                            NR == 1 { if ($0 != \"-----BEGIN SSH SIGNATURE-----\") bad = 1; next }\n",
    "                            ended { bad = 1; next }\n",
    "                            $0 == \"-----END SSH SIGNATURE-----\" { ended = 1; next }\n",
    "                            NR == 2 && !/^U1NIU0lH/ { bad = 1 }\n",
    "                            !/^[A-Za-z0-9+\\/]+=*$/ { bad = 1 }\n",
    "                            { body++ }\n",
    "                            END { if (bad || !ended || !body) exit 1 }\n",
    "                        '; then\n",
    "                            printf 'error: refusing to commit invalid signature file (expected SSH SIGNATURE armor): %s\\n' \"$file\" >&2\n",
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
    "        printf \"hint: encrypt secrets with 'envcrew lock' and commit '*.enc' / '*.example' instead.\\n\" >&2\n",
    "        exit 1\n",
    "    fi\n",
    ") || exit 1\n",
    "# <<< envcrew pre-commit hook <<<",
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
        "existing pre-commit hook `{}` does not use a recognized POSIX sh/bash shebang; chain `envcrew` manually to avoid overwriting your hook",
        .0.display()
    )]
    UnsupportedExistingHook(PathBuf),
    #[error(
        "`.gitignore` in `{}` does not protect plaintext `.env` / `.env.*` secrets ({reason}) — run `envcrew init` to restore secret-protection patterns",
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
    /// The patterns were moved to the end because other rules cancelled them.
    pub moved: bool,
    /// Plaintext `.env.<name>` files that a `!` rule still lets Git track.
    pub exposed: Vec<String>,
}

/// Summary of a `.git/hooks/pre-commit` installation or update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookInstallStatus {
    pub created: bool,
    pub updated_existing: bool,
}

/// Defense-in-depth runtime check (`FEAT-10` / `TASK-10-02`, `INV-SEC-06`):
/// when `repo_root` is a Git repository (`.git` exists), verify `<repo_root>/.gitignore`
/// (together with `.git/info/exclude` and nested `.gitignore` files) ignores `.env`
/// and `.env.*` without exposing plaintext `.env` files.
///
/// Standalone non-Git directories (no `.git` entry) return `Ok(())` without
/// requiring `.gitignore`.
pub fn verify_gitignore_protects_secrets(repo_root: &Path) -> Result<(), GitError> {
    verify_gitignore_protects_file(repo_root, Path::new(".env"))
}

/// Hierarchical `gitignore(5)` defense-in-depth check (`FEAT-14` / `TASK-14-02`, `INV-SEC-06`):
/// when `repo_root` is a Git repository (`.git` exists), verify that `rel_file`,
/// its sibling `<filename>.envcrew-tmp` temp path, root `.env`, and root `.env.local`
/// are all ignored according to Git's per-scope precedence:
/// `.git/info/exclude` < `<repo_root>/.gitignore` < nested `<subdir>/.gitignore`.
///
/// Other names, such as a deliberate `!.env.test`, are not checked here: they are
/// refused once they are the `rel_file` of an environment, and `envcrew init`
/// reports them through [`GitignoreUpdate::exposed`].
///
/// Standalone non-Git directories (no `.git` entry) return `Ok(())`.
pub fn verify_gitignore_protects_file(repo_root: &Path, rel_file: &Path) -> Result<(), GitError> {
    let git_entry = repo_root.join(".git");
    let git_meta = match fs::symlink_metadata(&git_entry) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GitError::SymlinkNotAllowed(git_entry));
            }
            meta
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(GitError::Io(err)),
    };

    let mut rel_clean = PathBuf::new();
    for component in rel_file.components() {
        match component {
            Component::Normal(part) => rel_clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GitError::PathEscapesRepo {
                    path: rel_file.to_path_buf(),
                    repo_root: repo_root.to_path_buf(),
                });
            }
        }
    }
    if rel_clean.as_os_str().is_empty() {
        return Err(GitError::PathEscapesRepo {
            path: rel_file.to_path_buf(),
            repo_root: repo_root.to_path_buf(),
        });
    }
    let file_name = rel_clean
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            GitError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid non-UTF-8 target path `{}`", rel_file.display()),
            ))
        })?;

    let root_gitignore = repo_root.join(".gitignore");
    match fs::symlink_metadata(&root_gitignore) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GitError::SymlinkNotAllowed(root_gitignore));
            }
            if !meta.is_file() {
                return Err(GitError::UnprotectedPlaintextSecrets {
                    repo_root: repo_root.to_path_buf(),
                    reason: "`.gitignore` is not a regular file".to_string(),
                });
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(GitError::UnprotectedPlaintextSecrets {
                repo_root: repo_root.to_path_buf(),
                reason: "missing `.gitignore`".to_string(),
            });
        }
        Err(err) => return Err(GitError::Io(err)),
    }
    crypto::ensure_path_within_repo(repo_root, &root_gitignore).map_err(map_path_check)?;

    let exclude_matcher = if git_meta.is_dir() {
        load_git_info_exclude(repo_root, &git_entry)?
    } else {
        None
    };

    let root_matcher = build_gitignore_from_file(repo_root, repo_root, &root_gitignore)?;

    let mut nested_matchers: Vec<Gitignore> = Vec::new();
    if let Some(parent) = rel_clean.parent() {
        let mut cur_dir = repo_root.to_path_buf();
        for component in parent.components() {
            if let Component::Normal(part) = component {
                cur_dir.push(part);
                match fs::symlink_metadata(&cur_dir) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(GitError::SymlinkNotAllowed(cur_dir));
                        }
                        if !meta.is_dir() {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(err) => return Err(GitError::Io(err)),
                }

                let sub_gi = cur_dir.join(".gitignore");
                match fs::symlink_metadata(&sub_gi) {
                    Ok(gi_meta) => {
                        if gi_meta.file_type().is_symlink() {
                            return Err(GitError::SymlinkNotAllowed(sub_gi));
                        }
                        if gi_meta.is_file() {
                            nested_matchers
                                .push(build_gitignore_from_file(repo_root, &cur_dir, &sub_gi)?);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(GitError::Io(err)),
                }
            }
        }
    }

    let mut target_matchers: Vec<&Gitignore> = Vec::with_capacity(nested_matchers.len() + 2);
    for nested in nested_matchers.iter().rev() {
        target_matchers.push(nested);
    }
    target_matchers.push(&root_matcher);
    if let Some(ref exclude) = exclude_matcher {
        target_matchers.push(exclude);
    }

    let mut root_matchers: Vec<&Gitignore> = Vec::with_capacity(2);
    root_matchers.push(&root_matcher);
    if let Some(ref exclude) = exclude_matcher {
        root_matchers.push(exclude);
    }

    let target_probe = repo_root.join(&rel_clean);
    if !eval_match(&target_matchers, &target_probe) {
        return Err(GitError::UnprotectedPlaintextSecrets {
            repo_root: repo_root.to_path_buf(),
            reason: format!("plaintext file `{}` is not ignored", rel_clean.display()),
        });
    }

    let rel_temp = rel_clean.with_file_name(format!("{file_name}.envcrew-tmp"));
    let temp_probe = repo_root.join(&rel_temp);
    if !eval_match(&target_matchers, &temp_probe) {
        return Err(GitError::UnprotectedPlaintextSecrets {
            repo_root: repo_root.to_path_buf(),
            reason: format!(
                "temporary secret file `{}` is not ignored",
                rel_temp.display()
            ),
        });
    }

    let root_env_probe = repo_root.join(".env");
    if !eval_match(&root_matchers, &root_env_probe) {
        return Err(GitError::UnprotectedPlaintextSecrets {
            repo_root: repo_root.to_path_buf(),
            reason: "root `.env` is not ignored".to_string(),
        });
    }

    let root_env_local_probe = repo_root.join(".env.local");
    if !eval_match(&root_matchers, &root_env_local_probe) {
        return Err(GitError::UnprotectedPlaintextSecrets {
            repo_root: repo_root.to_path_buf(),
            reason: "root `.env.*` (`.env.local`) is not ignored".to_string(),
        });
    }

    let root_env_prod_probe = repo_root.join(".env.prod");
    if !eval_match(&root_matchers, &root_env_prod_probe) {
        return Err(GitError::UnprotectedPlaintextSecrets {
            repo_root: repo_root.to_path_buf(),
            reason: "root `.env.*` (`.env.prod`) is not ignored".to_string(),
        });
    }

    Ok(())
}

/// Whether the root `.gitignore` of a Git repository ignores `rel_path`, e.g. a
/// `.enc.sig` sidecar in a repository initialized before `FEAT-16`. Advisory
/// only: returns `false` outside Git or without a `.gitignore`.
pub fn root_gitignore_ignores(repo_root: &Path, rel_path: &Path) -> Result<bool, GitError> {
    let gitignore = repo_root.join(".gitignore");
    if !repo_root.join(".git").exists() {
        return Ok(false);
    }
    reject_symlink(&gitignore)?;
    if !gitignore.is_file() {
        return Ok(false);
    }
    let matcher = build_gitignore_from_file(repo_root, repo_root, &gitignore)?;
    Ok(eval_match(&[&matcher], &repo_root.join(rel_path)))
}

fn load_git_info_exclude(repo_root: &Path, git_dir: &Path) -> Result<Option<Gitignore>, GitError> {
    let info_dir = git_dir.join("info");
    match fs::symlink_metadata(&info_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GitError::SymlinkNotAllowed(info_dir));
            }
            if !meta.is_dir() {
                return Ok(None);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GitError::Io(err)),
    }

    let exclude_path = info_dir.join("exclude");
    match fs::symlink_metadata(&exclude_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(GitError::SymlinkNotAllowed(exclude_path));
            }
            if !meta.is_file() {
                return Ok(None);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(GitError::Io(err)),
    }

    let raw = fs::read_to_string(&exclude_path)?;
    let normalized = normalize_lf(&raw);
    let mut builder = GitignoreBuilder::new(repo_root);
    for (idx, line) in normalized.split('\n').enumerate() {
        let line = if idx == 0 {
            line.trim_start_matches('\u{feff}')
        } else {
            line
        };
        builder
            .add_line(None, line)
            .map_err(|err| map_ignore_error(repo_root, &exclude_path, err))?;
    }
    let matcher = builder
        .build()
        .map_err(|err| map_ignore_error(repo_root, &exclude_path, err))?;
    Ok(Some(matcher))
}

fn build_gitignore_from_file(
    repo_root: &Path,
    scope_dir: &Path,
    gitignore_path: &Path,
) -> Result<Gitignore, GitError> {
    let mut builder = GitignoreBuilder::new(scope_dir);
    if let Some(err) = builder.add(gitignore_path) {
        return Err(map_ignore_error(repo_root, gitignore_path, err));
    }
    builder
        .build()
        .map_err(|err| map_ignore_error(repo_root, gitignore_path, err))
}

fn eval_match(matchers_high_to_low: &[&Gitignore], probe: &Path) -> bool {
    for matcher in matchers_high_to_low {
        let matched = matcher.matched_path_or_any_parents(probe, false);
        if !matched.is_none() {
            return matched.is_ignore();
        }
    }
    false
}

fn map_ignore_error(repo_root: &Path, path: &Path, err: ignore::Error) -> GitError {
    if err.is_io() {
        GitError::Io(std::io::Error::other(format!(
            "failed to read `{}`: {err}",
            path.display()
        )))
    } else {
        GitError::UnprotectedPlaintextSecrets {
            repo_root: repo_root.to_path_buf(),
            reason: format!(
                "invalid pattern in `{}`: {}",
                path.display(),
                escape_unsafe(&err.to_string())
            ),
        }
    }
}

/// Ensure all required `envcrew` secret-protection patterns are present in
/// `<repo_root>/.gitignore`.
///
/// Preserves existing entries, supports LF and CRLF inputs, writes LF-only
/// output atomically, refuses symlinked `.gitignore` / `.gitignore.tmp`, and
/// performs zero disk writes when all patterns are already present and in effect.
/// The last matching rule wins, so patterns that other rules cancel are moved to
/// the end of the file.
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
        .map(gitignore_entry)
        .filter(|line| !line.is_empty())
        .collect();

    let missing: Vec<&'static str> = REQUIRED_GITIGNORE_PATTERNS
        .iter()
        .copied()
        .filter(|pattern| !existing_entries.contains(pattern))
        .collect();

    let mut out = append_patterns(&existing_normalized, &missing);
    let moved = !patterns_in_effect(repo_root, &out);
    if moved {
        let kept: Vec<&str> = existing_normalized
            .split('\n')
            .filter(|line| {
                let entry = gitignore_entry(line);
                entry != GITIGNORE_HEADER && !REQUIRED_GITIGNORE_PATTERNS.contains(&entry)
            })
            .collect();
        out = append_patterns(&kept.join("\n"), &REQUIRED_GITIGNORE_PATTERNS);
    }
    let exposed = exposed_env_files(repo_root, &out);

    if missing.is_empty() && !moved {
        return Ok(GitignoreUpdate {
            changed: false,
            added_patterns: Vec::new(),
            moved,
            exposed,
        });
    }

    let tmp_path = repo_root.join(".gitignore.tmp");
    write_atomic(&tmp_path, &gitignore_path, out.as_bytes(), false)?;

    Ok(GitignoreUpdate {
        changed: true,
        added_patterns: missing,
        moved,
        exposed,
    })
}

/// `line` as Git reads it: only unescaped trailing spaces are dropped. Leading
/// spaces are part of the pattern, so ` .env` does not ignore `.env`.
fn gitignore_entry(line: &str) -> &str {
    line.trim_end_matches(' ')
}

/// `text` followed by `patterns` under the `envcrew` header.
fn append_patterns(text: &str, patterns: &[&str]) -> String {
    let mut out = text.to_string();
    if patterns.is_empty() {
        return out;
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    if !text
        .split('\n')
        .any(|line| gitignore_entry(line) == GITIGNORE_HEADER)
    {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(GITIGNORE_HEADER);
        out.push('\n');
    }
    for pattern in patterns {
        out.push_str(pattern);
        out.push('\n');
    }
    out
}

/// Matcher for unsaved root `.gitignore` content, or `None` if it cannot be
/// built. Invalid lines are skipped here and reported by the `verify_*` checks.
fn matcher_for_text(repo_root: &Path, text: &str) -> Option<Gitignore> {
    let mut builder = GitignoreBuilder::new(repo_root);
    for line in text.trim_start_matches('\u{feff}').split('\n') {
        let _ = builder.add_line(None, line);
    }
    builder.build().ok()
}

/// Whether the rules in `text` ignore plaintext `.env` files and keep encrypted,
/// signature and example files tracked.
fn patterns_in_effect(repo_root: &Path, text: &str) -> bool {
    let Some(matcher) = matcher_for_text(repo_root, text) else {
        return true;
    };
    let ignored = |name: &str| eval_match(&[&matcher], &repo_root.join(name));
    [".env", ".env.local", ".env.prod", ".env.envcrew-tmp"]
        .into_iter()
        .all(ignored)
        && ![
            ".env.example",
            ".env.prod.example",
            ".env.enc",
            ".env.prod.enc",
            ".env.enc.sig",
            ".env.prod.enc.sig",
        ]
        .into_iter()
        .any(ignored)
}

/// Plaintext `.env.<name>` files named by a `!` rule in `text` that Git would
/// track. These can be deliberate (`!.env.test`), so they are only reported.
fn exposed_env_files(repo_root: &Path, text: &str) -> Vec<String> {
    let Some(matcher) = matcher_for_text(repo_root, text) else {
        return Vec::new();
    };
    let names: BTreeSet<&str> = text
        .split('\n')
        .filter_map(|line| gitignore_entry(line).strip_prefix('!'))
        .map(|pattern| pattern.trim_start_matches("**/").trim_start_matches('/'))
        .filter(|path| {
            let name = path.rsplit('/').next().unwrap_or(path);
            name.starts_with(".env.")
                && !path.contains(['*', '?', '[', '\\'])
                && ![".example", ".enc", ".enc.sig"]
                    .iter()
                    .any(|allowed| name.ends_with(allowed))
        })
        .collect();
    names
        .into_iter()
        .filter(|path| !eval_match(&[&matcher], &repo_root.join(path)))
        .map(escape_unsafe)
        .collect()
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
            vec![
                ".env.*",
                "!.env.*.example",
                "!.env.enc",
                "!.env.*.enc",
                "!.env.enc.sig",
                "!.env.*.enc.sig"
            ]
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
        let complete_crlf = "node_modules/\r\n.env\r\n.env.*\r\n!.env.example\r\n!.env.*.example\r\n!.env.enc\r\n!.env.*.enc\r\n!.env.enc.sig\r\n!.env.*.enc.sig\r\n";
        fs::write(complete_dir.path().join(".gitignore"), complete_crlf).expect("write");
        let noop = ensure_gitignore_patterns(complete_dir.path()).expect("noop");
        assert!(!noop.changed);
        assert!(noop.added_patterns.is_empty());
        assert_eq!(
            fs::read_to_string(complete_dir.path().join(".gitignore")).expect("read"),
            complete_crlf
        );
    }

    // TC-05-01: the last matching rule wins, so being present is not enough.
    #[test]
    fn gitignore_patterns_cancelled_by_other_rules_are_moved_to_the_end() {
        let all = REQUIRED_GITIGNORE_PATTERNS.join("\n");
        for (case, existing) in [
            ("later negation", format!("{all}\n!.env.prod\n")),
            ("negates everything", format!("{all}\n!.env*\n")),
            ("exceptions first", ".env\n!.env.example\n".to_string()),
            ("later broad rule", format!("{all}\n.env*\n")),
            ("leading space", format!(" {}\n", all.replace('\n', "\n "))),
            ("trailing tab", ".env\t\n.env.*\t\n".to_string()),
        ] {
            let repo = init_fake_git_repo();
            let path = repo.path().join(".gitignore");
            fs::write(&path, format!("# mine\ntarget/\n{existing}")).expect("write");

            let update = ensure_gitignore_patterns(repo.path()).expect(case);
            assert!(update.changed, "{case}");
            verify_gitignore_protects_secrets(repo.path()).expect(case);
            for tracked in [".env.example", ".env.prod.example", ".env.prod.enc.sig"] {
                assert!(
                    !root_gitignore_ignores(repo.path(), Path::new(tracked)).expect(case),
                    "{case}: {tracked}"
                );
            }
            let text = fs::read_to_string(&path).expect("read");
            assert!(text.starts_with("# mine\ntarget/\n"), "{case}: {text}");
            for pattern in REQUIRED_GITIGNORE_PATTERNS {
                assert_eq!(text.lines().filter(|l| *l == pattern).count(), 1, "{case}");
            }

            let again = ensure_gitignore_patterns(repo.path()).expect(case);
            assert!(!again.changed && !again.moved, "{case}");
        }
    }

    #[test]
    fn gitignore_reports_other_negated_env_files_without_changing_them() {
        let repo = init_fake_git_repo();
        let path = repo.path().join(".gitignore");
        let text = format!(
            "!.env.old\n{}\n!.env.test\n!/apps/web/.env.ci\n!.env.x.example\n",
            REQUIRED_GITIGNORE_PATTERNS.join("\n")
        );
        fs::write(&path, &text).expect("write");
        let update = ensure_gitignore_patterns(repo.path()).expect("update");
        assert!(!update.changed);
        assert_eq!(update.exposed, [".env.test", "apps/web/.env.ci"]);
        assert_eq!(fs::read_to_string(&path).expect("read"), text);
    }

    #[test]
    fn gitignore_messages_escape_control_characters() {
        let repo = init_fake_git_repo();
        let text = format!(
            "{}\n!.env.\u{1b}]0;pwn\nx\u{1b}]0;pwn[z-a]\n",
            REQUIRED_GITIGNORE_PATTERNS.join("\n")
        );
        fs::write(repo.path().join(".gitignore"), text).expect("write");
        let update = ensure_gitignore_patterns(repo.path()).expect("update");
        assert_eq!(update.exposed, [".env.\\u{1b}]0;pwn"]);
        let err = verify_gitignore_protects_secrets(repo.path())
            .expect_err("invalid pattern")
            .to_string();
        assert!(!err.contains('\u{1b}'), "{err:?}");
        assert!(err.contains("\\u{1b}]0;pwn[z-a]"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn root_gitignore_ignores_refuses_a_dangling_symlink() {
        let repo = init_fake_git_repo();
        std::os::unix::fs::symlink("missing", repo.path().join(".gitignore")).expect("symlink");
        let err = root_gitignore_ignores(repo.path(), Path::new(".env.enc.sig"))
            .expect_err("must refuse");
        assert!(matches!(err, GitError::SymlinkNotAllowed(_)));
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
            "# >>> envcrew pre-commit hook >>>\r\n",
            "# Managed by envcrew — blocks committing unencrypted .env files (INV-SEC-06).\r\n",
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
            "# <<< envcrew pre-commit hook <<<\r\n\r\n",
            "echo \"custom post-envcrew check\"\r\n",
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
            text.matches("echo \"custom post-envcrew check\"").count(),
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

        // Git repo with `envcrew init` patterns passes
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

    // TC-14-02
    #[test]
    fn tc_14_02_rejects_double_star_and_char_class_negations() {
        let repo = init_fake_git_repo();

        // `!**/.env` unignores `.env`
        fs::write(repo.path().join(".gitignore"), ".env\n.env.*\n!**/.env\n").expect("write");
        let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
            .expect_err("!**/.env must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // `[.]env` + `![.]env` unignores `.env`
        fs::write(repo.path().join(".gitignore"), "[.]env\n.env.*\n![.]env\n").expect("write");
        let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
            .expect_err("![.]env must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // `[.]env` + `!.env` unignores `.env`
        fs::write(repo.path().join(".gitignore"), "[.]env\n.env.*\n!.env\n").expect("write");
        let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
            .expect_err("!.env after [.]env must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));
    }

    // TC-14-02
    #[test]
    fn tc_14_02_rejects_anchored_root_pattern_for_nested_env() {
        let repo = init_fake_git_repo();
        fs::write(repo.path().join(".gitignore"), ".env\n/.env.*\n").expect("write");

        let err = verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env.staging"))
            .expect_err("anchored /.env.* must not protect apps/api/.env.staging");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));
    }

    // TC-14-02
    #[test]
    fn tc_14_02_nested_gitignore_negation_and_scope_isolation() {
        let repo = init_fake_git_repo();
        fs::create_dir_all(repo.path().join("apps/api")).expect("mkdir apps/api");

        // 1. Nested `apps/api/.gitignore` `!.env` overrides root `.env`
        fs::write(repo.path().join(".gitignore"), ".env\n.env.*\n").expect("write root");
        fs::write(repo.path().join("apps/api/.gitignore"), "!.env\n").expect("write nested");
        let err = verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env"))
            .expect_err("nested !.env must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // 2. Nested `/.env` does not falsely satisfy root `.env` probe
        fs::write(repo.path().join(".gitignore"), "target/\n").expect("write root");
        fs::write(repo.path().join("apps/api/.gitignore"), "/.env\n/.env.*\n")
            .expect("write nested");
        let err = verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env.staging"))
            .expect_err("nested /.env must not satisfy root .env probe");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // 3. Nested `!.env.local` does NOT leak to root `.env.local` probe
        fs::write(repo.path().join(".gitignore"), ".env\n.env.*\n").expect("write root");
        fs::write(repo.path().join("apps/api/.gitignore"), "!.env.local\n").expect("write nested");
        verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env.staging"))
            .expect("nested !.env.local must not leak to root .env.local");

        // 4. Nested `!.env.staging` fails when targeting `apps/api/.env.staging`
        fs::write(repo.path().join("apps/api/.gitignore"), "!.env.staging\n")
            .expect("write nested");
        let err = verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env.staging"))
            .expect_err("nested !.env.staging must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));
    }

    // TC-14-02
    #[test]
    fn tc_14_02_temp_probe_valid_nested_and_path_escape() {
        let repo = init_fake_git_repo();

        // Unprotected `.envcrew-tmp` fails
        fs::write(
            repo.path().join(".gitignore"),
            ".env\n.env.*\n!.env.envcrew-tmp\n",
        )
        .expect("write");
        let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
            .expect_err("unignored .env.envcrew-tmp must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // Valid `.gitignore` with root `.env` and `apps/api/.env.staging` passes
        fs::remove_file(repo.path().join(".gitignore")).expect("rm");
        ensure_gitignore_patterns(repo.path()).expect("ensure");
        verify_gitignore_protects_file(repo.path(), Path::new(".env")).expect("root .env");
        verify_gitignore_protects_file(repo.path(), Path::new("./.env")).expect("./.env");
        verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env.staging"))
            .expect("nested .env.staging");

        // Escaping / invalid rel_file fails with PathEscapesRepo
        for bad in [Path::new("../.env"), Path::new("/etc/.env"), Path::new("")] {
            let err = verify_gitignore_protects_file(repo.path(), bad)
                .expect_err("escaping path must fail");
            assert!(matches!(err, GitError::PathEscapesRepo { .. }));
        }
    }

    // TC-14-02
    #[test]
    fn tc_14_02_git_info_exclude_and_symlink_refusal() {
        let repo = init_fake_git_repo();
        let info_dir = repo.path().join(".git/info");
        fs::create_dir_all(&info_dir).expect("mkdir info");
        fs::write(info_dir.join("exclude"), ".env\r\n.env.*\r\n").expect("write exclude");

        // Root `.gitignore` is still required even when `.git/info/exclude` covers `.env`
        let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
            .expect_err("missing root .gitignore must still fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));

        // With regular root `.gitignore`, `.git/info/exclude` (repo-root relative) satisfies check
        fs::write(repo.path().join(".gitignore"), "target/\n").expect("write root");
        verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env.staging"))
            .expect("exclude rules apply relative to repo_root");

        // Root `.gitignore` `!.env` overrides `.git/info/exclude`
        fs::write(repo.path().join(".gitignore"), "!.env\n").expect("write root");
        let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
            .expect_err("root .gitignore negation must override .git/info/exclude");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn tc_14_02_refuses_symlinks_on_gitignore_nested_and_exclude() {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new().expect("outside");
        let decoy = outside.path().join("decoy");
        fs::write(&decoy, ".env\n.env.*\n").expect("write decoy");

        // 1. Symlinked root `.gitignore`
        {
            let repo = init_fake_git_repo();
            symlink(&decoy, repo.path().join(".gitignore")).expect("symlink root .gitignore");
            let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
                .expect_err("symlinked root .gitignore must fail");
            assert!(matches!(err, GitError::SymlinkNotAllowed(_)));
        }

        // 2. Symlinked nested `apps/api/.gitignore`
        {
            let repo = init_fake_git_repo();
            ensure_gitignore_patterns(repo.path()).expect("ensure");
            fs::create_dir_all(repo.path().join("apps/api")).expect("mkdir");
            symlink(&decoy, repo.path().join("apps/api/.gitignore"))
                .expect("symlink nested .gitignore");
            let err =
                verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env.staging"))
                    .expect_err("symlinked nested .gitignore must fail");
            assert!(matches!(err, GitError::SymlinkNotAllowed(_)));
        }

        // 3. Symlinked `.git/info/exclude`
        {
            let repo = init_fake_git_repo();
            ensure_gitignore_patterns(repo.path()).expect("ensure");
            let info_dir = repo.path().join(".git/info");
            fs::create_dir_all(&info_dir).expect("mkdir");
            symlink(&decoy, info_dir.join("exclude")).expect("symlink exclude");
            let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
                .expect_err("symlinked .git/info/exclude must fail");
            assert!(matches!(err, GitError::SymlinkNotAllowed(_)));
        }
    }
}
