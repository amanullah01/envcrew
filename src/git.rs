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
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::config::escape_unsafe;
use crate::crypto::{self, CryptoError};
use crate::fs_util;
use crate::gitignore::{evaluate, GitBehavior, RuleSet, Verdict};
use crate::{git_config, git_index};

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
    "# Names are NUL-separated, so Git does not quote them; a newline in a name becomes \\001.\n",
    "git diff --cached --name-only -z --diff-filter=ACMRT | LC_ALL=C tr '\\n\\000' '\\001\\n' | (\n",
    "    blocked=0\n",
    "    newline=$(printf '\\001')\n",
    "    while IFS= read -r file; do\n",
    "        [ -z \"$file\" ] && continue\n",
    "        base=\"${file##*/}\"\n",
    "        lower_base=$(printf '%s' \"$base\" | LC_ALL=C tr '[:upper:]' '[:lower:]')\n",
    "        case \"$lower_base\" in\n",
    "            .env|.env.*)\n",
    "                shown=$(printf '%s' \"$file\" | LC_ALL=C tr '\\001-\\037\\177' '?')\n",
    "                case \"$file\" in\n",
    "                    *\"$newline\"*)\n",
    "                        printf 'error: refusing to commit .env file with a line break in its path: %s\\n' \"$shown\" >&2\n",
    "                        blocked=1\n",
    "                        continue\n",
    "                        ;;\n",
    "                esac\n",
    "                case \"$lower_base\" in\n",
    "                    *.example)\n",
    "                        if ! git show \":0:$file\" 2>/dev/null | LC_ALL=C tr '\\000\\r' '\\001\\n' | LC_ALL=C awk '\n",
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
    "                            printf 'error: refusing to commit example file with non-empty values or invalid lines: %s\\n' \"$shown\" >&2\n",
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
    "                            printf 'error: refusing to commit unencrypted .enc file (missing age armor header, body or footer): %s\\n' \"$shown\" >&2\n",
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
    "                            printf 'error: refusing to commit invalid signature file (expected SSH SIGNATURE armor): %s\\n' \"$shown\" >&2\n",
    "                            blocked=1\n",
    "                        fi\n",
    "                        ;;\n",
    "                    *)\n",
    "                        printf 'error: refusing to commit plaintext secret file: %s\\n' \"$shown\" >&2\n",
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
    "if command -v envcrew >/dev/null 2>&1; then\n",
    "    envcrew scan --staged >&2 || true\n",
    "else\n",
    "    printf 'note: envcrew not found on PATH; skipping hardcoded secret scan\\n' >&2\n",
    "fi\n",
    "# <<< envcrew pre-commit hook <<<",
);

/// Typed errors for `.gitignore` and Git hook guardrails.
#[derive(Debug, Error)]
pub enum GitError {
    #[error("`{}` is not in a Git repository (run `git init` first)", shown_path(.0))]
    NotAGitRepository(PathBuf),
    #[error("refusing to operate on symlink `{}`", shown_path(.0))]
    SymlinkNotAllowed(PathBuf),
    #[error("target path `{}` escapes repository root `{}`", shown_path(.path), shown_path(.repo_root))]
    PathEscapesRepo { path: PathBuf, repo_root: PathBuf },
    #[error(
        "existing pre-commit hook `{}` does not use a recognized POSIX sh/bash shebang; chain `envcrew` manually to avoid overwriting your hook",
        shown_path(.0)
    )]
    UnsupportedExistingHook(PathBuf),
    #[error(
        "`.gitignore` in `{}` does not protect plaintext `.env` / `.env.*` secrets ({reason}) — run `envcrew init` to restore secret-protection patterns",
        shown_path(.repo_root)
    )]
    UnprotectedPlaintextSecrets { repo_root: PathBuf, reason: String },
    /// The `envcrew` patterns are in effect, so `envcrew init` would not help.
    #[error(
        "plaintext file `{path}` is not ignored: the rule `{rule}` in `{source_file}` lets Git track it — remove that rule"
    )]
    PlaintextReincluded {
        path: String,
        rule: String,
        source_file: String,
    },
    /// The file is in a repository of its own, which the project's rules and
    /// `envcrew init` do not reach.
    #[error(
        "plaintext file `{path}` is in the separate Git repository `{repository}`, which does not ignore it — add these lines to `{repository}/.gitignore`: {}",
        REQUIRED_GITIGNORE_PATTERNS.map(|pattern| format!("`{pattern}`")).join(" ")
    )]
    NestedRepositoryUnprotected { path: String, repository: String },
    #[error("`{}` is larger than 1 MiB; Git skips very large ignore files, so `envcrew` does not rely on it — make it smaller", shown_path(.0))]
    IgnoreFileTooLarge(PathBuf),
    #[error("`{}` is not a regular file", shown_path(.0))]
    NotARegularFile(PathBuf),
    #[error("`{}` is not valid UTF-8, so `envcrew` cannot update it; fix its encoding or add the patterns by hand: {}", shown_path(.0), REQUIRED_GITIGNORE_PATTERNS.join(" "))]
    IgnoreFileNotUtf8(PathBuf),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// `path` for messages. Folder names can come from the repository.
fn shown_path(path: &Path) -> String {
    escape_unsafe(&path.to_string_lossy())
}

/// Summary of an idempotent `.gitignore` update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitignoreUpdate {
    pub changed: bool,
    pub added_patterns: Vec<&'static str>,
    /// The patterns were moved to the end because other rules cancelled them.
    pub moved: bool,
    /// `!` rules that still let Git track some plaintext `.env` file.
    pub exposed: Vec<String>,
    /// There were too many rules to check all of them for `exposed`.
    pub exposed_incomplete: bool,
}

/// Summary of a `pre-commit` hook installation or update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookInstallStatus {
    /// The hook file, relative to the project when it is inside.
    pub path: PathBuf,
    pub created: bool,
    pub updated_existing: bool,
}

/// Defense-in-depth runtime check (`FEAT-10` / `TASK-10-02`, `INV-SEC-06`):
/// inside a Git repository, verify that its ignore rules cover `.env` and `.env.*`
/// in `repo_root` without exposing plaintext `.env` files.
///
/// Directories outside Git return `Ok(())` without requiring `.gitignore`.
pub fn verify_gitignore_protects_secrets(repo_root: &Path) -> Result<(), GitError> {
    verify_gitignore_protects_file(repo_root, Path::new(".env"))
}

/// Hierarchical `gitignore(5)` defense-in-depth check (`FEAT-14` / `TASK-14-02`, `INV-SEC-06`):
/// verify that `rel_file`, its sibling `<filename>.envcrew-tmp*` temp paths, and `.env`,
/// `.env.local` and `.env.prod` in `project` are all ignored by the Git repository
/// that contains them. That can be `project` itself, a folder above it, or a
/// repository nested inside it. Precedence follows Git:
/// `.git/info/exclude` < top `.gitignore` < nested `<subdir>/.gitignore`.
///
/// Other names, such as a deliberate `!.env.test`, are not checked here: they are
/// refused once they are the `rel_file` of an environment, and `envcrew init`
/// reports them through [`GitignoreUpdate::exposed`].
///
/// Files outside any Git repository pass.
pub fn verify_gitignore_protects_file(project: &Path, rel_file: &Path) -> Result<(), GitError> {
    let parts = relative_parts(project, rel_file)?;
    let Some((name, folders)) = parts.split_last() else {
        return Err(GitError::PathEscapesRepo {
            path: rel_file.to_path_buf(),
            repo_root: project.to_path_buf(),
        });
    };
    let real_project = fs::canonicalize(project)?;

    if let Some(repository) = Repository::containing(&real_project, folders)? {
        repository.verify_ignores(name, "plaintext file")?;
        // Older versions used the fixed name, and a crash may have left one.
        let legacy_temp = format!("{name}{}", fs_util::TEMP_SUFFIX);
        for temp in [legacy_temp, temp_name(name)] {
            repository.verify_ignores(&temp, "temporary secret file")?;
        }
    }
    if let Some(repository) = Repository::containing(&real_project, &[])? {
        for name in [".env", ".env.local", ".env.prod"] {
            repository.verify_ignores(name, "root file")?;
        }
    }
    Ok(())
}

/// A temporary file name this process uses when it writes `file_name`.
fn temp_name(file_name: &str) -> String {
    fs_util::temp_name(file_name.as_ref(), 0)
        .to_string_lossy()
        .into_owned()
}

/// The parts of `path` below `project`.
fn relative_parts<'a>(project: &Path, path: &'a Path) -> Result<Vec<&'a str>, GitError> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_str().ok_or_else(|| {
                GitError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid non-UTF-8 target path `{}`", path.display()),
                ))
            })?),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(GitError::PathEscapesRepo {
                    path: path.to_path_buf(),
                    repo_root: project.to_path_buf(),
                });
            }
        }
    }
    Ok(parts)
}

/// The Git repository that contains one folder, with the ignore rules that apply
/// to files in that folder.
struct Repository {
    project: PathBuf,
    work_tree: PathBuf,
    /// The folder, relative to `work_tree`, with a trailing `/` unless empty.
    prefix: String,
    /// Ignore files from lowest to highest precedence.
    sources: Vec<(PathBuf, RuleSet)>,
    /// The `envcrew` patterns are missing or cancelled in the project's own
    /// `.gitignore`, so `envcrew init` would change it.
    init_helps: bool,
}

impl Repository {
    /// The innermost repository containing `folders` below the canonical path
    /// `project`, or `None` outside Git.
    fn containing(project: &Path, folders: &[&str]) -> Result<Option<Self>, GitError> {
        // Folders that do not exist yet have no `.git` or `.gitignore`.
        let mut folder = project.to_path_buf();
        let mut existing = vec![folder.clone()];
        for part in folders {
            folder.push(part);
            match fs::symlink_metadata(&folder) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(GitError::SymlinkNotAllowed(folder));
                }
                Ok(meta) if meta.is_dir() => existing.push(folder.clone()),
                Ok(_) => break,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                Err(err) => return Err(GitError::Io(err)),
            }
        }

        let mut work_tree = None;
        for dir in existing.iter().rev() {
            if is_project_repository(dir)? {
                work_tree = Some(dir.clone());
                break;
            }
        }
        let mut outer = project
            .ancestors()
            .skip(1)
            .filter(|dir| is_outer_repository(dir))
            .map(Path::to_path_buf);
        let Some(work_tree) = work_tree.or_else(|| outer.next()) else {
            return Ok(None);
        };

        // Lower-precedence sources may be left out: that can only make the check
        // stricter. Above the project, one that cannot be used drops everything
        // below its precedence instead of blocking a project that protects itself.
        let is_above = |dir: &Path| dir != project && project.starts_with(dir);
        let mut sources = Vec::new();
        let git_dir = work_tree.join(".git");
        // An enclosing repository can also track files here, and does not read
        // this `info/exclude`.
        let is_enclosed = outer.next().is_some() || existing_above(&existing, &work_tree)?;
        if git_dir.is_dir() && !is_enclosed {
            match load_git_info_exclude(&git_dir) {
                Ok(Some(rules)) => sources.push((git_dir.join("info").join("exclude"), rules)),
                Ok(None) => {}
                Err(_) if is_above(&work_tree) => {}
                Err(err) => return Err(err),
            }
        }
        // All folders from the top of the repository down to the last existing one.
        let deepest = existing.last().map_or(project, PathBuf::as_path);
        let mut chain: Vec<&Path> = deepest
            .ancestors()
            .take_while(|dir| dir.starts_with(&work_tree))
            .collect();
        chain.reverse();
        let mut init_helps = true;
        for dir in chain {
            let path = dir.join(".gitignore");
            match read_folder_rules(&path) {
                Ok(Some(contents)) => {
                    if dir == project {
                        init_helps = !patterns_in_effect(&RuleSet::parse("", &contents));
                    }
                    let base = slash_path(dir, &work_tree);
                    sources.push((path, RuleSet::parse(&base, &contents)));
                }
                Ok(None) => {}
                Err(_) if is_above(dir) => sources.clear(),
                Err(err) => return Err(err),
            }
            // Rules are compared as text, which is not exact for other names.
            let is_exact = project
                .strip_prefix(dir)
                .map_or(true, |below| below.to_str().is_some());
            if !is_exact {
                sources.clear();
            }
        }

        let target: PathBuf = folders
            .iter()
            .fold(project.to_path_buf(), |dir, part| dir.join(part));
        let mut prefix = slash_path(&target, &work_tree);
        if !prefix.is_empty() {
            prefix.push('/');
        }
        Ok(Some(Self {
            project: project.to_path_buf(),
            work_tree,
            prefix,
            sources,
            init_helps,
        }))
    }

    fn rule_sets(&self) -> Vec<&RuleSet> {
        self.sources.iter().map(|(_, rules)| rules).collect()
    }

    /// Fail unless every Git setup ignores the file `name` in the folder.
    fn verify_ignores(&self, name: &str, description: &str) -> Result<(), GitError> {
        let path = format!("{}{name}", self.prefix);
        let sets = self.rule_sets();
        let has_gitignore = self
            .sources
            .iter()
            .any(|(path, _)| path.ends_with(".gitignore"));
        let verdict = why_trackable(&sets, &path);
        if verdict.is_none() && has_gitignore {
            return Ok(());
        }

        let shown = escape_unsafe(&self.shown(&self.work_tree.join(&path)));
        let nested = self.work_tree != self.project && self.work_tree.starts_with(&self.project);
        if let Some(Verdict::Included { rule, .. }) = &verdict {
            let source = self
                .sources
                .iter()
                .find(|(_, rules)| rules.rules().iter().any(|by| std::ptr::eq(by, *rule)));
            if let (Some((source, _)), true) = (source, nested || !self.init_helps) {
                return Err(GitError::PlaintextReincluded {
                    path: shown,
                    rule: escape_unsafe(rule.text()),
                    source_file: escape_unsafe(&self.shown(source)),
                });
            }
        }
        if nested {
            return Err(GitError::NestedRepositoryUnprotected {
                path: shown,
                repository: escape_unsafe(&self.shown(&self.work_tree)),
            });
        }
        Err(GitError::UnprotectedPlaintextSecrets {
            repo_root: self.project.clone(),
            reason: if has_gitignore {
                format!("{description} `{shown}` is not ignored")
            } else {
                "missing `.gitignore`".to_string()
            },
        })
    }

    /// `path` for messages, relative to the project where possible.
    fn shown(&self, path: &Path) -> String {
        if path.starts_with(&self.project) {
            slash_path(path, &self.project)
        } else {
            path.display().to_string()
        }
    }
}

/// Whether one of the `existing` folders above `work_tree` is also a repository.
fn existing_above(existing: &[PathBuf], work_tree: &Path) -> Result<bool, GitError> {
    for dir in existing {
        if dir != work_tree && work_tree.starts_with(dir) && is_project_repository(dir)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Contents of one `.gitignore`. Like Git, reads nothing from a folder or other
/// special file.
fn read_folder_rules(path: &Path) -> Result<Option<Vec<u8>>, GitError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(GitError::SymlinkNotAllowed(path.to_path_buf()))
        }
        Ok(meta) if meta.is_file() => read_ignore_file(path).map(Some),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(GitError::Io(err)),
    }
}

/// `path` relative to `base`, separated by `/`; empty if they are the same.
fn slash_path(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Whether `dir`, the project or a folder inside it, is the top of a repository.
fn is_project_repository(dir: &Path) -> Result<bool, GitError> {
    let dot_git = dir.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) if meta.file_type().is_symlink() => Err(GitError::SymlinkNotAllowed(dot_git)),
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(GitError::Io(err)),
    }
}

/// Whether `dir`, a folder above the project, is the top of a repository. These
/// folders are not part of the project, so anything Git would skip is skipped:
/// Git needs a `HEAD` in the `.git` folder, or a `.git` file that points to one.
fn is_outer_repository(dir: &Path) -> bool {
    let dot_git = dir.join(".git");
    dot_git.is_file() || fs::symlink_metadata(dot_git.join("HEAD")).is_ok()
}

/// Why Git could track the file `path`, or `None` if every Git setup ignores it.
fn why_trackable<'a>(sets: &[&'a RuleSet], path: &str) -> Option<Verdict<'a>> {
    GitBehavior::ALL
        .into_iter()
        .map(|git| evaluate(sets, path, git))
        .find(|verdict| *verdict != Verdict::Ignored)
}

/// Whether some Git setup ignores `rel_path`, e.g. a `.enc.sig` sidecar in a
/// repository initialized before `FEAT-16`. Advisory only: returns `false`
/// outside Git.
pub fn is_ignored(project: &Path, rel_path: &Path) -> Result<bool, GitError> {
    let parts = relative_parts(project, rel_path)?;
    let Some((name, folders)) = parts.split_last() else {
        return Ok(false);
    };
    let real_project = fs::canonicalize(project)?;
    let Some(repository) = Repository::containing(&real_project, folders)? else {
        return Ok(false);
    };
    let path = format!("{}{name}", repository.prefix);
    let sets = repository.rule_sets();
    Ok(GitBehavior::ALL
        .into_iter()
        .any(|git| evaluate(&sets, &path, git) == Verdict::Ignored))
}

/// Whether `rules` alone ignore `path` in some Git setup.
fn is_ignored_by(rules: &RuleSet, path: &str) -> bool {
    GitBehavior::ALL
        .into_iter()
        .any(|git| evaluate(&[rules], path, git) == Verdict::Ignored)
}

/// Read an ignore file. Git skips files over 100 MiB without applying any rule,
/// and a pushed file must not exhaust time or memory, so large ones are refused.
fn read_ignore_file(path: &Path) -> Result<Vec<u8>, GitError> {
    const MAX_BYTES: u64 = 1024 * 1024;
    // Checked first, since opening a FIFO would block.
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(GitError::NotARegularFile(path.to_path_buf()));
    }
    let mut contents = Vec::new();
    fs::File::open(path)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut contents)?;
    if contents.len() as u64 > MAX_BYTES {
        return Err(GitError::IgnoreFileTooLarge(path.to_path_buf()));
    }
    Ok(contents)
}

fn load_git_info_exclude(git_dir: &Path) -> Result<Option<RuleSet>, GitError> {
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

    Ok(Some(RuleSet::parse("", &read_ignore_file(&exclude_path)?)))
}

/// Ensure all required `envcrew` secret-protection patterns are present in
/// `<repo_root>/.gitignore`.
///
/// Preserves existing entries, supports LF and CRLF inputs, writes LF-only
/// output atomically, refuses a symlinked `.gitignore`, and
/// performs zero disk writes when all patterns are already present and in effect.
/// The last matching rule wins, so patterns that other rules cancel are moved to
/// the end of the file.
pub fn ensure_gitignore_patterns(repo_root: &Path) -> Result<GitignoreUpdate, GitError> {
    let gitignore_path = repo_root.join(".gitignore");
    reject_symlink(&gitignore_path)?;
    crypto::ensure_path_within_repo(repo_root, &gitignore_path).map_err(map_path_check)?;

    let existing = match read_ignore_file(&gitignore_path) {
        Ok(contents) => String::from_utf8(contents)
            .map_err(|_| GitError::IgnoreFileNotUtf8(gitignore_path.clone()))?,
        Err(GitError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };

    let existing_normalized = ignore_lines_to_lf(&existing);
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
    let moved = !patterns_in_effect(&RuleSet::parse("", out.as_bytes()));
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
    let (exposed, exposed_incomplete) = exposing_rules(&RuleSet::parse("", out.as_bytes()));

    if missing.is_empty() && !moved {
        return Ok(GitignoreUpdate {
            changed: false,
            added_patterns: Vec::new(),
            moved,
            exposed,
            exposed_incomplete,
        });
    }

    write_atomic(
        &gitignore_path,
        out.as_bytes(),
        fs_util::Access::OwnerWrites,
    )?;

    Ok(GitignoreUpdate {
        changed: true,
        added_patterns: missing,
        moved,
        exposed,
        exposed_incomplete,
    })
}

/// `text` with CRLF line ends converted to LF, keeping the meaning of each line.
/// Git drops one CR at the end of a line, and any other CR belongs to the rule. A
/// line that ends in several is kept as it is, since removing one would change it.
fn ignore_lines_to_lf(text: &str) -> String {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|line| match line.strip_suffix('\r') {
            Some(rest) if !rest.ends_with('\r') => rest,
            _ => line,
        })
        .collect();
    lines.join("\n")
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

/// Whether the root rules ignore plaintext `.env` files and keep encrypted,
/// signature and example files tracked.
fn patterns_in_effect(rules: &RuleSet) -> bool {
    let temp = temp_name(".env");
    [".env", ".env.local", ".env.prod", ".env.envcrew-tmp", &temp]
        .into_iter()
        .all(|path| why_trackable(&[rules], path).is_none())
        && ![
            ".env.example",
            ".env.prod.example",
            ".env.enc",
            ".env.prod.enc",
            ".env.enc.sig",
            ".env.prod.enc.sig",
        ]
        .into_iter()
        .any(|path| is_ignored_by(rules, path))
}

/// `!` rules that let Git track a plaintext `.env` file somewhere. These can be
/// deliberate (`!.env.test`), so they are only reported. Wildcard rules are
/// checked with common file names.
///
/// Checking takes time for each pair of rules, so it stops at a fixed amount of
/// work, starting with the last rules. Returns whether it stopped early.
fn exposing_rules(rules: &RuleSet) -> (Vec<String>, bool) {
    const MAX_WORK: usize = 1_000_000;
    const COMMON_NAMES: [&str; 9] = [
        ".env",
        ".env.local",
        ".env.dev",
        ".env.development",
        ".env.test",
        ".env.staging",
        ".env.prod",
        ".env.production",
        ".env.ci",
    ];
    let mut work = 0;
    let mut found = BTreeSet::new();
    for rule in rules.rules().iter().rev().filter(|rule| rule.is_negated()) {
        work += COMMON_NAMES.len();
        for path in rule.sample_paths(&COMMON_NAMES) {
            if !is_plaintext_env_name(path.rsplit('/').next().unwrap_or(&path)) {
                continue;
            }
            work += rules.rules().len();
            if work > MAX_WORK {
                break;
            }
            if matches!(
                why_trackable(&[rules], &path),
                Some(Verdict::Included { rule: by, .. }) if by == rule
            ) {
                found.insert(escape_unsafe(rule.text()));
                break;
            }
        }
        if work > MAX_WORK {
            break;
        }
    }
    (found.into_iter().collect(), work > MAX_WORK)
}

/// Whether `name` is `.env` or `.env.<name>`, but not an encrypted, signature or
/// example file.
fn is_plaintext_env_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    (name == ".env" || name.starts_with(".env."))
        && ![".example", ".enc", ".enc.sig"]
            .iter()
            .any(|allowed| name.ends_with(allowed))
}

/// Shell line that runs the installed hook from another `pre-commit` hook. Does
/// nothing for teammates who have not installed it.
pub const HOOK_CHAIN_LINE: &str =
    r#"h="$(git rev-parse --git-common-dir)/hooks/pre-commit"; [ ! -x "$h" ] || "$h" || exit 1"#;

/// A `core.hooksPath` setting that keeps Git from running the installed hook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookBypass {
    /// The folder as written in the setting.
    pub hooks_path: String,
    /// The configuration file that sets it.
    pub source: PathBuf,
}

/// A checked `pre-commit` hook installation that has not written anything yet.
#[derive(Debug)]
pub struct HookPlan {
    project: PathBuf,
    work_tree: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
    existing: Option<String>,
    content: String,
}

/// Install or idempotently update the LF-normalized POSIX `pre-commit` hook that
/// blocks staged plaintext `.env` files.
///
/// On Unix (`#[cfg(unix)]`), sets exact mode `0o755`.
pub fn install_pre_commit_hook(repo_root: &Path) -> Result<HookInstallStatus, GitError> {
    plan_pre_commit_hook(repo_root)?.install()
}

/// Prepare the hook for the repository containing `project`, which can be a
/// subfolder, a worktree or a submodule. Fails if it could not be installed.
pub fn plan_pre_commit_hook(project: &Path) -> Result<HookPlan, GitError> {
    let project = fs::canonicalize(project)?;
    let (work_tree, git_dir) = locate_repository(&project)?;
    // Worktrees share the hooks and most settings of their main repository.
    let common_dir = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(text) => fs::canonicalize(git_dir.join(text.trim()))?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => git_dir.clone(),
        Err(err) => return Err(GitError::Io(err)),
    };

    let hooks_dir = common_dir.join("hooks");
    match fs::symlink_metadata(&hooks_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(GitError::SymlinkNotAllowed(hooks_dir));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(GitError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("`{}` exists and is not a directory", shown_path(&hooks_dir)),
            )));
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(GitError::Io(err)),
    }
    let hook_path = hooks_dir.join("pre-commit");
    reject_symlink(&hook_path)?;

    let existing = match fs::read_to_string(&hook_path) {
        Ok(content) => Some(content),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(GitError::Io(err)),
    };

    let content = match existing.as_deref() {
        None => format!("#!/bin/sh\n\n{PRE_COMMIT_HOOK_BLOCK}\n"),
        Some(raw) => {
            let normalized = normalize_lf(raw);
            if normalized.trim().is_empty() {
                format!("#!/bin/sh\n\n{PRE_COMMIT_HOOK_BLOCK}\n")
            } else if let Some(replaced) = replace_hook_marker_block(&normalized) {
                replaced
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
                combined
            }
        }
    };

    Ok(HookPlan {
        project,
        work_tree,
        git_dir,
        common_dir,
        existing,
        content,
    })
}

impl HookPlan {
    pub fn install(&self) -> Result<HookInstallStatus, GitError> {
        let hooks_dir = self.common_dir.join("hooks");
        fs::create_dir_all(&hooks_dir)?;
        let hook_path = hooks_dir.join("pre-commit");
        crypto::ensure_path_within_repo(&self.common_dir, &hook_path).map_err(map_path_check)?;

        let content_changed = self.existing.as_deref() != Some(self.content.as_str());
        if content_changed {
            write_atomic(
                &hook_path,
                self.content.as_bytes(),
                fs_util::Access::Executable,
            )?;
        } else {
            ensure_executable_mode(&hook_path)?;
        }

        let created = self.existing.is_none();
        Ok(HookInstallStatus {
            path: hook_path
                .strip_prefix(&self.project)
                .map_or(hook_path.clone(), Path::to_path_buf),
            created,
            updated_existing: !created && content_changed,
        })
    }

    /// `core.hooksPath` settings that make Git run hooks from another folder,
    /// unless the `pre-commit` hook there already runs this one.
    pub fn bypasses(&self, home: Option<&Path>) -> Vec<HookBypass> {
        let own_hooks = self.common_dir.join("hooks");
        git_config::hooks_paths(&self.git_dir, &self.common_dir, home)
            .into_iter()
            .filter(|setting| {
                // Git resolves a relative path from the top of the work tree.
                let folder = git_config::expand_home(&setting.value, home);
                let folder = self.work_tree.join(folder);
                let is_own = fs::canonicalize(&folder).is_ok_and(|real| {
                    fs::canonicalize(&own_hooks).is_ok_and(|own_hooks| own_hooks == real)
                }) || folder == own_hooks;
                !is_own && !runs_envcrew_hook(&folder)
            })
            .map(|setting| HookBypass {
                hooks_path: setting.value,
                source: setting.source,
            })
            .collect()
    }
}

/// Whether the `pre-commit` hook in `folder` contains the `envcrew` block or
/// [`HOOK_CHAIN_LINE`]. Husky runs `.husky/pre-commit` for `.husky/_`.
fn runs_envcrew_hook(folder: &Path) -> bool {
    let husky = folder.ends_with("_").then(|| folder.parent()).flatten();
    [Some(folder), husky].into_iter().flatten().any(|dir| {
        let path = dir.join("pre-commit");
        fs::metadata(&path).is_ok_and(|meta| meta.is_file())
            && fs::read_to_string(&path).is_ok_and(|text| {
                text.lines()
                    .map(str::trim)
                    .any(|line| line == HOOK_CHAIN_LINE || line == HOOK_START_MARKER)
            })
    })
}

/// The work tree and Git directory of the repository containing the canonical
/// path `project`.
fn locate_repository(project: &Path) -> Result<(PathBuf, PathBuf), GitError> {
    let work_tree = if is_project_repository(project)? {
        project
    } else {
        project
            .ancestors()
            .skip(1)
            .find(|dir| is_outer_repository(dir))
            .ok_or_else(|| GitError::NotAGitRepository(project.to_path_buf()))?
    };
    let dot_git = work_tree.join(".git");
    reject_symlink(&dot_git)?;
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else {
        match fs::canonicalize(git_index::read_git_file(&dot_git)?) {
            Ok(git_dir) if git_dir.join("HEAD").is_file() => git_dir,
            _ => return Err(GitError::NotAGitRepository(work_tree.to_path_buf())),
        }
    };
    Ok((work_tree.to_path_buf(), git_dir))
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

/// Replace `dest_path` through a temporary file with a unique name, so that two
/// runs at once never write to the same one.
fn write_atomic(dest_path: &Path, bytes: &[u8], access: fs_util::Access) -> Result<(), GitError> {
    Ok(fs_util::TempFile::write(dest_path, bytes, access)?.commit()?)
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
            ("braces", format!("{all}\n!.env\n.{{env}}\n")),
            ("other case", format!("{all}\n!.ENV\n")),
            ("other case hidden", format!("{all}\n!.ENV\n.[E]nv\n")),
            (
                "other Git version",
                format!("{all}\n!.env\n!.env.prod\n.**/env*\n"),
            ),
        ] {
            let repo = init_fake_git_repo();
            let path = repo.path().join(".gitignore");
            fs::write(&path, format!("# mine\ntarget/\n{existing}")).expect("write");

            let update = ensure_gitignore_patterns(repo.path()).expect(case);
            assert!(update.changed, "{case}");
            verify_gitignore_protects_secrets(repo.path()).expect(case);
            for tracked in [".env.example", ".env.prod.example", ".env.prod.enc.sig"] {
                assert!(
                    !is_ignored(repo.path(), Path::new(tracked)).expect(case),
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
    fn gitignore_reports_rules_that_expose_env_files_without_changing_them() {
        let repo = init_fake_git_repo();
        let path = repo.path().join(".gitignore");
        let exposing = [
            "!.env.ci",
            "!.env.stag*",
            "!/apps/web/.env.test",
            "!apps/*/.env",
            "!apps/api/.env",
            "!apps/api/.env.\u{1b}]0;pwn",
            "!services/**",
        ];
        let harmless = [
            "!.env.old.example",
            "!.env.x.enc",
            "!*.md",
            "!*/",
            "!docs/",
            "!.envrc",
            "!src/*.rs",
        ];
        let text = format!(
            "!.env.old\n{}\n{}\n{}\n",
            REQUIRED_GITIGNORE_PATTERNS.join("\n"),
            exposing.join("\n"),
            harmless.join("\n")
        );
        fs::write(&path, &text).expect("write");
        let update = ensure_gitignore_patterns(repo.path()).expect("update");
        assert!(!update.changed);
        assert_eq!(update.exposed, exposing.map(escape_unsafe));
        assert!(!update.exposed.concat().contains('\u{1b}'));
        assert_eq!(fs::read_to_string(&path).expect("read"), text);
    }

    // The advice must name the rule when `envcrew init` cannot help.
    #[test]
    fn reincluded_file_errors_name_the_rule() {
        let repo = init_fake_git_repo();
        ensure_gitignore_patterns(repo.path()).expect("patterns");
        fs::create_dir_all(repo.path().join("apps/api")).expect("mkdir");
        fs::write(repo.path().join("apps/.gitignore"), "!.en[v]\n").expect("write");
        let err = verify_gitignore_protects_file(repo.path(), Path::new("apps/api/.env"))
            .expect_err("nested rule")
            .to_string();
        assert!(
            err.contains("`!.en[v]` in `apps/.gitignore`") && !err.contains("envcrew init"),
            "{err}"
        );
    }

    #[test]
    fn gitignore_lone_cr_is_not_a_line_break() {
        let repo = init_fake_git_repo();
        let path = repo.path().join(".gitignore");
        fs::write(&path, "# note\r.env\nfoo\rbar\n").expect("write");
        let update = ensure_gitignore_patterns(repo.path()).expect("update");
        assert!(update.added_patterns.contains(&".env"));
        verify_gitignore_protects_secrets(repo.path()).expect("protected");
        let text = fs::read_to_string(&path).expect("read");
        assert!(text.starts_with("# note\r.env\nfoo\rbar\n"), "{text:?}");
    }

    #[test]
    fn gitignore_update_keeps_the_meaning_of_lines_with_several_crs() {
        let repo = init_fake_git_repo();
        let path = repo.path().join(".gitignore");
        fs::write(&path, "a\r\n*.tmp\r\r\n!.env\r\r").expect("write");
        let first = ensure_gitignore_patterns(repo.path()).expect("first");
        assert!(first.changed && !first.moved);
        let text = fs::read_to_string(&path).expect("read");
        assert!(text.starts_with("a\n*.tmp\r\r\n!.env\r\r\n"), "{text:?}");
        assert!(!is_ignored(repo.path(), Path::new("x.tmp")).expect("check"));
        let second = ensure_gitignore_patterns(repo.path()).expect("second");
        assert!(!second.changed);
    }

    #[test]
    fn oversized_ignore_files_are_refused() {
        let repo = init_fake_git_repo();
        ensure_gitignore_patterns(repo.path()).expect("patterns");
        let path = repo.path().join(".gitignore");
        let text = fs::read_to_string(&path).expect("read") + &"#".repeat(1024 * 1024);
        fs::write(&path, &text).expect("write");
        for err in [
            verify_gitignore_protects_secrets(repo.path()).expect_err("verify"),
            ensure_gitignore_patterns(repo.path()).expect_err("update"),
        ] {
            assert!(matches!(err, GitError::IgnoreFileTooLarge(_)), "{err}");
        }
        assert_eq!(fs::read_to_string(&path).expect("read"), text);
    }

    #[test]
    fn many_negated_rules_are_checked_within_a_limit() {
        let repo = init_fake_git_repo();
        ensure_gitignore_patterns(repo.path()).expect("patterns");
        let path = repo.path().join(".gitignore");
        let mut text = fs::read_to_string(&path).expect("read");
        for idx in 0..20_000 {
            text.push_str(&format!("!.env.q{idx}\n"));
        }
        fs::write(&path, text).expect("write");
        let started = std::time::Instant::now();
        let update = ensure_gitignore_patterns(repo.path()).expect("update");
        assert!(update.exposed_incomplete);
        assert!(update.exposed.contains(&"!.env.q19999".to_string()));
        assert!(started.elapsed().as_secs() < 20);
    }

    #[test]
    fn reincluded_file_errors_name_info_exclude() {
        let repo = init_fake_git_repo();
        let anchored = REQUIRED_GITIGNORE_PATTERNS.map(|pattern| match pattern.strip_prefix('!') {
            Some(rest) => format!("!/{rest}"),
            None => format!("/{pattern}"),
        });
        fs::write(repo.path().join(".gitignore"), anchored.join("\n")).expect("write");
        fs::create_dir_all(repo.path().join(".git/info")).expect("mkdir");
        fs::write(repo.path().join(".git/info/exclude"), "!.env\n").expect("write");
        let err = verify_gitignore_protects_file(repo.path(), Path::new("apps/.env"))
            .expect_err("exposed")
            .to_string();
        assert!(err.contains("`!.env` in `.git/info/exclude`"), "{err}");
    }

    #[test]
    fn non_utf8_gitignore_is_explained() {
        let repo = init_fake_git_repo();
        fs::write(repo.path().join(".gitignore"), b"caf\xE9\n").expect("write");
        let err = ensure_gitignore_patterns(repo.path()).expect_err("not UTF-8");
        assert!(matches!(err, GitError::IgnoreFileNotUtf8(_)), "{err}");
    }

    // A range Git cannot match protects nothing, but must not block the team.
    #[test]
    fn gitignore_invalid_patterns_are_harmless_like_in_git() {
        let repo = init_fake_git_repo();
        ensure_gitignore_patterns(repo.path()).expect("patterns");
        let path = repo.path().join(".gitignore");
        let text = fs::read_to_string(&path).expect("read") + "x[z-a]\ny[\n";
        fs::write(&path, text).expect("write");
        verify_gitignore_protects_secrets(repo.path()).expect("still protected");
    }

    #[cfg(unix)]
    #[test]
    fn is_ignored_refuses_a_dangling_symlink() {
        let repo = init_fake_git_repo();
        std::os::unix::fs::symlink("missing", repo.path().join(".gitignore")).expect("symlink");
        let err = is_ignored(repo.path(), Path::new(".env.enc.sig")).expect_err("must refuse");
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
    fn writes_leave_the_temporary_files_of_another_run_alone() {
        let dir = init_fake_git_repo();
        let hooks = dir.path().join(".git").join("hooks");
        fs::create_dir_all(&hooks).expect("hooks dir");
        // Before, every run used these names, so two runs could write to one file.
        let foreign = [
            dir.path().join(".gitignore.tmp"),
            hooks.join("pre-commit.tmp"),
        ];
        for path in &foreign {
            fs::write(path, "another run").expect("write foreign temp file");
        }

        assert!(
            ensure_gitignore_patterns(dir.path())
                .expect("gitignore")
                .changed
        );
        assert!(install_pre_commit_hook(dir.path()).expect("hook").created);

        for path in &foreign {
            assert_eq!(fs::read_to_string(path).expect("read"), "another run");
        }
        let leftovers = |folder: &Path| {
            fs::read_dir(folder)
                .expect("read dir")
                .map(|entry| {
                    entry
                        .expect("entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .filter(|name| name.contains(fs_util::TEMP_SUFFIX))
                .count()
        };
        assert_eq!(leftovers(dir.path()) + leftovers(&hooks), 0);
    }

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
        assert!(text.contains("--name-only -z --diff-filter=ACMRT"));
        assert!(text.contains("LC_ALL=C tr '[:upper:]' '[:lower:]'"));
        assert!(text.contains("case \"$lower_base\" in"));
        assert!(text.contains(".env|.env.*)"));
        assert!(text.contains("*.example)"));
        assert!(text.contains("*.enc)"));
        assert!(text.contains("LC_ALL=C tr '\\000' '?'"));
        assert!(text.contains("-----BEGIN AGE ENCRYPTED FILE-----"));
        assert!(text.contains("envcrew scan --staged >&2 || true"));
        assert!(text.contains(
            "printf 'note: envcrew not found on PATH; skipping hardcoded secret scan\\n' >&2"
        ));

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

    // TC-19-05
    #[test]
    fn tc_19_05_pre_commit_hook_upgrades_06x_marker_block_idempotently() {
        let dir = init_fake_git_repo();
        let hooks_dir = dir.path().join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).expect("hooks");
        let hook_path = hooks_dir.join("pre-commit");

        // Pre-FEAT-19 (0.6.x) hook block without the `envcrew scan --staged` lines.
        let hook_06x = concat!(
            "#!/bin/sh\r\n\r\n",
            "# >>> envcrew pre-commit hook >>>\r\n",
            "# Managed by envcrew — blocks committing unencrypted .env files (INV-SEC-06).\r\n",
            "git diff --cached --name-only -z --diff-filter=ACMRT | LC_ALL=C tr '\\n\\000' '\\001\\n' | (\r\n",
            "    exit 0\r\n",
            ") || exit 1\r\n",
            "# <<< envcrew pre-commit hook <<<\r\n\r\n",
            "echo \"custom post-envcrew check\"\r\n",
        );
        fs::write(&hook_path, hook_06x).expect("write 0.6.x hook");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o644))
                .expect("loosen hook mode");
        }

        let upgrade = install_pre_commit_hook(dir.path()).expect("upgrade 0.6.x hook");
        assert!(!upgrade.created);
        assert!(upgrade.updated_existing);

        let bytes = fs::read(&hook_path).expect("read upgraded hook");
        assert!(
            !bytes.contains(&b'\r'),
            "upgraded hook must be strictly LF without CR bytes"
        );
        let text = String::from_utf8(bytes).expect("utf-8");
        assert_eq!(text.matches(HOOK_START_MARKER).count(), 1);
        assert_eq!(text.matches(HOOK_END_MARKER).count(), 1);
        assert_eq!(text.matches("envcrew scan --staged >&2 || true").count(), 1);
        assert_eq!(
            text.matches(
                "printf 'note: envcrew not found on PATH; skipping hardcoded secret scan\\n' >&2"
            )
            .count(),
            1
        );
        assert_eq!(
            text.matches("echo \"custom post-envcrew check\"").count(),
            1
        );
        let exit_pos = text.find(") || exit 1\n").expect("blocking check");
        let scan_pos = text
            .find("if command -v envcrew >/dev/null 2>&1; then\n")
            .expect("scan check");
        let end_pos = text.find(HOOK_END_MARKER).expect("end marker");
        assert!(exit_pos < scan_pos);
        assert!(scan_pos < end_pos);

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
        assert_eq!(text.matches("envcrew scan --staged >&2 || true").count(), 1);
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
        assert!(text.contains("--name-only -z --diff-filter=ACMRT"));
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

        // So does an unprotected unique temporary name, which `init` then repairs
        let rules = ".env\n.env.*\n!.env.envcrew-tmp-*\n";
        fs::write(repo.path().join(".gitignore"), rules).expect("write");
        let err = verify_gitignore_protects_file(repo.path(), Path::new(".env"))
            .expect_err("unignored unique name must fail");
        assert!(matches!(err, GitError::UnprotectedPlaintextSecrets { .. }));
        assert!(
            ensure_gitignore_patterns(repo.path())
                .expect("ensure")
                .moved
        );
        verify_gitignore_protects_file(repo.path(), Path::new(".env")).expect("repaired");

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
