//! Read-only check for files tracked in the Git index.
//!
//! `.gitignore` does not stop anyone from force-adding a plaintext `.env` file,
//! and `git pull` then overwrites the ignored local copy without asking. This
//! module lets `lock` notice that before it signs someone else's values.
//!
//! It parses index versions 2 to 4 in-process (`INV-SEC-04`), for SHA-1 and
//! SHA-256 repositories, and follows `.git` files of worktrees and submodules.
//! Format: <https://git-scm.com/docs/index-format>.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};

use crate::fs_util::parent_dir;

/// Object id lengths Git supports: SHA-1 and SHA-256.
const HASH_LENGTHS: [usize; 2] = [20, 32];
/// Fixed `stat` data stored before each entry's object id.
const STAT_LEN: usize = 40;
/// Extended index flag marking `skip-worktree` entries (`0x4000`).
const EXTENDED_SKIP_WORKTREE: u16 = 0x4000;

/// Paths read from the repository's Git index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoIndexPaths {
    /// Canonicalized work-tree root of the enclosing Git repository.
    pub work_tree: PathBuf,
    /// Relative paths under `work_tree`, sorted and deduplicated.
    pub paths: Vec<PathBuf>,
}

struct IndexEntry {
    path: Vec<u8>,
    extended_flags: u16,
}

struct ParsedIndex {
    entries: Vec<IndexEntry>,
    /// File name of the shared index holding the remaining entries.
    shared: Option<String>,
}

/// Whether `file` is tracked by the Git repository containing it. Returns
/// `false` outside Git or before anything was added, and an error when the
/// index exists but cannot be understood.
///
/// Paths are compared without regard to case, since a tracked `.ENV.prod`
/// replaces `.env.prod` on case-insensitive filesystems.
pub fn is_tracked(file: &Path) -> Result<bool, Error> {
    let Some(name) = file.file_name() else {
        return Ok(false);
    };
    // Git records real folders, so resolve any symlink on the way to the file.
    let parent = match fs::canonicalize(parent_dir(file)) {
        Ok(parent) => parent,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let Some((work_tree, git_dir)) = find_git_dir(&parent)? else {
        return Ok(false);
    };
    let file = parent.join(name);
    let Ok(relative) = file.strip_prefix(&work_tree) else {
        return Ok(false);
    };
    let wanted = relative
        .components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
        .to_lowercase();

    let Some(index) = read_index(&git_dir.join("index"))? else {
        return Ok(false);
    };
    if contains(&index, &wanted) {
        return Ok(true);
    }
    match index.shared {
        Some(name) => {
            let shared = read_index(&git_dir.join(name))?
                .ok_or_else(|| invalid("shared Git index is missing"))?;
            Ok(contains(&shared, &wanted))
        }
        None => Ok(false),
    }
}

/// List all tracked paths recorded in `.git/index` (and split-index `sharedindex.<hex>` if linked)
/// for the repository containing `start`.
///
/// - Returns `Ok(None)` when `start` is outside any Git repository.
/// - Returns `Ok(Some(RepoIndexPaths { work_tree, paths: vec![] }))` when inside a Git
///   repository whose `.git/index` does not exist yet (unborn repo before first `git add`).
/// - Returns `Err(io::Error)` when `.git/index` (or its `sharedindex`) exists but is
///   damaged, unsupported, or unreadable (never silently falls back to directory walk).
pub fn list_tracked_paths(start: &Path) -> Result<Option<RepoIndexPaths>, Error> {
    read_repo_index_paths(start, false)
}

/// List paths for `--staged` from `.git/index`.
///
/// Architectural note (`FEAT-19 §1.2` / `04-DESIGN.md §11`):
/// Because `.git/objects` (zlib / packfile) parsing is deferred and `INV-SEC-04` forbids
/// invoking `git`, `list_staged_paths` reads `.git/index` in-process (excluding untracked
/// working-tree files and `skip-worktree` entries with extended flag `0x4000`,
/// deduplicating merge stages `1..=3`, and resolving split-index `sharedindex` entries).
/// Already-committed `.git/index` entries remain included because diffing index OIDs
/// against `HEAD` requires reading `.git/objects`; working-tree copies are scanned.
///
/// Returns `Ok(None)` when `start` is outside any Git repository.
pub fn list_staged_paths(start: &Path) -> Result<Option<RepoIndexPaths>, Error> {
    read_repo_index_paths(start, true)
}

fn read_repo_index_paths(
    start: &Path,
    exclude_skip_worktree: bool,
) -> Result<Option<RepoIndexPaths>, Error> {
    let canonical = fs::canonicalize(start)?;
    let search_dir = if fs::metadata(&canonical)?.is_dir() {
        canonical.as_path()
    } else {
        canonical.parent().unwrap_or(canonical.as_path())
    };
    let Some((work_tree, git_dir)) = find_git_dir(search_dir)? else {
        return Ok(None);
    };
    let Some(index) = read_index(&git_dir.join("index"))? else {
        return Ok(Some(RepoIndexPaths {
            work_tree,
            paths: Vec::new(),
        }));
    };

    let mut path_set = BTreeSet::new();
    collect_entry_paths(&index, exclude_skip_worktree, &mut path_set);

    if let Some(name) = index.shared {
        let shared = read_index(&git_dir.join(name))?
            .ok_or_else(|| invalid("shared Git index is missing"))?;
        collect_entry_paths(&shared, exclude_skip_worktree, &mut path_set);
    }

    Ok(Some(RepoIndexPaths {
        work_tree,
        paths: path_set.into_iter().collect(),
    }))
}

fn collect_entry_paths(
    index: &ParsedIndex,
    exclude_skip_worktree: bool,
    out: &mut BTreeSet<PathBuf>,
) {
    for entry in &index.entries {
        if exclude_skip_worktree && (entry.extended_flags & EXTENDED_SKIP_WORKTREE != 0) {
            continue;
        }
        if let Some(path) = entry_bytes_to_path(&entry.path) {
            out.insert(path);
        }
    }
}

fn entry_bytes_to_path(raw: &[u8]) -> Option<PathBuf> {
    if raw.is_empty() {
        return None;
    }
    let mut path = PathBuf::new();
    for segment in raw.split(|&byte| byte == b'/') {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return None;
        }
        path.push(segment_to_os_str(segment)?);
    }
    Some(path)
}

#[cfg(unix)]
fn segment_to_os_str(segment: &[u8]) -> Option<&std::ffi::OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(std::ffi::OsStr::from_bytes(segment))
}

#[cfg(not(unix))]
fn segment_to_os_str(segment: &[u8]) -> Option<&str> {
    std::str::from_utf8(segment).ok()
}

fn contains(index: &ParsedIndex, wanted: &str) -> bool {
    index
        .entries
        .iter()
        .any(|entry| String::from_utf8_lossy(&entry.path).to_lowercase() == wanted)
}

/// Find the closest enclosing work tree and its Git directory.
fn find_git_dir(start: &Path) -> Result<Option<(PathBuf, PathBuf)>, Error> {
    for dir in start.ancestors() {
        let dot_git = dir.join(".git");
        let meta = match fs::metadata(&dot_git) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let git_dir = if meta.is_dir() {
            dot_git
        } else {
            read_git_file(&dot_git)?
        };
        let work_tree = fs::canonicalize(dir)?;
        return Ok(Some((work_tree, git_dir)));
    }
    Ok(None)
}

/// The Git directory that the `.git` file of a worktree or submodule points to.
pub(crate) fn read_git_file(dot_git: &Path) -> Result<PathBuf, Error> {
    let text = fs::read_to_string(dot_git)?;
    let target = text
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|target| !target.is_empty())
        .ok_or_else(|| invalid("unrecognized `.git` file"))?;
    let dir = dot_git.parent().unwrap_or(Path::new(""));
    Ok(dir.join(OsString::from(target)))
}

fn read_index(path: &Path) -> Result<Option<ParsedIndex>, Error> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    // The hash length is not stored in the index. Only the right one makes the
    // entries and extensions end exactly at the trailing checksum.
    HASH_LENGTHS
        .iter()
        .find_map(|&hash_len| parse_index(&bytes, hash_len))
        .map(Some)
        .ok_or_else(|| invalid("unsupported or damaged Git index"))
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

fn parse_index(bytes: &[u8], hash_len: usize) -> Option<ParsedIndex> {
    let body = bytes.get(..bytes.len().checked_sub(hash_len)?)?;
    if body.get(..4)? != b"DIRC" {
        return None;
    }
    let version = be_u32(body, 4)?;
    if !(2..=4).contains(&version) {
        return None;
    }
    let count = be_u32(body, 8)?;

    let mut pos = 12;
    let mut entries: Vec<IndexEntry> = Vec::new();
    for _ in 0..count {
        let start = pos;
        pos += STAT_LEN + hash_len;
        let flags = u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        let extended_flags = if flags & 0x4000 != 0 {
            if version < 3 {
                return None;
            }
            let ext = u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?);
            pos += 2;
            ext
        } else {
            0
        };

        let mut path = Vec::new();
        if version == 4 {
            let strip = read_varint(body, &mut pos)?;
            let previous = entries
                .last()
                .map_or(&[][..], |entry| entry.path.as_slice());
            path.extend_from_slice(previous.get(..previous.len().checked_sub(strip)?)?);
        }
        let rest = body.get(pos..)?;
        let name_len = rest.iter().position(|&byte| byte == 0)?;
        path.extend_from_slice(&rest[..name_len]);
        pos += name_len;
        pos = if version == 4 {
            pos + 1
        } else {
            // One to eight NULs pad the entry to a multiple of eight bytes.
            start + (pos - start + 8) / 8 * 8
        };

        let stored_len = usize::from(flags & 0x0fff);
        if stored_len != path.len().min(0x0fff) {
            return None;
        }
        entries.push(IndexEntry {
            path,
            extended_flags,
        });
    }

    let mut shared = None;
    while pos < body.len() {
        let signature = body.get(pos..pos + 4)?;
        let size = usize::try_from(be_u32(body, pos + 4)?).ok()?;
        let data = body.get(pos + 8..(pos + 8).checked_add(size)?)?;
        if signature == b"link" {
            let id = data.get(..hash_len)?;
            if id.iter().any(|&byte| byte != 0) {
                let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
                shared = Some(format!("sharedindex.{hex}"));
            }
        }
        pos += 8 + size;
    }
    (pos == body.len()).then_some(ParsedIndex { entries, shared })
}

fn be_u32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Git's offset-style variable-length integer, used by index version 4.
fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let mut byte = *bytes.get(*pos)?;
    *pos += 1;
    let mut value = usize::from(byte & 0x7f);
    while byte & 0x80 != 0 {
        byte = *bytes.get(*pos)?;
        *pos += 1;
        value = value
            .checked_add(1)?
            .checked_mul(128)?
            .checked_add(usize::from(byte & 0x7f))?;
    }
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn no_repository_or_no_index_means_untracked() {
        let dir = TempDir::new().expect("tempdir");
        let file = dir.path().join(".env");
        assert!(!is_tracked(&file).expect("outside git"));
        fs::create_dir(dir.path().join(".git")).expect("mkdir");
        assert!(!is_tracked(&file).expect("no index yet"));
        assert!(!is_tracked(&dir.path().join("missing/.env")).expect("missing folder"));
    }

    #[test]
    fn damaged_index_is_an_error_and_never_panics() {
        let dir = TempDir::new().expect("tempdir");
        let git = dir.path().join(".git");
        fs::create_dir(&git).expect("mkdir");
        let file = dir.path().join(".env");
        let mut truncated = b"DIRC\0\0\0\x02\0\0\0\x05".to_vec();
        truncated.extend([0u8; 90]);
        let mut huge_extension = b"DIRC\0\0\0\x02\0\0\0\0TREE\xff\xff\xff\xff".to_vec();
        huge_extension.extend([0u8; 40]);
        for bytes in [
            &b""[..],
            b"DIRC",
            b"not an index, but long enough to contain a checksum",
            b"DIRC\0\0\0\x09\0\0\0\0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &truncated,
            &huge_extension,
        ] {
            fs::write(git.join("index"), bytes).expect("write index");
            assert!(is_tracked(&file).is_err(), "{bytes:?}");
        }
    }

    #[test]
    fn varint_matches_git_offset_encoding() {
        for (bytes, value) in [
            (&[0x00][..], 0),
            (&[0x7f], 127),
            (&[0x80, 0x00], 128),
            (&[0x81, 0x00], 256),
        ] {
            let mut pos = 0;
            assert_eq!(read_varint(bytes, &mut pos), Some(value));
            assert_eq!(pos, bytes.len());
        }
        assert_eq!(read_varint(&[0xff; 64], &mut 0), None);
    }

    fn build_v3_index(
        entries: &[(&[u8], u16, Option<u16>)],
        link_sha1: Option<[u8; 20]>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"DIRC");
        out.extend_from_slice(&3u32.to_be_bytes());
        out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (path, stage_flags, ext_flags) in entries {
            let start = out.len();
            out.extend_from_slice(&[0u8; STAT_LEN + 20]);
            let name_len = (path.len().min(0x0fff)) as u16;
            let ext_bit = if ext_flags.is_some() { 0x4000 } else { 0 };
            let flags = (*stage_flags & 0x3000) | ext_bit | name_len;
            out.extend_from_slice(&flags.to_be_bytes());
            if let Some(ext) = ext_flags {
                out.extend_from_slice(&ext.to_be_bytes());
            }
            out.extend_from_slice(path);
            out.push(0);
            while (out.len() - start) % 8 != 0 {
                out.push(0);
            }
        }
        if let Some(id) = link_sha1 {
            out.extend_from_slice(b"link");
            out.extend_from_slice(&(20u32).to_be_bytes());
            out.extend_from_slice(&id);
        }
        out.extend_from_slice(&[0xaa; 20]);
        out
    }

    #[test]
    fn list_tracked_and_staged_paths_handle_repo_states_and_flags() {
        let dir = TempDir::new().expect("tempdir");
        assert_eq!(list_tracked_paths(dir.path()).expect("outside git"), None);
        assert_eq!(list_staged_paths(dir.path()).expect("outside git"), None);

        let git = dir.path().join(".git");
        fs::create_dir(&git).expect("mkdir .git");
        let empty_tracked = list_tracked_paths(dir.path())
            .expect("unborn repo")
            .expect("inside git");
        assert!(empty_tracked.paths.is_empty());
        assert_eq!(
            empty_tracked.work_tree,
            fs::canonicalize(dir.path()).expect("canon")
        );

        let shared_id = [0x12u8; 20];
        let shared_hex: String = shared_id.iter().map(|b| format!("{b:02x}")).collect();
        let shared_bytes = build_v3_index(&[(b"shared/from_shared.rs", 0, None)], None);
        fs::write(git.join(format!("sharedindex.{shared_hex}")), shared_bytes)
            .expect("write sharedindex");

        let index_bytes = build_v3_index(
            &[
                (b"src/a.rs", 0, None),
                (b"src/conflict.rs", 0x1000, None),
                (b"src/conflict.rs", 0x2000, None),
                (b"src/conflict.rs", 0x3000, None),
                (b"skipped.txt", 0, Some(EXTENDED_SKIP_WORKTREE)),
                (b"../escape.txt", 0, None),
                (b"sparse/", 0, Some(EXTENDED_SKIP_WORKTREE)),
            ],
            Some(shared_id),
        );
        fs::write(git.join("index"), index_bytes).expect("write index");

        let tracked = list_tracked_paths(dir.path())
            .expect("tracked")
            .expect("inside git");
        assert_eq!(
            tracked.paths,
            vec![
                PathBuf::from("shared/from_shared.rs"),
                PathBuf::from("skipped.txt"),
                PathBuf::from("src/a.rs"),
                PathBuf::from("src/conflict.rs"),
            ]
        );

        let staged = list_staged_paths(dir.path())
            .expect("staged")
            .expect("inside git");
        assert_eq!(
            staged.paths,
            vec![
                PathBuf::from("shared/from_shared.rs"),
                PathBuf::from("src/a.rs"),
                PathBuf::from("src/conflict.rs"),
            ]
        );

        fs::remove_file(git.join(format!("sharedindex.{shared_hex}"))).expect("rm shared");
        assert!(list_tracked_paths(dir.path()).is_err());

        fs::write(git.join("index"), b"corrupt").expect("corrupt index");
        assert!(list_tracked_paths(dir.path()).is_err());
        assert!(list_staged_paths(dir.path()).is_err());
    }
}
