//! Read-only check for files tracked in the Git index.
//!
//! `.gitignore` does not stop anyone from force-adding a plaintext `.env` file,
//! and `git pull` then overwrites the ignored local copy without asking. This
//! module lets `lock` notice that before it signs someone else's values.
//!
//! It parses index versions 2 to 4 in-process (`INV-SEC-04`), for SHA-1 and
//! SHA-256 repositories, and follows `.git` files of worktrees and submodules.
//! Format: <https://git-scm.com/docs/index-format>.

use std::ffi::OsString;
use std::fs;
use std::io::{Error, ErrorKind};
use std::path::{Path, PathBuf};

use crate::fs_util::parent_dir;

/// Object id lengths Git supports: SHA-1 and SHA-256.
const HASH_LENGTHS: [usize; 2] = [20, 32];
/// Fixed `stat` data stored before each entry's object id.
const STAT_LEN: usize = 40;

struct ParsedIndex {
    paths: Vec<Vec<u8>>,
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

fn contains(index: &ParsedIndex, wanted: &str) -> bool {
    index
        .paths
        .iter()
        .any(|path| String::from_utf8_lossy(path).to_lowercase() == wanted)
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
        return Ok(Some((dir.to_path_buf(), git_dir)));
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
    let mut paths: Vec<Vec<u8>> = Vec::new();
    for _ in 0..count {
        let start = pos;
        pos += STAT_LEN + hash_len;
        let flags = u16::from_be_bytes(body.get(pos..pos + 2)?.try_into().ok()?);
        pos += 2;
        if flags & 0x4000 != 0 {
            if version < 3 {
                return None;
            }
            pos += 2;
        }

        let mut path = Vec::new();
        if version == 4 {
            let strip = read_varint(body, &mut pos)?;
            let previous = paths.last().map_or(&[][..], Vec::as_slice);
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
        paths.push(path);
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
    (pos == body.len()).then_some(ParsedIndex { paths, shared })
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
}
