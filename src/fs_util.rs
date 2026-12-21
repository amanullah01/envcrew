//! Atomic file replacement shared by every module that writes secrets, locked
//! files or local trust state.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{Error, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// What follows the target's file name in a temporary file name, before
/// `-<pid>-<counter>`. Covered by `.env.*` in `.gitignore`.
pub(crate) const TEMP_SUFFIX: &str = ".envcrew-tmp";

/// Age after which a temporary file was left by a crash. Writing one takes
/// milliseconds, so a younger file may belong to a running process.
const STALE_AFTER: Duration = Duration::from_secs(60);

const MAX_ATTEMPTS: usize = 32;

/// Combined with the process id for unique names.
static COUNTER: AtomicU64 = AtomicU64::new(0);

/// The folder containing `path`. Unlike [`Path::parent`], a bare file name is in `.`.
pub(crate) fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Name of the `counter`th temporary file of this process for `file_name`.
pub(crate) fn temp_name(file_name: &OsStr, counter: u64) -> OsString {
    let mut name = file_name.to_os_string();
    name.push(format!("{TEMP_SUFFIX}-{}-{counter}", std::process::id()));
    name
}

/// Who may read or write a new file on Unix. Except for `Default`, the mode is
/// given when the file is created, so others never get a moment to open it for
/// writing; the umask can only remove permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// Permissions follow the umask.
    Default,
    /// `0o600`, set before any content is written (`INV-SEC-05`).
    OwnerOnly,
    /// `0o644` at most: everyone may read, only the owner may write, for `.gitignore`.
    OwnerWrites,
    /// `0o755` whatever the umask, for the pre-commit hook (`INV-SEC-05`).
    Executable,
}

/// New content for `target`, synced to a sibling file with a unique name, so
/// that concurrent processes never share one. [`TempFile::commit`] renames it
/// into place; dropping it without a commit deletes it.
pub(crate) struct TempFile {
    target: PathBuf,
    path: PathBuf,
    committed: bool,
}

impl TempFile {
    /// Also removes files that an earlier crash left for `target`.
    pub(crate) fn write(target: &Path, contents: &[u8], access: Access) -> Result<Self, Error> {
        let name = target.file_name().ok_or_else(|| {
            Error::new(
                ErrorKind::InvalidInput,
                format!("invalid file path `{}`", target.display()),
            )
        })?;
        remove_stale_temp_files(target);

        let (path, mut file) = create_unique(target, name, access)?;
        // From here on, dropping `temp` cleans up the file.
        let temp = Self {
            target: target.to_path_buf(),
            path,
            committed: false,
        };
        let written = restrict(&file, access)
            .and_then(|()| file.write_all(contents))
            .and_then(|()| file.sync_all());
        // Windows cannot delete or rename a file that is still open.
        drop(file);
        written?;
        Ok(temp)
    }

    pub(crate) fn commit(mut self) -> Result<(), Error> {
        fs::rename(&self.path, &self.target)?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn create_unique(
    target: &Path,
    name: &OsStr,
    access: Access,
) -> Result<(PathBuf, fs::File), Error> {
    for _ in 0..MAX_ATTEMPTS {
        let path = target.with_file_name(temp_name(name, COUNTER.fetch_add(1, Ordering::Relaxed)));
        let mut options = fs::OpenOptions::new();
        // `create_new` never follows a symlink.
        options.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = create_mode(access) {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = access;
        match options.open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(Error::new(
        ErrorKind::AlreadyExists,
        format!(
            "failed to create a temporary file next to `{}`",
            target.display()
        ),
    ))
}

/// Mode given to a new file on Unix, before the umask. `None` keeps `0o666`.
#[cfg(unix)]
fn create_mode(access: Access) -> Option<u32> {
    match access {
        Access::Default => None,
        Access::OwnerOnly => Some(0o600),
        Access::OwnerWrites => Some(0o644),
        Access::Executable => Some(0o755),
    }
}

#[cfg(unix)]
fn restrict(file: &fs::File, access: Access) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    match access {
        Access::OwnerOnly => file.set_permissions(fs::Permissions::from_mode(0o600)),
        Access::Executable => file.set_permissions(fs::Permissions::from_mode(0o755)),
        Access::Default | Access::OwnerWrites => Ok(()),
    }
}

#[cfg(not(unix))]
fn restrict(_file: &fs::File, _access: Access) -> Result<(), Error> {
    Ok(())
}

/// Why [`FileLock::acquire`] failed.
#[derive(Debug)]
pub(crate) enum LockError {
    /// Another process still held the lock when the wait ended.
    Busy,
    Io(Error),
}

/// Exclusive advisory lock on a file, held until dropped. The file is created
/// if needed and never deleted: a process still waiting on a deleted file would
/// not exclude the next one. Not reentrant.
pub(crate) struct FileLock {
    _file: fs::File,
}

impl FileLock {
    /// Wait up to `timeout` for the lock. Callers check `path` for symlinks first.
    pub(crate) fn acquire(path: &Path, timeout: Duration) -> Result<Self, LockError> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(LockError::Io)?;

        let deadline = Instant::now() + timeout;
        loop {
            match file.try_lock() {
                Ok(()) => break,
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(fs::TryLockError::WouldBlock) => return Err(LockError::Busy),
                // Some network file systems have no locks. Saving is still atomic.
                Err(fs::TryLockError::Error(_)) => break,
            }
        }
        Ok(Self { _file: file })
    }
}

/// Delete temporary files for `target` that a crash left behind, since they can
/// hold plaintext secrets. Best effort: a failure must not block the command.
pub(crate) fn remove_stale_temp_files(target: &Path) {
    let Some(name) = target.file_name() else {
        return;
    };
    let Ok(entries) = fs::read_dir(parent_dir(target)) else {
        return;
    };
    for entry in entries.flatten() {
        if is_temp_name(&entry.file_name(), name) && is_stale(&entry) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Whether `candidate` is a name that [`temp_name`] gives for `file_name`.
fn is_temp_name(candidate: &OsStr, file_name: &OsStr) -> bool {
    let is_number = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    candidate
        .as_encoded_bytes()
        .strip_prefix(file_name.as_encoded_bytes())
        .and_then(|rest| rest.strip_prefix(TEMP_SUFFIX.as_bytes()))
        .and_then(|rest| rest.strip_prefix(b"-"))
        .and_then(|rest| {
            let dash = rest.iter().position(|&b| b == b'-')?;
            Some((&rest[..dash], &rest[dash + 1..]))
        })
        .is_some_and(|(pid, counter)| is_number(pid) && is_number(counter))
}

fn is_stale(entry: &fs::DirEntry) -> bool {
    // `DirEntry::metadata` does not follow symlinks.
    entry.metadata().is_ok_and(|meta| {
        meta.is_file()
            && meta
                .modified()
                .ok()
                .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                .is_some_and(|age| age > STALE_AFTER)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn write_aged(path: &Path, age: Duration) {
        let file = fs::File::create(path).expect("create");
        file.set_modified(SystemTime::now() - age).expect("mtime");
    }

    #[cfg(unix)]
    #[test]
    fn files_are_created_with_their_final_mode() {
        // Only `Default` may give others write access before the umask applies.
        assert_eq!(create_mode(Access::Default), None);
        assert_eq!(create_mode(Access::OwnerOnly), Some(0o600));
        assert_eq!(create_mode(Access::OwnerWrites), Some(0o644));
        assert_eq!(create_mode(Access::Executable), Some(0o755));
    }

    #[test]
    fn bare_file_names_are_in_the_current_folder() {
        assert_eq!(parent_dir(Path::new(".env")), Path::new("."));
        assert_eq!(parent_dir(Path::new("a/.env")), Path::new("a"));
    }

    #[test]
    fn concurrent_writers_do_not_share_a_temporary_file() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join(".env");
        let first = TempFile::write(&target, b"first", Access::OwnerOnly).expect("first");
        let second = TempFile::write(&target, b"second", Access::OwnerOnly).expect("second");
        assert_ne!(first.path, second.path);

        second.commit().expect("commit second");
        assert_eq!(fs::read(&target).expect("read"), b"second");
        first.commit().expect("commit first");
        assert_eq!(fs::read(&target).expect("read"), b"first");
        assert_eq!(names(dir.path()), [".env"]);
    }

    #[test]
    fn dropping_without_commit_changes_nothing() {
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join(".env");
        fs::write(&target, "old").expect("write");
        drop(TempFile::write(&target, b"new", Access::Default).expect("temp"));
        assert_eq!(fs::read(&target).expect("read"), b"old");
        assert_eq!(names(dir.path()), [".env"]);
    }

    #[test]
    fn only_old_temporary_files_of_the_target_are_removed() {
        let dir = TempDir::new().expect("tempdir");
        let old = Duration::from_secs(3600);
        let kept = [
            ".env.envcrew-tmp-1-x",
            ".env.envcrew-tmp-12",
            ".env.prod.envcrew-tmp-1-2",
        ];
        for name in kept.iter().chain(&[".env.envcrew-tmp-1-2"]) {
            write_aged(&dir.path().join(name), old);
        }
        write_aged(&dir.path().join(".env.envcrew-tmp-3-4"), Duration::ZERO);

        remove_stale_temp_files(&dir.path().join(".env"));
        assert_eq!(
            names(dir.path()),
            [
                ".env.envcrew-tmp-1-x",
                ".env.envcrew-tmp-12",
                ".env.envcrew-tmp-3-4",
                ".env.prod.envcrew-tmp-1-2",
            ]
        );
    }

    // Only Linux accepts any bytes in a file name.
    #[cfg(target_os = "linux")]
    #[test]
    fn file_names_need_not_be_utf_8() {
        use std::os::unix::ffi::OsStrExt;
        let dir = TempDir::new().expect("tempdir");
        let target = dir.path().join(OsStr::from_bytes(b".env.\xff"));
        TempFile::write(&target, b"x", Access::OwnerOnly)
            .and_then(TempFile::commit)
            .expect("write");
        assert_eq!(fs::read(&target).expect("read"), b"x");
    }
}
