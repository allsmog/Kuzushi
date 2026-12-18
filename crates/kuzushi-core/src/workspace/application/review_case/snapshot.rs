//! Opening a WAL database read-only can still create -wal or -shm. Isolate
//! SQLite in a disposable directory. Never copy lock state or repair a journal.
//! The source files are observed before and after the copy and after hydration.
//! Every refusal is a named condition so the caller can report it instead of
//! presenting an empty or repaired index.
use crate::findings::FindingStore;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

const MAX_INDEX_BYTES: u64 = 512 * 1024 * 1024;

/// File identity and content position. Equal stamps mean the same inode with
/// the same length, modification and change times; they are a drift witness,
/// not a content digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Stamp {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    node: (u64, u64, i64, i64),
}

impl Stamp {
    pub(super) fn of(meta: &fs::Metadata) -> std::io::Result<Self> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified()?,
            #[cfg(unix)]
            node: (meta.dev(), meta.ino(), meta.ctime(), meta.ctime_nsec()),
        })
    }
}

/// Stamp a path without following a final symlink. `Ok(None)` when absent.
pub(super) fn stamp(path: &Path) -> std::io::Result<Option<Stamp>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "non-regular projection component",
        ));
    }
    Stamp::of(&meta).map(Some)
}

/// Why a projection could not be snapshotted. Each maps to one diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SnapshotRefusal {
    UnsafePath,
    RollbackJournal,
    OverLimit,
    Unreadable,
    UnsupportedSchema,
}

impl SnapshotRefusal {
    pub(super) fn detail(self) -> &'static str {
        match self {
            Self::UnsafePath => "findings index path or sidecar is not a regular local file",
            Self::RollbackJournal => {
                "findings index has a rollback journal (a writer is mid-transaction or crashed); not repaired"
            }
            Self::OverLimit => "findings index exceeds the 512 MiB review read limit",
            Self::Unreadable => "findings index could not be read",
            Self::UnsupportedSchema => {
                "findings index is uninitialized or uses an unsupported schema; not migrated"
            }
        }
    }
}

type Components = [PathBuf; 3];
type Position = [Option<Stamp>; 3];

fn position(files: &Components) -> Result<Position, SnapshotRefusal> {
    let one = |path: &PathBuf| stamp(path).map_err(|_| SnapshotRefusal::UnsafePath);
    Ok([one(&files[0])?, one(&files[1])?, one(&files[2])?])
}

fn components(path: &Path) -> Components {
    ["", "-wal", "-journal"].map(|suffix| {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        PathBuf::from(file)
    })
}

pub(super) struct ReadSnapshot {
    pub(super) store: FindingStore,
    _directory: tempfile::TempDir,
    files: Components,
    before: Position,
}

impl ReadSnapshot {
    /// `Ok(None)` when the source moved during the copy; the caller retries.
    pub(super) fn capture(path: &Path) -> Result<Option<Self>, SnapshotRefusal> {
        let path = validated_source(path)?;
        let files = components(&path);
        let before = position(&files)?;
        if before[0].is_none() {
            return Err(SnapshotRefusal::Unreadable);
        }
        if before[2].is_some() {
            return Err(SnapshotRefusal::RollbackJournal);
        }
        let directory = tempfile::tempdir().map_err(|_| SnapshotRefusal::Unreadable)?;
        if !copy_components(&files, &before, directory.path())? || position(&files)? != before {
            return Ok(None);
        }
        let store = FindingStore::open_read_only(directory.path().join("review.sqlite3"))
            .map_err(|_| SnapshotRefusal::UnsupportedSchema)?;
        Ok(Some(Self {
            store,
            _directory: directory,
            files,
            before,
        }))
    }

    pub(super) fn stable(&self) -> bool {
        position(&self.files).is_ok_and(|now| now == self.before)
    }
}

fn validated_source(path: &Path) -> Result<PathBuf, SnapshotRefusal> {
    let path = crate::sqlite_connection::validated_read_path(path)
        .map_err(|_| SnapshotRefusal::UnsafePath)?;
    crate::sqlite_connection::validate_sqlite_sidecars(&path)
        .map_err(|_| SnapshotRefusal::UnsafePath)?;
    Ok(path)
}

/// Copy the database and WAL within one shared byte budget. `Ok(false)` when
/// a component changed length mid-copy.
fn copy_components(
    files: &Components,
    before: &Position,
    directory: &Path,
) -> Result<bool, SnapshotRefusal> {
    let mut remaining = MAX_INDEX_BYTES;
    for (i, name) in ["review.sqlite3", "review.sqlite3-wal"].iter().enumerate() {
        let Some(info) = &before[i] else { continue };
        remaining = remaining
            .checked_sub(info.len)
            .ok_or(SnapshotRefusal::OverLimit)?;
        if !copy_exact(&files[i], info.len, &directory.join(name))? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn copy_exact(source: &Path, len: u64, destination: &Path) -> Result<bool, SnapshotRefusal> {
    let unreadable = |_| SnapshotRefusal::Unreadable;
    let mut input = fs::File::open(source).map_err(unreadable)?.take(len + 1);
    let mut copy = fs::File::create_new(destination).map_err(unreadable)?;
    Ok(std::io::copy(&mut input, &mut copy).map_err(unreadable)? == len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_index_bytes_are_unsupported_not_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("findings.sqlite3");
        std::fs::write(&path, b"synthetic bytes that are not a sqlite database").unwrap();
        let before = std::fs::read(&path).unwrap();
        let refusal = ReadSnapshot::capture(&path).err();
        assert!(
            matches!(
                refusal,
                Some(SnapshotRefusal::UnsupportedSchema | SnapshotRefusal::UnsafePath)
            ),
            "{refusal:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "never repaired");
        assert!(!dir.path().join("findings.sqlite3-wal").exists());
    }

    #[test]
    fn rollback_journal_is_a_named_refusal_and_is_left_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("findings.sqlite3");
        std::fs::write(&path, b"synthetic").unwrap();
        std::fs::write(dir.path().join("findings.sqlite3-journal"), b"synthetic").unwrap();
        let refusal = ReadSnapshot::capture(&path).err();
        assert!(
            matches!(
                refusal,
                Some(SnapshotRefusal::RollbackJournal | SnapshotRefusal::UnsafePath)
            ),
            "{refusal:?}"
        );
        assert!(dir.path().join("findings.sqlite3-journal").exists());
    }

    #[test]
    fn stamps_distinguish_absent_files_from_changed_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cited.rs");
        assert_eq!(stamp(&path).unwrap(), None);
        std::fs::write(&path, b"first").unwrap();
        let first = stamp(&path).unwrap().unwrap();
        std::fs::write(&path, b"second, longer").unwrap();
        assert_ne!(stamp(&path).unwrap().unwrap(), first);
    }

    #[test]
    fn every_refusal_names_its_condition() {
        for refusal in [
            SnapshotRefusal::UnsafePath,
            SnapshotRefusal::RollbackJournal,
            SnapshotRefusal::OverLimit,
            SnapshotRefusal::Unreadable,
            SnapshotRefusal::UnsupportedSchema,
        ] {
            assert!(
                refusal.detail().starts_with("findings index"),
                "{refusal:?}"
            );
        }
    }
}
