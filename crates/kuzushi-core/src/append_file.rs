//! Opening append-only files without following a final symlink.
//!
//! Kuzushi's append-only ledgers and logs live under directories a target
//! repository can influence. Every append open therefore refuses a final
//! symlink (`O_NOFOLLOW`), so a planted link cannot redirect a write, and
//! creates new files owner-only (`0o600`), because ledgers carry run and
//! finding detail. Platforms without those flags fall back to a plain
//! create-and-append open; their callers keep their own symlink checks.

use std::fs::{File, OpenOptions};
use std::path::Path;

/// Opens `path` for appending, creating it owner-only when absent.
pub(crate) fn open_append_no_follow(path: &Path) -> std::io::Result<File> {
    append_options(false).open(path)
}

/// Like [`open_append_no_follow`], but the descriptor can also read, so a
/// caller can inspect the file's tail through the descriptor it appends to.
/// `O_APPEND` still forces every write to the end.
pub(crate) fn open_read_append_no_follow(path: &Path) -> std::io::Result<File> {
    append_options(true).open(path)
}

fn append_options(read: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.create(true).append(true).read(read);
    restrict_append_open(&mut options);
    options
}

#[cfg(unix)]
fn restrict_append_open(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
}

#[cfg(not(unix))]
fn restrict_append_open(_options: &mut OpenOptions) {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn append_open_creates_the_file_and_appends_to_existing_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");

        open_append_no_follow(&path)
            .unwrap()
            .write_all(b"a\n")
            .unwrap();
        open_append_no_follow(&path)
            .unwrap()
            .write_all(b"b\n")
            .unwrap();

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a\nb\n");
    }

    #[test]
    fn read_append_open_reads_and_still_writes_at_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("segment.jsonl");
        std::fs::write(&path, "first\n").unwrap();

        let mut file = open_read_append_no_follow(&path).unwrap();
        let mut head = String::new();
        file.read_to_string(&mut head).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"second\n").unwrap();

        assert_eq!(head, "first\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first\nsecond\n");
    }

    #[cfg(unix)]
    #[test]
    fn append_open_creates_owner_only_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");

        open_append_no_follow(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn append_opens_refuse_a_final_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep\n").unwrap();
        let link = dir.path().join("ledger.jsonl");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        assert!(open_append_no_follow(&link).is_err());
        assert!(open_read_append_no_follow(&link).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
    }
}
