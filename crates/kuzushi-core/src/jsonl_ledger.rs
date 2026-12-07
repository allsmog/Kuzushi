//! File-level steps for appending one record to a durable JSONL ledger.
//!
//! Kuzushi's append-only ledgers share one recipe: hold the ledger's
//! exclusive lock, refuse a path that is not a regular file, heal a torn
//! tail left by a killed writer ([`crate::jsonl_tail`]), run the ledger's own
//! domain checks, then append one bounded, newline-terminated record and
//! fsync it. This module owns the file-level steps. Locks and domain checks
//! stay with each ledger because they genuinely differ (which lock file, a
//! full replay versus a duplicate scan versus none).

use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::path::Path;

/// Size limits for one ledger: the largest record and the largest file.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LedgerBounds {
    pub(crate) max_record_bytes: usize,
    pub(crate) max_ledger_bytes: u64,
}

/// Refuses a ledger path that exists as a symlink or as anything but a
/// regular file. An absent path is acceptable: the append creates it.
pub(crate) fn ensure_regular_ledger(path: &Path, label: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            anyhow::bail!("{label} must not be a symlink: {}", path.display())
        }
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => anyhow::bail!("{label} is not a file: {}", path.display()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("Could not inspect {}", path.display())),
    }
}

/// Appends `record` (one newline-terminated JSONL line) after checking it
/// against `bounds`. The caller holds the ledger lock and healed the tail.
pub(crate) fn append_ledger_record(
    path: &Path,
    record: &[u8],
    bounds: LedgerBounds,
    label: &str,
) -> Result<()> {
    ensure_record_fits(path, record.len(), bounds, label)?;
    write_ledger_record(path, record, label)
}

/// Appends `record` without size checks and fsyncs it. The file is opened
/// with [`crate::append_file::open_append_no_follow`].
pub(crate) fn write_ledger_record(path: &Path, record: &[u8], label: &str) -> Result<()> {
    let mut file = crate::append_file::open_append_no_follow(path)
        .with_context(|| format!("Could not open {label} {}", path.display()))?;
    file.write_all(record)
        .with_context(|| format!("Could not append {label} {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("Could not fsync {label} {}", path.display()))
}

fn ensure_record_fits(
    path: &Path,
    record_len: usize,
    bounds: LedgerBounds,
    label: &str,
) -> Result<()> {
    let max_record = bounds.max_record_bytes;
    anyhow::ensure!(
        record_len <= max_record,
        "{label} record exceeds {max_record} bytes"
    );
    let current = fs::symlink_metadata(path)
        .map(|metadata| metadata.len())
        .unwrap_or_default();
    let max_ledger = bounds.max_ledger_bytes;
    anyhow::ensure!(
        current.saturating_add(record_len as u64) <= max_ledger,
        "{label} exceeds {max_ledger} bytes: {}",
        path.display()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LABEL: &str = "Test ledger";
    const BOUNDS: LedgerBounds = LedgerBounds {
        max_record_bytes: 8,
        max_ledger_bytes: 12,
    };

    #[test]
    fn append_writes_records_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");

        append_ledger_record(&path, b"{}\n", BOUNDS, LABEL).unwrap();
        append_ledger_record(&path, b"[]\n", BOUNDS, LABEL).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "{}\n[]\n");
    }

    #[test]
    fn append_refuses_an_oversized_record_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");

        let error = append_ledger_record(&path, b"123456789\n", BOUNDS, LABEL).unwrap_err();

        assert!(error
            .to_string()
            .contains("Test ledger record exceeds 8 bytes"));
        assert!(!path.exists());
    }

    #[test]
    fn append_refuses_to_grow_the_ledger_past_its_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");
        fs::write(&path, "1234567\n").unwrap();

        let error = append_ledger_record(&path, b"12345\n", BOUNDS, LABEL).unwrap_err();

        assert!(error.to_string().contains("Test ledger exceeds 12 bytes"));
        assert_eq!(fs::read_to_string(&path).unwrap(), "1234567\n");
    }

    #[test]
    fn write_appends_without_size_checks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");

        write_ledger_record(&path, b"a record longer than the bounds\n", LABEL).unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "a record longer than the bounds\n"
        );
    }

    #[test]
    fn regular_ledger_check_accepts_absent_and_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.jsonl");

        ensure_regular_ledger(&path, LABEL).unwrap();
        fs::write(&path, "").unwrap();
        ensure_regular_ledger(&path, LABEL).unwrap();
    }

    #[test]
    fn regular_ledger_check_refuses_directories() {
        let dir = tempfile::tempdir().unwrap();

        let error = ensure_regular_ledger(dir.path(), LABEL).unwrap_err();

        assert!(error.to_string().contains("Test ledger is not a file"));
    }

    #[cfg(unix)]
    #[test]
    fn regular_ledger_check_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        fs::write(&victim, "").unwrap();
        let link = dir.path().join("ledger.jsonl");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let error = ensure_regular_ledger(&link, LABEL).unwrap_err();

        assert!(error
            .to_string()
            .contains("Test ledger must not be a symlink"));
    }
}
