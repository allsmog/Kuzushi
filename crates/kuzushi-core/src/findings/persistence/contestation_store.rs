use super::super::domain::{ContestationRecord, ContestationScope};
use crate::file_lock::ExclusiveFileLock;
use crate::jsonl_ledger::{append_ledger_record, ensure_regular_ledger, LedgerBounds};
use crate::jsonl_tail::heal_torn_jsonl_tail_at;
use crate::workspace::{
    ensure_workspace_output_dir, read_optional_workspace_text, workspace_state_dir,
    KUZUSHI_STATE_DIR, WORKSPACE_STATE_VERSION_DIR,
};
use anyhow::Result;
use std::path::{Path, PathBuf};

pub const CONTESTATIONS_LEDGER_FILE: &str = "contestations.jsonl";
pub const MAX_REPOSITORY_FACT_CONTESTATIONS: usize = 20;

const CONTESTATIONS_LOCK_FILE: &str = ".contestations.lock";
const CONTESTATIONS_LEDGER_LABEL: &str = "Operator contestations ledger";
const CONTESTATIONS_MAX_RECORD_BYTES: usize = 8 * 1024;
const CONTESTATIONS_MAX_LEDGER_BYTES: u64 = 4 * 1024 * 1024;
const CONTESTATIONS_LEDGER_BOUNDS: LedgerBounds = LedgerBounds {
    max_record_bytes: CONTESTATIONS_MAX_RECORD_BYTES,
    max_ledger_bytes: CONTESTATIONS_MAX_LEDGER_BYTES,
};

/// Result of reading the operator contestations JSONL ledger.
/// Corrupt or invalid lines are never silently dropped: they are counted in
/// `corrupt_line_count` alongside all valid `records`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContestationReadResult {
    pub records: Vec<ContestationRecord>,
    pub corrupt_line_count: usize,
}

impl ContestationReadResult {
    pub fn has_corrupt_lines(&self) -> bool {
        self.corrupt_line_count > 0
    }
}

pub fn contestations_ledger_path(target_root: impl AsRef<Path>) -> PathBuf {
    workspace_state_dir(target_root).join(CONTESTATIONS_LEDGER_FILE)
}

/// Appends one validated operator contestation record to
/// `<target>/.kuzushi/v3/contestations.jsonl`.
pub fn append_contestation(target_root: &Path, record: &ContestationRecord) -> Result<PathBuf> {
    record.validate()?;
    let state_rel = Path::new(KUZUSHI_STATE_DIR).join(WORKSPACE_STATE_VERSION_DIR);
    let parent = ensure_workspace_output_dir(target_root, &state_rel)?;
    let _lock = ExclusiveFileLock::acquire(&parent.join(CONTESTATIONS_LOCK_FILE))?;
    let path = parent.join(CONTESTATIONS_LEDGER_FILE);
    ensure_regular_ledger(&path, CONTESTATIONS_LEDGER_LABEL)?;
    heal_torn_jsonl_tail_at(
        &path,
        CONTESTATIONS_MAX_RECORD_BYTES,
        CONTESTATIONS_LEDGER_LABEL,
    )?;
    let mut line = serde_json::to_vec(record)?;
    line.push(b'\n');
    append_ledger_record(
        &path,
        &line,
        CONTESTATIONS_LEDGER_BOUNDS,
        CONTESTATIONS_LEDGER_LABEL,
    )?;
    Ok(path)
}

/// Reads all operator contestations from `<target>/.kuzushi/v3/contestations.jsonl`
/// using bounded, no-follow workspace I/O. Never silently discards corrupt lines.
pub fn read_contestations(target_root: &Path) -> Result<ContestationReadResult> {
    let path = contestations_ledger_path(target_root);
    ensure_regular_ledger(&path, CONTESTATIONS_LEDGER_LABEL)?;
    let max_bytes = usize::try_from(CONTESTATIONS_MAX_LEDGER_BYTES).unwrap_or(usize::MAX);
    let Some(body) = read_optional_workspace_text(target_root, &path, max_bytes)? else {
        return Ok(ContestationReadResult::default());
    };
    Ok(parse_contestation_jsonl(&body))
}

/// Returns up to the most recent [`MAX_REPOSITORY_FACT_CONTESTATIONS`]
/// repository-scoped contestations from the workspace ledger.
pub fn repository_fact_contestations(target_root: &Path) -> Result<Vec<ContestationRecord>> {
    let read = read_contestations(target_root)?;
    Ok(select_recent_repository_facts(&read.records))
}

/// Filters contestations to [`ContestationScope::RepositoryFact`] and keeps
/// at most the most recent [`MAX_REPOSITORY_FACT_CONTESTATIONS`] entries in
/// chronological order.
pub fn select_recent_repository_facts(records: &[ContestationRecord]) -> Vec<ContestationRecord> {
    let facts: Vec<&ContestationRecord> = records
        .iter()
        .filter(|record| record.scope == ContestationScope::RepositoryFact)
        .collect();
    let skip = facts.len().saturating_sub(MAX_REPOSITORY_FACT_CONTESTATIONS);
    facts.into_iter().skip(skip).cloned().collect()
}

fn parse_contestation_jsonl(body: &str) -> ContestationReadResult {
    let mut result = ContestationReadResult::default();
    for line in body.lines() {
        match parse_contestation_line(line) {
            Ok(record) => result.records.push(record),
            Err(_) => result.corrupt_line_count += 1,
        }
    }
    result
}

fn parse_contestation_line(line: &str) -> Result<ContestationRecord> {
    let record: ContestationRecord = serde_json::from_str(line)?;
    record.validate()?;
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::super::super::domain::ContestationReason;
    use super::*;
    use std::fs;

    fn make_record(index: u32, scope: ContestationScope, note: &str) -> ContestationRecord {
        ContestationRecord::new(
            format!("fp-{index}"),
            format!("src/file_{index}.rs"),
            index + 1,
            ContestationReason::BoundaryWrong,
            scope,
            note,
        )
        .unwrap()
    }

    #[test]
    fn missing_ledger_reads_as_empty_with_zero_corrupt_lines() {
        let dir = tempfile::tempdir().unwrap();
        let read = read_contestations(dir.path()).unwrap();
        assert!(read.records.is_empty());
        assert_eq!(read.corrupt_line_count, 0);
        assert!(!read.has_corrupt_lines());
        assert!(repository_fact_contestations(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn append_and_read_roundtrip_preserves_order_and_fields() {
        let dir = tempfile::tempdir().unwrap();
        let first = make_record(1, ContestationScope::FindingOnly, "Only affects this route.");
        let second = make_record(2, ContestationScope::RepositoryFact, "Gateway verifies JWT.");

        let path = append_contestation(dir.path(), &first).unwrap();
        assert!(path.ends_with(".kuzushi/v3/contestations.jsonl"));
        append_contestation(dir.path(), &second).unwrap();

        let read = read_contestations(dir.path()).unwrap();
        assert_eq!(read.records, vec![first, second]);
        assert_eq!(read.corrupt_line_count, 0);
    }

    #[test]
    fn corrupt_and_invalid_lines_are_disclosed_never_silently_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let valid = make_record(1, ContestationScope::RepositoryFact, "Trusted internal bus.");
        append_contestation(dir.path(), &valid).unwrap();

        let path = contestations_ledger_path(dir.path());
        let mut contents = fs::read_to_string(&path).unwrap();
        contents.push_str("{not valid json\n");
        let mut invalid_record = make_record(2, ContestationScope::FindingOnly, "ok");
        invalid_record.finding_fingerprint = String::new();
        contents.push_str(&serde_json::to_string(&invalid_record).unwrap());
        contents.push('\n');
        let second_valid = make_record(3, ContestationScope::FindingOnly, "Test helper only.");
        contents.push_str(&serde_json::to_string(&second_valid).unwrap());
        contents.push('\n');
        fs::write(&path, contents).unwrap();

        let read = read_contestations(dir.path()).unwrap();
        assert_eq!(read.records, vec![valid, second_valid]);
        assert_eq!(read.corrupt_line_count, 2);
        assert!(read.has_corrupt_lines());
    }

    #[test]
    fn repository_fact_contestations_filters_scope_and_caps_to_most_recent_20() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..25u32 {
            let fact = make_record(
                index,
                ContestationScope::RepositoryFact,
                &format!("repo fact {index}"),
            );
            append_contestation(dir.path(), &fact).unwrap();
            let local = make_record(
                index + 100,
                ContestationScope::FindingOnly,
                &format!("local only {index}"),
            );
            append_contestation(dir.path(), &local).unwrap();
        }

        let facts = repository_fact_contestations(dir.path()).unwrap();
        assert_eq!(facts.len(), MAX_REPOSITORY_FACT_CONTESTATIONS);
        assert!(facts
            .iter()
            .all(|record| record.scope == ContestationScope::RepositoryFact));
        assert_eq!(facts.first().unwrap().finding_fingerprint, "fp-5");
        assert_eq!(facts.last().unwrap().finding_fingerprint, "fp-24");
    }

    #[cfg(unix)]
    #[test]
    fn append_and_read_reject_symlinked_ledger_and_state_dir() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        fs::write(outside.path(), "outside").unwrap();
        let state_dir = workspace_state_dir(dir.path());
        fs::create_dir_all(&state_dir).unwrap();
        symlink(outside.path(), state_dir.join(CONTESTATIONS_LEDGER_FILE)).unwrap();

        let record = make_record(1, ContestationScope::RepositoryFact, "Do not follow.");
        assert!(append_contestation(dir.path(), &record).is_err());
        assert!(read_contestations(dir.path()).is_err());
        assert_eq!(fs::read_to_string(outside.path()).unwrap(), "outside");

        let dir_link = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        symlink(outside_dir.path(), dir_link.path().join(KUZUSHI_STATE_DIR)).unwrap();
        assert!(append_contestation(dir_link.path(), &record).is_err());
        assert!(read_contestations(dir_link.path()).is_err());
    }

    #[test]
    fn append_rejects_invalid_record_without_creating_ledger() {
        let dir = tempfile::tempdir().unwrap();
        let mut invalid = make_record(1, ContestationScope::FindingOnly, "ok");
        invalid.note = "bad\nline".into();

        assert!(append_contestation(dir.path(), &invalid).is_err());
        assert!(!contestations_ledger_path(dir.path()).exists());
    }

    #[test]
    fn append_heals_torn_tail_before_writing_next_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = contestations_ledger_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "{\"schemaVersion\":1,\"truncated").unwrap();

        let record = make_record(1, ContestationScope::RepositoryFact, "Recovered cleanly.");
        append_contestation(dir.path(), &record).unwrap();

        let read = read_contestations(dir.path()).unwrap();
        assert_eq!(read.records, vec![record]);
        assert_eq!(read.corrupt_line_count, 0);
    }
}
