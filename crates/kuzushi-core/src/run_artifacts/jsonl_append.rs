use anyhow::Result;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Appends one record to a run JSONL artifact after healing a torn tail.
/// Unlike [`append_run_artifact_jsonl_value`] it applies no size bound: the
/// run event log, its only other caller, has never capped its growth.
pub(super) fn append_jsonl_line(path: &Path, line: &str) -> Result<()> {
    heal_torn_run_jsonl(path, "Run JSONL artifact")?;
    crate::jsonl_ledger::write_ledger_record(path, line.as_bytes(), "Run JSONL artifact")
}

pub(crate) fn append_run_artifact_jsonl_value(
    target: &Path,
    run_id: &str,
    leaf: &str,
    value: &Value,
) -> Result<PathBuf> {
    super::ensure_run_artifact_parent(target, run_id, leaf)?;
    let _guard = super::run_ledger::acquire_run_ledger_lock(target, run_id)?;
    let path = super::checked_run_artifact_path(target, run_id, leaf)?;
    crate::jsonl_ledger::ensure_regular_ledger(&path, "Run JSONL target")?;
    heal_torn_run_jsonl(&path, "Run JSONL artifact")?;
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    crate::jsonl_ledger::append_ledger_record(
        &path,
        &line,
        RUN_JSONL_BOUNDS,
        "Run JSONL artifact",
    )?;
    Ok(path)
}

/// A run JSONL artifact is read whole, so one record and the whole file
/// share the reader's byte limit.
const RUN_JSONL_BOUNDS: crate::jsonl_ledger::LedgerBounds = crate::jsonl_ledger::LedgerBounds {
    max_record_bytes: super::MAX_RUN_ARTIFACT_READ_BYTES as usize,
    max_ledger_bytes: super::MAX_RUN_ARTIFACT_READ_BYTES,
};

pub(super) fn heal_torn_run_jsonl(path: &Path, label: &str) -> Result<()> {
    crate::jsonl_tail::heal_torn_jsonl_tail_at(
        path,
        super::run_artifact_reader::MAX_RUN_ARTIFACT_READ_BYTES as usize,
        label,
    )
}
