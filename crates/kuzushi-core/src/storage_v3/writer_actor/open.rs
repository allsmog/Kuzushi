//! Writer recovery keeps source-index lock waits cooperative.
use super::*;

impl StorageWriter {
    pub(super) fn open_cancellable(
        log_dir: &Path,
        projection_path: &Path,
        canceled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        anyhow::ensure!(!canceled(), "Storage writer startup was canceled");
        let (log_dir, projection_path) = normalize_storage_paths(log_dir, projection_path)?;
        initialize_workspace_storage(&log_dir, &projection_path)?;
        let ownership = crate::file_lock::ExclusiveFileLock::acquire_cancellable(
            &log_dir.join(".storage-writer.lock"),
            canceled,
        )?;
        Self::recover_owned(log_dir, projection_path, ownership, canceled)
    }

    fn recover_owned(
        log_dir: PathBuf,
        projection_path: PathBuf,
        ownership: crate::file_lock::ExclusiveFileLock,
        canceled: &dyn Fn() -> bool,
    ) -> Result<Self> {
        let log = EventLog::open(&log_dir)?;
        log.verify_chain()?;
        anyhow::ensure!(!canceled(), "Storage writer recovery was canceled");
        let projection = ProjectionDb::open(&projection_path)?;
        let mut lifecycle = WriterLifecycle::recovering();
        lifecycle.recover(log.head_seq()?, projection.meta()?.applied_seq)?;
        let mut writer = Self {
            _ownership: ownership,
            log,
            projection,
            lifecycle,
        };
        writer.replay_projection()?;
        anyhow::ensure!(!canceled(), "Storage writer recovery was canceled");
        Ok(writer)
    }
}

impl StorageWriterSession {
    /// Acquire ownership exactly once. No gap between the busy check and
    /// opening the log, no wait behind a concurrent long-lived writer.
    pub(crate) fn try_open(log_dir: &Path, projection_path: &Path) -> Result<Option<Self>> {
        let (log_dir, projection_path) = normalize_storage_paths(log_dir, projection_path)?;
        initialize_workspace_storage(&log_dir, &projection_path)?;
        let Some(ownership) = crate::file_lock::ExclusiveFileLock::try_acquire(
            &log_dir.join(".storage-writer.lock"),
        )?
        else {
            return Ok(None);
        };
        let writer = StorageWriter::recover_owned(log_dir, projection_path, ownership, &|| false)?;
        Ok(Some(Self { writer }))
    }
}
