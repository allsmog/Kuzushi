//! Storage locations and identity for one target workspace.
use crate::incremental_index::workspace_root_fingerprint;
use crate::workspace::{
    workspace_event_log_dir, workspace_findings_db_path, workspace_objects_dir, WorkspaceTarget,
};
use anyhow::Result;
use rusqlite::Connection;
use std::path::{Path, PathBuf};

/// Lock file owned by the v3 storage writer (see `writer_actor/open.rs`).
#[cfg(test)]
const WRITER_LOCK_FILE: &str = ".storage-writer.lock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnnotationWorkspace {
    workspace_id: String,
    log_dir: PathBuf,
    projection_path: PathBuf,
    objects_dir: PathBuf,
}

impl AnnotationWorkspace {
    /// Bind to a resolved target. `WorkspaceTarget` holds the canonical root,
    /// so the identity is stable across relative spellings of the same path.
    pub(crate) fn for_target(target: &WorkspaceTarget) -> Self {
        let root = target.root();
        Self {
            workspace_id: workspace_root_fingerprint(root),
            log_dir: workspace_event_log_dir(root),
            projection_path: workspace_findings_db_path(root),
            objects_dir: workspace_objects_dir(root),
        }
    }

    /// Rebind only the reader's index. Keep the original workspace identity.
    pub(super) fn with_private_reader<T>(
        target: &WorkspaceTarget,
        read: impl FnOnce(&Self) -> Result<T>,
    ) -> Result<T> {
        crate::workspace::review_case::with_projection_copy(target, |path| {
            let mut view = Self::for_target(target);
            view.projection_path = path.to_owned();
            read(&view)
        })
    }

    /// Identity a request must name to write here.
    pub(crate) fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub(crate) fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    pub(crate) fn projection_path(&self) -> &Path {
        &self.projection_path
    }

    pub(crate) fn objects_dir(&self) -> &Path {
        &self.objects_dir
    }

    #[cfg(test)]
    pub(super) fn writer_lock_path(&self) -> PathBuf {
        self.log_dir.join(WRITER_LOCK_FILE)
    }

    /// Read-only projection connection. `None` when no projection exists yet,
    /// so a probe never creates storage.
    pub(super) fn open_projection_reader(&self) -> Result<Option<Connection>> {
        if !self.projection_path.is_file() {
            return Ok(None);
        }
        crate::sqlite_connection::open_read_only_file(&self.projection_path).map(Some)
    }
}
