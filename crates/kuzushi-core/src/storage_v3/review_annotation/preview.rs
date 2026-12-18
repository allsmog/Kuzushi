//! Read-only preview that pins the versions a later command must match.
use super::compat::{compatibility_report, CompatibilityReport};
use super::ledger::subject_state;
use super::model::{AnnotationEndpoint, SubjectState};
use super::workspace::AnnotationWorkspace;
use crate::storage_v3::projection_meta;
use anyhow::{Context, Result};
use rusqlite::Connection;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EndpointPreview {
    pub(crate) stable_fp: String,
    pub(crate) state: SubjectState,
}

impl EndpointPreview {
    /// The endpoint a command should carry, or `None` when the finding cannot
    /// be annotated in its current state.
    pub(crate) fn expected_endpoint(&self) -> Option<AnnotationEndpoint> {
        let SubjectState::Current {
            version_seq: Some(version_seq),
            observation_hash,
        } = &self.state
        else {
            return None;
        };
        Some(AnnotationEndpoint {
            stable_fp: self.stable_fp.clone(),
            expected_version_seq: *version_seq,
            expected_observation_hash: observation_hash.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnnotationPreview {
    pub(crate) workspace_id: String,
    /// Projection watermark this preview read; becomes the command basis.
    pub(crate) basis_seq: u64,
    pub(crate) generation: u64,
    pub(crate) endpoints: Vec<EndpointPreview>,
    pub(crate) compatibility: CompatibilityReport,
}

/// Opens the projection read-only and never writes. A workspace without a
/// projection is an error rather than an empty preview, so a caller cannot
/// mistake "no storage" for "nothing to annotate".
pub(crate) fn preview_review_annotation(
    workspace: &AnnotationWorkspace,
    stable_fps: &[&str],
) -> Result<AnnotationPreview> {
    let conn = workspace
        .open_projection_reader()?
        .context("workspace has no findings projection to annotate")?;
    // One read transaction gives the watermark and every version from the
    // same snapshot, so no version can be newer than the reported basis.
    let snapshot = conn
        .unchecked_transaction()
        .context("Could not open annotation preview snapshot")?;
    preview_from_projection(&snapshot, workspace.workspace_id(), stable_fps)
}

fn preview_from_projection(
    conn: &Connection,
    workspace_id: &str,
    stable_fps: &[&str],
) -> Result<AnnotationPreview> {
    let meta = projection_meta(conn)?;
    let endpoints = stable_fps
        .iter()
        .map(|stable_fp| endpoint_preview(conn, stable_fp))
        .collect::<Result<Vec<_>>>()?;
    Ok(AnnotationPreview {
        workspace_id: workspace_id.to_string(),
        basis_seq: meta.applied_seq,
        generation: meta.generation,
        endpoints,
        compatibility: compatibility_report(conn)?,
    })
}

fn endpoint_preview(conn: &Connection, stable_fp: &str) -> Result<EndpointPreview> {
    Ok(EndpointPreview {
        stable_fp: stable_fp.to_string(),
        state: subject_state(conn, stable_fp)?,
    })
}
