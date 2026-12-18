//! Read-only recovery probe for a retained draft.
//!
//! Answers "what happened to this command?" after an interruption without
//! taking the writer lock and without creating, repairing, or deleting
//! anything. Resolution always goes through a normal retry, which reopens the
//! writer and replays pending events exactly once.
use super::guard::request_digest;
use super::ledger::{first_annotation_for_request, ProjectedAnnotation};
use super::model::{AnnotationReceipt, AnnotationRequest, AttachmentRef};
use super::workspace::AnnotationWorkspace;
use super::REVIEW_ANNOTATION_SUBJECT;
use crate::content_store::ContentStore;
use crate::event_log::{EventEnvelope, EventKind, EventLog};
use crate::identity::Blake3Hash;
use crate::storage_v3::projection_meta;
use anyhow::Result;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnnotationRecoveryState {
    /// No trace of the command. Retrying with the same request is safe.
    NotStarted,
    /// The attachment object exists but no record references it. No
    /// annotation was accepted; the object is inventoried, never deleted.
    AttachmentInstalledUnreferenced { attachment: AttachmentRef },
    /// The record is in the event log but not yet projected. The next writer
    /// open replays it exactly once.
    AppendedPendingProjection { seq: u64 },
    /// Accepted and projected; this is the first receipt.
    Accepted(AnnotationReceipt),
    /// The request id is already bound to a different or unverifiable payload.
    Conflict { first_seq: u64 },
}

pub(crate) fn probe_annotation_recovery(
    workspace: &AnnotationWorkspace,
    request: &AnnotationRequest,
) -> Result<AnnotationRecoveryState> {
    let digest = request_digest(request)?;
    let applied_seq = match projected_state(workspace, request, &digest)? {
        ProjectedLookup::Resolved(state) => return Ok(state),
        ProjectedLookup::NotProjected { applied_seq } => applied_seq,
    };
    if let Some(seq) = pending_log_seq(workspace, &request.request_id, applied_seq)? {
        return Ok(AnnotationRecoveryState::AppendedPendingProjection { seq });
    }
    attachment_state(workspace, request)
}

enum ProjectedLookup {
    Resolved(AnnotationRecoveryState),
    NotProjected { applied_seq: u64 },
}

fn projected_state(
    workspace: &AnnotationWorkspace,
    request: &AnnotationRequest,
    digest: &str,
) -> Result<ProjectedLookup> {
    let Some(conn) = workspace.open_projection_reader()? else {
        return Ok(ProjectedLookup::NotProjected { applied_seq: 0 });
    };
    if let Some(existing) = first_annotation_for_request(&conn, &request.request_id)? {
        return Ok(ProjectedLookup::Resolved(classify_projected(
            &existing, digest,
        )));
    }
    let applied_seq = projection_meta(&conn)?.applied_seq;
    Ok(ProjectedLookup::NotProjected { applied_seq })
}

fn classify_projected(existing: &ProjectedAnnotation, digest: &str) -> AnnotationRecoveryState {
    match existing.verified() {
        Some(stored) if stored.payload_digest == digest => {
            AnnotationRecoveryState::Accepted(existing.receipt(&stored))
        }
        _ => AnnotationRecoveryState::Conflict {
            first_seq: existing.seq,
        },
    }
}

fn pending_log_seq(
    workspace: &AnnotationWorkspace,
    request_id: &str,
    applied_seq: u64,
) -> Result<Option<u64>> {
    if !workspace.log_dir().is_dir() {
        return Ok(None);
    }
    let events = EventLog::open(workspace.log_dir())?.read_all()?;
    Ok(events
        .iter()
        .filter(|event| event.seq > applied_seq)
        .find(|event| is_annotation_for(event, request_id))
        .map(|event| event.seq))
}

fn is_annotation_for(event: &EventEnvelope, request_id: &str) -> bool {
    let payload = &event.payload;
    event.event_kind == EventKind::DiagnosticRecorded
        && payload.get("subject").and_then(|v| v.as_str()) == Some(REVIEW_ANNOTATION_SUBJECT)
        && payload
            .pointer("/details/requestId")
            .and_then(|v| v.as_str())
            == Some(request_id)
}

fn attachment_state(
    workspace: &AnnotationWorkspace,
    request: &AnnotationRequest,
) -> Result<AnnotationRecoveryState> {
    let Some(attachment) = request.content().attachment else {
        return Ok(AnnotationRecoveryState::NotStarted);
    };
    if !object_is_installed(workspace, &attachment)? {
        return Ok(AnnotationRecoveryState::NotStarted);
    }
    Ok(AnnotationRecoveryState::AttachmentInstalledUnreferenced { attachment })
}

/// Only opens the content store when its directories already exist, because
/// opening creates missing directories.
fn object_is_installed(
    workspace: &AnnotationWorkspace,
    attachment: &AttachmentRef,
) -> Result<bool> {
    if !workspace.objects_dir().join("blake3").is_dir() {
        return Ok(false);
    }
    let hash = Blake3Hash::new(attachment.hash.clone())?;
    Ok(ContentStore::open(workspace.objects_dir())?.contains(&hash))
}
