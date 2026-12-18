//! The opt-in append pathway through the existing v3 writer.
//!
//! Order of durable effects, all under the exclusive writer lock:
//! 1. open the writer session (verifies the hash chain and replays any
//!    appended-but-unprojected event exactly once);
//! 2. replay or refuse an earlier record with the same request id;
//! 3. check eligibility, basis, and every endpoint version;
//! 4. install the attachment object, if any;
//! 5. append through the guarded audit path and project in the writer's transaction.
//!
//! A rejection at steps 2 or 3 writes nothing at all.
use super::compat::compatibility_report;
use super::digest::{audit_summary, stored_annotation};
use super::faults::{fail_if_injected, AnnotationFaultPoint};
use super::guard::{basis_rejection, endpoint_rejection, existing_request_outcome, request_digest};
use super::model::{
    AnnotationOutcome, AnnotationReceipt, AnnotationRejection, AnnotationRequest, AttachmentRef,
    StoredAnnotation,
};
use super::validate::validate_request_shape;
use super::workspace::AnnotationWorkspace;
use super::REVIEW_ANNOTATION_SUBJECT;
use crate::content_store::{ContentStore, ObjectKind};
use crate::event_log::EventKind;
use crate::storage_v3::projection_meta;
use crate::storage_v3::writer_actor::{AuditWrite, StorageWriterSession};
use anyhow::{Context, Result};
use rusqlite::Connection;

/// Proof that an operator explicitly chose a durable annotation write. There
/// is no default and no ambient configuration that produces one.
#[derive(Debug)]
pub(crate) struct AnnotationWriteOptIn {
    _explicit: (),
}

impl AnnotationWriteOptIn {
    pub(crate) fn operator_confirmed() -> Self {
        Self { _explicit: () }
    }
}

pub(crate) fn append_review_annotation(
    workspace: &AnnotationWorkspace,
    _opt_in: AnnotationWriteOptIn,
    request: &AnnotationRequest,
) -> Result<AnnotationOutcome> {
    if let Some(rejection) = precheck(workspace, request) {
        return Ok(AnnotationOutcome::Rejected(rejection));
    }
    let Some(session) =
        StorageWriterSession::try_open(workspace.log_dir(), workspace.projection_path())?
    else {
        return Ok(AnnotationOutcome::Rejected(AnnotationRejection::WriterBusy));
    };
    let conn = workspace
        .open_projection_reader()?
        .context("storage writer opened without a projection database")?;
    GuardedAppend {
        workspace,
        request,
        session,
        conn,
    }
    .run()
}

fn precheck(
    workspace: &AnnotationWorkspace,
    request: &AnnotationRequest,
) -> Option<AnnotationRejection> {
    if let Err(reason) = validate_request_shape(request) {
        return Some(AnnotationRejection::InvalidRequest { reason });
    }
    (request.workspace_id != workspace.workspace_id())
        .then_some(AnnotationRejection::WorkspaceMismatch)
}

struct GuardedAppend<'a> {
    workspace: &'a AnnotationWorkspace,
    request: &'a AnnotationRequest,
    session: StorageWriterSession,
    conn: Connection,
}

impl GuardedAppend<'_> {
    fn run(mut self) -> Result<AnnotationOutcome> {
        let digest = request_digest(self.request)?;
        if let Some(outcome) = existing_request_outcome(&self.conn, self.request, &digest)? {
            return Ok(outcome);
        }
        if let Some(rejection) = self.validation_rejection()? {
            return Ok(AnnotationOutcome::Rejected(rejection));
        }
        let attachment = self.install_attachment()?;
        let receipt = self.commit(digest, attachment)?;
        fail_if_injected(AnnotationFaultPoint::AfterProjectionBeforeAck)?;
        Ok(AnnotationOutcome::Accepted(receipt))
    }

    fn validation_rejection(&self) -> Result<Option<AnnotationRejection>> {
        let report = compatibility_report(&self.conn)?;
        if !report.writes_eligible() {
            let blockers = report.blockers();
            return Ok(Some(AnnotationRejection::Ineligible { blockers }));
        }
        let applied_seq = projection_meta(&self.conn)?.applied_seq;
        if let Some(rejection) = basis_rejection(self.request, applied_seq) {
            return Ok(Some(rejection));
        }
        endpoint_rejection(&self.conn, self.request)
    }

    fn install_attachment(&self) -> Result<Option<AttachmentRef>> {
        let Some(bytes) = self.request.attachment.as_deref() else {
            return Ok(None);
        };
        fail_if_injected(AnnotationFaultPoint::BeforeObjectInstall)?;
        let object =
            ContentStore::open(self.workspace.objects_dir())?.put_bytes(ObjectKind::Blob, bytes)?;
        fail_if_injected(AnnotationFaultPoint::AfterObjectInstall)?;
        Ok(Some(AttachmentRef::from_object(&object)))
    }

    fn commit(
        &mut self,
        digest: String,
        attachment: Option<AttachmentRef>,
    ) -> Result<AnnotationReceipt> {
        let content = self.request.content();
        anyhow::ensure!(
            content.attachment == attachment,
            "installed attachment does not match the digested attachment"
        );
        let stored = stored_annotation(&self.request.request_id, digest, content);
        let write = super::GuardedAudit(audit_write(&self.request.actor, &stored)?);
        let receipt = self.session.commit_annotation(write)?;
        Ok(AnnotationReceipt {
            request_id: stored.request_id,
            payload_digest: stored.payload_digest,
            committed_seq: receipt.committed_seq,
            event_hash: receipt.event_hash,
            attachment: stored.content.attachment,
        })
    }
}

/// The record intentionally leaves `stable_fp` empty; see the module docs.
fn audit_write(actor: &str, stored: &StoredAnnotation) -> Result<AuditWrite> {
    Ok(AuditWrite {
        event_kind: EventKind::DiagnosticRecorded,
        actor: actor.to_string(),
        run_id: None,
        stable_fp: None,
        subject: Some(REVIEW_ANNOTATION_SUBJECT.to_string()),
        summary: audit_summary(stored),
        details: serde_json::to_value(stored).context("Could not serialize review annotation")?,
    })
}
