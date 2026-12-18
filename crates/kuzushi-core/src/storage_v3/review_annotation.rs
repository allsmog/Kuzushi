//! Opt-in typed review annotations appended through the existing v3 writer.
//!
//! The CLI exposes listing and preview through a private projection copy.
//! Public appends require the review-annotation-writes feature. See `docs/review-annotations.md`.
//!
//! # Public API (`kuzushi_core::storage_v3::review_annotation`)
//!
//! ```text
//! plan_review_annotation(&WorkspaceTarget, &ReviewAnnotationDraft)
//!     -> Result<ReviewAnnotationPlan>                 // read-only
//! ReviewAnnotationPlan::confirmation()
//!     -> Option<ReviewAnnotationConfirmation>         // None if not annotatable
//! append_confirmed_review_annotation(&WorkspaceTarget, &ReviewAnnotationDraft,
//!     &ReviewAnnotationConfirmation) -> Result<ReviewAnnotationResult>
//! list_review_annotations(&WorkspaceTarget, limit)
//!     -> Result<ReviewAnnotationList>                 // read-only, <= 500 rows
//! ```
//!
//! - Plan and list leave workspace storage untouched. Planning requires
//!   an existing projection.
//! - The confirmation code binds workspace, request id, actor, kind, body,
//!   attachment digest, basis, and every pinned finding version. Any edit
//!   after planning yields `confirmation-mismatch`; pins naming other findings
//!   yield `subject-mismatch`. Both write nothing.
//! - Default builds reject appends before opening storage.
//! - Rejection codes are stable: `live-surface-blocked`, `invalid-request`,
//!   `subject-mismatch`, `confirmation-mismatch`, plus every
//!   `AnnotationRejection::reason_code` (`writer-busy` is the only one with
//!   `retry_unchanged = true`).
//! - Listed rows expose request id, kind, body, and endpoints only when
//!   `integrity == "verified"`.
//! - Nothing here creates verdicts or changes finding status or trust.
//!
//! Compatibility contract established against the current v3 writer:
//!
//! - Records reuse the pre-existing `diagnostic-recorded` event kind through
//!   the writer's guarded audit path. `EventKind` is a closed serde enum,
//!   so a new kind would make every older reader fail to parse the log and
//!   refuse writer recovery.
//! - Records carry no top-level `stableFp`. The projected `finding_events` row
//!   therefore stays unattributed, and the existing decision staleness guard
//!   behaves exactly as before: an annotation never invalidates a pending
//!   verdict. Subject identity lives only inside the typed details.
//! - Older projectors copy the record into `audit_events` verbatim, and every
//!   existing audit reader filters by its own subject, so older clients keep
//!   the record as opaque data.
//! - The current writer reserves this subject. Older code can store a record with
//!   this subject through the generic audit command without validation. The
//!   reader therefore re-verifies the payload digest, the subject version at
//!   the record's own sequence, and request-id uniqueness instead of trusting
//!   the record.
//!
//! Validation happens while the exclusive writer lock is held: the append
//! opens a writer session (which replays any appended-but-unprojected event
//! exactly once), checks idempotency and subject versions against the caught-up
//! projection, installs any attachment object, and only then appends.

#![allow(dead_code, unused_imports)]

/// Only the annotation module can construct this value. Ordinary audit
/// commands must never impersonate a version-pinned review.
pub(super) struct GuardedAudit(super::writer_actor::AuditWrite);

impl GuardedAudit {
    pub(super) fn into_write(self) -> super::writer_actor::AuditWrite {
        self.0
    }
}

mod append;
mod compat;
mod digest;
mod facade;
mod faults;
mod guard;
mod ledger;
mod model;
mod operator;
pub use operator::preview_operator_note;
#[cfg(feature = "review-annotation-writes")]
pub use operator::submit_operator_note;
mod preview;
mod reader;
mod recovery;
mod validate;
mod workspace;

pub(crate) use append::{append_review_annotation, AnnotationWriteOptIn};
pub(crate) use compat::{CheckStatus, CompatibilityCheck, CompatibilityReport};
pub use facade::{
    append_confirmed_review_annotation, list_review_annotations, plan_review_annotation,
    PinnedFinding, ReviewAnnotationConfirmation, ReviewAnnotationDraft,
    ReviewAnnotationEndpointRow, ReviewAnnotationKind, ReviewAnnotationList, ReviewAnnotationPlan,
    ReviewAnnotationReceipt, ReviewAnnotationResult, ReviewAnnotationRow, UnpinnableFinding,
};
pub(crate) use model::{
    AnnotationContent, AnnotationEndpoint, AnnotationKind, AnnotationOutcome, AnnotationReceipt,
    AnnotationRejection, AnnotationRequest, AttachmentRef, StoredAnnotation, SubjectState,
};
pub(crate) use preview::{preview_review_annotation, AnnotationPreview, EndpointPreview};
pub(crate) use reader::{
    read_review_annotations, AnnotationIntegrity, AnnotationPage, ReviewAnnotationView,
};
pub(crate) use recovery::{probe_annotation_recovery, AnnotationRecoveryState};
pub(crate) use workspace::AnnotationWorkspace;

/// Audit subject that tags a typed review annotation record.
pub(crate) const REVIEW_ANNOTATION_SUBJECT: &str = "review-annotation-v1";
/// Upper bound on annotation prose. Keeps every record far below the event
/// log's one-mebibyte line limit.
pub(crate) const MAX_ANNOTATION_BODY_BYTES: usize = 16 * 1024;
/// Upper bound on one attachment object.
pub(crate) const MAX_ANNOTATION_ATTACHMENT_BYTES: usize = 4 * 1024 * 1024;
/// Upper bound on related findings beyond the primary subject.
pub(crate) const MAX_RELATED_ENDPOINTS: usize = 4;
/// Upper bound on rows returned by one reader page.
pub(crate) const MAX_ANNOTATION_PAGE_ROWS: usize = 500;

#[cfg(test)]
mod compat_tests;
#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod durability_tests;
#[cfg(test)]
mod facade_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;
