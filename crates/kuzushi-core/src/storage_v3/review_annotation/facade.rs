//! Public, version-pinned facade over the annotation library.
//!
//! Three calls, in the order a surface uses them:
//!
//! 1. [`plan_review_annotation`]: read-only. Pins every named finding to its
//!    current version and returns a confirmation code that binds the
//!    workspace, request id, actor, kind, body, attachment digest, basis, and
//!    every pin.
//! 2. [`append_confirmed_review_annotation`]: the operator echoes the plan's
//!    pins and confirmation code back. While any live-surface blocker remains
//!    this returns `live-surface-blocked` before touching storage, so the
//!    public writer is disabled until the blockers in
//!    `docs/review-annotations.md` are closed.
//! 3. [`list_review_annotations`]: read-only. Only `verified` rows expose
//!    content; every other row is reported by integrity code alone so a
//!    spoofed record is never presented as reviewer prose.
//!
//! Boundary guards (all before any storage write):
//! - the workspace identity is always derived from the target, never taken
//!   from the caller;
//! - the pins must name exactly the draft's findings, in draft order
//!   (`subject-mismatch` otherwise), so a confirmation issued for one finding
//!   cannot be replayed onto another;
//! - fingerprints must be 1 to 256 printable ASCII bytes without whitespace;
//! - the confirmation code is recomputed from the draft and pins and must
//!   match exactly (`confirmation-mismatch` otherwise).
//!
//! The guarded writer then re-validates every pin under the exclusive writer
//! lock. Nothing in this module creates `review_decisions` rows or changes
//! finding status.
use super::compat::live_surface_blockers;
use super::digest::payload_digest;
use super::model::{
    AnnotationEndpoint, AnnotationKind, AnnotationOutcome, AnnotationReceipt, AnnotationRejection,
    AnnotationRequest, SubjectState,
};
use super::preview::preview_review_annotation;
use super::reader::{read_review_annotations, AnnotationIntegrity, ReviewAnnotationView};
use super::validate::validate_request_shape;
use super::workspace::AnnotationWorkspace;
use super::{append_review_annotation, AnnotationWriteOptIn, MAX_ANNOTATION_PAGE_ROWS};
use crate::identity::hash_parts;
use crate::workspace::WorkspaceTarget;
use anyhow::Result;

const CONFIRMATION_DOMAIN: &str = "review-annotation-confirmation-v1";
const MAX_FINGERPRINT_BYTES: usize = 256;

/// Kind of reviewer note. Annotations are never verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewAnnotationKind {
    /// Free-form reviewer note.
    Note,
    /// An open question for another reviewer.
    Question,
    /// A caveat that qualifies the finding without changing its status.
    Caveat,
}

impl ReviewAnnotationKind {
    /// Stable lowercase name used in records and confirmation codes.
    pub fn as_str(self) -> &'static str {
        self.internal().as_str()
    }

    fn internal(self) -> AnnotationKind {
        match self {
            Self::Note => AnnotationKind::Note,
            Self::Question => AnnotationKind::Question,
            Self::Caveat => AnnotationKind::Caveat,
        }
    }

    fn from_internal(kind: AnnotationKind) -> Self {
        match kind {
            AnnotationKind::Note => Self::Note,
            AnnotationKind::Question => Self::Question,
            AnnotationKind::Caveat => Self::Caveat,
        }
    }
}

/// What the reviewer wants to write. Carries no versions and no workspace id;
/// both come from storage and the target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnnotationDraft {
    /// Client-chosen idempotency key, 8 to 64 of `[A-Za-z0-9_-]`.
    pub request_id: String,
    /// Accountable reviewer identity.
    pub actor: String,
    /// Note kind.
    pub kind: ReviewAnnotationKind,
    /// Reviewer prose.
    pub body: String,
    /// Primary finding fingerprint.
    pub subject_fp: String,
    /// Up to four related finding fingerprints.
    pub related_fps: Vec<String>,
    /// Optional attachment bytes, at most 4 MiB.
    pub attachment: Option<Vec<u8>>,
}

impl ReviewAnnotationDraft {
    fn fingerprints(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.subject_fp.as_str()).chain(self.related_fps.iter().map(String::as_str))
    }
}

/// One finding pinned to the version the plan read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedFinding {
    /// Finding fingerprint.
    pub stable_fp: String,
    /// Sequence of the latest event that changed the finding.
    pub version_seq: u64,
    /// Latest observation hash at plan time, when known.
    pub observation_hash: Option<String>,
}

/// A named finding that cannot be annotated in its current state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpinnableFinding {
    /// Finding fingerprint.
    pub stable_fp: String,
    /// `missing`, `rekeyed`, or `unversioned`.
    pub reason: &'static str,
}

/// Read-only plan for one draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnnotationPlan {
    /// Identity derived from the target root.
    pub workspace_id: String,
    /// Projection watermark the pins were read at.
    pub basis_seq: u64,
    /// Subject first, then related, in draft order.
    pub pins: Vec<PinnedFinding>,
    /// Findings that cannot be pinned. Non-empty means no confirmation.
    pub unpinnable: Vec<UnpinnableFinding>,
    /// Shape problem with the draft, if any. Some means no confirmation.
    pub draft_problem: Option<&'static str>,
    /// Present only when the draft is valid and every finding is pinned.
    pub confirmation_code: Option<String>,
    /// True only when the public writer is enabled for this projection.
    pub writes_enabled: bool,
    /// Why the public writer is disabled; empty when enabled.
    pub write_blockers: Vec<&'static str>,
}

impl ReviewAnnotationPlan {
    /// The value an operator echoes back to confirm, when one was issued.
    pub fn confirmation(&self) -> Option<ReviewAnnotationConfirmation> {
        Some(ReviewAnnotationConfirmation {
            basis_seq: self.basis_seq,
            pins: self.pins.clone(),
            confirmation_code: self.confirmation_code.clone()?,
        })
    }
}

/// Explicit operator confirmation of one plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnnotationConfirmation {
    /// Basis from the plan.
    pub basis_seq: u64,
    /// Pins from the plan, unchanged.
    pub pins: Vec<PinnedFinding>,
    /// Confirmation code from the plan, unchanged.
    pub confirmation_code: String,
}

/// Acknowledgement of a durable annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnnotationReceipt {
    /// Request id of the first accepted command.
    pub request_id: String,
    /// Digest of actor plus content.
    pub payload_digest: String,
    /// Event log sequence of the record.
    pub committed_seq: u64,
    /// Event hash of the record.
    pub event_hash: String,
    /// Attachment object hash, when one was installed.
    pub attachment_hash: Option<String>,
}

impl ReviewAnnotationReceipt {
    fn from_internal(receipt: AnnotationReceipt) -> Self {
        Self {
            request_id: receipt.request_id,
            payload_digest: receipt.payload_digest,
            committed_seq: receipt.committed_seq,
            event_hash: receipt.event_hash,
            attachment_hash: receipt.attachment.map(|attachment| attachment.hash),
        }
    }
}

/// Outcome of a confirmed append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewAnnotationResult {
    /// Written by this call.
    Accepted(ReviewAnnotationReceipt),
    /// Already written by an earlier call; this is the first receipt.
    Replayed(ReviewAnnotationReceipt),
    /// Nothing was written.
    Rejected {
        /// Stable machine-readable code.
        reason_code: &'static str,
        /// Human-readable explanation.
        message: String,
        /// Whether the same draft and confirmation may be retried unchanged.
        retry_unchanged: bool,
    },
}

/// Current state of one annotated finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnnotationEndpointRow {
    /// Fingerprint the annotation was written for. Never forwarded.
    pub stable_fp: String,
    /// Version the annotation was pinned to.
    pub pinned_version_seq: u64,
    /// `current`, `rekeyed`, or `missing`.
    pub state: &'static str,
    /// True when the finding changed after the annotation was written.
    pub changed_since: bool,
}

/// One listed record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnnotationRow {
    /// Event log sequence.
    pub seq: u64,
    /// Event hash.
    pub event_hash: String,
    /// Actor recorded on the event.
    pub actor: String,
    /// `verified`, `written-against-stale-version`, `duplicate-request`,
    /// `conflicting-request`, or `malformed`.
    pub integrity: &'static str,
    /// Request id; present only for verified rows.
    pub request_id: Option<String>,
    /// Kind; present only for verified rows.
    pub kind: Option<ReviewAnnotationKind>,
    /// Body; present only for verified rows.
    pub body: Option<String>,
    /// Endpoints; empty unless verified.
    pub endpoints: Vec<ReviewAnnotationEndpointRow>,
}

/// One page of listed records, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnnotationList {
    /// Rows, oldest first.
    pub rows: Vec<ReviewAnnotationRow>,
    /// True when more records exist beyond this page.
    pub truncated: bool,
}

/// Read-only plan. Errors when the workspace has no findings projection.
pub fn plan_review_annotation(
    target: &WorkspaceTarget,
    draft: &ReviewAnnotationDraft,
) -> Result<ReviewAnnotationPlan> {
    AnnotationWorkspace::with_private_reader(target, |w| plan_for_workspace(w, draft))
}

/// Confirmed append. Disabled while live-surface blockers remain: returns
/// `live-surface-blocked` without opening or creating any storage.
pub fn append_confirmed_review_annotation(
    target: &WorkspaceTarget,
    draft: &ReviewAnnotationDraft,
    confirmation: &ReviewAnnotationConfirmation,
) -> Result<ReviewAnnotationResult> {
    let blockers = live_surface_blockers();
    if !blockers.is_empty() {
        return Ok(ReviewAnnotationResult::Rejected {
            reason_code: "live-surface-blocked",
            message: format!(
                "review annotation writes are not enabled: {}",
                blockers.join(", ")
            ),
            retry_unchanged: false,
        });
    }
    append_confirmed(
        &AnnotationWorkspace::for_target(target),
        draft,
        confirmation,
    )
}

/// Read-only listing. A workspace without a projection lists nothing and no
/// storage is created.
pub fn list_review_annotations(
    target: &WorkspaceTarget,
    limit: usize,
) -> Result<ReviewAnnotationList> {
    if !target.findings_db_path().try_exists()? && !target.event_log_dir().try_exists()? {
        return Ok(ReviewAnnotationList {
            rows: Vec::new(),
            truncated: false,
        });
    }
    AnnotationWorkspace::with_private_reader(target, |w| list_for_workspace(w, limit))
}

pub(super) fn plan_for_workspace(
    workspace: &AnnotationWorkspace,
    draft: &ReviewAnnotationDraft,
) -> Result<ReviewAnnotationPlan> {
    let fingerprint_problem = fingerprint_problem(draft);
    let fps: Vec<&str> = draft.fingerprints().collect();
    let preview = preview_review_annotation(workspace, &fps)?;
    let mut pins = Vec::new();
    let mut unpinnable = Vec::new();
    for endpoint in &preview.endpoints {
        match endpoint.expected_endpoint() {
            Some(pinned) => pins.push(pin_from_endpoint(pinned)),
            None => unpinnable.push(UnpinnableFinding {
                stable_fp: endpoint.stable_fp.clone(),
                reason: unpinnable_reason(&endpoint.state),
            }),
        }
    }
    let draft_problem = fingerprint_problem.or_else(|| {
        let request = request_from(workspace.workspace_id(), draft, preview.basis_seq, &pins)?;
        validate_request_shape(&request).err()
    });
    let confirmation_code = match (unpinnable.is_empty(), draft_problem) {
        (true, None) => Some(confirmation_code(
            workspace.workspace_id(),
            draft,
            preview.basis_seq,
            &pins,
        )?),
        _ => None,
    };
    let mut write_blockers = preview.compatibility.blockers();
    write_blockers.extend(preview.compatibility.live_surface_blockers.iter().copied());
    Ok(ReviewAnnotationPlan {
        workspace_id: preview.workspace_id,
        basis_seq: preview.basis_seq,
        pins,
        unpinnable,
        draft_problem,
        confirmation_code,
        writes_enabled: write_blockers.is_empty(),
        write_blockers,
    })
}

/// The guarded append behind the public gate. Every boundary check runs
/// before the library append, which re-validates under the writer lock.
pub(super) fn append_confirmed(
    workspace: &AnnotationWorkspace,
    draft: &ReviewAnnotationDraft,
    confirmation: &ReviewAnnotationConfirmation,
) -> Result<ReviewAnnotationResult> {
    if let Some(reason) = fingerprint_problem(draft) {
        return Ok(boundary_rejection("invalid-request", reason));
    }
    if !pins_name_draft(draft, &confirmation.pins) {
        return Ok(boundary_rejection(
            "subject-mismatch",
            "confirmation pins do not name the draft's findings in order; take a fresh plan",
        ));
    }
    let expected = confirmation_code(
        workspace.workspace_id(),
        draft,
        confirmation.basis_seq,
        &confirmation.pins,
    )?;
    if expected != confirmation.confirmation_code {
        return Ok(boundary_rejection(
            "confirmation-mismatch",
            "draft or pins changed after the plan was confirmed; take a fresh plan",
        ));
    }
    let Some(request) = request_from(
        workspace.workspace_id(),
        draft,
        confirmation.basis_seq,
        &confirmation.pins,
    ) else {
        return Ok(boundary_rejection(
            "subject-mismatch",
            "confirmation has no pins",
        ));
    };
    let outcome = append_review_annotation(
        workspace,
        AnnotationWriteOptIn::operator_confirmed(),
        &request,
    )?;
    Ok(public_outcome(outcome))
}

pub(super) fn list_for_workspace(
    workspace: &AnnotationWorkspace,
    limit: usize,
) -> Result<ReviewAnnotationList> {
    let Some(conn) = workspace.open_projection_reader()? else {
        return Ok(ReviewAnnotationList {
            rows: Vec::new(),
            truncated: false,
        });
    };
    let page = read_review_annotations(&conn, limit.min(MAX_ANNOTATION_PAGE_ROWS))?;
    Ok(ReviewAnnotationList {
        rows: page.rows.into_iter().map(public_row).collect(),
        truncated: page.truncated,
    })
}

/// Binds every value the durable record will carry, plus the request id.
pub(super) fn confirmation_code(
    workspace_id: &str,
    draft: &ReviewAnnotationDraft,
    basis_seq: u64,
    pins: &[PinnedFinding],
) -> Result<String> {
    let Some(request) = request_from(workspace_id, draft, basis_seq, pins) else {
        anyhow::bail!("a confirmation needs at least one pinned finding");
    };
    let digest = payload_digest(&request.actor, &request.content())?;
    let parts: [&[u8]; 2] = [request.request_id.as_bytes(), digest.as_bytes()];
    Ok(hash_parts(CONFIRMATION_DOMAIN, &parts).as_str().to_string())
}

fn request_from(
    workspace_id: &str,
    draft: &ReviewAnnotationDraft,
    basis_seq: u64,
    pins: &[PinnedFinding],
) -> Option<AnnotationRequest> {
    let (subject, related) = pins.split_first()?;
    Some(AnnotationRequest {
        workspace_id: workspace_id.to_string(),
        request_id: draft.request_id.clone(),
        actor: draft.actor.clone(),
        kind: draft.kind.internal(),
        body: draft.body.clone(),
        basis_seq,
        subject: endpoint_from_pin(subject),
        related: related.iter().map(endpoint_from_pin).collect(),
        attachment: draft.attachment.clone(),
    })
}

fn pins_name_draft(draft: &ReviewAnnotationDraft, pins: &[PinnedFinding]) -> bool {
    pins.len() == draft.related_fps.len() + 1
        && draft
            .fingerprints()
            .zip(pins)
            .all(|(fp, pin)| fp == pin.stable_fp)
}

fn fingerprint_problem(draft: &ReviewAnnotationDraft) -> Option<&'static str> {
    let bad = draft.fingerprints().any(|fp| {
        fp.is_empty()
            || fp.len() > MAX_FINGERPRINT_BYTES
            || !fp.bytes().all(|b| b.is_ascii_graphic())
    });
    bad.then_some("finding fingerprints must be 1 to 256 printable ASCII bytes without whitespace")
}

fn endpoint_from_pin(pin: &PinnedFinding) -> AnnotationEndpoint {
    AnnotationEndpoint {
        stable_fp: pin.stable_fp.clone(),
        expected_version_seq: pin.version_seq,
        expected_observation_hash: pin.observation_hash.clone(),
    }
}

fn pin_from_endpoint(endpoint: AnnotationEndpoint) -> PinnedFinding {
    PinnedFinding {
        stable_fp: endpoint.stable_fp,
        version_seq: endpoint.expected_version_seq,
        observation_hash: endpoint.expected_observation_hash,
    }
}

fn unpinnable_reason(state: &SubjectState) -> &'static str {
    match state {
        SubjectState::Missing => "missing",
        SubjectState::Rekeyed => "rekeyed",
        SubjectState::Current { .. } => "unversioned",
    }
}

fn boundary_rejection(reason_code: &'static str, message: &str) -> ReviewAnnotationResult {
    ReviewAnnotationResult::Rejected {
        reason_code,
        message: message.to_string(),
        retry_unchanged: false,
    }
}

fn public_outcome(outcome: AnnotationOutcome) -> ReviewAnnotationResult {
    match outcome {
        AnnotationOutcome::Accepted(receipt) => {
            ReviewAnnotationResult::Accepted(ReviewAnnotationReceipt::from_internal(receipt))
        }
        AnnotationOutcome::Replayed(receipt) => {
            ReviewAnnotationResult::Replayed(ReviewAnnotationReceipt::from_internal(receipt))
        }
        AnnotationOutcome::Rejected(rejection) => library_rejection(&rejection),
    }
}

fn library_rejection(rejection: &AnnotationRejection) -> ReviewAnnotationResult {
    ReviewAnnotationResult::Rejected {
        reason_code: rejection.reason_code(),
        message: rejection.to_string(),
        retry_unchanged: rejection.retry_unchanged(),
    }
}

fn integrity_code(integrity: AnnotationIntegrity) -> &'static str {
    match integrity {
        AnnotationIntegrity::Verified => "verified",
        AnnotationIntegrity::WrittenAgainstStaleVersion => "written-against-stale-version",
        AnnotationIntegrity::DuplicateRequest => "duplicate-request",
        AnnotationIntegrity::ConflictingRequest => "conflicting-request",
        AnnotationIntegrity::Malformed => "malformed",
    }
}

/// Content is exposed only for verified rows. Any other row may have been
/// written by code that merely reused the subject, so its prose and its
/// claimed findings are withheld rather than attributed to a reviewer.
fn public_row(view: ReviewAnnotationView) -> ReviewAnnotationRow {
    let mut row = ReviewAnnotationRow {
        seq: view.seq,
        event_hash: view.event_hash,
        actor: view.actor,
        integrity: integrity_code(view.integrity),
        request_id: None,
        kind: None,
        body: None,
        endpoints: Vec::new(),
    };
    let (AnnotationIntegrity::Verified, Some(stored)) = (view.integrity, view.annotation) else {
        return row;
    };
    row.endpoints = stored
        .content
        .endpoints()
        .zip(view.endpoint_states.iter())
        .map(|(endpoint, (_, state))| endpoint_row(endpoint, state))
        .collect();
    row.request_id = Some(stored.request_id);
    row.kind = Some(ReviewAnnotationKind::from_internal(stored.content.kind));
    row.body = Some(stored.content.body);
    row
}

fn endpoint_row(
    endpoint: &AnnotationEndpoint,
    state: &SubjectState,
) -> ReviewAnnotationEndpointRow {
    let (state_code, changed_since) = match state {
        SubjectState::Current { version_seq, .. } => (
            "current",
            *version_seq != Some(endpoint.expected_version_seq),
        ),
        SubjectState::Rekeyed => ("rekeyed", true),
        SubjectState::Missing => ("missing", true),
    };
    ReviewAnnotationEndpointRow {
        stable_fp: endpoint.stable_fp.clone(),
        pinned_version_seq: endpoint.expected_version_seq,
        state: state_code,
        changed_since,
    }
}
