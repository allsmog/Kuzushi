//! Typed annotation command, durable record, receipt, and outcomes.
use crate::content_store::{object_hash, ObjectKind, ObjectRef};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum AnnotationKind {
    Note,
    Question,
    Caveat,
}

impl AnnotationKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Note => "note",
            Self::Question => "question",
            Self::Caveat => "caveat",
        }
    }
}

/// One finding the annotation is about, pinned to the version the reviewer
/// previewed. `expected_version_seq` is the sequence of the latest event that
/// changed the finding under the existing decision staleness rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AnnotationEndpoint {
    pub(crate) stable_fp: String,
    pub(crate) expected_version_seq: u64,
    pub(crate) expected_observation_hash: Option<String>,
}

/// Content-addressed reference to an installed attachment object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AttachmentRef {
    pub(crate) hash: String,
    pub(crate) size_bytes: u64,
}

impl AttachmentRef {
    pub(crate) fn for_bytes(bytes: &[u8]) -> Self {
        Self {
            hash: object_hash(ObjectKind::Blob, bytes).as_str().to_string(),
            size_bytes: bytes.len() as u64,
        }
    }

    pub(crate) fn from_object(object: &ObjectRef) -> Self {
        Self {
            hash: object.hash.as_str().to_string(),
            size_bytes: object.size_bytes,
        }
    }
}

/// Everything the payload digest covers besides the actor. Stored verbatim so
/// a reader can recompute the digest without the attachment bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AnnotationContent {
    pub(crate) workspace_id: String,
    pub(crate) kind: AnnotationKind,
    pub(crate) body: String,
    pub(crate) basis_seq: u64,
    pub(crate) subject: AnnotationEndpoint,
    pub(crate) related: Vec<AnnotationEndpoint>,
    pub(crate) attachment: Option<AttachmentRef>,
}

impl AnnotationContent {
    pub(crate) fn endpoints(&self) -> impl Iterator<Item = &AnnotationEndpoint> {
        std::iter::once(&self.subject).chain(self.related.iter())
    }
}

/// The typed command a reviewer submits after a fresh preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnnotationRequest {
    pub(crate) workspace_id: String,
    pub(crate) request_id: String,
    pub(crate) actor: String,
    pub(crate) kind: AnnotationKind,
    pub(crate) body: String,
    /// Projection watermark the preview was read at.
    pub(crate) basis_seq: u64,
    pub(crate) subject: AnnotationEndpoint,
    pub(crate) related: Vec<AnnotationEndpoint>,
    pub(crate) attachment: Option<Vec<u8>>,
}

impl AnnotationRequest {
    pub(crate) fn content(&self) -> AnnotationContent {
        AnnotationContent {
            workspace_id: self.workspace_id.clone(),
            kind: self.kind,
            body: self.body.clone(),
            basis_seq: self.basis_seq,
            subject: self.subject.clone(),
            related: self.related.clone(),
            attachment: self.attachment.as_deref().map(AttachmentRef::for_bytes),
        }
    }
}

/// The `details` object of a durable annotation audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StoredAnnotation {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) payload_digest: String,
    pub(crate) content: AnnotationContent,
}

/// Acknowledgement for an accepted command. Excludes the projection
/// generation so a retry after a rebuild returns an identical receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AnnotationReceipt {
    pub(crate) request_id: String,
    pub(crate) payload_digest: String,
    pub(crate) committed_seq: u64,
    pub(crate) event_hash: String,
    pub(crate) attachment: Option<AttachmentRef>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnnotationOutcome {
    /// The command was validated and appended by this call.
    Accepted(AnnotationReceipt),
    /// The same request and payload were already accepted; this is the first
    /// receipt, and nothing new was written.
    Replayed(AnnotationReceipt),
    /// Nothing was written. Retain the draft and take a fresh preview.
    Rejected(AnnotationRejection),
}

/// Where one endpoint stands in the current projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SubjectState {
    Current {
        version_seq: Option<u64>,
        observation_hash: Option<String>,
    },
    Rekeyed,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AnnotationRejection {
    InvalidRequest {
        reason: &'static str,
    },
    WorkspaceMismatch,
    Ineligible {
        blockers: Vec<&'static str>,
    },
    WriterBusy,
    RequestIdConflict {
        first_seq: u64,
    },
    BasisAhead {
        basis_seq: u64,
        applied_seq: u64,
    },
    SubjectMissing {
        stable_fp: String,
    },
    SubjectRekeyed {
        stable_fp: String,
    },
    SubjectChanged {
        stable_fp: String,
        expected_version_seq: u64,
        current_version_seq: Option<u64>,
    },
    ObservationChanged {
        stable_fp: String,
    },
}

impl AnnotationRejection {
    /// Stable machine-readable reason code.
    pub(crate) fn reason_code(&self) -> &'static str {
        match self {
            Self::InvalidRequest { .. } => "invalid-request",
            Self::WorkspaceMismatch => "workspace-mismatch",
            Self::Ineligible { .. } => "ineligible",
            Self::WriterBusy => "writer-busy",
            Self::RequestIdConflict { .. } => "request-id-conflict",
            Self::BasisAhead { .. } => "basis-ahead",
            Self::SubjectMissing { .. } => "subject-missing",
            Self::SubjectRekeyed { .. } => "subject-rekeyed",
            Self::SubjectChanged { .. } => "subject-changed",
            Self::ObservationChanged { .. } => "observation-changed",
        }
    }

    /// Whether the same draft may be retried unchanged later. Every other
    /// rejection needs a fresh preview or a corrected draft.
    pub(crate) fn retry_unchanged(&self) -> bool {
        matches!(self, Self::WriterBusy)
    }
}

impl fmt::Display for AnnotationRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest { reason } => write!(f, "invalid annotation request: {reason}"),
            Self::SubjectChanged { stable_fp, .. } => {
                write!(
                    f,
                    "finding {stable_fp} changed after preview; refresh before annotating"
                )
            }
            other => f.write_str(other.reason_code()),
        }
    }
}
