//! Write-time guards evaluated while the exclusive writer lock is held.
use super::digest::payload_digest;
use super::ledger::{first_annotation_for_request, subject_state};
use super::model::{
    AnnotationEndpoint, AnnotationOutcome, AnnotationRejection, AnnotationRequest, SubjectState,
};
use anyhow::Result;
use rusqlite::Connection;

/// Classify an earlier record that claims this request id. The same verified
/// payload replays the first receipt; anything else, including a record that
/// fails verification, is a conflict and nothing is written.
pub(super) fn existing_request_outcome(
    conn: &Connection,
    request: &AnnotationRequest,
    digest: &str,
) -> Result<Option<AnnotationOutcome>> {
    let Some(existing) = first_annotation_for_request(conn, &request.request_id)? else {
        return Ok(None);
    };
    let outcome = match existing.verified() {
        Some(stored) if stored.payload_digest == digest => {
            AnnotationOutcome::Replayed(existing.receipt(&stored))
        }
        _ => AnnotationOutcome::Rejected(AnnotationRejection::RequestIdConflict {
            first_seq: existing.seq,
        }),
    };
    Ok(Some(outcome))
}

/// Digest of the request exactly as it will be stored.
pub(super) fn request_digest(request: &AnnotationRequest) -> Result<String> {
    payload_digest(&request.actor, &request.content())
}

pub(super) fn basis_rejection(
    request: &AnnotationRequest,
    applied_seq: u64,
) -> Option<AnnotationRejection> {
    (request.basis_seq > applied_seq).then_some(AnnotationRejection::BasisAhead {
        basis_seq: request.basis_seq,
        applied_seq,
    })
}

/// First endpoint that no longer matches its previewed version, if any.
pub(super) fn endpoint_rejection(
    conn: &Connection,
    request: &AnnotationRequest,
) -> Result<Option<AnnotationRejection>> {
    let endpoints = std::iter::once(&request.subject).chain(request.related.iter());
    for endpoint in endpoints {
        let state = subject_state(conn, &endpoint.stable_fp)?;
        if let Some(rejection) = rejection_for_state(endpoint, state) {
            return Ok(Some(rejection));
        }
    }
    Ok(None)
}

fn rejection_for_state(
    endpoint: &AnnotationEndpoint,
    state: SubjectState,
) -> Option<AnnotationRejection> {
    let stable_fp = endpoint.stable_fp.clone();
    match state {
        SubjectState::Missing => Some(AnnotationRejection::SubjectMissing { stable_fp }),
        SubjectState::Rekeyed => Some(AnnotationRejection::SubjectRekeyed { stable_fp }),
        SubjectState::Current {
            version_seq,
            observation_hash,
        } => current_endpoint_rejection(endpoint, version_seq, observation_hash.as_deref()),
    }
}

fn current_endpoint_rejection(
    endpoint: &AnnotationEndpoint,
    version_seq: Option<u64>,
    observation_hash: Option<&str>,
) -> Option<AnnotationRejection> {
    if version_seq != Some(endpoint.expected_version_seq) {
        return Some(AnnotationRejection::SubjectChanged {
            stable_fp: endpoint.stable_fp.clone(),
            expected_version_seq: endpoint.expected_version_seq,
            current_version_seq: version_seq,
        });
    }
    let observation_matches = endpoint
        .expected_observation_hash
        .as_deref()
        .map_or(true, |expected| Some(expected) == observation_hash);
    (!observation_matches).then(|| AnnotationRejection::ObservationChanged {
        stable_fp: endpoint.stable_fp.clone(),
    })
}
