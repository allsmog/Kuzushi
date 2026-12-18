//! Annotation reader that verifies records instead of trusting them.
//!
//! Every row is classified independently of which writer produced it:
//! digest, request-id uniqueness (first record wins), and the subject version
//! at the record's own sequence. Endpoint states are reported as they stand
//! now, so a missing or rekeyed finding is shown explicitly and an annotation
//! is never silently moved onto a different finding.
use super::ledger::{
    projected_annotations, subject_state, subject_version_before, ProjectedAnnotation,
};
use super::model::{StoredAnnotation, SubjectState};
use super::MAX_ANNOTATION_PAGE_ROWS;
use anyhow::Result;
use rusqlite::Connection;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnnotationIntegrity {
    Verified,
    /// Well formed, but its endpoints had moved past the pinned versions when
    /// it was appended. Only an unguarded writer can produce this.
    WrittenAgainstStaleVersion,
    /// A later copy of an earlier record with the same request and payload.
    DuplicateRequest,
    /// A later record reusing an earlier request id with a different payload.
    ConflictingRequest,
    /// Unparseable, wrong schema, or digest mismatch.
    Malformed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewAnnotationView {
    pub(crate) seq: u64,
    pub(crate) event_hash: String,
    pub(crate) actor: String,
    pub(crate) integrity: AnnotationIntegrity,
    pub(crate) annotation: Option<StoredAnnotation>,
    pub(crate) endpoint_states: Vec<(String, SubjectState)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AnnotationPage {
    pub(crate) rows: Vec<ReviewAnnotationView>,
    /// True when more records exist beyond this page.
    pub(crate) truncated: bool,
}

pub(crate) fn read_review_annotations(conn: &Connection, limit: usize) -> Result<AnnotationPage> {
    let limit = limit.min(MAX_ANNOTATION_PAGE_ROWS);
    let mut projected = projected_annotations(conn, limit.saturating_add(1))?;
    let truncated = projected.len() > limit;
    projected.truncate(limit);
    let mut first_digests = BTreeMap::new();
    let rows = projected
        .iter()
        .map(|row| classify_row(conn, row, &mut first_digests))
        .collect::<Result<Vec<_>>>()?;
    Ok(AnnotationPage { rows, truncated })
}

fn classify_row(
    conn: &Connection,
    row: &ProjectedAnnotation,
    first_digests: &mut BTreeMap<String, String>,
) -> Result<ReviewAnnotationView> {
    let annotation = row.verified();
    let integrity = match &annotation {
        Some(stored) => verified_integrity(conn, row.seq, stored, first_digests)?,
        None => claimed_integrity(row, first_digests),
    };
    let endpoint_states = match &annotation {
        Some(stored) => endpoint_states(conn, stored)?,
        None => Vec::new(),
    };
    Ok(ReviewAnnotationView {
        seq: row.seq,
        event_hash: row.event_hash.clone(),
        actor: row.actor.clone(),
        integrity,
        annotation,
        endpoint_states,
    })
}

/// An unverifiable row still claims its request id, so a later valid record
/// reusing that id is a conflict rather than a first acceptance. This matches
/// the writer, which refuses to append behind such a row.
fn claimed_integrity(
    row: &ProjectedAnnotation,
    first_digests: &mut BTreeMap<String, String>,
) -> AnnotationIntegrity {
    if let Some(request_id) = row.claimed_request_id() {
        first_digests
            .entry(request_id.to_string())
            .or_insert_with(String::new);
    }
    AnnotationIntegrity::Malformed
}

fn verified_integrity(
    conn: &Connection,
    seq: u64,
    stored: &StoredAnnotation,
    first_digests: &mut BTreeMap<String, String>,
) -> Result<AnnotationIntegrity> {
    if let Some(first) = first_digests.get(&stored.request_id) {
        return Ok(repeat_integrity(first, &stored.payload_digest));
    }
    first_digests.insert(stored.request_id.clone(), stored.payload_digest.clone());
    if written_against_stale_version(conn, seq, stored)? {
        return Ok(AnnotationIntegrity::WrittenAgainstStaleVersion);
    }
    Ok(AnnotationIntegrity::Verified)
}

fn repeat_integrity(first_digest: &str, digest: &str) -> AnnotationIntegrity {
    if first_digest == digest {
        AnnotationIntegrity::DuplicateRequest
    } else {
        AnnotationIntegrity::ConflictingRequest
    }
}

fn written_against_stale_version(
    conn: &Connection,
    seq: u64,
    stored: &StoredAnnotation,
) -> Result<bool> {
    if stored.content.basis_seq >= seq {
        return Ok(true);
    }
    for endpoint in stored.content.endpoints() {
        let version = subject_version_before(conn, &endpoint.stable_fp, seq)?;
        if version != Some(endpoint.expected_version_seq) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn endpoint_states(
    conn: &Connection,
    stored: &StoredAnnotation,
) -> Result<Vec<(String, SubjectState)>> {
    stored
        .content
        .endpoints()
        .map(|endpoint| -> Result<(String, SubjectState)> {
            let state = subject_state(conn, &endpoint.stable_fp)?;
            Ok((endpoint.stable_fp.clone(), state))
        })
        .collect()
}
