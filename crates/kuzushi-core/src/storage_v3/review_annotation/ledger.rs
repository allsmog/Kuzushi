//! Read-only queries over the existing projection tables.
//!
//! Subject versions reuse the writer's own staleness rule
//! (`changes_finding_under_review`), so an annotation is stale under exactly
//! the conditions that would make a verdict stale.
use super::digest::verified_stored_annotation;
use super::model::{AnnotationReceipt, StoredAnnotation, SubjectState};
use super::REVIEW_ANNOTATION_SUBJECT;
use crate::storage_v3::{changes_finding_under_review, sqlite_seq};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

const ANNOTATION_ROW_COLUMNS: &str = "select seq, event_hash, actor, payload_json from audit_events
     where event_kind = 'diagnostic-recorded' and subject = ?1";

/// One projected audit row tagged with the annotation subject. The payload is
/// untrusted until [`ProjectedAnnotation::verified`] accepts it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct ProjectedAnnotation {
    pub(super) seq: u64,
    pub(super) event_hash: String,
    pub(super) actor: String,
    pub(super) payload: Value,
}

impl ProjectedAnnotation {
    pub(super) fn verified(&self) -> Option<StoredAnnotation> {
        verified_stored_annotation(&self.actor, &self.payload)
    }

    pub(super) fn claimed_request_id(&self) -> Option<&str> {
        self.payload.get("details")?.get("requestId")?.as_str()
    }

    pub(super) fn receipt(&self, stored: &StoredAnnotation) -> AnnotationReceipt {
        AnnotationReceipt {
            request_id: stored.request_id.clone(),
            payload_digest: stored.payload_digest.clone(),
            committed_seq: self.seq,
            event_hash: self.event_hash.clone(),
            attachment: stored.content.attachment.clone(),
        }
    }
}

pub(super) fn first_annotation_for_request(
    conn: &Connection,
    request_id: &str,
) -> Result<Option<ProjectedAnnotation>> {
    let sql = format!(
        "{ANNOTATION_ROW_COLUMNS}
           and json_extract(payload_json, '$.details.requestId') = ?2
         order by seq asc limit 1"
    );
    conn.query_row(
        &sql,
        params![REVIEW_ANNOTATION_SUBJECT, request_id],
        projected_row,
    )
    .optional()
    .context("Could not look up review annotation request")?
    .transpose()
}

/// Annotation rows in sequence order, at most `limit`.
pub(super) fn projected_annotations(
    conn: &Connection,
    limit: usize,
) -> Result<Vec<ProjectedAnnotation>> {
    let sql = format!("{ANNOTATION_ROW_COLUMNS} order by seq asc limit ?2");
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![REVIEW_ANNOTATION_SUBJECT, limit], projected_row)?;
    let mut annotations = Vec::new();
    for row in rows {
        annotations.push(row.context("Could not read review annotation row")??);
    }
    Ok(annotations)
}

fn projected_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<ProjectedAnnotation>> {
    let seq = sqlite_seq(row, 0)?;
    let event_hash: String = row.get(1)?;
    let actor: String = row.get(2)?;
    let payload_json: String = row.get(3)?;
    Ok(serde_json::from_str(&payload_json)
        .context("Review annotation payload is not JSON")
        .map(|payload| ProjectedAnnotation {
            seq,
            event_hash,
            actor,
            payload,
        }))
}

pub(super) fn subject_state(conn: &Connection, stable_fp: &str) -> Result<SubjectState> {
    let row = conn
        .query_row(
            "select current_status, last_observation_hash from stable_findings
              where stable_fp = ?1",
            params![stable_fp],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .context("Could not read annotation subject")?;
    let Some((status, observation_hash)) = row else {
        return Ok(SubjectState::Missing);
    };
    if status == "rekeyed" {
        return Ok(SubjectState::Rekeyed);
    }
    Ok(SubjectState::Current {
        version_seq: subject_version_before(conn, stable_fp, u64::MAX)?,
        observation_hash,
    })
}

/// Sequence of the latest event strictly before `before_seq` that changed the
/// finding under review, or `None` when no such event exists.
pub(super) fn subject_version_before(
    conn: &Connection,
    stable_fp: &str,
    before_seq: u64,
) -> Result<Option<u64>> {
    let before = i64::try_from(before_seq).unwrap_or(i64::MAX);
    let mut stmt = conn.prepare(
        "select seq, event_kind from finding_events
          where stable_fp = ?1 and seq < ?2
          order by seq desc",
    )?;
    let mut rows = stmt.query(params![stable_fp, before])?;
    while let Some(row) = rows.next()? {
        let event_kind: String = row.get(1)?;
        if changes_finding_under_review(&event_kind) {
            return Ok(Some(sqlite_seq(row, 0)?));
        }
    }
    Ok(None)
}
