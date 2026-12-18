//! Payload digest and the durable record shape.
//!
//! The digest covers the actor plus the serialized [`AnnotationContent`]
//! (including the attachment's content hash and length, never the request
//! id). Serde emits struct fields in declaration order, so the bytes are
//! deterministic for a given content value.
use super::model::{AnnotationContent, StoredAnnotation};
use super::REVIEW_ANNOTATION_SUBJECT;
use crate::identity::hash_parts;
use anyhow::{Context, Result};
use serde_json::Value;

const PAYLOAD_DIGEST_DOMAIN: &str = "review-annotation-payload";

pub(super) fn payload_digest(actor: &str, content: &AnnotationContent) -> Result<String> {
    let content_bytes =
        serde_json::to_vec(content).context("Could not serialize annotation content")?;
    let parts: [&[u8]; 2] = [actor.as_bytes(), content_bytes.as_slice()];
    Ok(hash_parts(PAYLOAD_DIGEST_DOMAIN, &parts)
        .as_str()
        .to_string())
}

pub(super) fn stored_annotation(
    request_id: &str,
    payload_digest: String,
    content: AnnotationContent,
) -> StoredAnnotation {
    StoredAnnotation {
        schema: REVIEW_ANNOTATION_SUBJECT.to_string(),
        request_id: request_id.to_string(),
        payload_digest,
        content,
    }
}

/// Parse a projected audit payload and accept it only when it is a
/// well-formed record whose digest matches its own content and actor.
/// Anything else, including a record written without validation by code that
/// merely reused the subject, is reported as unverifiable (`None`).
pub(super) fn verified_stored_annotation(actor: &str, payload: &Value) -> Option<StoredAnnotation> {
    let details = payload.get("details")?.clone();
    let stored: StoredAnnotation = serde_json::from_value(details).ok()?;
    let schema_ok = stored.schema == REVIEW_ANNOTATION_SUBJECT;
    let digest_ok = payload_digest(actor, &stored.content).ok()? == stored.payload_digest;
    (schema_ok && digest_ok).then_some(stored)
}

/// Audit summary. Deliberately omits the annotation body so generic audit
/// listings never surface reviewer prose.
pub(super) fn audit_summary(stored: &StoredAnnotation) -> String {
    let endpoints = stored.content.endpoints().count();
    format!(
        "Review annotation ({}) on {endpoints} finding(s)",
        stored.content.kind.as_str()
    )
}
