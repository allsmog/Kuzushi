//! Pure shape validation for an annotation command. No storage access.
use super::model::{AnnotationEndpoint, AnnotationRequest};
use super::{MAX_ANNOTATION_ATTACHMENT_BYTES, MAX_ANNOTATION_BODY_BYTES, MAX_RELATED_ENDPOINTS};
use std::collections::BTreeSet;

/// Writer identities that belong to automation. Annotations record an
/// accountable reviewer, so these are refused rather than impersonated.
const RESERVED_ACTORS: &[&str] = &["storage-writer", "model"];
const MAX_STABLE_FP_BYTES: usize = 256;

pub(super) fn validate_request_shape(request: &AnnotationRequest) -> Result<(), &'static str> {
    validate_request_id(&request.request_id)?;
    validate_actor(&request.actor)?;
    validate_body(&request.body)?;
    validate_endpoints(request)?;
    validate_attachment(request.attachment.as_deref())
}

fn validate_request_id(request_id: &str) -> Result<(), &'static str> {
    let length_ok = (8..=64).contains(&request_id.len());
    let bytes_ok = request_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    if length_ok && bytes_ok {
        Ok(())
    } else {
        Err("request id must be 8 to 64 ASCII letters, digits, '-' or '_'")
    }
}

fn validate_actor(actor: &str) -> Result<(), &'static str> {
    let shaped = (1..=64).contains(&actor.len()) && actor.bytes().all(is_actor_byte);
    if !shaped {
        return Err("actor must be 1 to 64 ASCII letters, digits, or one of . _ : @ -");
    }
    if RESERVED_ACTORS.contains(&actor) {
        return Err("actor is reserved for automated writers");
    }
    Ok(())
}

fn is_actor_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._:@-".contains(&byte)
}

fn validate_body(body: &str) -> Result<(), &'static str> {
    if body.trim().is_empty() {
        Err("annotation body must not be empty")
    } else if body.len() > MAX_ANNOTATION_BODY_BYTES {
        Err("annotation body exceeds the size limit")
    } else if body.chars().any(is_disallowed_control) {
        Err("annotation body must not contain control characters other than newline or tab")
    } else {
        Ok(())
    }
}

fn is_disallowed_control(ch: char) -> bool {
    ch.is_control() && ch != '\n' && ch != '\t'
}

fn validate_endpoints(request: &AnnotationRequest) -> Result<(), &'static str> {
    if request.related.len() > MAX_RELATED_ENDPOINTS {
        return Err("too many related findings");
    }
    let mut seen = BTreeSet::new();
    let endpoints = std::iter::once(&request.subject).chain(request.related.iter());
    for endpoint in endpoints {
        validate_endpoint(endpoint, request.basis_seq)?;
        if !seen.insert(endpoint.stable_fp.as_str()) {
            return Err("annotation endpoints must be distinct findings");
        }
    }
    Ok(())
}

fn validate_endpoint(endpoint: &AnnotationEndpoint, basis_seq: u64) -> Result<(), &'static str> {
    let fp_len = endpoint.stable_fp.len();
    if fp_len == 0 || fp_len > MAX_STABLE_FP_BYTES {
        Err("endpoint fingerprint must be 1 to 256 bytes")
    } else if endpoint.expected_version_seq > basis_seq {
        Err("endpoint version cannot be newer than the preview basis")
    } else {
        Ok(())
    }
}

fn validate_attachment(attachment: Option<&[u8]>) -> Result<(), &'static str> {
    match attachment {
        Some([]) => Err("attachment must not be empty"),
        Some(bytes) if bytes.len() > MAX_ANNOTATION_ATTACHMENT_BYTES => {
            Err("attachment exceeds the size limit")
        }
        _ => Ok(()),
    }
}
