//! Strict reader for one locally supplied assessment manifest, either the
//! JSON document or its SARIF form. Duplicate keys, deep nesting, trailing
//! data and unsafe numbers are rejected; the document digest must reproduce
//! and every case digest is recomputed rather than trusted.
use super::digest::{case_digest, document_digest, has_only_safe_integers};
use super::document::DOCUMENT_SCHEMA;
use super::sarif::document_from_sarif;
use super::section::CASE_SCHEMA;
use kuzushi_core::workspace::review_handoff::{parse_strict_json, sha256_hex, MAX_JSON_DEPTH};
use serde_json::Value;
use std::collections::BTreeSet;

pub(super) const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ManifestError {
    /// Malformed, unsupported or ambiguous input.
    Invalid(String),
    /// The sealed document digest does not reproduce.
    Integrity(String),
}

#[derive(Debug, Clone)]
pub(super) struct Manifest {
    pub(super) format: &'static str,
    pub(super) bytes_sha256: String,
    pub(super) document: Value,
    pub(super) cases: Vec<ManifestCase>,
}

#[derive(Debug, Clone)]
pub(super) struct ManifestCase {
    pub(super) case_id: String,
    pub(super) case: Value,
    pub(super) recorded_digest: String,
    pub(super) reproduced_digest: String,
}

impl ManifestCase {
    pub(super) fn digest_reproduced(&self) -> bool {
        self.recorded_digest == self.reproduced_digest
    }
}

pub(super) fn read_manifest(bytes: &[u8]) -> Result<Manifest, ManifestError> {
    let value = parse_strict_json(bytes, MAX_JSON_DEPTH).map_err(|error| invalid(error.0))?;
    if !has_only_safe_integers(&value) {
        return Err(invalid("numbers must be integers within +/- (2^53 - 1)"));
    }
    let (format, document) = document_of(value)?;
    verify_document(&document)?;
    let cases = manifest_cases(&document)?;
    Ok(Manifest {
        format,
        bytes_sha256: format!("sha256:{}", sha256_hex(bytes)),
        document,
        cases,
    })
}

fn document_of(value: Value) -> Result<(&'static str, Value), ManifestError> {
    if value.get("runs").is_some() {
        return document_from_sarif(&value)
            .map(|document| ("sarif", document))
            .map_err(invalid);
    }
    Ok(("json", value))
}

fn verify_document(document: &Value) -> Result<(), ManifestError> {
    if document["schema"] != DOCUMENT_SCHEMA {
        return Err(invalid(format!(
            "unsupported schema; expected {DOCUMENT_SCHEMA}"
        )));
    }
    if !document["unanswered"].is_array() {
        return Err(invalid("document has no unanswered array"));
    }
    let recorded = document["digest"]
        .as_str()
        .ok_or_else(|| invalid("document digest is missing"))?;
    let reproduced = document_digest(document).map_err(|error| invalid(error.to_string()))?;
    if recorded != reproduced {
        return Err(ManifestError::Integrity(format!(
            "document digest {recorded} does not reproduce; recomputed {reproduced}"
        )));
    }
    Ok(())
}

fn manifest_cases(document: &Value) -> Result<Vec<ManifestCase>, ManifestError> {
    let cases = document["cases"]
        .as_array()
        .ok_or_else(|| invalid("document has no cases array"))?;
    let mut seen = BTreeSet::new();
    let mut verified = Vec::with_capacity(cases.len());
    for case in cases {
        let entry = manifest_case(case, &document["workspace"])?;
        if !seen.insert(entry.case_id.clone()) {
            return Err(invalid(format!("case {} appears twice", entry.case_id)));
        }
        verified.push(entry);
    }
    Ok(verified)
}

/// A manifest names one workspace; a reused identity from another workspace
/// can never be merged into this one.
fn manifest_case(case: &Value, workspace: &Value) -> Result<ManifestCase, ManifestError> {
    if case["schema"] != CASE_SCHEMA {
        return Err(invalid(format!(
            "unsupported case schema; expected {CASE_SCHEMA}"
        )));
    }
    let case_id = case["caseId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| invalid("a case has no caseId"))?;
    if &case["workspace"] != workspace {
        return Err(invalid(format!("case {case_id} names another workspace")));
    }
    Ok(ManifestCase {
        case_id: case_id.to_owned(),
        case: case.clone(),
        recorded_digest: case["caseDigest"].as_str().unwrap_or_default().to_owned(),
        reproduced_digest: case_digest(case).map_err(|error| invalid(error.to_string()))?,
    })
}

fn invalid(detail: impl Into<String>) -> ManifestError {
    ManifestError::Invalid(detail.into())
}
