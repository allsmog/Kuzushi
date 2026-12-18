//! The `kuzushi.review-assessment/1` document: case sections plus an
//! explicit list of unanswered requests, so a filtered or failed read always
//! names its population and what it omitted.
use super::digest::{document_digest, DOCUMENT_DOMAIN};
use super::section::{case_section, clean};
use anyhow::Result;
use kuzushi_core::workspace::review_case::{present_review_case, ReviewCaseResponse};
use serde_json::{json, Value};

pub(super) const DOCUMENT_SCHEMA: &str = DOCUMENT_DOMAIN;

const SEMANTICS: &str = "Recorded review assessment at one read position. \
no_new_blocker covers only the recorded question and never means safe. \
An unchecked checkout was not read. A missing case is an observation gap, never a fix.";

pub(super) fn assessment_document(
    reference: &str,
    policy: &str,
    response: &ReviewCaseResponse,
) -> Result<Value> {
    match response {
        ReviewCaseResponse::Case(case) => {
            build_document(policy, vec![case_section(case)?], Vec::new())
        }
        other => build_document(policy, Vec::new(), vec![unanswered_entry(reference, other)]),
    }
}

/// Assemble and seal a document. Every case must already carry its digest.
pub(super) fn build_document(
    policy: &str,
    cases: Vec<Value>,
    unanswered: Vec<Value>,
) -> Result<Value> {
    let workspace = cases
        .first()
        .map_or(Value::Null, |case| case["workspace"].clone());
    let mut document = json!({
        "schema": DOCUMENT_SCHEMA,
        "policy": policy,
        "status": document_status(&cases, &unanswered),
        "workspace": workspace,
        "population": {
            "requested": cases.len() + unanswered.len(),
            "cases": cases.len(),
            "unanswered": unanswered.len(),
        },
        "semantics": SEMANTICS,
        "cases": cases,
        "unanswered": unanswered,
    });
    document["digest"] = Value::String(document_digest(&document)?);
    Ok(document)
}

fn document_status(cases: &[Value], unanswered: &[Value]) -> Value {
    match unanswered.first() {
        Some(entry) => entry["status"].clone(),
        None if cases.is_empty() => json!("empty"),
        None => json!("case"),
    }
}

/// Uses the shared presenter's status and headline, so plain output, the
/// TUI and this document name an unanswered read identically.
fn unanswered_entry(reference: &str, response: &ReviewCaseResponse) -> Value {
    let presentation = present_review_case(response);
    json!({
        "reference": clean(reference),
        "status": presentation.status,
        "code": unavailable_code(response),
        "detail": presentation.headline,
        "refreshRequired": matches!(
            response,
            ReviewCaseResponse::Stale { .. } | ReviewCaseResponse::ChangedDuringRead
        ),
    })
}

fn unavailable_code(response: &ReviewCaseResponse) -> Option<&'static str> {
    match response {
        ReviewCaseResponse::Unavailable { code, .. } => Some(code.as_str()),
        _ => None,
    }
}
