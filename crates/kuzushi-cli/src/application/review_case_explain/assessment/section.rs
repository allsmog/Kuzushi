//! One case section (`kuzushi.review-assessment-case/1`) projected from the
//! immutable `ReviewCaseV1`. JSON and SARIF embed this exact object, so they
//! cannot disagree on source basis, blockers or disposition.
//!
//! Disclosure: reviewer rationale, actor names, local row ids and absolute
//! paths are omitted. Untrusted text is stripped of control characters.
use super::digest::{case_digest, CASE_DOMAIN};
use anyhow::Result;
use kuzushi_core::findings::assess_case::{Alignment, Assessment, Reason, TargetComparison};
use kuzushi_core::workspace::review_case::{
    CaseAvailability, CaseCheckout, CaseDecision, CaseObservedBasis, CaseReviewedCapture,
    CaseSubject, CaseTarget, LegacyReviewOutcome, ReviewCaseV1, ReviewReadToken,
};
use serde::Serialize;
use serde_json::{json, Value};

pub(super) const CASE_SCHEMA: &str = CASE_DOMAIN;

/// Reasons at this rank are informational and never block.
const INFORMATIONAL_RANK: u8 = 4;

pub(super) fn case_section(case: &ReviewCaseV1) -> Result<Value> {
    let assessment = &case.assessment;
    let mut section = json!({
        "schema": CASE_SCHEMA,
        "caseId": case.token.case_id,
        "workspace": case.token.workspace,
        "policy": assessment.policy,
        "subject": subject_view(&case.subject),
        "disposition": disposition_view(&case.decision),
        "sourceBasis": source_basis_view(case),
        "comparison": comparison_view(&case.target, assessment.alignment),
        "checkout": checkout_view(&case.checkout, assessment.checkout),
        "assessment": assessment_view(assessment),
        "blockers": blocker_codes(&assessment.reasons),
        "reasons": assessment.reasons.iter().map(reason_view).collect::<Vec<_>>(),
        "inputDigests": input_digests(&case.token),
        "legacy": legacy_view(&case.legacy),
        "readPosition": read_position(&case.token),
    });
    section["caseDigest"] = Value::String(case_digest(&section)?);
    Ok(section)
}

fn subject_view(subject: &CaseSubject) -> Value {
    let mut view = json!({
        "alias": subject.alias,
        "fingerprint": subject.fingerprint,
        "stableFingerprint": subject.stable_fp,
        "identityId": subject.identity_id,
        "ruleId": clean(&subject.rule_id),
        "severity": subject.severity.as_str(),
        "startLine": subject.start_line,
    });
    insert_path(&mut view, "filePath", Some(&subject.file_path));
    view
}

/// The historical endpoint only. Later observations never rewrite it.
fn disposition_view(decision: &CaseAvailability<CaseDecision>) -> Value {
    let Some(present) = decision.present() else {
        return json!({ "state": wire_tag(decision, "state") });
    };
    json!({
        "state": "present",
        "verdict": present.verdict.as_str(),
        "author": clean(&present.author),
        "origin": present.origin,
        "eventHash": present.event_hash,
        "decidedAt": present.decided_at,
    })
}

fn source_basis_view(case: &ReviewCaseV1) -> Value {
    json!({
        "recordedSource": case.assessment.recorded_source,
        "observed": basis_view(&case.observed),
        "laterObservation": basis_view(&case.later_observation),
        "reviewed": reviewed_view(&case.reviewed),
    })
}

fn basis_view(basis: &CaseAvailability<CaseObservedBasis>) -> Value {
    match basis.present() {
        Some(present) => observed_view(present),
        None => json!({ "state": wire_tag(basis, "state") }),
    }
}

fn observed_view(basis: &CaseObservedBasis) -> Value {
    json!({
        "state": "present",
        "runId": clean(&basis.run_id),
        "snapshotHash": clean(&basis.snapshot_hash),
        "revision": wire_tag(&basis.run_lookup, "status"),
    })
}

fn reviewed_view(reviewed: &CaseAvailability<CaseReviewedCapture>) -> Value {
    let Some(capture) = reviewed.present() else {
        return json!({ "state": wire_tag(reviewed, "state") });
    };
    let mut view = json!({
        "state": "present",
        "treeHash": clean(&capture.tree_hash),
        "snapshotHash": clean(&capture.snapshot_hash),
        "capturedAt": capture.captured_at,
        "citedState": capture.cited_state,
        "citedBlobHash": capture.cited_blob_hash,
    });
    insert_path(&mut view, "citedPath", capture.cited_path.as_deref());
    view
}

fn comparison_view(target: &CaseTarget, alignment: Alignment) -> Value {
    let mut view = json!({
        "mode": target.mode,
        "state": wire_tag(&target.comparison, "mode"),
        "targetId": target.comparison.target_id().map(clean),
        "alignment": alignment,
        "namedRun": target.named_run.as_ref().map(observed_view),
    });
    if let TargetComparison::Compared(compared) = &target.comparison {
        view["dirty"] = json!(compared.dirty);
        view["requirementsDeclared"] = json!(compared.requirements_declared);
        view["inputs"] = json!(compared.inputs);
        view["undeclaredChange"] = json!(compared.undeclared_change);
        view["contextCaution"] = json!(compared.context_caution);
    }
    view
}

/// `unchecked` is explicit so an omitted checkout read is never mistaken
/// for a current one.
fn checkout_view(checkout: &CaseCheckout, alignment: Alignment) -> Value {
    json!({
        "state": if checkout.touched { "inspected" } else { "unchecked" },
        "touched": checkout.touched,
        "alignment": alignment,
        "comparedScope": checkout.compared_scope,
    })
}

fn assessment_view(assessment: &Assessment) -> Value {
    json!({
        "support": assessment.support,
        "need": assessment.need,
        "headline": assessment.headline,
        "evidence": assessment.evidence,
    })
}

/// Non-informational reason codes, in the assessment's stable order.
fn blocker_codes(reasons: &[Reason]) -> Vec<&'static str> {
    let mut codes: Vec<_> = reasons
        .iter()
        .filter(|reason| reason.code.rank() < INFORMATIONAL_RANK)
        .map(|reason| reason.code.as_str())
        .collect();
    codes.dedup();
    codes
}

fn reason_view(reason: &Reason) -> Value {
    json!({
        "code": reason.code,
        "rank": reason.code.rank(),
        "subject": clean(&reason.subject),
        "inputs": clean_all(&reason.inputs),
        "evidence": clean_all(&reason.evidence),
        "next": reason.next,
    })
}

fn input_digests(token: &ReviewReadToken) -> Value {
    json!({
        "decisionEventHash": token.decision_event_hash,
        "observedRuns": clean_all(&token.observed_runs),
        "targetDigest": token.target_digest,
    })
}

/// Wide counters are decimal strings so the section stays within safe integers.
fn read_position(token: &ReviewReadToken) -> Value {
    json!({
        "reader": token.reader,
        "policy": token.policy,
        "generation": token.generation.to_string(),
        "appliedSeq": token.applied_seq.to_string(),
        "tokenDigest": token.digest,
    })
}

/// Legacy outcomes are reported beside the assessment and never replaced.
fn legacy_view(legacy: &LegacyReviewOutcome) -> Value {
    json!({
        "terminalVerdict": legacy.terminal_verdict,
        "completeFilterMember": legacy.complete_filter_member,
        "conflict": legacy.conflict,
        "sourceApplicability": legacy.source_applicability,
        "sarifCheckoutApplicability": legacy.sarif_checkout_applicability,
    })
}

/// Absolute paths name the operator's machine; they are withheld, never rewritten.
fn insert_path(view: &mut Value, key: &str, path: Option<&str>) {
    let (value, state) = match path {
        None => (Value::Null, "not_recorded"),
        Some(path) if is_absolute_like(path) => (Value::Null, "withheld"),
        Some(path) => (Value::String(clean(path)), "present"),
    };
    view[key] = value;
    view[format!("{key}State")] = json!(state);
}

fn is_absolute_like(path: &str) -> bool {
    path.starts_with(['/', '\\'])
        || has_drive_prefix(path)
        || std::path::Path::new(path).is_absolute()
}

fn has_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 1 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// The serde tag of an internally tagged value, so wire tokens match the
/// review-case envelope exactly.
pub(super) fn wire_tag<T: Serialize>(value: &T, tag: &str) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.get(tag).and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_else(|| "invalid".to_owned())
}

/// Strip control characters (including terminal escapes) from untrusted text.
pub(super) fn clean(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control()).collect()
}

fn clean_all(values: &[String]) -> Vec<String> {
    values.iter().map(|value| clean(value)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absolute_and_drive_paths_are_withheld() {
        for path in ["/home/a/src/x.rs", "\\\\share\\x.rs", "C:\\work\\x.rs"] {
            let mut view = json!({});
            insert_path(&mut view, "filePath", Some(path));
            assert_eq!(view["filePath"], Value::Null, "{path}");
            assert_eq!(view["filePathState"], "withheld", "{path}");
        }
        let mut view = json!({});
        insert_path(&mut view, "filePath", Some("src/x\u{1b}[31m.rs"));
        assert_eq!(view["filePath"], "src/x[31m.rs");
        assert_eq!(view["filePathState"], "present");
        insert_path(&mut view, "citedPath", None);
        assert_eq!(view["citedPathState"], "not_recorded");
    }
}
