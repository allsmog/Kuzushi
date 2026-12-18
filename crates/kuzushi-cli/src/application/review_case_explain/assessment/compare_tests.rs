//! KZ-46: the offline comparison reproduces case digests and keeps changed,
//! failed, inconclusive, withheld, incomparable and missing outputs apart,
//! using only locally supplied manifests.
use super::compare::{compare_manifests, COMPARISON_SCHEMA};
use super::digest::{comparison_digest, document_digest};
use super::manifest::{read_manifest, ManifestError};
use super::sarif::sarif_log;
use super::test_support::*;
use super::{compare_assessment_command, EXIT_REVIEW_INTEGRITY};
use crate::application::review_case_explain::EXIT_REVIEW_UNAVAILABLE;
use crate::application::run_exit::RunCommandExit;
use kuzushi_core::findings::assess_case::ReviewNeed;
use kuzushi_core::findings::ReviewDecisionVerdict;
use kuzushi_core::workspace::review_case::{CaseAvailability, ReviewCaseV1};
use serde_json::{json, Value};

fn base_case() -> ReviewCaseV1 {
    let fixture = conflict_fixture();
    case_of(&read(&fixture, named_r18()))
}

fn second_case(case: &ReviewCaseV1) -> ReviewCaseV1 {
    let mut other = case.clone();
    other.token.case_id = format!("{}-b", case.token.case_id);
    other.subject.fingerprint = format!("{}-b", case.subject.fingerprint);
    other
}

fn compare(base: &Value, head: &Value) -> Value {
    compare_manifests(&manifest(base), &manifest(head)).unwrap()
}

fn entry<'a>(artifact: &'a Value, list: &str, case_id: &str) -> Option<&'a Value> {
    artifact[list]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["caseId"] == case_id)
}

fn codes(artifact: &Value, list: &str, case_id: &str) -> Vec<String> {
    entry(artifact, list, case_id)
        .map(|entry| reason_codes_of(&entry["codes"]))
        .unwrap_or_default()
}

fn reason_codes_of(codes: &Value) -> Vec<String> {
    serde_json::from_value(codes.clone()).unwrap()
}

#[test]
fn identical_manifests_reproduce_digests_and_only_report_head_state() {
    let case = base_case();
    let document = sealed(std::slice::from_ref(&case));
    let artifact = compare(&document, &document);
    let id = case.token.case_id.as_str();
    assert_eq!(artifact["schema"], COMPARISON_SCHEMA);
    assert_eq!(artifact["identical"], json!([id]));
    assert!(!codes(&artifact, "changed", id).contains(&"CASE_DIGEST_CHANGED".to_owned()));
    assert!(codes(&artifact, "failed", id).contains(&"DECISION_CONFLICT".to_owned()));
    assert_eq!(artifact["observationGaps"], json!([]));
    assert_eq!(artifact["incomparable"], json!([]));
    assert_eq!(artifact["base"]["documentDigest"], document["digest"]);
    assert_eq!(
        artifact["head"]["bytesSha256"],
        artifact["base"]["bytesSha256"]
    );
    assert_eq!(comparison_digest(&artifact).unwrap(), artifact["digest"]);
    assert_eq!(artifact, compare(&document, &document), "deterministic");
}

#[test]
fn a_changed_disposition_is_listed_as_changed_with_both_digests() {
    let case = base_case();
    let mut head = case.clone();
    if let CaseAvailability::Present(decision) = &mut head.decision {
        decision.verdict = ReviewDecisionVerdict::Confirmed;
    }
    let artifact = compare(&sealed(&[case.clone()]), &sealed(&[head]));
    let id = case.token.case_id.as_str();
    let changed = codes(&artifact, "changed", id);
    assert!(
        changed.contains(&"CASE_DIGEST_CHANGED".to_owned()),
        "{changed:?}"
    );
    assert!(
        changed.contains(&"DISPOSITION_CHANGED".to_owned()),
        "{changed:?}"
    );
    let listed = entry(&artifact, "changed", id).unwrap();
    assert_ne!(listed["baseDigest"], listed["headDigest"]);
    assert_eq!(artifact["identical"], json!([]));
}

#[test]
fn a_case_missing_from_head_is_an_observation_gap_never_a_fix() {
    let case = base_case();
    let artifact = compare(&sealed(&[case.clone()]), &sealed(&[]));
    let id = case.token.case_id.as_str();
    assert_eq!(
        codes(&artifact, "observationGaps", id),
        ["MISSING_FROM_HEAD"]
    );
    assert!(entry(&artifact, "observationGaps", id).unwrap()["headDigest"].is_null());
    for list in [
        "changed",
        "failed",
        "inconclusive",
        "withheld",
        "incomparable",
    ] {
        assert!(entry(&artifact, list, id).is_none(), "{list}");
    }
    let text = artifact.to_string();
    assert!(
        !text.contains("\"fixed\"") && !text.contains("resolved"),
        "{text}"
    );
}

#[test]
fn head_state_lists_are_independent() {
    let case = base_case();
    let mut head = case.clone();
    head.observed = CaseAvailability::Withheld;
    head.assessment.need = ReviewNeed::Unresolved;
    let artifact = compare(&sealed(&[case.clone()]), &sealed(&[head]));
    let id = case.token.case_id.as_str();
    let withheld = entry(&artifact, "withheld", id).unwrap();
    assert_eq!(reason_codes_of(&withheld["codes"]), ["WITHHELD"]);
    assert_eq!(withheld["inputs"], json!(["/sourceBasis/observed/state"]));
    assert!(codes(&artifact, "inconclusive", id).contains(&"NEED_UNRESOLVED".to_owned()));
    assert!(codes(&artifact, "failed", id).contains(&"DECISION_CONFLICT".to_owned()));
    assert!(codes(&artifact, "changed", id).contains(&"SOURCE_BASIS_CHANGED".to_owned()));
}

#[test]
fn policy_scope_workspace_and_unpaired_cases_are_incomparable() {
    let case = base_case();
    let id = case.token.case_id.as_str();
    let mut policy = case.clone();
    policy.assessment.policy = "kuzushi.case-policy/2".into();
    let artifact = compare(&sealed(&[case.clone()]), &sealed(&[policy]));
    assert_eq!(codes(&artifact, "incomparable", id), ["POLICY_CHANGED"]);
    assert!(entry(&artifact, "changed", id).is_none());

    let mut workspace = case.clone();
    workspace.token.workspace = "another-workspace".into();
    let artifact = compare(&sealed(&[case.clone()]), &sealed(&[workspace]));
    assert_eq!(codes(&artifact, "incomparable", id), ["WORKSPACE_MISMATCH"]);

    let artifact = compare(&sealed(&[]), &sealed(&[case.clone()]));
    assert_eq!(codes(&artifact, "incomparable", id), ["NO_BASE_CASE"]);
}

#[test]
fn a_resealed_case_whose_digest_does_not_reproduce_fails() {
    let case = base_case();
    let id = case.token.case_id.as_str();
    let base = sealed(&[case.clone()]);
    let mut head = base.clone();
    head["cases"][0]["disposition"]["verdict"] = json!("confirmed");
    head["digest"] = json!(document_digest(&head).unwrap());
    let artifact = compare(&base, &head);
    assert!(codes(&artifact, "failed", id).contains(&"HEAD_DIGEST_MISMATCH".to_owned()));
    assert!(codes(&artifact, "incomparable", id).contains(&"HEAD_DIGEST_MISMATCH".to_owned()));
}

#[test]
fn manifests_are_read_strictly() {
    let document = sealed(&[base_case()]);
    let mut tampered = document.clone();
    tampered["status"] = json!("edited");
    let bytes = serde_json::to_vec(&tampered).unwrap();
    assert!(matches!(
        read_manifest(&bytes),
        Err(ManifestError::Integrity(_))
    ));

    let invalid = |bytes: &[u8]| matches!(read_manifest(bytes), Err(ManifestError::Invalid(_)));
    assert!(invalid(br#"{"schema":"a","schema":"b"}"#));
    assert!(invalid(
        br#"{"schema":"kuzushi.review-assessment/1","n":1.5}"#
    ));
    assert!(invalid(br#"{"schema":"kuzushi.review-assessment/9"}"#));
    let case = base_case();
    let duplicate = sealed(&[case.clone(), case]);
    assert!(invalid(&serde_json::to_vec(&duplicate).unwrap()));
}

#[test]
fn sarif_and_json_manifests_are_interchangeable() {
    let document = sealed(&[base_case()]);
    let sarif = sarif_log(&document);
    let from_sarif = manifest(&sarif);
    assert_eq!(from_sarif.format, "sarif");
    assert_eq!(from_sarif.document, document);
    let artifact = compare_manifests(&manifest(&document), &from_sarif).unwrap();
    assert_eq!(artifact["identical"].as_array().unwrap().len(), 1);
    assert_eq!(
        artifact["base"]["documentDigest"],
        artifact["head"]["documentDigest"]
    );
    assert_ne!(
        artifact["base"]["bytesSha256"],
        artifact["head"]["bytesSha256"]
    );
}

#[test]
fn list_contents_do_not_depend_on_case_order() {
    let case = base_case();
    let other = second_case(&case);
    let forward = sealed(&[case.clone(), other.clone()]);
    let reverse = sealed(&[other, case]);
    let left = compare(&forward, &reverse);
    let right = compare(&forward, &forward);
    for list in ["identical", "changed", "failed", "inconclusive", "withheld"] {
        assert_eq!(left[list], right[list], "{list}");
    }
    assert_eq!(left["identical"].as_array().unwrap().len(), 2);
}

#[test]
fn compare_command_writes_a_new_file_and_maps_exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    let document = sealed(&[base_case()]);
    let base = dir.path().join("base.json");
    std::fs::write(&base, serde_json::to_vec(&document).unwrap()).unwrap();
    let out = dir.path().join("comparison.json");
    compare_assessment_command(&base, &base, Some(out.as_path())).unwrap();
    let written: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(comparison_digest(&written).unwrap(), written["digest"]);
    let again = compare_assessment_command(&base, &base, Some(out.as_path()));
    assert!(again.is_err(), "an existing artifact is never overwritten");

    let code = |result: anyhow::Result<()>| {
        result
            .unwrap_err()
            .downcast_ref::<RunCommandExit>()
            .map(RunCommandExit::code)
    };
    let mut tampered = document.clone();
    tampered["policy"] = json!("edited");
    let edited = dir.path().join("edited.json");
    std::fs::write(&edited, serde_json::to_vec(&tampered).unwrap()).unwrap();
    let integrity = compare_assessment_command(&base, &edited, None);
    assert_eq!(code(integrity), Some(EXIT_REVIEW_INTEGRITY));
    let missing = compare_assessment_command(&dir.path().join("absent.json"), &base, None);
    assert_eq!(code(missing), Some(EXIT_REVIEW_UNAVAILABLE));
    let directory = compare_assessment_command(dir.path(), &base, None);
    assert_eq!(code(directory), Some(EXIT_REVIEW_UNAVAILABLE));
}
