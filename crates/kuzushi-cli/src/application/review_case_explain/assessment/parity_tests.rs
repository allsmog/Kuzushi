//! KZ-16 and KZ-17: on one frozen read position the review-case envelope,
//! the shared presenter (CLI plain output and the TUI detail pane), the
//! assessment JSON and its SARIF form agree on the case, input digests,
//! reasons and historical disposition. Stale or omitted checkout reads are
//! visible on every surface.
use super::digest::{case_digest, document_digest};
use super::sarif::{document_from_sarif, CASE_PROPERTY, LEGACY_CHECKOUT_PROPERTY, RUN_PROPERTY};
use super::test_support::*;
use super::{render_assessment, ReviewAssessmentFormat};
use crate::application::review_case_explain::{
    response_exit, review_explain_assessment_command, EXIT_REVIEW_REFRESH_REQUIRED,
    EXIT_REVIEW_UNAVAILABLE,
};
use crate::application::run_exit::RunCommandExit;
use kuzushi_core::findings::assess_case::CASE_POLICY_VERSION;
use kuzushi_core::workspace::review_case::{
    explain_review_case, present_review_case, ReviewCaseQuery, ReviewCaseResponse,
    ReviewTargetRequest,
};
use kuzushi_core::WorkspaceTarget;
use serde_json::Value;

fn render(response: &ReviewCaseResponse, reference: &str, format: ReviewAssessmentFormat) -> Value {
    let text = render_assessment(reference, CASE_POLICY_VERSION, response, format).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn exit_code(result: anyhow::Result<()>) -> Option<i32> {
    result
        .unwrap_err()
        .downcast_ref::<RunCommandExit>()
        .map(RunCommandExit::code)
}

#[test]
fn named_target_surfaces_agree_on_case_digests_reasons_and_disposition() {
    let fixture = conflict_fixture();
    let response = read(&fixture, named_r18());
    let envelope = serde_json::to_value(&response).unwrap();
    let presentation = present_review_case(&response);
    let plain = presentation.plain_lines().join("\n");
    let document = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Json,
    );
    let sarif = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Sarif,
    );
    let section = &document["cases"][0];
    let result = &sarif["runs"][0]["results"][0];

    // One case section, byte-for-byte identical in JSON and SARIF.
    assert_eq!(&result["properties"][CASE_PROPERTY], section);
    assert_eq!(section["caseId"], envelope["token"]["caseId"]);
    assert_eq!(
        section["subject"]["fingerprint"],
        envelope["subject"]["fingerprint"]
    );
    assert_eq!(
        result["fingerprints"]["kuzushi/v1"],
        envelope["subject"]["fingerprint"]
    );
    assert_eq!(result["ruleId"], envelope["subject"]["ruleId"]);

    // Input digests and the exact read position.
    let token = &envelope["token"];
    let inputs = &section["inputDigests"];
    assert_eq!(inputs["decisionEventHash"], token["decisionEventHash"]);
    assert_eq!(inputs["observedRuns"], token["observedRuns"]);
    assert_eq!(inputs["targetDigest"], token["targetDigest"]);
    assert_eq!(section["readPosition"]["tokenDigest"], token["digest"]);
    assert!(plain.contains(token["digest"].as_str().unwrap()), "{plain}");

    // Reasons in the same stable order on every surface.
    let codes = reason_codes(&section["reasons"]);
    assert_eq!(codes, reason_codes(&envelope["assessment"]["reasons"]));
    let presented: Vec<&str> = presentation.reasons.iter().map(|line| line.code).collect();
    assert_eq!(presented, codes);
    assert!(
        codes.iter().any(|code| code == "DECISION_CONFLICT"),
        "{codes:?}"
    );
    assert!(section["blockers"]
        .as_array()
        .unwrap()
        .contains(&Value::from("DECISION_CONFLICT")));

    // Historical disposition is the recorded endpoint.
    assert_eq!(
        section["disposition"]["verdict"],
        envelope["decision"]["value"]["verdict"]
    );
    assert_eq!(section["disposition"]["verdict"], "rejected_false_positive");
    assert!(plain.contains("rejected_false_positive"), "{plain}");

    // The named target and its source basis.
    assert_eq!(section["comparison"]["mode"], "named_run");
    assert_eq!(section["comparison"]["namedRun"]["runId"], "r18");
    assert_eq!(
        section["comparison"]["namedRun"]["snapshotHash"],
        envelope["target"]["namedRun"]["snapshotHash"]
    );
    assert_eq!(section["sourceBasis"]["observed"]["runId"], "r17");
    assert_eq!(section["sourceBasis"]["laterObservation"]["runId"], "r18");

    // The omitted checkout read is visible everywhere.
    assert_eq!(envelope["checkout"]["touched"], false);
    assert_eq!(section["checkout"]["state"], "unchecked");
    let message = result["message"]["text"].as_str().unwrap();
    assert!(message.contains("checkout unchecked"), "{message}");
    assert!(plain.contains("unchecked; checkout not read"), "{plain}");

    // The legacy SARIF property keeps its recorded value.
    assert_eq!(
        result["properties"][LEGACY_CHECKOUT_PROPERTY],
        envelope["legacy"]["sarifCheckoutApplicability"]
    );
}

#[test]
fn json_and_sarif_reproduce_the_same_document_and_case_digests() {
    let fixture = conflict_fixture();
    let response = read(&fixture, named_r18());
    let document = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Json,
    );
    let sarif = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Sarif,
    );
    let rebuilt = document_from_sarif(&sarif).unwrap();
    assert_eq!(rebuilt, document);
    assert_eq!(document_digest(&rebuilt).unwrap(), document["digest"]);
    let section = &document["cases"][0];
    assert_eq!(case_digest(section).unwrap(), section["caseDigest"]);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "none");
    assert!(sarif["runs"][0]["results"][0].get("suppressions").is_none());
}

#[test]
fn a_frozen_read_renders_identical_bytes_and_never_reads_the_checkout() {
    let fixture = conflict_fixture();
    let render_text = || {
        let response = read(&fixture, named_r18());
        let format = ReviewAssessmentFormat::Json;
        render_assessment(&fixture.fingerprint, CASE_POLICY_VERSION, &response, format).unwrap()
    };
    let before = render_text();
    assert_eq!(before, render_text());
    std::fs::create_dir_all(fixture.dir.path().join("src")).unwrap();
    std::fs::write(fixture.dir.path().join("src/export.rs"), "changed checkout").unwrap();
    assert_eq!(before, render_text());
}

#[test]
fn an_unrelated_write_moves_the_read_position_but_not_the_case_digest() {
    let fixture = conflict_fixture();
    let first = render(
        &read(&fixture, named_r18()),
        "F",
        ReviewAssessmentFormat::Json,
    );
    add_unrelated_finding(&fixture);
    let second = render(
        &read(&fixture, named_r18()),
        "F",
        ReviewAssessmentFormat::Json,
    );
    let (before, after) = (&first["cases"][0], &second["cases"][0]);
    assert_ne!(before["readPosition"], after["readPosition"]);
    assert_ne!(first["digest"], second["digest"]);
    assert_eq!(before["caseDigest"], after["caseDigest"]);
}

#[test]
fn a_stale_read_is_visible_on_every_surface() {
    let fixture = conflict_fixture();
    let first = case_of(&read(&fixture, named_r18()));
    add_unrelated_finding(&fixture);
    let workspace = WorkspaceTarget::new(fixture.dir.path()).unwrap();
    let stale_query = ReviewCaseQuery {
        expected: Some(first.token.clone()),
        ..query(&fixture, named_r18())
    };
    let response = explain_review_case(&workspace, &stale_query).unwrap();
    assert!(
        matches!(response, ReviewCaseResponse::Stale { .. }),
        "{response:?}"
    );

    let presentation = present_review_case(&response);
    assert_eq!(presentation.status, "stale");
    assert!(presentation.headline.contains("refresh required"));
    let document = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Json,
    );
    assert_eq!(document["status"], "stale");
    assert_eq!(document["cases"], Value::Array(Vec::new()));
    assert_eq!(document["unanswered"][0]["refreshRequired"], true);
    assert_eq!(document["population"]["unanswered"], 1);
    let sarif = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Sarif,
    );
    let run = &sarif["runs"][0];
    assert_eq!(run["results"], Value::Array(Vec::new()));
    assert_eq!(run["properties"][RUN_PROPERTY]["status"], "stale");
    assert_eq!(
        exit_code(response_exit(&response)),
        Some(EXIT_REVIEW_REFRESH_REQUIRED)
    );
}

#[test]
fn an_inspected_checkout_is_named_on_every_surface() {
    let fixture = conflict_fixture();
    let response = read(&fixture, ReviewTargetRequest::Checkout);
    let plain = present_review_case(&response).plain_lines().join("\n");
    let document = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Json,
    );
    let sarif = render(
        &response,
        &fixture.fingerprint,
        ReviewAssessmentFormat::Sarif,
    );
    assert_eq!(document["cases"][0]["checkout"]["state"], "inspected");
    assert_eq!(
        document["cases"][0]["checkout"]["comparedScope"],
        "cited_file_only"
    );
    let message = sarif["runs"][0]["results"][0]["message"]["text"]
        .as_str()
        .unwrap();
    assert!(message.contains("checkout inspected"), "{message}");
    assert!(plain.contains("explicitly inspected"), "{plain}");
}

#[test]
fn assessment_output_withholds_rationale_actor_and_absolute_paths() {
    let fixture = conflict_fixture();
    let mut case = case_of(&read(&fixture, named_r18()));
    case.subject.file_path = "/Users/someone/private/src/export.rs".into();
    let response = ReviewCaseResponse::Case(Box::new(case));
    for format in [ReviewAssessmentFormat::Json, ReviewAssessmentFormat::Sarif] {
        let text = render_assessment("F", CASE_POLICY_VERSION, &response, format).unwrap();
        for private in [PRIVATE_RATIONALE, PRIVATE_ACTOR, "/Users/someone"] {
            assert!(!text.contains(private), "{format:?} leaked {private}");
        }
    }
    let document = render(&response, "F", ReviewAssessmentFormat::Json);
    assert_eq!(document["cases"][0]["subject"]["filePathState"], "withheld");
    let sarif = render(&response, "F", ReviewAssessmentFormat::Sarif);
    assert!(sarif["runs"][0]["results"][0].get("locations").is_none());
}

#[test]
fn unanswered_reads_name_their_population_and_exit_unavailable() {
    let fixture = conflict_fixture();
    let response = ReviewCaseResponse::NotFound {
        reference: "F-9\u{1b}[2J".into(),
    };
    let document = render(&response, "F-9\u{1b}[2J", ReviewAssessmentFormat::Json);
    assert_eq!(document["status"], "not_found");
    assert_eq!(document["population"]["requested"], 1);
    assert_eq!(document["population"]["cases"], 0);
    assert_eq!(document["unanswered"][0]["reference"], "F-9[2J");
    assert_eq!(document_digest(&document).unwrap(), document["digest"]);
    let missing = review_explain_assessment_command(
        Some(fixture.dir.path().to_path_buf()),
        "F-9999".into(),
        ReviewTargetRequest::Recorded,
        ReviewAssessmentFormat::Sarif,
    );
    assert_eq!(exit_code(missing), Some(EXIT_REVIEW_UNAVAILABLE));
}

#[test]
fn explain_assessment_command_succeeds_without_writing_the_index() {
    let fixture = conflict_fixture();
    let index = WorkspaceTarget::new(fixture.dir.path())
        .unwrap()
        .findings_db_path();
    let before = std::fs::read(&index).unwrap();
    for format in [ReviewAssessmentFormat::Json, ReviewAssessmentFormat::Sarif] {
        review_explain_assessment_command(
            Some(fixture.dir.path().to_path_buf()),
            fixture.fingerprint.clone(),
            named_r18(),
            format,
        )
        .unwrap();
    }
    assert_eq!(before, std::fs::read(&index).unwrap());
}
