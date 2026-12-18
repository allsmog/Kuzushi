//! Disposable v3 fixtures for assessment tests. Synthetic, offline data only.
use super::document::build_document;
use super::manifest::{read_manifest, Manifest};
use super::section::case_section;
use kuzushi_core::findings::assess_case::CASE_POLICY_VERSION;
use kuzushi_core::findings::{
    DismissReason, Finding, FindingStore, ReviewDecision, ReviewDecisionVerdict, Severity,
    TriageAuthor,
};
use kuzushi_core::workspace::review_case::{
    explain_review_case, ReviewCaseQuery, ReviewCaseResponse, ReviewCaseV1, ReviewTargetRequest,
};
use kuzushi_core::WorkspaceTarget;
use serde_json::Value;

/// Distinctive strings that must never leave the workspace in an assessment.
pub(super) const PRIVATE_RATIONALE: &str = "rationale-zq7 recorded zero data rows";
pub(super) const PRIVATE_ACTOR: &str = "actor-zq7";

pub(super) struct Fixture {
    pub(super) dir: tempfile::TempDir,
    pub(super) fingerprint: String,
}

/// A rejected finding observed in r17 that reappears in r18, so the case
/// carries a recorded decision, a later observation and a decision conflict.
pub(super) fn conflict_fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let store = open_store(&dir);
    store
        .record_run_started("r17", dir.path(), "completed")
        .unwrap();
    let finding = fixture_finding("empty.selection", "src/export.rs", 42);
    let id = store.insert_finding("r17", &finding).unwrap();
    store.append_user_review_decision(id, &rejection()).unwrap();
    store
        .record_run_started("r18", dir.path(), "completed")
        .unwrap();
    store.insert_finding("r18", &finding).unwrap();
    Fixture {
        dir,
        fingerprint: finding.fingerprint,
    }
}

/// Moves the projection position without touching the fixture case.
pub(super) fn add_unrelated_finding(fixture: &Fixture) {
    let store = open_store(&fixture.dir);
    store
        .record_run_started("r19", fixture.dir.path(), "completed")
        .unwrap();
    let other = fixture_finding("unrelated.rule", "src/other.rs", 7);
    store.insert_finding("r19", &other).unwrap();
}

fn open_store(dir: &tempfile::TempDir) -> FindingStore {
    let workspace = WorkspaceTarget::new(dir.path()).unwrap();
    FindingStore::open(workspace.findings_db_path()).unwrap()
}

fn fixture_finding(rule: &str, path: &str, line: u32) -> Finding {
    Finding::new_tool(
        "fixture",
        rule,
        path,
        line,
        None,
        Severity::High,
        "Synthetic fixture finding",
    )
}

fn rejection() -> ReviewDecision {
    ReviewDecision {
        verdict: ReviewDecisionVerdict::RejectedFalsePositive,
        author: TriageAuthor::Human,
        confidence: 1.0,
        rationale: PRIVATE_RATIONALE.into(),
        dismiss_reason: Some(DismissReason::FalsePositive),
        actor: Some(PRIVATE_ACTOR.into()),
    }
}

pub(super) fn named_r18() -> ReviewTargetRequest {
    ReviewTargetRequest::NamedRun {
        run_id: "r18".into(),
    }
}

pub(super) fn query(fixture: &Fixture, target: ReviewTargetRequest) -> ReviewCaseQuery {
    ReviewCaseQuery {
        target,
        ..ReviewCaseQuery::recorded(fixture.fingerprint.clone())
    }
}

pub(super) fn read(fixture: &Fixture, target: ReviewTargetRequest) -> ReviewCaseResponse {
    let workspace = WorkspaceTarget::new(fixture.dir.path()).unwrap();
    explain_review_case(&workspace, &query(fixture, target)).unwrap()
}

pub(super) fn case_of(response: &ReviewCaseResponse) -> ReviewCaseV1 {
    match response {
        ReviewCaseResponse::Case(case) => (**case).clone(),
        other => panic!("expected a case, got {other:?}"),
    }
}

/// A sealed assessment document over the given cases.
pub(super) fn sealed(cases: &[ReviewCaseV1]) -> Value {
    let sections = cases
        .iter()
        .map(|case| case_section(case).unwrap())
        .collect();
    build_document(CASE_POLICY_VERSION, sections, Vec::new()).unwrap()
}

pub(super) fn manifest(document: &Value) -> Manifest {
    read_manifest(&serde_json::to_vec(document).unwrap()).unwrap()
}

pub(super) fn reason_codes(reasons: &Value) -> Vec<String> {
    reasons
        .as_array()
        .unwrap()
        .iter()
        .map(|reason| reason["code"].as_str().unwrap().to_owned())
        .collect()
}
