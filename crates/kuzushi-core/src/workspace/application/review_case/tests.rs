//! Recorded review-case workflow on real v3 stores built from benign
//! synthetic findings. Proves read isolation, legacy parity, stale-token
//! handling, named index diagnostics (missing, unsupported, lagging),
//! reviewer-capture binding, external run-summary drift and that only an
//! explicit request reads checkout bytes.
use super::super::super::domain::{
    WorkspaceExportCompleteness, WorkspaceExportFormat, WorkspaceExportOptions,
};
use super::*;
use crate::content_store::{object_hash, ObjectKind};
use crate::findings::assess_case::{Alignment, RecordedSourceStatus, ReviewNeed};
use crate::findings::{
    ReviewCapturedFile, ReviewCapturedFileState, ReviewDecision, ReviewDecisionVerdict,
    ReviewSourceCapture, Severity, TriageAuthor,
};
use std::collections::BTreeMap;
use std::path::Path;

fn synthetic_finding(rule: &str) -> Finding {
    Finding::new_tool(
        "semgrep",
        rule,
        "src/export.rs",
        42,
        None,
        Severity::High,
        "Synthetic export fixture finding",
    )
}

fn decide(store: &FindingStore, id: i64, verdict: ReviewDecisionVerdict) {
    store
        .append_user_review_decision(
            id,
            &ReviewDecision {
                verdict,
                author: TriageAuthor::Human,
                confidence: 1.0,
                rationale: "synthetic rationale\u{1b}[31m".into(),
                dismiss_reason: None,
                actor: Some("operator".into()),
            },
        )
        .unwrap();
}

struct Fixture {
    _root: tempfile::TempDir,
    workspace: WorkspaceTarget,
    fingerprint: String,
}

fn fixture(verdict: Option<ReviewDecisionVerdict>, reobserve: bool) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let workspace = WorkspaceTarget::new(root.path()).unwrap();
    let store = FindingStore::open(workspace.findings_db_path()).unwrap();
    store
        .record_run_started("run-a", root.path(), "completed")
        .unwrap();
    let finding = synthetic_finding("synthetic.empty-export");
    let id = store.insert_finding("run-a", &finding).unwrap();
    if let Some(verdict) = verdict {
        decide(&store, id, verdict);
    }
    if reobserve {
        store
            .record_run_started("run-b", root.path(), "completed")
            .unwrap();
        store.insert_finding("run-b", &finding).unwrap();
    }
    Fixture {
        _root: root,
        workspace,
        fingerprint: finding.fingerprint,
    }
}

fn explain(fixture: &Fixture, target: ReviewTargetRequest) -> ReviewCaseResponse {
    let query = ReviewCaseQuery {
        target,
        ..ReviewCaseQuery::recorded(fixture.fingerprint.clone())
    };
    explain_review_case(&fixture.workspace, &query).unwrap()
}

fn case(response: ReviewCaseResponse) -> ReviewCaseV1 {
    match response {
        ReviewCaseResponse::Case(case) => *case,
        other => panic!("expected a case, got {other:?}"),
    }
}

/// Every persisted byte under `.kuzushi`, excluding SQLite shared-memory
/// index files that readers may map without changing durable state.
fn state_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    collect_files(&root.join(".kuzushi"), root, &mut files);
    files
}

fn collect_files(dir: &Path, root: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, root, files);
        } else if !path.to_string_lossy().ends_with("-shm") {
            let key = path.strip_prefix(root).unwrap().display().to_string();
            files.insert(key, std::fs::read(&path).unwrap());
        }
    }
}

#[test]
fn absent_workspace_is_empty_and_missing_index_is_a_diagnostic() {
    let root = tempfile::tempdir().unwrap();
    let workspace = WorkspaceTarget::new(root.path()).unwrap();
    let query = ReviewCaseQuery::recorded("F-0001");
    assert_eq!(
        explain_review_case(&workspace, &query).unwrap(),
        ReviewCaseResponse::NoRecordedInvestigation
    );
    assert!(
        !root.path().join(".kuzushi").exists(),
        "a read never initializes"
    );

    std::fs::create_dir_all(workspace.state_dir()).unwrap();
    let response = explain_review_case(&workspace, &query).unwrap();
    assert!(matches!(
        response,
        ReviewCaseResponse::Unavailable {
            code: ReasonCode::IndexUnavailable,
            ..
        }
    ));
    assert!(!workspace.findings_db_path().exists(), "no repair on read");
}

#[test]
fn recorded_explanation_reads_v3_without_writes_or_checkout_access() {
    let fixture = fixture(Some(ReviewDecisionVerdict::RejectedFalsePositive), false);
    let before = state_bytes(fixture.workspace.root());
    let case = case(explain(&fixture, ReviewTargetRequest::Recorded));
    assert_eq!(
        before,
        state_bytes(fixture.workspace.root()),
        "explain wrote state"
    );

    let decision = case.decision.present().expect("decision");
    assert_eq!(
        decision.verdict,
        ReviewDecisionVerdict::RejectedFalsePositive
    );
    assert!(decision.event_hash.is_some());
    assert_eq!(decision.origin, "selected_finding");
    assert_eq!(case.observed.present().unwrap().run_id, "run-a");
    assert_eq!(case.later_observation, CaseAvailability::NotRecorded);
    assert_eq!(case.reviewed, CaseAvailability::NotRecorded);
    assert!(!case.checkout.touched);
    assert_eq!(case.checkout.compared_scope, "none");
    assert_eq!(case.assessment.alignment, Alignment::Unchecked);
    assert_eq!(case.assessment.checkout, Alignment::Unchecked);
    assert_eq!(
        case.assessment.recorded_source,
        RecordedSourceStatus::LatestObservation
    );
    assert_eq!(case.assessment.need, ReviewNeed::NoNewBlocker);
    assert_eq!(
        case.assessment.headline,
        Some(ReasonCode::NoTargetRequested)
    );
    assert!(case
        .assessment
        .reasons
        .iter()
        .any(|reason| reason.code == ReasonCode::ObservationOnly));
    assert_eq!(case.legacy.sarif_checkout_applicability, "not_assessed");
    assert_eq!(case.schema, REVIEW_CASE_SCHEMA);
}

#[test]
fn legacy_outcomes_match_report_completion_and_the_complete_filter() {
    for (verdict, reobserve) in [
        (Some(ReviewDecisionVerdict::Confirmed), false),
        (Some(ReviewDecisionVerdict::Deferred), false),
        (Some(ReviewDecisionVerdict::Confirmed), true),
        (None, false),
    ] {
        let fixture = fixture(verdict, reobserve);
        let case = case(explain(&fixture, ReviewTargetRequest::Recorded));
        let store = FindingStore::open_read_only(fixture.workspace.findings_db_path()).unwrap();
        let findings = store.list_all_findings().unwrap();
        let completion = super::super::export_workspace_findings::review_completion_for_findings(
            &fixture.workspace,
            &store,
            &findings,
        )
        .unwrap();
        let legacy_source = completion.source_applicabilities.values().next().copied();
        assert_eq!(
            case.legacy.source_applicability, legacy_source,
            "{verdict:?}"
        );
        drop(store);
        assert_eq!(
            case.legacy.complete_filter_member,
            exported_complete_count(&fixture.workspace) == 1,
            "{verdict:?} reobserve={reobserve}"
        );
    }
}

fn exported_complete_count(workspace: &WorkspaceTarget) -> usize {
    let output = workspace.root().join("complete.json");
    let options = WorkspaceExportOptions::new(Some(WorkspaceExportFormat::Json))
        .with_completeness(WorkspaceExportCompleteness::Complete);
    let _ = super::super::export_workspace_findings_with_options(workspace, &output, &options);
    std::fs::read(&output)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| value["findings"].as_array().map(Vec::len))
        .unwrap_or(0)
}

#[test]
fn deferred_is_complete_for_legacy_but_never_favorable() {
    let case = case(explain(
        &fixture(Some(ReviewDecisionVerdict::Deferred), false),
        ReviewTargetRequest::Recorded,
    ));
    assert!(case.legacy.terminal_verdict);
    assert_eq!(case.assessment.need, ReviewNeed::Unresolved);
    assert_eq!(case.assessment.headline, Some(ReasonCode::DecisionDeferred));
}

#[test]
fn unreviewed_finding_is_never_inferred_rejected_or_approved() {
    let case = case(explain(
        &fixture(None, false),
        ReviewTargetRequest::Recorded,
    ));
    assert_eq!(case.decision, CaseAvailability::NotRecorded);
    assert!(!case.legacy.complete_filter_member);
    assert_eq!(case.assessment.need, ReviewNeed::Unresolved);
    assert_eq!(case.assessment.headline, Some(ReasonCode::Unreviewed));
}

#[test]
fn later_observation_without_recorded_revisions_stays_unverified() {
    let case = case(explain(
        &fixture(Some(ReviewDecisionVerdict::Confirmed), true),
        ReviewTargetRequest::Recorded,
    ));
    let later = case.later_observation.present().expect("later observation");
    assert_eq!(later.run_id, "run-b");
    assert_ne!(
        case.assessment.need,
        ReviewNeed::NoNewBlocker,
        "an unverified later source never inherits the old decision"
    );
}

#[test]
fn unknown_reference_is_not_found_and_reads_nothing_else() {
    let fixture = fixture(None, false);
    let query = ReviewCaseQuery::recorded("ffffffffffffffffffff-not-a-finding");
    let response = explain_review_case(&fixture.workspace, &query).unwrap();
    assert!(matches!(
        response,
        ReviewCaseResponse::NotFound { .. } | ReviewCaseResponse::Unavailable { .. }
    ));
}

#[test]
fn stale_expected_token_returns_a_typed_stale_response() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), false);
    let first = case(explain(&fixture, ReviewTargetRequest::Recorded));
    let query = ReviewCaseQuery {
        expected: Some(first.token.clone()),
        ..ReviewCaseQuery::recorded(fixture.fingerprint.clone())
    };
    assert!(matches!(
        explain_review_case(&fixture.workspace, &query).unwrap(),
        ReviewCaseResponse::Case(_)
    ));

    let store = FindingStore::open(fixture.workspace.findings_db_path()).unwrap();
    let id = store.list_all_findings().unwrap()[0].id.unwrap();
    decide(&store, id, ReviewDecisionVerdict::Deferred);
    drop(store);
    assert!(matches!(
        explain_review_case(&fixture.workspace, &query).unwrap(),
        ReviewCaseResponse::Stale { .. }
    ));
}

#[test]
fn repeated_reads_give_identical_cases_and_forged_tokens_never_match() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), true);
    let first = case(explain(&fixture, ReviewTargetRequest::Recorded));
    let second = case(explain(&fixture, ReviewTargetRequest::Recorded));
    assert_eq!(first, second);
    assert!(first.token.is_well_formed());
    let mut forged = first.token.clone();
    forged.applied_seq += 1;
    assert!(!forged.is_well_formed());
    assert!(!forged.same_read(&first.token));
}

#[test]
fn unresolvable_named_run_is_a_scope_mismatch_not_a_match() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), false);
    let case = case(explain(
        &fixture,
        ReviewTargetRequest::NamedRun {
            run_id: "run-missing".into(),
        },
    ));
    assert_eq!(case.target.mode, CaseTargetMode::NamedRun);
    assert_eq!(case.assessment.alignment, Alignment::Unknown);
    assert!(case
        .assessment
        .reasons
        .iter()
        .any(|reason| reason.code == ReasonCode::ScopeMismatch));
    assert!(!case.checkout.touched);
}

#[test]
fn explicit_checkout_without_capture_is_touched_but_unknown() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), false);
    let case = case(explain(&fixture, ReviewTargetRequest::Checkout));
    assert!(case.checkout.touched);
    assert_eq!(case.checkout.compared_scope, "cited_file_only");
    assert_eq!(case.assessment.checkout, Alignment::Unknown);
    assert_eq!(case.assessment.alignment, Alignment::Unchecked);
}

fn capture_of(workspace: &WorkspaceTarget, bytes: &[u8]) -> ReviewSourceCapture {
    ReviewSourceCapture {
        schema_version: 1,
        target_identity: crate::workflow_attempts::canonical_target_identity(workspace.root()),
        finding_id: 1,
        stable_fp: "synthetic".into(),
        read_watermark: 1,
        snapshot_hash: "snapshot".into(),
        tree_hash: "tree".into(),
        source_git: None,
        captured_at: "2026-12-17T00:00:00Z".into(),
        cited_file: Some(ReviewCapturedFile {
            path: "src/export.rs".into(),
            state: ReviewCapturedFileState::Captured,
            blob_hash: Some(object_hash(ObjectKind::Blob, bytes)),
            byte_count: Some(bytes.len() as u64),
        }),
    }
}

#[test]
fn checkout_inspection_detects_change_and_never_claims_an_exact_tree() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("src")).unwrap();
    std::fs::write(root.path().join("src/export.rs"), b"export(first_row)\n").unwrap();
    let workspace = WorkspaceTarget::new(root.path()).unwrap();
    let policy = crate::findings::assess_case::CasePolicy::v1();
    let facts = |checkout| crate::findings::assess_case::CaseFacts {
        decision: None,
        recorded_source: RecordedSourceStatus::NoDecision,
        target: TargetComparison::NotRequested,
        checkout,
        question: None,
        evidence: Vec::new(),
    };

    let changed = compare::checkout_comparison(
        &workspace,
        Some(&capture_of(&workspace, b"export(selection_default())\n")),
    );
    assert_eq!(
        assess_case(&facts(changed), &policy).checkout,
        Alignment::Changed
    );

    let same = compare::checkout_comparison(
        &workspace,
        Some(&capture_of(&workspace, b"export(first_row)\n")),
    );
    assert_eq!(
        assess_case(&facts(same), &policy).checkout,
        Alignment::Unknown
    );

    std::fs::remove_file(root.path().join("src/export.rs")).unwrap();
    let missing = compare::checkout_comparison(
        &workspace,
        Some(&capture_of(&workspace, b"export(first_row)\n")),
    );
    assert_eq!(
        assess_case(&facts(missing), &policy).checkout,
        Alignment::Unknown
    );
}

fn unavailable_case(response: ReviewCaseResponse) -> (ReasonCode, String) {
    match response {
        ReviewCaseResponse::Unavailable { code, detail } => (code, detail),
        other => panic!("expected a named diagnostic, got {other:?}"),
    }
}

/// Benign synthetic segment placed after every real one, so its line is the
/// log head. Only `seq` is meaningful to the lag witness.
fn append_log_head(workspace: &WorkspaceTarget, body: &str) -> std::path::PathBuf {
    let path = workspace.event_log_dir().join("events-999999.jsonl");
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn lagging_projection_names_its_last_trustworthy_position_without_repair() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), false);
    let healthy = case(explain(&fixture, ReviewTargetRequest::Recorded));
    let head = append_log_head(&fixture.workspace, "{\"seq\":4000000000}\n");
    let before = state_bytes(fixture.workspace.root());

    let (code, detail) = unavailable_case(explain(&fixture, ReviewTargetRequest::Recorded));
    assert_eq!(code, ReasonCode::ProjectionBehind);
    assert!(
        detail.contains(&format!("applied seq {}", healthy.token.applied_seq)),
        "{detail}"
    );
    assert!(detail.contains("event log head 4000000000"), "{detail}");
    assert_eq!(before, state_bytes(fixture.workspace.root()), "no replay");

    std::fs::remove_file(head).unwrap();
    assert_eq!(
        case(explain(&fixture, ReviewTargetRequest::Recorded)),
        healthy
    );
}

#[test]
fn unreadable_log_head_is_a_diagnostic_not_an_unverified_case() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), false);
    append_log_head(&fixture.workspace, "synthetic text that is not an event\n");
    let (code, detail) = unavailable_case(explain(&fixture, ReviewTargetRequest::Recorded));
    assert_eq!(code, ReasonCode::IndexUnavailable);
    assert!(detail.contains("event log"), "{detail}");
}

#[test]
fn unsupported_index_bytes_are_a_diagnostic_never_an_empty_workspace() {
    let root = tempfile::tempdir().unwrap();
    let workspace = WorkspaceTarget::new(root.path()).unwrap();
    std::fs::create_dir_all(workspace.findings_db_path().parent().unwrap()).unwrap();
    std::fs::write(workspace.findings_db_path(), b"synthetic non-index bytes").unwrap();
    let before = state_bytes(root.path());

    let response = explain_review_case(&workspace, &ReviewCaseQuery::recorded("F-0001")).unwrap();
    let (code, detail) = unavailable_case(response);
    assert_eq!(code, ReasonCode::IndexUnavailable);
    assert!(detail.starts_with("findings index"), "{detail}");
    assert_eq!(
        before,
        state_bytes(root.path()),
        "never migrated or repaired"
    );
}

#[test]
fn token_binds_reader_version_subject_identity_and_recorded_basis() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), true);
    let case = case(explain(&fixture, ReviewTargetRequest::Recorded));
    assert_eq!(case.token.reader, REVIEW_CASE_READER_VERSION);
    assert_eq!(case.token.subject_identity, case.subject.identity_id);
    assert_eq!(case.token.case_id, case.subject.stable_fp);
    assert!(!case.token.basis_digest.is_empty());
    assert_eq!(case.token.observed_runs, ["run-a", "run-b"]);
}

fn record_revision(workspace: &WorkspaceTarget, run: &str, digit: char, dirty: bool) {
    let mut summary = crate::RunSummary::running(
        run,
        "synthetic:scan",
        None,
        workspace.root().display().to_string(),
    );
    summary.target_git = Some(crate::RunTargetGitMetadata {
        sha: digit.to_string().repeat(40),
        branch: Some("main".into()),
        dirty,
    });
    crate::write_run_summary(workspace.root(), &summary.complete()).unwrap();
}

/// Out-of-band edit of a recorded run summary. The run writer preserves the
/// first recorded revision, so this simulates an external object change.
fn rewrite_recorded_sha(workspace: &WorkspaceTarget, run: &str, digit: char) {
    let path = workspace
        .state_dir()
        .join("runs")
        .join(run)
        .join("run.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    value["targetGit"]["sha"] = serde_json::Value::String(digit.to_string().repeat(40));
    std::fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

fn has_reason(case: &ReviewCaseV1, code: ReasonCode) -> bool {
    case.assessment
        .reasons
        .iter()
        .any(|reason| reason.code == code)
}

#[test]
fn named_run_with_recorded_revisions_is_bound_and_never_exact() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), true);
    record_revision(&fixture.workspace, "run-a", 'a', false);
    record_revision(&fixture.workspace, "run-b", 'a', false);
    let named = || ReviewTargetRequest::NamedRun {
        run_id: "run-b".into(),
    };
    let case = case(explain(&fixture, named()));
    assert!(matches!(
        case.target.comparison,
        TargetComparison::Compared(_)
    ));
    assert!(!has_reason(&case, ReasonCode::ScopeMismatch));
    assert!(has_reason(&case, ReasonCode::InputMissing), "no manifest");
    assert_eq!(case.assessment.alignment, Alignment::Unknown);
    assert!(!case.checkout.touched);
}

#[test]
fn recorded_run_summary_change_between_requests_invalidates_the_token() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), true);
    record_revision(&fixture.workspace, "run-a", 'a', false);
    record_revision(&fixture.workspace, "run-b", 'a', false);
    let request = ReviewTargetRequest::NamedRun {
        run_id: "run-b".into(),
    };
    let first = case(explain(&fixture, request.clone()));

    rewrite_recorded_sha(&fixture.workspace, "run-b", 'b');
    let query = ReviewCaseQuery {
        target: request.clone(),
        expected: Some(first.token.clone()),
        ..ReviewCaseQuery::recorded(fixture.fingerprint.clone())
    };
    assert!(matches!(
        explain_review_case(&fixture.workspace, &query).unwrap(),
        ReviewCaseResponse::Stale { .. }
    ));
    let changed = case(explain(&fixture, request));
    assert_eq!(changed.token.applied_seq, first.token.applied_seq);
    assert_ne!(changed.token.basis_digest, first.token.basis_digest);
    assert_eq!(changed.assessment.alignment, Alignment::Changed);
    assert!(has_reason(&changed, ReasonCode::SourceChanged));
}

#[test]
fn reviewer_capture_must_bind_to_its_exact_decision() {
    use super::hydrate::{capture_binding, CaptureAnchor, CaptureBinding};
    let root = tempfile::tempdir().unwrap();
    let workspace = WorkspaceTarget::new(root.path()).unwrap();
    let capture = ReviewSourceCapture {
        stable_fp: "stable-a".into(),
        read_watermark: 7,
        ..capture_of(&workspace, b"export(first_row)\n")
    };
    let anchor = CaptureAnchor {
        target_identity: capture.target_identity.clone(),
        finding_id: capture.finding_id,
        stable_fp: Some("stable-a".into()),
        read_watermark: Some(7),
    };
    assert_eq!(
        capture_binding(&capture, Some(&anchor)),
        CaptureBinding::Bound
    );
    let legacy_watermark = CaptureAnchor {
        read_watermark: None,
        ..anchor.clone()
    };
    assert_eq!(
        capture_binding(&capture, Some(&legacy_watermark)),
        CaptureBinding::Bound
    );
    for unbound in [
        CaptureAnchor {
            target_identity: "another-target".into(),
            ..anchor.clone()
        },
        CaptureAnchor {
            finding_id: capture.finding_id + 1,
            ..anchor.clone()
        },
        CaptureAnchor {
            stable_fp: Some("another-generation".into()),
            ..anchor.clone()
        },
        CaptureAnchor {
            stable_fp: None,
            ..anchor.clone()
        },
        CaptureAnchor {
            read_watermark: Some(8),
            ..anchor.clone()
        },
    ] {
        assert_eq!(
            capture_binding(&capture, Some(&unbound)),
            CaptureBinding::Unbound,
            "{unbound:?}"
        );
    }
    assert_eq!(capture_binding(&capture, None), CaptureBinding::Unbound);
    let future = ReviewSourceCapture {
        schema_version: 2,
        ..capture.clone()
    };
    assert_eq!(
        capture_binding(&future, Some(&anchor)),
        CaptureBinding::UnsupportedVersion
    );
}

#[test]
fn checkout_presentation_names_the_checkout_not_a_named_run() {
    let fixture = fixture(Some(ReviewDecisionVerdict::Confirmed), false);
    let mut case = case(explain(&fixture, ReviewTargetRequest::Checkout));
    case.target.comparison = compare::checkout_comparison(
        &fixture.workspace,
        Some(&capture_of(&fixture.workspace, b"export(first_row)\n")),
    );
    let lines = present_review_case(&ReviewCaseResponse::Case(Box::new(case))).plain_lines();
    let target = lines
        .iter()
        .find(|line| line.starts_with("Target"))
        .unwrap();
    assert!(target.contains("explicit checkout"), "{target}");
    assert!(!target.contains("named run"), "{target}");
}

#[test]
fn presenter_leads_with_subject_target_need_and_next_and_strips_controls() {
    let case = case(explain(
        &fixture(Some(ReviewDecisionVerdict::Confirmed), false),
        ReviewTargetRequest::Recorded,
    ));
    let presentation = present_review_case(&ReviewCaseResponse::Case(Box::new(case)));
    let lines = presentation.plain_lines();
    assert!(lines[0].contains("synthetic.empty-export"), "{lines:#?}");
    assert!(lines[1].starts_with("Target"), "{lines:#?}");
    assert!(lines[2].starts_with("Need"), "{lines:#?}");
    assert!(lines[3].starts_with("Next"), "{lines:#?}");
    assert!(lines.iter().all(|line| !line.contains('\u{1b}')));
    assert!(lines
        .iter()
        .any(|line| line.contains("unchecked; checkout not read")));
    assert!(lines
        .iter()
        .any(|line| line.contains("NO_TARGET_REQUESTED")));
}
