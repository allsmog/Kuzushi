use kuzushi_core::findings::{DismissReason, ReviewDecision, ReviewDecisionVerdict, TriageAuthor};
use kuzushi_core::{Finding, FindingStore, Severity, WorkspaceTarget};
use std::path::Path;

pub fn fixture(root: &Path) -> String {
    let w = WorkspaceTarget::new(root).unwrap();
    let store = FindingStore::open(w.findings_db_path()).unwrap();
    store.record_run_started("r17", root, "completed").unwrap();
    let finding = Finding::new_tool(
        "fixture",
        "empty.selection",
        "src/export.rs",
        42,
        None,
        Severity::High,
        "Check empty selection",
    );
    let id = store.insert_finding("r17", &finding).unwrap();
    store
        .append_user_review_decision(
            id,
            &ReviewDecision {
                verdict: ReviewDecisionVerdict::RejectedFalsePositive,
                author: TriageAuthor::Human,
                confidence: 1.0,
                rationale: "O-17 recorded zero data rows".into(),
                dismiss_reason: Some(DismissReason::FalsePositive),
                actor: Some("reviewer".into()),
            },
        )
        .unwrap();
    let deferred = Finding::new_tool(
        "fixture",
        "later",
        "src/deferred.rs",
        1,
        None,
        Severity::Medium,
        "Deferred",
    );
    let later_id = store.insert_finding("r17", &deferred).unwrap();
    store
        .append_user_review_decision(
            later_id,
            &ReviewDecision {
                verdict: ReviewDecisionVerdict::Deferred,
                author: TriageAuthor::Human,
                confidence: 1.0,
                rationale: "Needs a later review".into(),
                dismiss_reason: None,
                actor: Some("reviewer".into()),
            },
        )
        .unwrap();
    let pending = Finding::new_tool(
        "fixture",
        "pending",
        "src/other.rs",
        8,
        None,
        Severity::Low,
        "Unreviewed",
    );
    store.insert_finding("r17", &pending).unwrap();
    store.record_run_started("r18", root, "completed").unwrap();
    store.insert_finding("r18", &finding).unwrap();
    finding.fingerprint
}
