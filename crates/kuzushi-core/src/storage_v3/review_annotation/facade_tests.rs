//! Public facade: version-pinned confirmation, subject-spoofing guards at the
//! application boundary, the disabled public writer, and verified-only reads.
use super::facade::{append_confirmed, confirmation_code, list_for_workspace, plan_for_workspace};
use super::test_support::*;
use super::*;

fn draft(request_id: &str, subject_fp: &str) -> ReviewAnnotationDraft {
    ReviewAnnotationDraft {
        request_id: request_id.to_string(),
        actor: REVIEWER.to_string(),
        kind: ReviewAnnotationKind::Caveat,
        body: "Reachable only behind the admin gate; keep severity as recorded.".to_string(),
        subject_fp: subject_fp.to_string(),
        related_fps: Vec::new(),
        attachment: None,
    }
}

fn confirmed(fx: &Fixture, draft: &ReviewAnnotationDraft) -> ReviewAnnotationConfirmation {
    plan_for_workspace(&fx.workspace, draft)
        .unwrap()
        .confirmation()
        .expect("a valid draft on current findings is confirmable")
}

fn reason(result: ReviewAnnotationResult) -> &'static str {
    match result {
        ReviewAnnotationResult::Rejected { reason_code, .. } => reason_code,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

fn accepted_receipt(result: ReviewAnnotationResult) -> ReviewAnnotationReceipt {
    match result {
        ReviewAnnotationResult::Accepted(receipt) => receipt,
        other => panic!("expected acceptance, got {other:?}"),
    }
}

#[test]
fn plan_pins_current_versions_and_reports_build_policy() {
    let fx = Fixture::new();
    let observed = fx.observe(SUBJECT_FP, "obs3_first");

    let plan = plan_review_annotation(&fx.target(), &draft("req-plan-0001", SUBJECT_FP)).unwrap();

    assert_eq!(plan.workspace_id, fx.workspace.workspace_id());
    assert_eq!(plan.basis_seq, observed.committed_seq);
    assert_eq!(plan.pins.len(), 1);
    assert_eq!(plan.pins[0].stable_fp, SUBJECT_FP);
    assert_eq!(plan.pins[0].version_seq, observed.committed_seq);
    assert!(plan.unpinnable.is_empty());
    assert!(plan.draft_problem.is_none());
    assert!(plan.confirmation_code.is_some());
    assert_eq!(
        plan.writes_enabled,
        cfg!(feature = "review-annotation-writes")
    );
    assert!(!plan
        .write_blockers
        .contains(&"writer-lock-wait-is-unbounded-after-probe"));
    assert_eq!(
        plan.write_blockers
            .contains(&"annotation-writes-not-compiled"),
        !cfg!(feature = "review-annotation-writes")
    );
}

#[test]
fn plan_withholds_confirmation_for_missing_findings_and_bad_drafts() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");

    let missing = plan_for_workspace(&fx.workspace, &draft("req-plan-0002", "fp3_absent")).unwrap();
    assert_eq!(missing.unpinnable[0].reason, "missing");
    assert!(missing.confirmation().is_none());

    let mut empty_body = draft("req-plan-0003", SUBJECT_FP);
    empty_body.body = "   ".to_string();
    let invalid = plan_for_workspace(&fx.workspace, &empty_body).unwrap();
    assert!(invalid.draft_problem.is_some());
    assert!(invalid.confirmation().is_none());
}

#[test]
#[cfg(not(feature = "review-annotation-writes"))]
fn public_append_is_disabled_and_touches_no_storage() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let draft = draft("req-public-001", SUBJECT_FP);
    let confirmation = confirmed(&fx, &draft);
    let head = fx.head_seq();

    let result = append_confirmed_review_annotation(&fx.target(), &draft, &confirmation).unwrap();

    assert_eq!(reason(result), "live-surface-blocked");
    assert_eq!(fx.head_seq(), head);
    assert_eq!(fx.logged_annotations(), 0);
}

#[test]
fn public_append_on_an_empty_workspace_creates_nothing() {
    let fx = Fixture::new();
    let draft = draft("req-public-002", SUBJECT_FP);
    let confirmation = ReviewAnnotationConfirmation {
        basis_seq: 1,
        pins: vec![PinnedFinding {
            stable_fp: SUBJECT_FP.to_string(),
            version_seq: 1,
            observation_hash: None,
        }],
        confirmation_code: "0".repeat(64),
    };

    let result = append_confirmed_review_annotation(&fx.target(), &draft, &confirmation).unwrap();

    assert_eq!(
        reason(result),
        if cfg!(feature = "review-annotation-writes") {
            "confirmation-mismatch"
        } else {
            "live-surface-blocked"
        }
    );
    assert!(!fx.workspace.log_dir().exists());
    assert!(!fx.workspace.projection_path().exists());
    assert!(!fx.workspace.objects_dir().exists());
}

#[test]
fn confirmed_append_accepts_once_and_replays_the_first_receipt() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let draft = draft("req-confirm-01", SUBJECT_FP);
    let confirmation = confirmed(&fx, &draft);

    let first = accepted_receipt(append_confirmed(&fx.workspace, &draft, &confirmation).unwrap());
    let again = append_confirmed(&fx.workspace, &draft, &confirmation).unwrap();

    assert_eq!(again, ReviewAnnotationResult::Replayed(first.clone()));
    assert_eq!(first.request_id, "req-confirm-01");
    assert_eq!(fx.logged_annotations(), 1);
    let listed = list_for_workspace(&fx.workspace, 10).unwrap();
    assert_eq!(listed.rows.len(), 1);
    assert_eq!(listed.rows[0].integrity, "verified");
    assert_eq!(listed.rows[0].kind, Some(ReviewAnnotationKind::Caveat));
    assert_eq!(listed.rows[0].body.as_deref(), Some(draft.body.as_str()));
    assert_eq!(listed.rows[0].endpoints[0].state, "current");
    assert!(!listed.rows[0].endpoints[0].changed_since);
}

#[test]
fn any_edit_after_planning_is_a_confirmation_mismatch_and_writes_nothing() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let planned = draft("req-edited-001", SUBJECT_FP);
    let confirmation = confirmed(&fx, &planned);
    let head = fx.head_seq();

    let edits: Vec<Box<dyn Fn(&mut ReviewAnnotationDraft)>> = vec![
        Box::new(|d| d.body.push_str(" (edited)")),
        Box::new(|d| d.kind = ReviewAnnotationKind::Note),
        Box::new(|d| d.actor = "reviewer-2".to_string()),
        Box::new(|d| d.request_id = "req-edited-002".to_string()),
        Box::new(|d| d.attachment = Some(b"late attachment".to_vec())),
    ];
    for edit in edits {
        let mut changed = planned.clone();
        edit(&mut changed);
        let result = append_confirmed(&fx.workspace, &changed, &confirmation).unwrap();
        assert_eq!(reason(result), "confirmation-mismatch");
    }

    let mut moved_basis = confirmation.clone();
    moved_basis.basis_seq += 1;
    assert_eq!(
        reason(append_confirmed(&fx.workspace, &planned, &moved_basis).unwrap()),
        "confirmation-mismatch"
    );
    assert_eq!(fx.head_seq(), head);
}

#[test]
fn a_confirmation_cannot_be_redirected_to_another_finding() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    fx.observe(RELATED_FP, "obs3_related");
    let planned = draft("req-spoof-0001", SUBJECT_FP);
    let confirmation = confirmed(&fx, &planned);
    let head = fx.head_seq();

    let mut redirected = planned.clone();
    redirected.subject_fp = RELATED_FP.to_string();
    assert_eq!(
        reason(append_confirmed(&fx.workspace, &redirected, &confirmation).unwrap()),
        "subject-mismatch"
    );

    let mut widened = planned.clone();
    widened.related_fps = vec![RELATED_FP.to_string()];
    assert_eq!(
        reason(append_confirmed(&fx.workspace, &widened, &confirmation).unwrap()),
        "subject-mismatch"
    );
    assert_eq!(fx.head_seq(), head);
}

#[test]
fn a_self_consistent_forged_pin_is_still_rejected_under_the_writer_lock() {
    let fx = Fixture::new();
    let subject = fx.observe(SUBJECT_FP, "obs3_first");
    fx.observe(RELATED_FP, "obs3_related");
    let forged_draft = draft("req-forged-001", RELATED_FP);
    // Pin the related finding to the subject's version and compute a matching
    // code, as a caller bypassing the plan could.
    let pins = vec![PinnedFinding {
        stable_fp: RELATED_FP.to_string(),
        version_seq: subject.committed_seq,
        observation_hash: Some("obs3_first".to_string()),
    }];
    let basis_seq = fx.applied_seq();
    let forged = ReviewAnnotationConfirmation {
        basis_seq,
        confirmation_code: confirmation_code(
            fx.workspace.workspace_id(),
            &forged_draft,
            basis_seq,
            &pins,
        )
        .unwrap(),
        pins,
    };

    let result = append_confirmed(&fx.workspace, &forged_draft, &forged).unwrap();

    assert_eq!(reason(result), "subject-changed");
    assert_eq!(fx.logged_annotations(), 0);
}

#[test]
fn fingerprints_must_be_printable_without_whitespace() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let planned = draft("req-fpshape-01", SUBJECT_FP);
    let confirmation = confirmed(&fx, &planned);

    for bad in ["fp3 spaced", "fp3\nnewline", ""] {
        let mut spoofed = planned.clone();
        spoofed.subject_fp = bad.to_string();
        let plan = plan_for_workspace(&fx.workspace, &spoofed).unwrap();
        assert!(
            plan.confirmation().is_none(),
            "{bad:?} must not be confirmable"
        );
        let result = append_confirmed(&fx.workspace, &spoofed, &confirmation).unwrap();
        assert_eq!(reason(result), "invalid-request");
    }
    assert_eq!(fx.logged_annotations(), 0);
}

#[test]
fn a_finding_that_moved_after_planning_is_rejected_without_a_verdict() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let planned = draft("req-moved-0001", SUBJECT_FP);
    let confirmation = confirmed(&fx, &planned);
    fx.observe(SUBJECT_FP, "obs3_second");

    let result = append_confirmed(&fx.workspace, &planned, &confirmation).unwrap();

    assert_eq!(reason(result), "subject-changed");
    assert_eq!(fx.logged_annotations(), 0);
    assert_eq!(fx.review_decision_rows(), 0);
}

#[test]
fn an_accepted_annotation_leaves_verdicts_and_status_untouched() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let watermark = fx.applied_seq();
    let status_before = finding_status(&fx);
    let planned = draft("req-noverdict1", SUBJECT_FP);
    let confirmation = confirmed(&fx, &planned);

    accepted_receipt(append_confirmed(&fx.workspace, &planned, &confirmation).unwrap());

    assert_eq!(fx.review_decision_rows(), 0);
    assert_eq!(finding_status(&fx), status_before);
    // A verdict read before the annotation is not made stale by it.
    fx.record_decision(SUBJECT_FP, watermark)
        .expect("an annotation must not invalidate a pending verdict");
}

#[test]
fn listing_withholds_content_of_unverified_records() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    fx.record_audit(unguarded_annotation_write(serde_json::json!({
        "schema": REVIEW_ANNOTATION_SUBJECT,
        "requestId": "req-spoofed-01",
        "payloadDigest": "not-a-digest",
        "content": { "body": "spoofed prose" }
    })));

    let listed = list_review_annotations(&fx.target(), 10).unwrap();

    assert_eq!(listed.rows.len(), 1);
    let row = &listed.rows[0];
    assert_eq!(row.integrity, "malformed");
    assert!(row.body.is_none() && row.kind.is_none() && row.request_id.is_none());
    assert!(row.endpoints.is_empty());
}

#[test]
fn listing_an_empty_workspace_creates_no_storage() {
    let fx = Fixture::new();

    let listed = list_review_annotations(&fx.target(), 10).unwrap();

    assert!(listed.rows.is_empty() && !listed.truncated);
    assert!(!fx.workspace.log_dir().exists());
    assert!(!fx.workspace.projection_path().exists());
}

fn finding_status(fx: &Fixture) -> Vec<(String, String)> {
    let conn = fx.reader();
    let mut stmt = conn
        .prepare("select stable_fp, current_status from stable_findings order by stable_fp")
        .unwrap();
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    rows
}

#[test]
#[ignore = "Hands a new disposable fixture to a separate release-reader rehearsal"]
fn prepare_review_annotation_reader_fixture() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let mut note = draft("req-restore-01", SUBJECT_FP);
    note.attachment = Some(b"synthetic evidence".to_vec());
    let confirmation = confirmed(&fx, &note);
    accepted_receipt(append_confirmed(&fx.workspace, &note, &confirmation).unwrap());
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(
        list_for_workspace(&fx.workspace, 10).unwrap().rows[0].integrity,
        "verified"
    );
    println!("REHEARSAL_ROOT={}", fx.keep_for_rehearsal().display());
}
