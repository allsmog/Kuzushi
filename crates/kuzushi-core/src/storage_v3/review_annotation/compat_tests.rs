//! KZ-34: compatibility of annotation records with the existing v3 writer,
//! projector, and readers, plus fail-closed eligibility.
use super::digest::stored_annotation;
use super::guard::request_digest;
use super::test_support::*;
use super::*;
use crate::event_log::{EventKind, EventLog};
use crate::storage_v3::writer_actor::{
    AuditWrite, ControlCommand, DecisionCommand, RekeyWrite, WriterCommand,
};
use rusqlite::params;

#[test]
fn records_use_the_pre_existing_diagnostic_event_kind_and_no_stable_fp() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let receipt = accepted(
        fx.append(&fx.request("req-compat-001", SUBJECT_FP))
            .unwrap(),
    );

    let event = fx.log_events().pop().unwrap();
    assert_eq!(event.seq, receipt.committed_seq);
    assert_eq!(event.event_kind, EventKind::DiagnosticRecorded);
    assert_eq!(
        serde_json::to_value(event.event_kind).unwrap(),
        serde_json::json!("diagnostic-recorded")
    );
    assert!(event.payload.get("stableFp").unwrap().is_null());
    assert!(event.payload.get("summary").unwrap().is_string());
    assert!(!event.payload["summary"]
        .as_str()
        .unwrap()
        .contains("Sanitizer"));
    EventLog::open(fx.workspace.log_dir())
        .unwrap()
        .verify_chain()
        .unwrap();
    let unattributed: Option<String> = fx
        .reader()
        .query_row(
            "select stable_fp from finding_events where seq = ?1",
            params![receipt.committed_seq as i64],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(unattributed, None);
}

#[test]
fn annotations_never_invalidate_a_pending_verdict() {
    let fx = Fixture::new();
    let observed = fx.observe(SUBJECT_FP, "obs3_first");
    accepted(
        fx.append(&fx.request("req-compat-002", SUBJECT_FP))
            .unwrap(),
    );

    let verdict = fx.record_decision(SUBJECT_FP, observed.committed_seq);

    assert!(verdict.is_ok(), "{verdict:?}");
}

/// Negative control: the same audit record attributed to the finding would
/// change existing verdict semantics, which is why annotations omit it.
#[test]
fn an_attributed_audit_record_would_invalidate_a_pending_verdict() {
    let fx = Fixture::new();
    let observed = fx.observe(SUBJECT_FP, "obs3_first");
    fx.record_audit(AuditWrite {
        stable_fp: Some(SUBJECT_FP.to_string()),
        subject: Some("diagnostic:fixture".to_string()),
        ..unguarded_annotation_write(serde_json::json!({}))
    });

    let error = fx
        .record_decision(SUBJECT_FP, observed.committed_seq)
        .unwrap_err();

    assert!(error.to_string().contains("changed after read watermark"));
}

#[test]
fn projection_rebuild_preserves_the_record_verbatim() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let receipt = accepted(
        fx.append(&fx.request("req-compat-003", SUBJECT_FP))
            .unwrap(),
    );
    let payload_before = audit_payload(&fx, receipt.committed_seq);

    fx.commit(WriterCommand::Control(ControlCommand::RebuildProjection))
        .unwrap();

    assert_eq!(audit_payload(&fx, receipt.committed_seq), payload_before);
    assert_eq!(
        fx.read_page().rows[0].integrity,
        AnnotationIntegrity::Verified
    );
}

#[test]
fn an_unverifiable_record_reusing_the_subject_is_not_trusted_and_blocks_its_id() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let forged = fx.record_audit(unguarded_annotation_write(serde_json::json!({
        "requestId": "req-forged-001",
        "schema": REVIEW_ANNOTATION_SUBJECT,
        "payloadDigest": "not-a-digest",
    })));
    let request = fx.request("req-forged-001", SUBJECT_FP);

    let page = fx.read_page();
    assert_eq!(page.rows[0].integrity, AnnotationIntegrity::Malformed);
    assert!(page.rows[0].annotation.is_none());
    let rejection = rejected(fx.append(&request).unwrap());
    assert_eq!(
        rejection,
        AnnotationRejection::RequestIdConflict {
            first_seq: forged.committed_seq
        }
    );
    assert_eq!(
        fx.probe(&request),
        AnnotationRecoveryState::Conflict {
            first_seq: forged.committed_seq
        }
    );
}

#[test]
fn a_well_formed_record_appended_without_the_guard_is_flagged_stale() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-unguarded1", SUBJECT_FP);
    fx.observe(SUBJECT_FP, "obs3_second");
    fx.record_audit(unguarded_annotation_write(stored_details(&request)));

    let row = fx.read_page().rows.remove(0);

    assert_eq!(
        row.integrity,
        AnnotationIntegrity::WrittenAgainstStaleVersion
    );
    assert!(row.annotation.is_some());
}

#[test]
fn reader_flags_duplicate_and_conflicting_copies_after_the_first_record() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-dupe-00001", SUBJECT_FP);
    accepted(fx.append(&request).unwrap());
    fx.record_audit(unguarded_annotation_write(stored_details(&request)));
    let mut conflicting = request.clone();
    conflicting.body = "A conflicting payload under the same id.".to_string();
    fx.record_audit(unguarded_annotation_write(stored_details(&conflicting)));

    let integrity: Vec<_> = fx
        .read_page()
        .rows
        .iter()
        .map(|row| row.integrity)
        .collect();

    assert_eq!(
        integrity,
        vec![
            AnnotationIntegrity::Verified,
            AnnotationIntegrity::DuplicateRequest,
            AnnotationIntegrity::ConflictingRequest,
        ]
    );
}

#[test]
fn reader_reports_rekeyed_and_missing_subjects_without_moving_annotations() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    accepted(
        fx.append(&fx.request("req-rekey-read1", SUBJECT_FP))
            .unwrap(),
    );
    fx.commit(WriterCommand::Decision(DecisionCommand::RekeyFinding(
        RekeyWrite {
            old_fp: SUBJECT_FP.to_string(),
            new_fp: "fp3_rekeyed_target".to_string(),
            method: "manual".to_string(),
            confidence_millis: 1000,
            actor: "rekeyer".to_string(),
            evidence: None,
        },
    )))
    .unwrap();
    let mut ghost = draft_request(fx.workspace.workspace_id(), "req-ghost-0001");
    ghost.subject.stable_fp = "fp3_never_observed".to_string();
    fx.record_audit(unguarded_annotation_write(stored_details(&ghost)));

    let rows = fx.read_page().rows;

    assert_eq!(rows[0].integrity, AnnotationIntegrity::Verified);
    assert_eq!(
        rows[0].endpoint_states,
        vec![(SUBJECT_FP.to_string(), SubjectState::Rekeyed)]
    );
    assert_eq!(
        rows[1].integrity,
        AnnotationIntegrity::WrittenAgainstStaleVersion
    );
    assert_eq!(
        rows[1].endpoint_states,
        vec![("fp3_never_observed".to_string(), SubjectState::Missing)]
    );
}

#[test]
fn report_allows_opt_in_writes_and_respects_build_policy() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");

    let report = fx.preview(&[SUBJECT_FP]).compatibility;

    assert!(report.writes_eligible(), "{report:?}");
    assert_eq!(
        report.live_surface_ready(),
        cfg!(feature = "review-annotation-writes")
    );
    assert_eq!(
        report.live_surface_blockers.is_empty(),
        cfg!(feature = "review-annotation-writes")
    );
    assert!(report
        .checks
        .iter()
        .any(|check| check.status == CheckStatus::Mitigated));
    assert!(report.checks.iter().all(|check| !check.detail.is_empty()));
}

#[test]
fn an_unknown_projection_schema_blocks_the_write_and_appends_nothing() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-schema-001", SUBJECT_FP);
    set_projection_meta(&fx, "schema_version", "4");
    let head = fx.head_seq();

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(
        rejection,
        AnnotationRejection::Ineligible {
            blockers: vec!["projection-schema-v3"]
        }
    );
    assert_eq!(fx.head_seq(), head);
    assert!(!fx.preview(&[SUBJECT_FP]).compatibility.writes_eligible());
}

#[test]
fn a_newer_findings_reader_version_fails_closed_before_any_append() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-schema-002", SUBJECT_FP);
    let conn = rusqlite::Connection::open(fx.workspace.projection_path()).unwrap();
    conn.pragma_update(None, "user_version", 2).unwrap();
    drop(conn);
    let head = fx.head_seq();

    assert!(fx.append(&request).is_err());
    assert_eq!(fx.head_seq(), head);
}

fn stored_details(request: &AnnotationRequest) -> serde_json::Value {
    let digest = request_digest(request).unwrap();
    let stored = stored_annotation(&request.request_id, digest, request.content());
    serde_json::to_value(stored).unwrap()
}

fn audit_payload(fx: &Fixture, seq: u64) -> String {
    fx.reader()
        .query_row(
            "select payload_json from audit_events where seq = ?1",
            params![seq as i64],
            |row| row.get(0),
        )
        .unwrap()
}

fn set_projection_meta(fx: &Fixture, key: &str, value: &str) {
    let conn = rusqlite::Connection::open(fx.workspace.projection_path()).unwrap();
    conn.execute(
        "update meta set value = ?2 where key = ?1",
        params![key, value],
    )
    .unwrap();
}

#[test]
fn generic_audit_cannot_impersonate_a_review_annotation() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-generic-denied", SUBJECT_FP);
    let before = fx.log_events().len();
    let command =
        DecisionCommand::RecordAudit(unguarded_annotation_write(stored_details(&request)));
    let error = fx.commit(WriterCommand::Decision(command)).unwrap_err();
    assert!(error.to_string().contains("reserved"), "{error:?}");
    assert_eq!(fx.log_events().len(), before);
    assert!(fx.read_page().rows.is_empty());
    accepted(fx.append(&request).unwrap());
    assert_eq!(
        fx.read_page().rows[0].integrity,
        AnnotationIntegrity::Verified
    );
}
