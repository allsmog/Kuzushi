//! KZ-35 and KZ-36: guarded typed append, stale rejection, and idempotency.
use super::guard::request_digest;
use super::test_support::*;
use super::validate::validate_request_shape;
use super::*;
use crate::file_lock::ExclusiveFileLock;
use crate::storage_v3::writer_actor::{ControlCommand, DecisionCommand, RekeyWrite, WriterCommand};
use rusqlite::params;

#[test]
fn accepted_annotation_projects_one_unattributed_audit_record() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-accept-0001", SUBJECT_FP);

    let receipt = accepted(fx.append(&request).unwrap());

    assert_eq!(receipt.committed_seq, fx.head_seq());
    assert_eq!(receipt.request_id, "req-accept-0001");
    assert_eq!(receipt.payload_digest, request_digest(&request).unwrap());
    let (stable_fp, subject, actor): (Option<String>, String, String) = fx
        .reader()
        .query_row(
            "select stable_fp, subject, actor from audit_events where seq = ?1",
            params![receipt.committed_seq as i64],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(stable_fp, None);
    assert_eq!(subject, REVIEW_ANNOTATION_SUBJECT);
    assert_eq!(actor, REVIEWER);
    let page = fx.read_page();
    assert_eq!(page.rows.len(), 1);
    assert!(!page.truncated);
    assert_eq!(page.rows[0].integrity, AnnotationIntegrity::Verified);
    assert_eq!(page.rows[0].event_hash, receipt.event_hash);
    assert!(matches!(
        page.rows[0].endpoint_states[0].1,
        SubjectState::Current { .. }
    ));
}

#[test]
fn related_endpoints_are_validated_and_recorded() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_subject");
    fx.observe(RELATED_FP, "obs3_related");
    let preview = fx.preview(&[SUBJECT_FP, RELATED_FP]);
    let mut request = fx.request("req-related-01", SUBJECT_FP);
    request.basis_seq = preview.basis_seq;
    request.related = vec![preview.endpoints[1].expected_endpoint().unwrap()];

    accepted(fx.append(&request).unwrap());

    let stored = fx.read_page().rows[0].annotation.clone().unwrap();
    assert_eq!(stored.content.related[0].stable_fp, RELATED_FP);
    assert_eq!(fx.read_page().rows[0].endpoint_states.len(), 2);
}

#[test]
fn stale_subject_version_is_rejected_and_leaves_no_record_or_verdict() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-stale-0001", SUBJECT_FP);
    fx.observe(SUBJECT_FP, "obs3_second");
    let head = fx.head_seq();

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection.reason_code(), "subject-changed");
    assert!(!rejection.retry_unchanged());
    assert_eq!(fx.head_seq(), head);
    assert_eq!(fx.logged_annotations(), 0);
    assert_eq!(fx.projected_annotations(), 0);
    assert_eq!(fx.review_decision_rows(), 0);
    assert_eq!(fx.probe(&request), AnnotationRecoveryState::NotStarted);
}

#[test]
fn stale_related_endpoint_is_rejected() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_subject");
    fx.observe(RELATED_FP, "obs3_related");
    let preview = fx.preview(&[SUBJECT_FP, RELATED_FP]);
    let mut request = fx.request("req-stale-rel1", SUBJECT_FP);
    request.basis_seq = preview.basis_seq;
    request.related = vec![preview.endpoints[1].expected_endpoint().unwrap()];
    fx.observe(RELATED_FP, "obs3_related_moved");

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(
        rejection,
        AnnotationRejection::SubjectChanged {
            stable_fp: RELATED_FP.to_string(),
            expected_version_seq: preview.endpoints[1]
                .expected_endpoint()
                .unwrap()
                .expected_version_seq,
            current_version_seq: Some(fx.head_seq()),
        }
    );
}

#[test]
fn changed_observation_pin_is_rejected() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let mut request = fx.request("req-observe-01", SUBJECT_FP);
    request.subject.expected_observation_hash = Some("obs3_not_current".to_string());

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection.reason_code(), "observation-changed");
    assert_eq!(fx.logged_annotations(), 0);
}

#[test]
fn missing_subject_is_rejected() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let preview = fx.preview(&["fp3_absent"]);
    assert_eq!(preview.endpoints[0].state, SubjectState::Missing);
    assert_eq!(preview.endpoints[0].expected_endpoint(), None);
    let mut request = fx.request("req-missing-01", SUBJECT_FP);
    request.subject.stable_fp = "fp3_absent".to_string();
    request.subject.expected_observation_hash = None;

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection.reason_code(), "subject-missing");
    assert_eq!(fx.logged_annotations(), 0);
}

#[test]
fn rekeyed_subject_is_rejected_instead_of_forwarded() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-rekeyed-01", SUBJECT_FP);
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

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection.reason_code(), "subject-rekeyed");
    assert_eq!(fx.logged_annotations(), 0);
}

#[test]
fn basis_newer_than_the_projection_is_rejected() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let mut request = fx.request("req-basis-0001", SUBJECT_FP);
    request.basis_seq += 5;

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection.reason_code(), "basis-ahead");
    assert_eq!(fx.logged_annotations(), 0);
}

#[test]
fn workspace_mismatch_is_rejected_before_storage_is_opened() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let mut request = fx.request("req-workspace1", SUBJECT_FP);
    request.workspace_id = "another-workspace".to_string();
    let head = fx.head_seq();

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection, AnnotationRejection::WorkspaceMismatch);
    assert_eq!(fx.head_seq(), head);
}

#[test]
fn malformed_commands_are_rejected_without_touching_storage() {
    let fx = Fixture::new();
    let mut request = draft_request(fx.workspace.workspace_id(), "short");

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection.reason_code(), "invalid-request");
    assert!(!fx.workspace.log_dir().exists());
    request.request_id = "req-valid-0001".to_string();
    request.actor = "model".to_string();
    assert!(matches!(
        rejected(fx.append(&request).unwrap()),
        AnnotationRejection::InvalidRequest { .. }
    ));
    assert!(!fx.workspace.log_dir().exists());
}

#[test]
fn shape_validation_rejects_each_invalid_field() {
    let valid = draft_request("workspace", "req-shape-0001");
    assert_eq!(validate_request_shape(&valid), Ok(()));
    type Req = AnnotationRequest;
    let cases: [(&str, fn(&mut Req)); 13] = [
        ("bad request id", |r: &mut Req| {
            r.request_id = "has space 001".into()
        }),
        ("long request id", |r: &mut Req| {
            r.request_id = "r".repeat(65)
        }),
        ("empty actor", |r: &mut Req| r.actor = String::new()),
        ("actor whitespace", |r: &mut Req| r.actor = "a b".into()),
        ("reserved actor", |r: &mut Req| {
            r.actor = "storage-writer".into()
        }),
        ("blank body", |r: &mut Req| r.body = "  \n".into()),
        ("control body", |r: &mut Req| r.body = "bell\u{7}".into()),
        ("large body", |r: &mut Req| {
            r.body = "x".repeat(MAX_ANNOTATION_BODY_BYTES + 1)
        }),
        ("future version", |r: &mut Req| {
            r.subject.expected_version_seq = 2
        }),
        ("empty fp", |r: &mut Req| {
            r.subject.stable_fp = String::new()
        }),
        ("duplicate endpoint", |r: &mut Req| {
            r.related = vec![r.subject.clone()]
        }),
        ("empty attachment", |r: &mut Req| {
            r.attachment = Some(Vec::new())
        }),
        ("large attachment", |r: &mut Req| {
            r.attachment = Some(vec![0; MAX_ANNOTATION_ATTACHMENT_BYTES + 1])
        }),
    ];
    for (label, mutate) in cases {
        let mut request = valid.clone();
        mutate(&mut request);
        assert!(validate_request_shape(&request).is_err(), "{label}");
    }
}

#[test]
fn too_many_related_endpoints_are_rejected() {
    let mut request = draft_request("workspace", "req-related-max");
    request.related = (0..=MAX_RELATED_ENDPOINTS)
        .map(|index| AnnotationEndpoint {
            stable_fp: format!("fp3_related_{index}"),
            expected_version_seq: 1,
            expected_observation_hash: None,
        })
        .collect();
    assert!(validate_request_shape(&request).is_err());
}

#[test]
fn newline_and_tab_are_allowed_in_the_body() {
    let mut request = draft_request("workspace", "req-body-00001");
    request.body = "line one\n\tindented line two".to_string();
    assert_eq!(validate_request_shape(&request), Ok(()));
}

#[test]
fn retry_after_lost_acknowledgement_returns_the_first_receipt() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let mut request = fx.request("req-retry-0001", SUBJECT_FP);
    request.attachment = Some(b"synthetic trace excerpt".to_vec());
    let first = accepted(fx.append(&request).unwrap());
    let head = fx.head_seq();

    let second = replayed(fx.append(&request).unwrap());

    assert_eq!(second, first);
    assert_eq!(fx.head_seq(), head);
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(fx.probe(&request), AnnotationRecoveryState::Accepted(first));
}

#[test]
fn retry_after_the_subject_moves_still_returns_the_first_receipt() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-retry-moved", SUBJECT_FP);
    let first = accepted(fx.append(&request).unwrap());
    fx.observe(SUBJECT_FP, "obs3_second");

    assert_eq!(replayed(fx.append(&request).unwrap()), first);
    assert_eq!(fx.logged_annotations(), 1);
}

#[test]
fn reused_request_id_with_different_attachment_bytes_is_rejected() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let mut request = fx.request("req-reuse-00001", SUBJECT_FP);
    request.attachment = Some(b"first bytes".to_vec());
    let first = accepted(fx.append(&request).unwrap());
    let head = fx.head_seq();
    request.attachment = Some(b"different bytes".to_vec());

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(
        rejection,
        AnnotationRejection::RequestIdConflict {
            first_seq: first.committed_seq
        }
    );
    assert_eq!(fx.head_seq(), head);
    assert_eq!(
        fx.probe(&request),
        AnnotationRecoveryState::Conflict {
            first_seq: first.committed_seq
        }
    );
}

#[test]
fn reused_request_id_with_a_different_actor_or_body_is_rejected() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-reuse-00002", SUBJECT_FP);
    accepted(fx.append(&request).unwrap());

    let mut other_actor = request.clone();
    other_actor.actor = "reviewer-2".to_string();
    let mut other_body = request.clone();
    other_body.body = "A different conclusion.".to_string();

    for changed in [other_actor, other_body] {
        let rejection = rejected(fx.append(&changed).unwrap());
        assert_eq!(rejection.reason_code(), "request-id-conflict");
    }
    assert_eq!(fx.logged_annotations(), 1);
}

#[test]
fn replay_survives_a_projection_rebuild() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-rebuild-01", SUBJECT_FP);
    let first = accepted(fx.append(&request).unwrap());

    fx.commit(WriterCommand::Control(ControlCommand::RebuildProjection))
        .unwrap();

    assert_eq!(replayed(fx.append(&request).unwrap()), first);
    assert_eq!(fx.projected_annotations(), 1);
}

#[test]
fn busy_writer_is_a_retryable_rejection() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-busy-00001", SUBJECT_FP);
    let held = ExclusiveFileLock::acquire(&fx.workspace.writer_lock_path()).unwrap();

    let rejection = rejected(fx.append(&request).unwrap());

    assert_eq!(rejection, AnnotationRejection::WriterBusy);
    assert!(rejection.retry_unchanged());
    drop(held);
    accepted(fx.append(&request).unwrap());
}

#[test]
fn payload_digest_is_deterministic_and_covers_actor_and_attachment() {
    let base = draft_request("workspace", "req-digest-001");
    let digest = request_digest(&base).unwrap();
    assert_eq!(request_digest(&base.clone()).unwrap(), digest);

    let mut renamed = base.clone();
    renamed.request_id = "req-digest-002".to_string();
    assert_eq!(request_digest(&renamed).unwrap(), digest);

    let mut other_actor = base.clone();
    other_actor.actor = "reviewer-2".to_string();
    assert_ne!(request_digest(&other_actor).unwrap(), digest);

    let mut with_bytes = base.clone();
    with_bytes.attachment = Some(b"a".to_vec());
    let mut other_bytes = base;
    other_bytes.attachment = Some(b"b".to_vec());
    assert_ne!(request_digest(&with_bytes).unwrap(), digest);
    assert_ne!(
        request_digest(&with_bytes).unwrap(),
        request_digest(&other_bytes).unwrap()
    );
}

#[test]
fn reader_pages_are_bounded_and_report_truncation() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    for index in 0..3 {
        let request = fx.request(&format!("req-page-{index:05}"), SUBJECT_FP);
        accepted(fx.append(&request).unwrap());
    }

    let page = read_review_annotations(&fx.reader(), 2).unwrap();

    assert_eq!(page.rows.len(), 2);
    assert!(page.truncated);
    assert!(page.rows[0].seq < page.rows[1].seq);
}

#[test]
fn rejection_codes_are_stable() {
    let display = AnnotationRejection::InvalidRequest { reason: "x" }.to_string();
    assert!(display.contains("invalid annotation request"));
    assert_eq!(AnnotationRejection::WriterBusy.to_string(), "writer-busy");
}
