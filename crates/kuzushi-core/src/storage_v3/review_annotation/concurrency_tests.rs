//! KZ-36/KZ-37: concurrent callers against the real v3 writer and its
//! exclusive lock. `writer-busy` is the documented retry signal, so each
//! caller retries the unchanged draft until it settles.
use super::test_support::*;
use super::*;
use std::thread;
use std::time::Duration;

const CALLERS: usize = 4;

fn append_until_settled(fx: &Fixture, request: &AnnotationRequest) -> AnnotationOutcome {
    for _ in 0..2_000 {
        match fx.append(request).unwrap() {
            AnnotationOutcome::Rejected(AnnotationRejection::WriterBusy) => {
                thread::sleep(Duration::from_millis(2));
            }
            settled => return settled,
        }
    }
    panic!("annotation append never acquired the writer");
}

#[test]
fn concurrent_retries_of_one_request_write_exactly_one_record() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-race-same-1", SUBJECT_FP);
    let (fx_ref, request_ref) = (&fx, &request);

    let outcomes: Vec<AnnotationOutcome> = thread::scope(|scope| {
        let handles: Vec<_> = (0..CALLERS)
            .map(|_| scope.spawn(move || append_until_settled(fx_ref, request_ref)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut receipts = Vec::new();
    let mut accepted_count = 0;
    for outcome in outcomes {
        match outcome {
            AnnotationOutcome::Accepted(receipt) => {
                accepted_count += 1;
                receipts.push(receipt);
            }
            AnnotationOutcome::Replayed(receipt) => receipts.push(receipt),
            other => panic!("unexpected outcome {other:?}"),
        }
    }
    assert_eq!(accepted_count, 1, "exactly one caller writes");
    assert!(receipts.windows(2).all(|pair| pair[0] == pair[1]));
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(fx.projected_annotations(), 1);
    assert_eq!(fx.applied_seq(), fx.head_seq());
}

#[test]
fn concurrent_distinct_annotations_on_one_version_all_verify() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let requests: Vec<_> = (0..CALLERS)
        .map(|i| fx.request(&format!("req-race-many-{i}"), SUBJECT_FP))
        .collect();
    let fx_ref = &fx;

    let outcomes: Vec<AnnotationOutcome> = thread::scope(|scope| {
        let handles: Vec<_> = requests
            .iter()
            .map(|request| scope.spawn(move || append_until_settled(fx_ref, request)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    // Annotations never move a subject version, so one pin serves them all.
    for outcome in outcomes {
        accepted(outcome);
    }
    let page = fx.read_page();
    assert_eq!(page.rows.len(), CALLERS);
    assert!(page
        .rows
        .iter()
        .all(|row| row.integrity == AnnotationIntegrity::Verified));
    assert_eq!(fx.review_decision_rows(), 0);
}

#[test]
fn an_annotation_racing_an_observation_is_never_stored_stale() {
    for round in 0..4 {
        let fx = Fixture::new();
        fx.observe(SUBJECT_FP, "obs3_first");
        let request = fx.request(&format!("req-race-obs-{round}"), SUBJECT_FP);

        let outcome = thread::scope(|scope| {
            let annotator = scope.spawn(|| append_until_settled(&fx, &request));
            let observer = scope.spawn(|| fx.observe(SUBJECT_FP, "obs3_second"));
            observer.join().unwrap();
            annotator.join().unwrap()
        });

        match outcome {
            AnnotationOutcome::Accepted(_) => {
                let row = &fx.read_page().rows[0];
                assert_eq!(row.integrity, AnnotationIntegrity::Verified);
            }
            AnnotationOutcome::Rejected(rejection) => {
                assert!(
                    matches!(
                        rejection.reason_code(),
                        "subject-changed" | "observation-changed"
                    ),
                    "unexpected rejection {rejection:?}"
                );
                assert_eq!(fx.logged_annotations(), 0);
            }
            other => panic!("unexpected outcome {other:?}"),
        }
        assert!(fx
            .read_page()
            .rows
            .iter()
            .all(|row| row.integrity != AnnotationIntegrity::WrittenAgainstStaleVersion));
    }
}

#[test]
fn a_rejected_caller_and_an_accepted_caller_share_one_request_id_safely() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-race-diff-1", SUBJECT_FP);
    let mut conflicting = request.clone();
    conflicting.body = "A different payload under the same request id.".to_string();

    let (left, right) = thread::scope(|scope| {
        let left = scope.spawn(|| append_until_settled(&fx, &request));
        let right = scope.spawn(|| append_until_settled(&fx, &conflicting));
        (left.join().unwrap(), right.join().unwrap())
    });

    let codes: Vec<&str> = [&left, &right]
        .iter()
        .map(|outcome| match outcome {
            AnnotationOutcome::Accepted(_) => "accepted",
            AnnotationOutcome::Rejected(rejection) => rejection.reason_code(),
            AnnotationOutcome::Replayed(_) => "replayed",
        })
        .collect();
    assert!(codes.contains(&"accepted"), "{codes:?}");
    assert!(codes.contains(&"request-id-conflict"), "{codes:?}");
    assert_eq!(fx.logged_annotations(), 1);
}
