//! KZ-37: interruption at each durability boundary, then exactly-once
//! recovery through an ordinary retry. Nothing here deletes or repairs state
//! by hand; recovery is always the writer's own replay plus idempotency.
use super::faults::{inject_fault, AnnotationFaultPoint};
use super::test_support::*;
use super::*;
use crate::content_store::{ContentStore, ObjectKind, ObjectRef};
use crate::identity::Blake3Hash;
use std::path::{Path, PathBuf};

const ATTACHMENT: &[u8] = b"synthetic reproduction transcript";

fn request_with_attachment(fx: &Fixture, request_id: &str) -> AnnotationRequest {
    fx.observe(SUBJECT_FP, "obs3_first");
    let mut request = fx.request(request_id, SUBJECT_FP);
    request.attachment = Some(ATTACHMENT.to_vec());
    request
}

fn installed_bytes(fx: &Fixture, attachment: &AttachmentRef) -> Vec<u8> {
    ContentStore::open(fx.workspace.objects_dir())
        .unwrap()
        .get_object(&ObjectRef {
            kind: ObjectKind::Blob,
            hash: Blake3Hash::new(attachment.hash.clone()).unwrap(),
            size_bytes: attachment.size_bytes,
        })
        .unwrap()
}

#[test]
fn crash_before_object_install_leaves_no_object_and_no_record() {
    let fx = Fixture::new();
    let request = request_with_attachment(&fx, "req-crash-pre-01");
    let head = fx.head_seq();
    let _fault = inject_fault(AnnotationFaultPoint::BeforeObjectInstall);

    assert!(fx.append(&request).is_err());

    assert_eq!(fx.head_seq(), head);
    assert_eq!(fx.probe(&request), AnnotationRecoveryState::NotStarted);
    assert!(fx.read_page().rows.is_empty());
    let receipt = accepted(fx.append(&request).unwrap());
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(
        installed_bytes(&fx, receipt.attachment.as_ref().unwrap()),
        ATTACHMENT
    );
}

#[test]
fn crash_after_object_install_leaves_only_an_inventoried_object() {
    let fx = Fixture::new();
    let request = request_with_attachment(&fx, "req-crash-obj-01");
    let head = fx.head_seq();
    let _fault = inject_fault(AnnotationFaultPoint::AfterObjectInstall);

    assert!(fx.append(&request).is_err());

    assert_eq!(fx.head_seq(), head);
    let expected = AttachmentRef::for_bytes(ATTACHMENT);
    assert_eq!(
        fx.probe(&request),
        AnnotationRecoveryState::AttachmentInstalledUnreferenced {
            attachment: expected.clone()
        }
    );
    assert!(fx.read_page().rows.is_empty(), "no annotation was accepted");
    assert_eq!(installed_bytes(&fx, &expected), ATTACHMENT);

    let receipt = accepted(fx.append(&request).unwrap());

    assert_eq!(receipt.attachment, Some(expected));
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(fx.projected_annotations(), 1);
    assert_eq!(
        fx.probe(&request),
        AnnotationRecoveryState::Accepted(receipt)
    );
}

#[test]
fn crash_after_append_before_projection_replays_exactly_once() {
    let fx = Fixture::new();
    let request = request_with_attachment(&fx, "req-crash-app-01");
    let before_append = ProjectionSnapshot::capture(fx.workspace.projection_path());
    let first = accepted(fx.append(&request).unwrap());

    // Return the projection to its pre-append state while the durable log
    // keeps the appended event: the on-disk shape of a crash between append
    // and projection commit.
    before_append.restore();

    assert_eq!(fx.applied_seq() + 1, fx.head_seq());
    assert_eq!(
        fx.probe(&request),
        AnnotationRecoveryState::AppendedPendingProjection {
            seq: first.committed_seq
        }
    );
    assert_eq!(fx.projected_annotations(), 0);

    let retried = replayed(fx.append(&request).unwrap());

    assert_eq!(retried, first);
    assert_eq!(fx.applied_seq(), fx.head_seq());
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(fx.projected_annotations(), 1);
    assert_eq!(
        fx.read_page().rows[0].integrity,
        AnnotationIntegrity::Verified
    );
}

#[test]
fn a_pending_append_recovered_by_an_unrelated_writer_still_replays_once() {
    let fx = Fixture::new();
    let request = request_with_attachment(&fx, "req-crash-oth-01");
    let before_append = ProjectionSnapshot::capture(fx.workspace.projection_path());
    let first = accepted(fx.append(&request).unwrap());
    before_append.restore();

    // A different command opens the writer first and replays the pending
    // annotation as part of its own recovery.
    fx.observe(RELATED_FP, "obs3_related");

    assert_eq!(fx.applied_seq(), fx.head_seq());
    assert_eq!(
        fx.probe(&request),
        AnnotationRecoveryState::Accepted(first.clone())
    );
    assert_eq!(replayed(fx.append(&request).unwrap()), first);
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(fx.projected_annotations(), 1);
}

#[test]
fn repeated_crashes_at_every_boundary_still_converge_on_one_record() {
    let fx = Fixture::new();
    let request = request_with_attachment(&fx, "req-crash-all-01");
    for point in [
        AnnotationFaultPoint::BeforeObjectInstall,
        AnnotationFaultPoint::AfterObjectInstall,
    ] {
        let _fault = inject_fault(point);
        assert!(fx.append(&request).is_err());
        assert_eq!(fx.logged_annotations(), 0);
    }
    let fault = inject_fault(AnnotationFaultPoint::AfterProjectionBeforeAck);
    assert!(fx.append(&request).is_err());
    drop(fault);

    let AnnotationRecoveryState::Accepted(first) = fx.probe(&request) else {
        panic!("the committed command must be visible to the probe");
    };
    assert_eq!(replayed(fx.append(&request).unwrap()), first);
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(fx.review_decision_rows(), 0);
    assert_eq!(
        installed_bytes(&fx, first.attachment.as_ref().unwrap()),
        ATTACHMENT
    );
}

#[test]
fn crash_after_projection_before_acknowledgement_returns_the_first_receipt() {
    let fx = Fixture::new();
    let request = request_with_attachment(&fx, "req-crash-ack-01");
    let fault = inject_fault(AnnotationFaultPoint::AfterProjectionBeforeAck);

    assert!(fx.append(&request).is_err());
    drop(fault);

    let AnnotationRecoveryState::Accepted(first) = fx.probe(&request) else {
        panic!("the committed command must be visible to the probe");
    };
    assert_eq!(first.committed_seq, fx.head_seq());
    assert_eq!(replayed(fx.append(&request).unwrap()), first);
    assert_eq!(fx.logged_annotations(), 1);
    assert_eq!(fx.projected_annotations(), 1);
}

#[test]
fn a_draft_without_attachment_reports_not_started_after_an_early_rejection() {
    let fx = Fixture::new();
    fx.observe(SUBJECT_FP, "obs3_first");
    let request = fx.request("req-crash-none1", SUBJECT_FP);
    fx.observe(SUBJECT_FP, "obs3_second");

    assert_eq!(
        rejected(fx.append(&request).unwrap()).reason_code(),
        "subject-changed"
    );

    assert_eq!(fx.probe(&request), AnnotationRecoveryState::NotStarted);
}

#[test]
fn the_probe_never_creates_storage() {
    let fx = Fixture::new();
    let request = draft_request(fx.workspace.workspace_id(), "req-probe-0001");

    assert_eq!(fx.probe(&request), AnnotationRecoveryState::NotStarted);

    assert!(!fx.workspace.log_dir().exists());
    assert!(!fx.workspace.projection_path().exists());
    assert!(!fx.workspace.objects_dir().exists());
}

/// Byte copy of a closed SQLite projection and its sidecars.
struct ProjectionSnapshot {
    files: Vec<(PathBuf, Option<Vec<u8>>)>,
}

impl ProjectionSnapshot {
    fn capture(db_path: &Path) -> Self {
        let files = database_files(db_path)
            .into_iter()
            .map(|path| {
                let bytes = std::fs::read(&path).ok();
                (path, bytes)
            })
            .collect();
        Self { files }
    }

    /// The shared-memory index is a rebuildable cache, so it is removed
    /// rather than restored; SQLite recreates it from the database and WAL.
    fn restore(self) {
        for (path, bytes) in self.files {
            let is_shm = path.to_string_lossy().ends_with("-shm");
            match bytes {
                Some(bytes) if !is_shm => std::fs::write(&path, bytes).unwrap(),
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
    }
}

fn database_files(db_path: &Path) -> Vec<PathBuf> {
    let sidecar = |suffix: &str| {
        let mut name = db_path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    };
    vec![db_path.to_path_buf(), sidecar("-wal"), sidecar("-shm")]
}
