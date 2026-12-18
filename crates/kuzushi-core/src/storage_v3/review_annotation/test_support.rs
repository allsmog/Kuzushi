//! Disposable-workspace fixture shared by the annotation test suites. Every
//! fixture lives in its own temporary directory with synthetic findings.
use super::*;
use crate::event_log::{EventEnvelope, EventLog};
use crate::storage_v3::writer_actor::{
    AuditWrite, DecisionCommand, DecisionWrite, ObservationWrite, StorageWriterActor,
    WatcherCommand, WriteReceipt, WriterCommand,
};
use crate::workspace::WorkspaceTarget;
use rusqlite::{params, Connection};

pub(super) const SUBJECT_FP: &str = "fp3_annotation_subject";
pub(super) const RELATED_FP: &str = "fp3_annotation_related";
pub(super) const REVIEWER: &str = "reviewer-1";

pub(super) struct Fixture {
    _dir: tempfile::TempDir,
    pub(super) workspace: AnnotationWorkspace,
}

impl Fixture {
    pub(super) fn keep_for_rehearsal(self) -> std::path::PathBuf {
        self._dir.keep()
    }

    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let target = WorkspaceTarget::new(dir.path()).unwrap();
        Self {
            workspace: AnnotationWorkspace::for_target(&target),
            _dir: dir,
        }
    }

    /// A fresh target for the same temporary root, for public facade calls.
    pub(super) fn target(&self) -> WorkspaceTarget {
        WorkspaceTarget::new(self._dir.path()).unwrap()
    }

    pub(super) fn commit(&self, command: WriterCommand) -> anyhow::Result<WriteReceipt> {
        StorageWriterActor::commit_blocking(
            self.workspace.log_dir(),
            self.workspace.projection_path(),
            command,
        )
    }

    pub(super) fn observe(&self, stable_fp: &str, observation_hash: &str) -> WriteReceipt {
        let write = observation(stable_fp, observation_hash);
        self.commit(WriterCommand::Watcher(WatcherCommand::FindingObservation(
            write,
        )))
        .unwrap()
    }

    pub(super) fn record_audit(&self, write: AuditWrite) -> WriteReceipt {
        // Reproduce records an older client could write before reservation.
        if write.subject.as_deref() == Some(REVIEW_ANNOTATION_SUBJECT) {
            return crate::storage_v3::writer_actor::StorageWriterSession::open(
                self.workspace.log_dir(),
                self.workspace.projection_path(),
            )
            .unwrap()
            .commit_annotation(GuardedAudit(write))
            .unwrap();
        }
        self.commit(WriterCommand::Decision(DecisionCommand::RecordAudit(write)))
            .unwrap()
    }

    pub(super) fn record_decision(
        &self,
        stable_fp: &str,
        read_watermark: u64,
    ) -> anyhow::Result<WriteReceipt> {
        self.commit(WriterCommand::Decision(DecisionCommand::ReviewDecision(
            decision(stable_fp, read_watermark),
        )))
    }

    pub(super) fn preview(&self, stable_fps: &[&str]) -> AnnotationPreview {
        preview_review_annotation(&self.workspace, stable_fps).unwrap()
    }

    /// A command pinned to a fresh preview of `stable_fp`.
    pub(super) fn request(&self, request_id: &str, stable_fp: &str) -> AnnotationRequest {
        let preview = self.preview(&[stable_fp]);
        AnnotationRequest {
            basis_seq: preview.basis_seq,
            subject: preview.endpoints[0].expected_endpoint().unwrap(),
            ..draft_request(self.workspace.workspace_id(), request_id)
        }
    }

    pub(super) fn append(&self, request: &AnnotationRequest) -> anyhow::Result<AnnotationOutcome> {
        append_review_annotation(
            &self.workspace,
            AnnotationWriteOptIn::operator_confirmed(),
            request,
        )
    }

    pub(super) fn probe(&self, request: &AnnotationRequest) -> AnnotationRecoveryState {
        probe_annotation_recovery(&self.workspace, request).unwrap()
    }

    pub(super) fn reader(&self) -> Connection {
        self.workspace.open_projection_reader().unwrap().unwrap()
    }

    pub(super) fn read_page(&self) -> AnnotationPage {
        read_review_annotations(&self.reader(), 50).unwrap()
    }

    pub(super) fn log_events(&self) -> Vec<EventEnvelope> {
        EventLog::open(self.workspace.log_dir())
            .unwrap()
            .read_all()
            .unwrap()
    }

    pub(super) fn head_seq(&self) -> u64 {
        self.log_events().last().map_or(0, |event| event.seq)
    }

    pub(super) fn applied_seq(&self) -> u64 {
        crate::storage_v3::projection_meta(&self.reader())
            .unwrap()
            .applied_seq
    }

    /// Annotation-tagged events in the durable log, projected or not.
    pub(super) fn logged_annotations(&self) -> usize {
        self.log_events()
            .iter()
            .filter(|event| {
                event.payload.get("subject").and_then(|v| v.as_str())
                    == Some(REVIEW_ANNOTATION_SUBJECT)
            })
            .count()
    }

    pub(super) fn projected_annotations(&self) -> i64 {
        self.reader()
            .query_row(
                "select count(*) from audit_events where subject = ?1",
                params![REVIEW_ANNOTATION_SUBJECT],
                |row| row.get(0),
            )
            .unwrap()
    }

    pub(super) fn review_decision_rows(&self) -> i64 {
        self.reader()
            .query_row("select count(*) from review_decisions", [], |row| {
                row.get(0)
            })
            .unwrap()
    }
}

/// A command with every field valid but no storage-derived pins.
pub(super) fn draft_request(workspace_id: &str, request_id: &str) -> AnnotationRequest {
    AnnotationRequest {
        workspace_id: workspace_id.to_string(),
        request_id: request_id.to_string(),
        actor: REVIEWER.to_string(),
        kind: AnnotationKind::Note,
        body: "Sanitizer verified upstream; keep open pending a second reader.".to_string(),
        basis_seq: 1,
        subject: AnnotationEndpoint {
            stable_fp: SUBJECT_FP.to_string(),
            expected_version_seq: 1,
            expected_observation_hash: None,
        },
        related: Vec::new(),
        attachment: None,
    }
}

pub(super) fn observation(stable_fp: &str, observation_hash: &str) -> ObservationWrite {
    ObservationWrite {
        projected_finding_id: None,
        identity_id: None,
        identity_alias: None,
        identity_fingerprint: None,
        identity_match_tier: None,
        identity_match_basis: None,
        observation_hash: observation_hash.to_string(),
        stable_fp: stable_fp.to_string(),
        snapshot_hash: "snap3_annotation".to_string(),
        run_id: "run-annotation".to_string(),
        tool: "semgrep".to_string(),
        tool_version: Some("1.0.0".to_string()),
        rule_id: "CWE-89".to_string(),
        rule_set_hash: Some("rules3_annotation".to_string()),
        severity: "high".to_string(),
        title: "Synthetic SQL injection".to_string(),
        message: "synthetic fixture finding".to_string(),
        blob_hash: None,
        byte_start: None,
        byte_end: None,
        display_path: Some("src/fixture.rs".to_string()),
        display_line: Some(3),
        raw_result_hash: format!("raw-{observation_hash}"),
        finding_json: None,
        actor: "scanner".to_string(),
    }
}

/// A verdict without a projected finding id: it exercises the writer's
/// staleness guard without depending on finding-table fixtures.
pub(super) fn decision(stable_fp: &str, read_watermark: u64) -> DecisionWrite {
    DecisionWrite {
        stable_fp: stable_fp.to_string(),
        finding_id: None,
        identity_id: None,
        verdict: "confirmed".to_string(),
        author: "human".to_string(),
        rationale: "synthetic review".to_string(),
        confidence_millis: 1000,
        read_watermark,
        updates_finding_triage: false,
        triage_cost_usd: None,
        triage_cost_usd_exact: true,
        dismiss_reason: None,
        dismissed_by: None,
        review_session_id: None,
        propagation_basis: None,
        source_finding_ids: None,
    }
}

/// A generic audit write that reuses the annotation subject without going
/// through the guarded pathway, as older or unrelated code could.
pub(super) fn unguarded_annotation_write(details: serde_json::Value) -> AuditWrite {
    AuditWrite {
        event_kind: crate::event_log::EventKind::DiagnosticRecorded,
        actor: REVIEWER.to_string(),
        run_id: None,
        stable_fp: None,
        subject: Some(REVIEW_ANNOTATION_SUBJECT.to_string()),
        summary: "unguarded annotation".to_string(),
        details,
    }
}

pub(super) fn accepted(outcome: AnnotationOutcome) -> AnnotationReceipt {
    match outcome {
        AnnotationOutcome::Accepted(receipt) => receipt,
        other => panic!("expected an accepted annotation, got {other:?}"),
    }
}

pub(super) fn replayed(outcome: AnnotationOutcome) -> AnnotationReceipt {
    match outcome {
        AnnotationOutcome::Replayed(receipt) => receipt,
        other => panic!("expected a replayed receipt, got {other:?}"),
    }
}

pub(super) fn rejected(outcome: AnnotationOutcome) -> AnnotationRejection {
    match outcome {
        AnnotationOutcome::Rejected(rejection) => rejection,
        other => panic!("expected a rejection, got {other:?}"),
    }
}
