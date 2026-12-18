//! Read-only hydration of recorded case facts from an opened v3 projection.
//! Uses the same effective-decision index, decision basis and recorded-source
//! classifier as legacy export/report paths so legacy outcomes are measured,
//! not re-derived. Never writes, repairs, runs tools or reads the checkout.
//! The reviewer capture is taken only from the effective decision's own event
//! and must bind to that decision's target, finding row, generation and read
//! watermark; otherwise it is `invalid` or `unsupported`, never reconstructed.
use super::super::export_decision_basis::{decision_basis, WorkspaceReviewDecisionBasis};
use super::super::review_source_applicability::{RecordedRunLookup, ReviewSourceReader};
use super::super::{WorkspaceFindingReviewContext, WorkspaceReviewSourceApplicability};
use super::view::*;
use crate::findings::assess_case::{DecisionFact, RecordedSourceStatus};
use crate::findings::{
    EffectiveReviewStateIndex, Finding, FindingStore, ReviewDecisionRecord, ReviewSourceCapture,
};
use crate::WorkspaceTarget;
use anyhow::Result;

pub(super) struct RecordedCase {
    pub decision: CaseAvailability<CaseDecision>,
    pub decision_fact: Option<DecisionFact>,
    pub observed: CaseAvailability<CaseObservedBasis>,
    pub later_observation: CaseAvailability<CaseObservedBasis>,
    pub reviewed: CaseAvailability<CaseReviewedCapture>,
    pub reviewed_capture: Option<ReviewSourceCapture>,
    pub legacy: LegacyReviewOutcome,
    pub recorded_source: RecordedSourceStatus,
}

pub(super) fn recorded_case(
    workspace: &WorkspaceTarget,
    store: &FindingStore,
    all: &[Finding],
    finding: &Finding,
    reader: &mut ReviewSourceReader<'_>,
) -> Result<RecordedCase> {
    let (context, record) = effective_review(store, all, finding)?;
    let basis = decision_basis(store, finding, context.as_ref())?;
    let legacy = legacy_outcome(finding, context.as_ref(), basis.as_ref(), reader);
    let anchor = capture_anchor(workspace, all, record.as_ref());
    let (reviewed, reviewed_capture) = reviewed_capture(store, context.as_ref(), anchor.as_ref());
    let observed = observed_basis(basis.as_ref(), reader);
    let later_observation = later_basis(basis.as_ref(), reader);
    let decision = decision_view(context.as_ref(), record.as_ref(), finding);
    // Legacy completion deliberately suppresses applicability for conflicts.
    // A suppressed classification does not erase the recorded decision.
    let source = decision.present().map(|_| {
        legacy.source_applicability.unwrap_or_else(|| {
            basis
                .as_ref()
                .map(|recorded| reader.classify(recorded))
                .unwrap_or(WorkspaceReviewSourceApplicability::UnrecordedSource)
        })
    });
    let recorded_source = recorded_source_status(source, &observed, &later_observation);
    let decision_fact = decision_fact(&decision, &legacy, reviewed.present().is_some());
    Ok(RecordedCase {
        decision,
        decision_fact,
        observed,
        later_observation,
        reviewed,
        reviewed_capture,
        legacy,
        recorded_source,
    })
}

/// The effective decision over the whole ledger, exactly as export selects it.
fn effective_review(
    store: &FindingStore,
    all: &[Finding],
    finding: &Finding,
) -> Result<(
    Option<WorkspaceFindingReviewContext>,
    Option<ReviewDecisionRecord>,
)> {
    let records = store.list_review_decisions_for_findings(all)?;
    let index = EffectiveReviewStateIndex::from_findings_and_decisions(all, &records);
    let Some(decision) = index.effective_decision_for(finding) else {
        return Ok((None, None));
    };
    let record = decision
        .record_id()
        .and_then(|id| records.iter().find(|record| record.id == id))
        .cloned();
    let context = match &record {
        Some(record) => WorkspaceFindingReviewContext::from_record_for_finding(record, finding),
        None => decision.export_review_context(),
    };
    Ok((Some(context), record))
}

fn legacy_outcome(
    finding: &Finding,
    context: Option<&WorkspaceFindingReviewContext>,
    basis: Option<&WorkspaceReviewDecisionBasis>,
    reader: &mut ReviewSourceReader<'_>,
) -> LegacyReviewOutcome {
    let complete = context
        .map(|review| review.is_terminal_for_finding(finding))
        .or_else(|| {
            WorkspaceFindingReviewContext::from_finding(finding)
                .map(|review| review.is_terminal_for_finding(finding))
        })
        .unwrap_or(false);
    LegacyReviewOutcome {
        terminal_verdict: context.is_some_and(WorkspaceFindingReviewContext::is_terminal),
        complete_filter_member: complete,
        conflict: context
            .and_then(|review| review.decision_conflict_label(finding))
            .map(str::to_owned),
        source_applicability: report_applicability(finding, context, basis, reader),
        sarif_checkout_applicability: "not_assessed",
    }
}

/// Mirrors report completion: only terminal, conflict-free decisions are
/// classified; a missing basis is `unrecorded_source`.
fn report_applicability(
    finding: &Finding,
    context: Option<&WorkspaceFindingReviewContext>,
    basis: Option<&WorkspaceReviewDecisionBasis>,
    reader: &mut ReviewSourceReader<'_>,
) -> Option<WorkspaceReviewSourceApplicability> {
    context.filter(|review| review.is_terminal_for_finding(finding))?;
    Some(match basis {
        Some(basis) => reader.classify(basis),
        None => WorkspaceReviewSourceApplicability::UnrecordedSource,
    })
}

type ReviewedCapture = (
    CaseAvailability<CaseReviewedCapture>,
    Option<ReviewSourceCapture>,
);

/// What a reviewer capture must name to belong to the effective decision:
/// this target, the decision's own finding row and generation, and the read
/// watermark the decision event recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CaptureAnchor {
    pub target_identity: String,
    pub finding_id: i64,
    pub stable_fp: Option<String>,
    pub read_watermark: Option<u64>,
}

fn capture_anchor(
    workspace: &WorkspaceTarget,
    all: &[Finding],
    record: Option<&ReviewDecisionRecord>,
) -> Option<CaptureAnchor> {
    let record = record?;
    Some(CaptureAnchor {
        target_identity: crate::workflow_attempts::canonical_target_identity(workspace.root()),
        finding_id: record.finding_id,
        stable_fp: all
            .iter()
            .find(|finding| finding.id == Some(record.finding_id))
            .map(crate::findings::finding_stable_fp),
        read_watermark: record
            .provenance
            .as_ref()
            .and_then(|provenance| provenance.read_watermark),
    })
}

/// The capture is read from the decision's own event payload. A capture that
/// does not bind to that decision is never shown and never reconstructed.
fn reviewed_capture(
    store: &FindingStore,
    context: Option<&WorkspaceFindingReviewContext>,
    anchor: Option<&CaptureAnchor>,
) -> ReviewedCapture {
    let Some(decision_id) = context.and_then(|review| review.decision_id) else {
        return (CaseAvailability::NotRecorded, None);
    };
    match store.reviewed_source_for_decision(decision_id) {
        Ok(Some(capture)) => bound_capture(capture, anchor),
        Ok(None) => (CaseAvailability::NotRecorded, None),
        Err(_) => (CaseAvailability::Invalid, None),
    }
}

fn bound_capture(capture: ReviewSourceCapture, anchor: Option<&CaptureAnchor>) -> ReviewedCapture {
    match capture_binding(&capture, anchor) {
        CaptureBinding::Bound => (
            CaseAvailability::Present(capture_view(&capture)),
            Some(capture),
        ),
        CaptureBinding::UnsupportedVersion => (CaseAvailability::Unsupported, None),
        CaptureBinding::Unbound => (CaseAvailability::Invalid, None),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CaptureBinding {
    Bound,
    UnsupportedVersion,
    Unbound,
}

pub(super) fn capture_binding(
    capture: &ReviewSourceCapture,
    anchor: Option<&CaptureAnchor>,
) -> CaptureBinding {
    if capture.schema_version != 1 {
        return CaptureBinding::UnsupportedVersion;
    }
    match anchor {
        Some(anchor) if anchors_capture(anchor, capture) => CaptureBinding::Bound,
        _ => CaptureBinding::Unbound,
    }
}

fn anchors_capture(anchor: &CaptureAnchor, capture: &ReviewSourceCapture) -> bool {
    capture.target_identity == anchor.target_identity
        && capture.finding_id == anchor.finding_id
        && anchor.stable_fp.as_deref() == Some(capture.stable_fp.as_str())
        && anchor
            .read_watermark
            .is_none_or(|watermark| watermark == capture.read_watermark)
}

fn capture_view(capture: &ReviewSourceCapture) -> CaseReviewedCapture {
    let cited = capture.cited_file.as_ref();
    CaseReviewedCapture {
        snapshot_hash: capture.snapshot_hash.clone(),
        tree_hash: capture.tree_hash.clone(),
        captured_at: capture.captured_at.clone(),
        cited_path: cited.map(|file| file.path.clone()),
        cited_state: cited.map(|file| captured_state_token(file.state).to_owned()),
        cited_blob_hash: cited
            .and_then(|file| file.blob_hash.as_ref())
            .map(ToString::to_string),
    }
}

fn captured_state_token(state: crate::findings::ReviewCapturedFileState) -> &'static str {
    use crate::findings::ReviewCapturedFileState::*;
    match state {
        Captured => "captured",
        ExcludedOrMissing => "excluded_or_missing",
        TooLarge => "too_large",
        BinaryOrInvalidText => "binary_or_invalid_text",
    }
}

fn observed_basis(
    basis: Option<&WorkspaceReviewDecisionBasis>,
    reader: &mut ReviewSourceReader<'_>,
) -> CaseAvailability<CaseObservedBasis> {
    match basis {
        Some(basis) => CaseAvailability::Present(CaseObservedBasis {
            run_id: basis.run_id.clone(),
            snapshot_hash: basis.snapshot_hash.clone(),
            run_lookup: reader.lookup(&basis.run_id),
        }),
        None => CaseAvailability::NotRecorded,
    }
}

fn later_basis(
    basis: Option<&WorkspaceReviewDecisionBasis>,
    reader: &mut ReviewSourceReader<'_>,
) -> CaseAvailability<CaseObservedBasis> {
    match basis.and_then(|basis| basis.later_observation.as_ref()) {
        Some(later) => CaseAvailability::Present(CaseObservedBasis {
            run_id: later.run_id.clone(),
            snapshot_hash: later.snapshot_hash.clone(),
            run_lookup: reader.lookup(&later.run_id),
        }),
        None => CaseAvailability::NotRecorded,
    }
}

fn recorded_source_status(
    source: Option<WorkspaceReviewSourceApplicability>,
    observed: &CaseAvailability<CaseObservedBasis>,
    later: &CaseAvailability<CaseObservedBasis>,
) -> RecordedSourceStatus {
    use WorkspaceReviewSourceApplicability as Legacy;
    match source {
        None => RecordedSourceStatus::NoDecision,
        Some(Legacy::LatestObservation) => RecordedSourceStatus::LatestObservation,
        Some(Legacy::MatchingRecordedSource) => RecordedSourceStatus::MatchingRecordedSource,
        Some(Legacy::ReassessmentRequired) => RecordedSourceStatus::ReassessmentRequired,
        Some(Legacy::UnrecordedSource) => RecordedSourceStatus::UnrecordedSource,
        Some(Legacy::LaterSourceUnverified) => unverified_status(observed, later),
    }
}

/// A refused lookup is named as a limit, never folded into a guessed match.
fn unverified_status(
    observed: &CaseAvailability<CaseObservedBasis>,
    later: &CaseAvailability<CaseObservedBasis>,
) -> RecordedSourceStatus {
    let limited = [observed, later]
        .into_iter()
        .filter_map(CaseAvailability::present)
        .any(|basis| basis.run_lookup == RecordedRunLookup::LimitReached);
    if limited {
        RecordedSourceStatus::RunLookupLimit
    } else {
        RecordedSourceStatus::LaterSourceUnverified
    }
}

fn decision_view(
    context: Option<&WorkspaceFindingReviewContext>,
    record: Option<&ReviewDecisionRecord>,
    finding: &Finding,
) -> CaseAvailability<CaseDecision> {
    let Some(context) = context else {
        return CaseAvailability::NotRecorded;
    };
    let provenance = record.and_then(|record| record.provenance.as_ref());
    CaseAvailability::Present(CaseDecision {
        decision_id: context.decision_id,
        verdict: context.decision.verdict,
        author: context.decision.author.as_str().to_owned(),
        actor: context.decision.actor.clone(),
        rationale: context.decision.rationale.clone(),
        decided_at: context.decided_at.clone(),
        event_seq: provenance.map(|value| value.event_seq),
        event_hash: provenance.map(|value| value.event_hash.clone()),
        read_watermark: context.read_watermark,
        origin: decision_origin(record, finding),
    })
}

fn decision_origin(record: Option<&ReviewDecisionRecord>, finding: &Finding) -> &'static str {
    match record {
        Some(record) if finding.id == Some(record.finding_id) => "selected_finding",
        Some(_) => "durable_identity",
        None => "carried_or_scanner_triage",
    }
}

fn decision_fact(
    decision: &CaseAvailability<CaseDecision>,
    legacy: &LegacyReviewOutcome,
    reviewed_capture: bool,
) -> Option<DecisionFact> {
    let decision = decision.present()?;
    Some(DecisionFact {
        id: decision
            .decision_id
            .map(|id| format!("decision:{id}"))
            .unwrap_or_else(|| "decision:unrecorded".to_owned()),
        verdict: decision.verdict,
        event_hash: decision.event_hash.clone(),
        conflict: legacy.conflict.clone(),
        reviewed_capture,
    })
}
