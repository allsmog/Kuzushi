//! Review case query: one read-only entry point that owns case meaning for
//! CLI explain, TUI detail and later report previews.
//!
//! API contract (`kuzushi_core::workspace::review_case`):
//!
//! ```text
//! pub fn explain_review_case(workspace: &WorkspaceTarget, query: &ReviewCaseQuery)
//!     -> anyhow::Result<ReviewCaseResponse>
//! pub fn present_review_case(response: &ReviewCaseResponse) -> ReviewCasePresentation
//!
//! ReviewCaseQuery { reference: String, target: ReviewTargetRequest,
//!                   policy: CasePolicy, expected: Option<ReviewReadToken> }
//! ReviewTargetRequest = Recorded | NamedRun { run_id } | Checkout
//! ReviewCaseResponse (tag "status") =
//!     case(ReviewCaseV1) | no_recorded_investigation | not_found { reference }
//!   | unavailable { code, detail } | stale { expected, current }
//!   | changed_during_read
//! ReviewCaseV1 { schema, subject, decision, observed, laterObservation, reviewed,
//!                target, checkout, legacy, assessment, token }
//! ReviewCasePresentation { status, headline, need, next, rows: [(label, value)],
//!                          reasons: [ReviewCaseReasonLine] } + plain_lines()
//! ```
//!
//! Guarantees: reads a private copy of the findings projection opened with
//! `open_read_only` (no migration, repair or writer); never runs tools,
//! providers or exports; recorded mode never constructs a checkout reader.
//! Only an absent workspace is `no_recorded_investigation`; a missing,
//! unsafe, busy, oversized, unsupported or lagging index is a named
//! `unavailable` diagnostic. An explicit checkout is hashed at most once per
//! request. After the reads, the projection files, subject identity, run
//! summaries and checkout file are rechecked; drift discards the result and
//! retries once, then answers `changed_during_read`. A supplied expected
//! token that no longer matches answers `stale` without substituting a case.
mod compare;
mod hydrate;
mod log_position;
mod present;
mod snapshot;
mod token;
mod view;

pub use compare::CHECKOUT_TARGET_ID;
pub use present::{present_review_case, ReviewCasePresentation, ReviewCaseReasonLine};
pub use token::{ReviewReadToken, REVIEW_CASE_READER_VERSION};
pub use view::*;

use super::review_source_applicability::{RecordedRunLookup, ReviewSourceReader};
use crate::findings::assess_case::{
    assess_case, CaseFacts, CasePolicy, ReasonCode, TargetComparison,
};
use crate::findings::{
    finding_stable_fp, resolve_finding_alias, stable_finding_alias, Finding, FindingStore,
};
use crate::storage_v3::ProjectionMeta;
use crate::WorkspaceTarget;
use anyhow::Result;
use serde::Serialize;

/// The first read plus one retry; repeated drift is reported, not retried.
const READ_ATTEMPTS: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewTargetRequest {
    Recorded,
    NamedRun { run_id: String },
    Checkout,
}

#[derive(Debug, Clone)]
pub struct ReviewCaseQuery {
    pub reference: String,
    pub target: ReviewTargetRequest,
    pub policy: CasePolicy,
    pub expected: Option<ReviewReadToken>,
}

impl ReviewCaseQuery {
    pub fn recorded(reference: impl Into<String>) -> Self {
        Self {
            reference: reference.into(),
            target: ReviewTargetRequest::Recorded,
            policy: CasePolicy::v1(),
            expected: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ReviewCaseResponse {
    Case(Box<ReviewCaseV1>),
    NoRecordedInvestigation,
    NotFound {
        reference: String,
    },
    Unavailable {
        code: ReasonCode,
        detail: String,
    },
    Stale {
        expected: Box<ReviewReadToken>,
        current: Box<ReviewReadToken>,
    },
    ChangedDuringRead,
}

enum ReadAttempt {
    Done(ReviewCaseResponse),
    Drifted,
    /// A diagnostic that can be transient (a writer between its log append
    /// and projection apply). Retried once, then reported as is.
    Lagging(ReviewCaseResponse),
}

pub fn explain_review_case(
    workspace: &WorkspaceTarget,
    query: &ReviewCaseQuery,
) -> Result<ReviewCaseResponse> {
    let mut checkout = compare::CheckoutMemo::default();
    let mut lagging = None;
    for _ in 0..READ_ATTEMPTS {
        match read_attempt(workspace, query, &mut checkout) {
            ReadAttempt::Done(response) => {
                return Ok(guard_expected(response, query.expected.as_ref()))
            }
            ReadAttempt::Drifted => lagging = None,
            ReadAttempt::Lagging(response) => lagging = Some(response),
        }
    }
    Ok(lagging.unwrap_or(ReviewCaseResponse::ChangedDuringRead))
}

fn read_attempt(
    workspace: &WorkspaceTarget,
    query: &ReviewCaseQuery,
    checkout: &mut compare::CheckoutMemo,
) -> ReadAttempt {
    let snapshot = match open_at_log_head(workspace) {
        Ok(snapshot) => snapshot,
        Err(outcome) => return outcome,
    };
    let result = read_case_once(workspace, &snapshot.store, query, checkout);
    if !snapshot.stable() {
        return ReadAttempt::Drifted;
    }
    result.unwrap_or_else(|_| ReadAttempt::Done(unavailable("could not read the recorded case")))
}

/// The log head is read before the projection is copied. A writer appends to
/// the log before applying it, so a copy behind that head is either a writer
/// mid-commit (gone on retry) or a projection that genuinely lags.
/// Let other recorded readers use the same bounded private SQLite copy.
/// Never hand the source path to SQLite, even for a read-only connection.
pub(crate) fn with_projection_copy<T>(
    target: &WorkspaceTarget,
    read: impl FnOnce(&std::path::Path) -> Result<T>,
) -> Result<T> {
    let snapshot = open_at_log_head(target)
        .map_err(|_| anyhow::anyhow!("Could not capture a current, stable review index"))?;
    let path = snapshot
        .store
        .db_path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("Review copy has no database path"))?;
    let result = read(path)?;
    anyhow::ensure!(
        snapshot.stable(),
        "Review index changed during read. Refresh the preview."
    );
    Ok(result)
}

fn open_at_log_head(workspace: &WorkspaceTarget) -> Result<snapshot::ReadSnapshot, ReadAttempt> {
    let head = log_position::event_log_head(&workspace.event_log_dir()).map_err(|_| {
        ReadAttempt::Done(unavailable(
            "event log head is unreadable; the findings index position cannot be verified",
        ))
    })?;
    let snapshot = open_recorded_store(workspace)?;
    match projection_behind(&snapshot.store, head) {
        Some(behind) => Err(ReadAttempt::Lagging(behind)),
        None => Ok(snapshot),
    }
}

fn open_recorded_store(workspace: &WorkspaceTarget) -> Result<snapshot::ReadSnapshot, ReadAttempt> {
    let path = workspace.findings_db_path();
    if !path.exists() {
        return Err(ReadAttempt::Done(missing_index(workspace)));
    }
    match snapshot::ReadSnapshot::capture(&path) {
        Ok(Some(snapshot)) => Ok(snapshot),
        Ok(None) => Err(ReadAttempt::Drifted),
        Err(refusal) => Err(ReadAttempt::Done(unavailable(refusal.detail()))),
    }
}

/// Only an absent workspace is "no recorded investigation"; present state
/// with a missing index is a named diagnostic, never initialized or repaired.
fn missing_index(workspace: &WorkspaceTarget) -> ReviewCaseResponse {
    if workspace.state_dir().exists() {
        return unavailable("v3 state exists but its findings index is missing");
    }
    ReviewCaseResponse::NoRecordedInvestigation
}

/// Names the last trustworthy position instead of serving a lagging index.
fn projection_behind(store: &FindingStore, head: Option<u64>) -> Option<ReviewCaseResponse> {
    let head = head?;
    let applied = store.projection_meta().ok()?.applied_seq;
    (applied < head).then(|| ReviewCaseResponse::Unavailable {
        code: ReasonCode::ProjectionBehind,
        detail: format!(
            "findings index applied seq {applied} is behind event log head {head}; \
             last trustworthy position is seq {applied}; this read does not replay or repair"
        ),
    })
}

fn unavailable(detail: &str) -> ReviewCaseResponse {
    ReviewCaseResponse::Unavailable {
        code: ReasonCode::IndexUnavailable,
        detail: detail.to_owned(),
    }
}

fn read_case_once(
    workspace: &WorkspaceTarget,
    store: &FindingStore,
    query: &ReviewCaseQuery,
    checkout: &mut compare::CheckoutMemo,
) -> Result<ReadAttempt> {
    let before = store.projection_meta()?;
    let all = store.list_all_findings()?;
    let finding = match resolve_subject(store, &all, &query.reference) {
        Ok(finding) => finding,
        Err(response) => return Ok(ReadAttempt::Done(response)),
    };
    let case = build_case(workspace, store, &all, &finding, query, before, checkout)?;
    let projection_held = same_position(before, store.projection_meta()?)
        && same_subject(store, &query.reference, &finding)?;
    if !projection_held || !external_cuts_held(workspace, &case, checkout) {
        return Ok(ReadAttempt::Drifted);
    }
    Ok(ReadAttempt::Done(ReviewCaseResponse::Case(Box::new(case))))
}

fn same_position(before: ProjectionMeta, after: ProjectionMeta) -> bool {
    before.applied_seq == after.applied_seq && before.generation == after.generation
}

/// The reference must still resolve to the same row, fingerprint, durable
/// identity and generation. A rekey between the reads is drift.
fn same_subject(store: &FindingStore, reference: &str, finding: &Finding) -> Result<bool> {
    let again = resolve_subject(store, &store.list_all_findings()?, reference);
    Ok(again.is_ok_and(|again| same_identity(&again, finding)))
}

fn same_identity(left: &Finding, right: &Finding) -> bool {
    left.id == right.id
        && left.fingerprint == right.fingerprint
        && left.identity_id == right.identity_id
        && finding_stable_fp(left) == finding_stable_fp(right)
}

/// Run summaries and the checkout live outside SQLite and share no
/// transaction with it. Both are re-observed after the case is assembled.
fn external_cuts_held(
    workspace: &WorkspaceTarget,
    case: &ReviewCaseV1,
    checkout: &compare::CheckoutMemo,
) -> bool {
    checkout.unchanged() && runs_unchanged(workspace, case)
}

fn runs_unchanged(workspace: &WorkspaceTarget, case: &ReviewCaseV1) -> bool {
    let mut reader = ReviewSourceReader::new(workspace);
    case_runs(case)
        .filter(|basis| basis.run_lookup != RecordedRunLookup::LimitReached)
        .all(|basis| reader.lookup(&basis.run_id) == basis.run_lookup)
}

fn case_runs(case: &ReviewCaseV1) -> impl Iterator<Item = &CaseObservedBasis> {
    [
        case.observed.present(),
        case.later_observation.present(),
        case.target.named_run.as_ref(),
    ]
    .into_iter()
    .flatten()
}

fn resolve_subject(
    store: &FindingStore,
    all: &[Finding],
    reference: &str,
) -> Result<Finding, ReviewCaseResponse> {
    if let Some(finding) = resolve_finding_alias(all, reference) {
        return Ok(finding);
    }
    match store.get_finding_by_reference(reference) {
        Ok(Some(finding)) => Ok(finding),
        Ok(None) => Err(ReviewCaseResponse::NotFound {
            reference: reference.to_owned(),
        }),
        Err(error) => Err(ReviewCaseResponse::Unavailable {
            code: ReasonCode::AmbiguousSubject,
            detail: format!("{error:#}"),
        }),
    }
}

fn build_case(
    workspace: &WorkspaceTarget,
    store: &FindingStore,
    all: &[Finding],
    finding: &Finding,
    query: &ReviewCaseQuery,
    meta: ProjectionMeta,
    checkout_memo: &mut compare::CheckoutMemo,
) -> Result<ReviewCaseV1> {
    let mut reader = ReviewSourceReader::new(workspace);
    let recorded = hydrate::recorded_case(workspace, store, all, finding, &mut reader)?;
    let checkout = case_checkout(workspace, &query.target, &recorded, checkout_memo);
    let mut target = case_target(&query.target, &recorded, &mut reader);
    let facts = CaseFacts {
        decision: recorded.decision_fact.clone(),
        recorded_source: recorded.recorded_source,
        target: target.comparison.clone(),
        checkout: checkout.comparison.clone(),
        question: None,
        evidence: Vec::new(),
    };
    let mut assessment = assess_case(&facts, &query.policy);
    if checkout.touched {
        // Show the requested comparison without promoting checkout evidence
        // into the separate recorded target alignment.
        target.comparison = checkout.comparison.clone();
        assessment
            .reasons
            .retain(|reason| reason.code != ReasonCode::NoTargetRequested);
        assessment.headline = assessment.reasons.first().map(|reason| reason.code);
    }
    let token = case_token(
        workspace, finding, &recorded, &target, &checkout, query, meta,
    );
    Ok(ReviewCaseV1 {
        schema: REVIEW_CASE_SCHEMA,
        subject: subject(finding, all, &query.reference),
        decision: recorded.decision,
        observed: recorded.observed,
        later_observation: recorded.later_observation,
        reviewed: recorded.reviewed,
        target,
        checkout,
        legacy: recorded.legacy,
        assessment,
        token,
    })
}

fn case_target(
    request: &ReviewTargetRequest,
    recorded: &hydrate::RecordedCase,
    reader: &mut ReviewSourceReader<'_>,
) -> CaseTarget {
    let ReviewTargetRequest::NamedRun { run_id } = request else {
        return CaseTarget {
            mode: target_mode(request),
            comparison: TargetComparison::NotRequested,
            named_run: None,
        };
    };
    let named = CaseObservedBasis {
        run_id: run_id.clone(),
        // Only reuse an observation already bound to this case and run.
        snapshot_hash: [
            recorded.later_observation.present(),
            recorded.observed.present(),
        ]
        .into_iter()
        .flatten()
        .find(|item| item.run_id == *run_id)
        .map(|item| item.snapshot_hash.clone())
        .unwrap_or_else(|| "not_recorded".to_owned()),
        run_lookup: reader.lookup(run_id),
    };
    CaseTarget {
        mode: CaseTargetMode::NamedRun,
        comparison: compare::named_run_comparison(recorded.observed.present(), &named),
        named_run: Some(named),
    }
}

fn target_mode(request: &ReviewTargetRequest) -> CaseTargetMode {
    match request {
        ReviewTargetRequest::Recorded => CaseTargetMode::Recorded,
        ReviewTargetRequest::NamedRun { .. } => CaseTargetMode::NamedRun,
        ReviewTargetRequest::Checkout => CaseTargetMode::Checkout,
    }
}

/// The only place a checkout byte can be read, and only on explicit request.
fn case_checkout(
    workspace: &WorkspaceTarget,
    request: &ReviewTargetRequest,
    recorded: &hydrate::RecordedCase,
    memo: &mut compare::CheckoutMemo,
) -> CaseCheckout {
    let touched = *request == ReviewTargetRequest::Checkout;
    let comparison = if touched {
        memo.read(workspace, recorded.reviewed_capture.as_ref())
    } else {
        TargetComparison::NotRequested
    };
    CaseCheckout {
        touched,
        comparison,
        compared_scope: if touched { "cited_file_only" } else { "none" },
    }
}

fn subject(finding: &Finding, all: &[Finding], reference: &str) -> CaseSubject {
    CaseSubject {
        reference: reference.to_owned(),
        alias: stable_finding_alias(all, &finding.fingerprint),
        finding_id: finding.id,
        identity_id: finding.identity_id.clone(),
        fingerprint: finding.fingerprint.clone(),
        stable_fp: finding_stable_fp(finding),
        rule_id: finding.rule_id.clone(),
        title: finding.title.clone(),
        severity: finding.severity,
        file_path: finding.file_path.clone(),
        start_line: finding.start_line,
    }
}

fn case_token(
    workspace: &WorkspaceTarget,
    finding: &Finding,
    recorded: &hydrate::RecordedCase,
    target: &CaseTarget,
    checkout: &CaseCheckout,
    query: &ReviewCaseQuery,
    meta: ProjectionMeta,
) -> ReviewReadToken {
    let identity = crate::workflow_attempts::canonical_target_identity(workspace.root());
    let case_id = finding_stable_fp(finding);
    let decision_hash = recorded
        .decision
        .present()
        .and_then(|decision| decision.event_hash.clone());
    ReviewReadToken::build(token::TokenParts {
        policy: &query.policy.version,
        target_identity: &identity,
        meta,
        case_id: &case_id,
        subject_identity: finding.identity_id.as_deref(),
        decision_event_hash: decision_hash.as_deref(),
        observed_runs: observed_runs(recorded),
        basis_digest: basis_digest(recorded),
        target_digest: comparison_digest(&target.comparison, &checkout.comparison),
    })
}

fn observed_runs(recorded: &hydrate::RecordedCase) -> Vec<String> {
    [&recorded.observed, &recorded.later_observation]
        .into_iter()
        .filter_map(CaseAvailability::present)
        .map(|basis| basis.run_id.clone())
        .collect()
}

/// Observations with their run-summary lookups and the reviewer capture,
/// including each availability state, exactly as this read saw them.
fn basis_digest(recorded: &hydrate::RecordedCase) -> String {
    token::cut_digest(
        "review-case-basis",
        &(
            &recorded.observed,
            &recorded.later_observation,
            &recorded.reviewed,
        ),
    )
}

fn comparison_digest(target: &TargetComparison, checkout: &TargetComparison) -> Option<String> {
    if matches!(
        (target, checkout),
        (
            TargetComparison::NotRequested,
            TargetComparison::NotRequested
        )
    ) {
        return None;
    }
    Some(token::cut_digest("review-case-target", &(target, checkout)))
}

fn guard_expected(
    response: ReviewCaseResponse,
    expected: Option<&ReviewReadToken>,
) -> ReviewCaseResponse {
    let (Some(expected), ReviewCaseResponse::Case(case)) = (expected, &response) else {
        return response;
    };
    if expected.same_read(&case.token) {
        return response;
    }
    ReviewCaseResponse::Stale {
        expected: Box::new(expected.clone()),
        current: Box::new(case.token.clone()),
    }
}

#[cfg(test)]
mod tests;
