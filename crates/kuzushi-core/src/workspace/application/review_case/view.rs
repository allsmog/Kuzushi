//! Versioned read model (`kuzushi.review-case/1`). Observation, decision,
//! reviewer capture, target and checkout stay separate; every unknown is an
//! explicit availability state, never an empty value.
use super::super::review_source_applicability::RecordedRunLookup;
use super::token::ReviewReadToken;
use crate::findings::assess_case::{Assessment, TargetComparison};
use crate::findings::{ReviewDecisionVerdict, Severity};
use serde::Serialize;

pub const REVIEW_CASE_SCHEMA: &str = "kuzushi.review-case/1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum CaseAvailability<T> {
    Present(T),
    NotRecorded,
    NotRequested,
    Missing,
    Withheld,
    Unsupported,
    LimitExceeded,
    Invalid,
    TemporarilyUnavailable,
}

impl<T> CaseAvailability<T> {
    pub fn present(&self) -> Option<&T> {
        match self {
            Self::Present(value) => Some(value),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseSubject {
    /// Operator input, kept for display only.
    pub reference: String,
    pub alias: Option<String>,
    pub finding_id: Option<i64>,
    pub identity_id: Option<String>,
    pub fingerprint: String,
    pub stable_fp: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub file_path: String,
    pub start_line: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseDecision {
    pub decision_id: Option<i64>,
    pub verdict: ReviewDecisionVerdict,
    pub author: String,
    pub actor: Option<String>,
    pub rationale: String,
    pub decided_at: Option<String>,
    pub event_seq: Option<u64>,
    pub event_hash: Option<String>,
    pub read_watermark: Option<u64>,
    /// `selected_finding`, `durable_identity` or `scanner_triage`.
    pub origin: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseObservedBasis {
    pub run_id: String,
    pub snapshot_hash: String,
    pub run_lookup: RecordedRunLookup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseReviewedCapture {
    pub snapshot_hash: String,
    pub tree_hash: String,
    pub captured_at: String,
    pub cited_path: Option<String>,
    pub cited_state: Option<String>,
    pub cited_blob_hash: Option<String>,
}

/// Legacy outcomes reported beside the new explanation, never replaced by it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyReviewOutcome {
    pub terminal_verdict: bool,
    pub complete_filter_member: bool,
    pub conflict: Option<String>,
    pub source_applicability: Option<super::super::WorkspaceReviewSourceApplicability>,
    pub sarif_checkout_applicability: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseTargetMode {
    Recorded,
    NamedRun,
    Checkout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseTarget {
    pub mode: CaseTargetMode,
    pub comparison: TargetComparison,
    pub named_run: Option<CaseObservedBasis>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseCheckout {
    /// True only when the operator explicitly requested a checkout read.
    pub touched: bool,
    pub comparison: TargetComparison,
    /// Bytes compared, so a reader cannot mistake one file for a tree.
    pub compared_scope: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewCaseV1 {
    pub schema: &'static str,
    pub subject: CaseSubject,
    pub decision: CaseAvailability<CaseDecision>,
    pub observed: CaseAvailability<CaseObservedBasis>,
    pub later_observation: CaseAvailability<CaseObservedBasis>,
    pub reviewed: CaseAvailability<CaseReviewedCapture>,
    pub target: CaseTarget,
    pub checkout: CaseCheckout,
    pub legacy: LegacyReviewOutcome,
    pub assessment: Assessment,
    pub token: ReviewReadToken,
}
