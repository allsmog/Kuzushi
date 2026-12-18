//! Stable reason catalog, rank order and next-action mapping.
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    // Identity and storage
    AmbiguousSubject,
    IndexUnavailable,
    ProjectionBehind,
    ChangedDuringRead,
    // Basis and scope
    NoTargetRequested,
    ObservationOnly,
    ScopeMismatch,
    DirtyTarget,
    DirtyStateUnknown,
    ScopeConfirmation,
    MatchingInputs,
    // Input
    SourceChanged,
    InputMissing,
    InputExcluded,
    RunLookupLimit,
    RulesetChanged,
    AssumptionExpired,
    // Evidence
    IntegrityFailed,
    Withheld,
    CommonOrigin,
    AncestryUnknown,
    ContraryObservation,
    ConflictingEvidence,
    ObservationMissing,
    // Historical decision
    Unreviewed,
    DecisionDeferred,
    DecisionConflict,
}

impl ReasonCode {
    pub fn as_str(self) -> &'static str {
        reason_text(self).0
    }

    /// 0 identity/integrity, 1 direct contradiction, 2 changed dependency,
    /// 3 missing context, 4 informational.
    pub fn rank(self) -> u8 {
        reason_text(self).1
    }

    pub fn next_action(self) -> NextAction {
        reason_text(self).2
    }
}

/// What the reviewer can do next. Every action is read-only or a separate
/// guarded human command; none is performed by the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NextAction {
    SelectSubject,
    RefreshRead,
    RequestTargetComparison,
    ConfirmScope,
    ReviewDirtyCapture,
    ShowDecisionScope,
    CompareChangedInput,
    RequestMissingInput,
    InspectRunHistory,
    InspectArtifact,
    InspectAncestry,
    OpenObservation,
    ReconcileEvidence,
    RequestObservation,
    RecordDecision,
    ResolveFollowUp,
    ResolveConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reason {
    pub code: ReasonCode,
    pub subject: String,
    pub inputs: Vec<String>,
    pub evidence: Vec<String>,
    pub next: NextAction,
}

impl Reason {
    pub fn new(code: ReasonCode, subject: impl Into<String>) -> Self {
        Self {
            code,
            subject: subject.into(),
            inputs: Vec::new(),
            evidence: Vec::new(),
            next: code.next_action(),
        }
    }

    pub fn with_inputs(mut self, inputs: Vec<String>) -> Self {
        self.inputs = sorted(inputs);
        self
    }

    pub fn with_evidence(mut self, evidence: Vec<String>) -> Self {
        self.evidence = sorted(evidence);
        self
    }
}

fn sorted(mut values: Vec<String>) -> Vec<String> {
    values.sort();
    values.dedup();
    values
}

/// Stable order: rank, then code, subject and references. Exact duplicates
/// collapse; every distinct reason is kept.
pub(super) fn order_reasons(mut reasons: Vec<Reason>) -> Vec<Reason> {
    reasons.sort_by(|left, right| reason_key(left).cmp(&reason_key(right)));
    reasons.dedup();
    reasons
}

fn reason_key(reason: &Reason) -> (u8, &'static str, &str, &[String], &[String]) {
    (
        reason.code.rank(),
        reason.code.as_str(),
        reason.subject.as_str(),
        reason.evidence.as_slice(),
        reason.inputs.as_slice(),
    )
}

fn reason_text(code: ReasonCode) -> (&'static str, u8, NextAction) {
    use NextAction as A;
    use ReasonCode::*;
    match code {
        AmbiguousSubject => ("AMBIGUOUS_SUBJECT", 0, A::SelectSubject),
        IndexUnavailable => ("INDEX_UNAVAILABLE", 0, A::RefreshRead),
        ProjectionBehind => ("PROJECTION_BEHIND", 0, A::RefreshRead),
        ChangedDuringRead => ("CHANGED_DURING_READ", 0, A::RefreshRead),
        IntegrityFailed => ("INTEGRITY_FAILED", 0, A::InspectArtifact),
        Withheld => ("WITHHELD", 0, A::InspectArtifact),
        ContraryObservation => ("CONTRARY_OBSERVATION", 1, A::OpenObservation),
        ConflictingEvidence => ("CONFLICTING_EVIDENCE", 1, A::ReconcileEvidence),
        DecisionConflict => ("DECISION_CONFLICT", 1, A::ResolveConflict),
        SourceChanged => ("SOURCE_CHANGED", 2, A::CompareChangedInput),
        RulesetChanged => ("RULESET_CHANGED", 2, A::CompareChangedInput),
        AssumptionExpired => ("ASSUMPTION_EXPIRED", 2, A::CompareChangedInput),
        _ => context_reason_text(code),
    }
}

fn context_reason_text(code: ReasonCode) -> (&'static str, u8, NextAction) {
    use NextAction as A;
    use ReasonCode::*;
    match code {
        ScopeMismatch => ("SCOPE_MISMATCH", 3, A::RequestTargetComparison),
        DirtyTarget => ("DIRTY_TARGET", 3, A::ReviewDirtyCapture),
        DirtyStateUnknown => ("DIRTY_STATE_UNKNOWN", 3, A::ReviewDirtyCapture),
        ScopeConfirmation => ("SCOPE_CONFIRMATION", 3, A::ConfirmScope),
        InputMissing => ("INPUT_MISSING", 3, A::RequestMissingInput),
        InputExcluded => ("INPUT_EXCLUDED", 3, A::RequestMissingInput),
        RunLookupLimit => ("RUN_LOOKUP_LIMIT", 3, A::InspectRunHistory),
        CommonOrigin => ("COMMON_ORIGIN", 3, A::InspectAncestry),
        AncestryUnknown => ("ANCESTRY_UNKNOWN", 3, A::InspectAncestry),
        ObservationMissing => ("OBSERVATION_MISSING", 3, A::RequestObservation),
        Unreviewed => ("UNREVIEWED", 3, A::RecordDecision),
        DecisionDeferred => ("DECISION_DEFERRED", 3, A::ResolveFollowUp),
        _ => informational_reason_text(code),
    }
}

fn informational_reason_text(code: ReasonCode) -> (&'static str, u8, NextAction) {
    use NextAction as A;
    use ReasonCode::*;
    match code {
        NoTargetRequested => ("NO_TARGET_REQUESTED", 4, A::RequestTargetComparison),
        ObservationOnly => ("OBSERVATION_ONLY", 4, A::ShowDecisionScope),
        _ => ("MATCHING_INPUTS", 4, A::ShowDecisionScope),
    }
}
