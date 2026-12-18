//! Frozen facts and assessment result types. Wire tokens are snake_case,
//! object keys camelCase, reason codes SCREAMING_SNAKE_CASE.
use super::reasons::{Reason, ReasonCode};
use crate::findings::ReviewDecisionVerdict;
use serde::Serialize;

pub const CASE_POLICY_VERSION: &str = "kuzushi.case-policy/1";

/// Versioned policy knobs. Limits bound ancestry traversal; reaching one
/// makes independence unknown instead of complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CasePolicy {
    pub version: String,
    pub max_ancestry_depth: usize,
    pub max_ancestry_nodes: usize,
}

impl CasePolicy {
    pub fn v1() -> Self {
        Self {
            version: CASE_POLICY_VERSION.to_owned(),
            max_ancestry_depth: 32,
            max_ancestry_nodes: 2_000,
        }
    }
}

impl Default for CasePolicy {
    fn default() -> Self {
        Self::v1()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Alignment {
    Unchecked,
    ExactInDeclaredScope,
    Changed,
    ConfirmScope,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    Unassessed,
    Unsupported,
    Indeterminate,
    Supported,
    Contradicted,
    Contested,
}

impl Support {
    pub fn is_adverse(self) -> bool {
        matches!(self, Self::Contradicted | Self::Contested)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewNeed {
    NoNewBlocker,
    Required,
    Unresolved,
}

impl ReviewNeed {
    fn rank(self) -> u8 {
        match self {
            Self::NoNewBlocker => 0,
            Self::Unresolved => 1,
            Self::Required => 2,
        }
    }

    /// The stronger of two needs. `Required` outranks `Unresolved`.
    pub fn max(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// How the historical decision relates to later recorded observations.
/// Mirrors the legacy recorded classifier plus the two states it folds away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordedSourceStatus {
    LatestObservation,
    MatchingRecordedSource,
    ReassessmentRequired,
    LaterSourceUnverified,
    /// A run lookup was refused by the bounded run cache. Never a match.
    RunLookupLimit,
    UnrecordedSource,
    NoDecision,
}

/// The exact historical decision endpoint. Later observations never rewrite it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionFact {
    pub id: String,
    pub verdict: ReviewDecisionVerdict,
    pub event_hash: Option<String>,
    /// Legacy conflict token when the terminal verdict conflicts with the finding.
    pub conflict: Option<String>,
    /// True only when the decision event carries an explicit reviewer capture.
    pub reviewed_capture: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InputStatus {
    Matched,
    Changed,
    Missing,
    Excluded,
    Unstable,
    Incomparable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InputComparison {
    pub input: String,
    pub status: InputStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparedTarget {
    pub target_id: String,
    /// `None` when dirty state was not recorded; never assumed clean.
    pub dirty: Option<bool>,
    /// False when no requirement manifest exists; completeness stays unknown.
    pub requirements_declared: bool,
    pub inputs: Vec<InputComparison>,
    /// A path outside the declared inputs differs between the two bases.
    pub undeclared_change: bool,
    /// Branch or build context differs while declared inputs match.
    pub context_caution: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TargetComparison {
    NotRequested,
    Unbound {
        #[serde(rename = "targetId")]
        target_id: Option<String>,
    },
    Compared(ComparedTarget),
}

impl TargetComparison {
    pub fn target_id(&self) -> Option<&str> {
        match self {
            Self::Compared(target) => Some(target.target_id.as_str()),
            Self::Unbound { target_id } => target_id.as_deref(),
            Self::NotRequested => None,
        }
    }
}

/// A deterministic property with an exact expected count for one input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PropertyQuestion {
    pub id: String,
    pub expected_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Measurement,
    Interpretation,
    Locator,
}

/// One evidence record. `parents` are provenance-bearing derived-from edges
/// only; navigation links must not appear here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceNode {
    pub id: String,
    pub kind: EvidenceKind,
    pub question: Option<String>,
    pub bound_to: Option<String>,
    pub measured_count: Option<u64>,
    pub parents: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseFacts {
    pub decision: Option<DecisionFact>,
    pub recorded_source: RecordedSourceStatus,
    /// Recorded or named-snapshot comparison.
    pub target: TargetComparison,
    /// Explicit live checkout comparison; `NotRequested` in recorded mode.
    pub checkout: TargetComparison,
    pub question: Option<PropertyQuestion>,
    pub evidence: Vec<EvidenceNode>,
}

/// Raw deliveries, unique observations, qualified measurements and primary
/// roots are separate counts. `primary_roots: None` means independence unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceSummary {
    pub deliveries: usize,
    pub unique_observations: usize,
    pub qualified: usize,
    pub primary_roots: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub policy: String,
    pub recorded_source: RecordedSourceStatus,
    pub alignment: Alignment,
    pub checkout: Alignment,
    pub support: Support,
    pub need: ReviewNeed,
    pub headline: Option<ReasonCode>,
    pub reasons: Vec<Reason>,
    pub evidence: EvidenceSummary,
}
