//! Task 41: scope and provenance limits for an imported formal receipt.
//!
//! Each gap is a distinct, named limit. A missing decoder pin or an
//! unqualified decoder stops assessment before any native field is trusted,
//! so unsupported formats stay unassessed instead of being partially read.

use serde::Serialize;

/// Pinned Formal Verify Anything commit used by the design fixture.
pub const FVA_PINNED_COMMIT: &str = "3d255c93a95ef69ffdf73d175abb840cf1e161d7";
/// Kuzushi-side label for the qualified search-run decoder. This is not a
/// native FVA field; it names the decoder Kuzushi applies.
pub const FVA_SEARCH_RUN_DECODER_SCHEMA: &str = "kuzushi.fva-search-run-decoder/1";
pub const FVA_SEARCH_RUN_ENTRY_POINT: &str = "formal/src/engine.mjs";

/// Lean axioms accepted without further review.
pub const PERMITTED_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];

/// Decoder selection by commit, native entry point, schema and tool version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FvaDecoderPin {
    pub commit: String,
    pub entry_point: String,
    pub schema: String,
    pub tool_version: Option<String>,
}

impl FvaDecoderPin {
    pub fn pinned_search_run() -> Self {
        Self {
            commit: FVA_PINNED_COMMIT.into(),
            entry_point: FVA_SEARCH_RUN_ENTRY_POINT.into(),
            schema: FVA_SEARCH_RUN_DECODER_SCHEMA.into(),
            tool_version: None,
        }
    }

    fn is_qualified_by(&self, qualified: &FvaDecoderPin) -> bool {
        let tool_matches =
            qualified.tool_version.is_none() || qualified.tool_version == self.tool_version;
        self.commit == qualified.commit
            && self.entry_point == qualified.entry_point
            && self.schema == qualified.schema
            && tool_matches
    }
}

/// Decoders qualified against a conformance corpus. The proposed FVA review
/// bundle is deliberately absent until its schema is published and qualified.
pub fn qualified_fva_decoders() -> Vec<FvaDecoderPin> {
    vec![FvaDecoderPin::pinned_search_run()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status", content = "native")]
pub enum NativeProofStatus {
    Solved,
    NotSolved(String),
    Missing,
}

impl NativeProofStatus {
    /// Only the exact native `SOLVED` spelling is accepted as solved.
    pub fn from_native(value: Option<&str>) -> Self {
        match value {
            Some("SOLVED") => Self::Solved,
            Some(other) => Self::NotSolved(other.to_string()),
            None => Self::Missing,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum LedgerEvidence {
    NotSupplied,
    /// A local keyed chain reported an append. It cannot authenticate an
    /// unrelated recipient, and its key is never exported.
    AppendReported,
    IntegrityFailed(String),
    ErrorReported(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum VerifierEvidence {
    NotSupplied,
    Passed,
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SubjectByteStatus {
    Verified,
    Altered(Vec<String>),
    Unchecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum ReplayEvidence {
    NotPerformed,
    Passed { checker: String },
    Failed(String),
}

/// Explicit facts about one receipt, assembled by the caller or by
/// `FvaExampleReport::receipt_facts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormalReceiptFacts {
    pub decoder: Option<FvaDecoderPin>,
    pub native_status: NativeProofStatus,
    /// `None` when the producer did not report axioms.
    pub axioms: Option<Vec<String>>,
    pub ledger: LedgerEvidence,
    pub verifier: VerifierEvidence,
    pub expected_target: String,
    pub receipt_target: Option<String>,
    pub bound: Option<String>,
    pub timed_out: bool,
    pub subject_bytes: SubjectByteStatus,
    pub replay: ReplayEvidence,
}

/// One distinct limit on what a receipt can support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "limit", content = "detail")]
pub enum FormalLimit {
    MissingPin,
    UnqualifiedDecoder(FvaDecoderPin),
    NativeNotSolved(String),
    NativeStatusMissing,
    AxiomsNotReported,
    UnsupportedAxiom(String),
    LedgerAppendUnconfirmed,
    LocalLedgerNotRecipientVerifiable,
    LedgerIntegrityFailed(String),
    LedgerErrorReported(String),
    VerifierFailed(String),
    MissingTarget,
    MismatchedTarget {
        expected: String,
        actual: String,
    },
    BoundedCheck(String),
    TimedOut,
    SubjectAltered(Vec<String>),
    SubjectBytesUnchecked,
    ReplayNotPerformed,
    ReplayFailed(String),
    /// A search result is a producer report and can never become a filing.
    ProducerReportOnly,
}

impl FormalLimit {
    /// True when the limit prevents even a reported model-level claim.
    pub fn blocks_model_claim(&self) -> bool {
        !matches!(
            self,
            Self::AxiomsNotReported
                | Self::LedgerAppendUnconfirmed
                | Self::LocalLedgerNotRecipientVerifiable
                | Self::BoundedCheck(_)
                | Self::SubjectBytesUnchecked
                | Self::ReplayNotPerformed
                | Self::ProducerReportOnly
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptScopeAssessment {
    pub decoder_qualified: bool,
    pub limits: Vec<FormalLimit>,
}

impl ReceiptScopeAssessment {
    pub fn blocks_model_claim(&self) -> bool {
        !self.decoder_qualified || self.limits.iter().any(FormalLimit::blocks_model_claim)
    }
}

/// Assess scope and provenance. Unqualified formats stop here.
pub fn assess_receipt_scope(
    facts: &FormalReceiptFacts,
    qualified: &[FvaDecoderPin],
) -> ReceiptScopeAssessment {
    let Some(pin) = facts.decoder.as_ref() else {
        return unassessed(FormalLimit::MissingPin);
    };
    if !qualified
        .iter()
        .any(|candidate| pin.is_qualified_by(candidate))
    {
        return unassessed(FormalLimit::UnqualifiedDecoder(pin.clone()));
    }
    let mut limits = vec![FormalLimit::ProducerReportOnly];
    limits.extend(native_status_limit(&facts.native_status));
    limits.extend(axiom_limits(facts.axioms.as_deref()));
    limits.extend(ledger_limits(&facts.ledger, &facts.verifier));
    limits.extend(target_limit(
        &facts.expected_target,
        facts.receipt_target.as_deref(),
    ));
    limits.extend(facts.bound.clone().map(FormalLimit::BoundedCheck));
    limits.extend(facts.timed_out.then_some(FormalLimit::TimedOut));
    limits.extend(subject_limit(&facts.subject_bytes));
    limits.extend(replay_limit(&facts.replay));
    ReceiptScopeAssessment {
        decoder_qualified: true,
        limits,
    }
}

fn unassessed(limit: FormalLimit) -> ReceiptScopeAssessment {
    ReceiptScopeAssessment {
        decoder_qualified: false,
        limits: vec![limit],
    }
}

fn native_status_limit(status: &NativeProofStatus) -> Option<FormalLimit> {
    match status {
        NativeProofStatus::Solved => None,
        NativeProofStatus::NotSolved(raw) => Some(FormalLimit::NativeNotSolved(raw.clone())),
        NativeProofStatus::Missing => Some(FormalLimit::NativeStatusMissing),
    }
}

fn axiom_limits(axioms: Option<&[String]>) -> Vec<FormalLimit> {
    let Some(axioms) = axioms else {
        return vec![FormalLimit::AxiomsNotReported];
    };
    axioms
        .iter()
        .filter(|axiom| !PERMITTED_AXIOMS.contains(&axiom.as_str()))
        .map(|axiom| FormalLimit::UnsupportedAxiom(axiom.clone()))
        .collect()
}

fn ledger_limits(ledger: &LedgerEvidence, verifier: &VerifierEvidence) -> Vec<FormalLimit> {
    let mut limits = Vec::new();
    if let VerifierEvidence::Failed(reason) = verifier {
        limits.push(FormalLimit::VerifierFailed(reason.clone()));
    }
    limits.push(match ledger {
        LedgerEvidence::NotSupplied => FormalLimit::LedgerAppendUnconfirmed,
        LedgerEvidence::AppendReported => FormalLimit::LocalLedgerNotRecipientVerifiable,
        LedgerEvidence::IntegrityFailed(reason) => {
            FormalLimit::LedgerIntegrityFailed(reason.clone())
        }
        LedgerEvidence::ErrorReported(reason) => FormalLimit::LedgerErrorReported(reason.clone()),
    });
    limits
}

fn target_limit(expected: &str, actual: Option<&str>) -> Option<FormalLimit> {
    match actual {
        None => Some(FormalLimit::MissingTarget),
        Some(actual) if actual == expected => None,
        Some(actual) => Some(FormalLimit::MismatchedTarget {
            expected: expected.into(),
            actual: actual.into(),
        }),
    }
}

fn subject_limit(status: &SubjectByteStatus) -> Option<FormalLimit> {
    match status {
        SubjectByteStatus::Verified => None,
        SubjectByteStatus::Altered(labels) => Some(FormalLimit::SubjectAltered(labels.clone())),
        SubjectByteStatus::Unchecked => Some(FormalLimit::SubjectBytesUnchecked),
    }
}

fn replay_limit(replay: &ReplayEvidence) -> Option<FormalLimit> {
    match replay {
        ReplayEvidence::NotPerformed => Some(FormalLimit::ReplayNotPerformed),
        ReplayEvidence::Passed { .. } => None,
        ReplayEvidence::Failed(reason) => Some(FormalLimit::ReplayFailed(reason.clone())),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(in super::super) fn clean_facts() -> FormalReceiptFacts {
        FormalReceiptFacts {
            decoder: Some(FvaDecoderPin::pinned_search_run()),
            native_status: NativeProofStatus::Solved,
            axioms: Some(vec!["propext".into(), "Quot.sound".into()]),
            ledger: LedgerEvidence::AppendReported,
            verifier: VerifierEvidence::Passed,
            expected_target: "token_authorization_at_most_once".into(),
            receipt_target: Some("token_authorization_at_most_once".into()),
            bound: None,
            timed_out: false,
            subject_bytes: SubjectByteStatus::Verified,
            replay: ReplayEvidence::NotPerformed,
        }
    }

    fn assess(facts: &FormalReceiptFacts) -> ReceiptScopeAssessment {
        assess_receipt_scope(facts, &qualified_fva_decoders())
    }

    #[test]
    fn clean_receipt_still_carries_producer_ledger_and_replay_limits() {
        let assessment = assess(&clean_facts());
        assert!(assessment.decoder_qualified);
        assert_eq!(
            assessment.limits,
            vec![
                FormalLimit::ProducerReportOnly,
                FormalLimit::LocalLedgerNotRecipientVerifiable,
                FormalLimit::ReplayNotPerformed,
            ]
        );
        assert!(!assessment.blocks_model_claim());
    }

    #[test]
    fn missing_pin_and_unqualified_decoder_leave_the_format_unassessed() {
        let mut facts = clean_facts();
        facts.decoder = None;
        assert_eq!(assess(&facts), unassessed(FormalLimit::MissingPin));
        let mut other = FvaDecoderPin::pinned_search_run();
        other.schema = "fva.review-bundle/proposed".into();
        facts.decoder = Some(other.clone());
        let assessment = assess(&facts);
        assert_eq!(
            assessment.limits,
            vec![FormalLimit::UnqualifiedDecoder(other)]
        );
        assert!(assessment.blocks_model_claim());
    }

    #[test]
    fn each_gap_produces_its_own_distinct_limit() {
        let mut facts = clean_facts();
        facts.axioms = Some(vec!["propext".into(), "sorryAx".into()]);
        facts.ledger = LedgerEvidence::IntegrityFailed("chain break at 4".into());
        facts.verifier = VerifierEvidence::Passed;
        facts.receipt_target = Some("token_refresh".into());
        facts.bound = Some("traces up to length 8".into());
        facts.timed_out = true;
        facts.subject_bytes = SubjectByteStatus::Altered(vec!["statement".into()]);
        let limits = assess(&facts).limits;
        for expected in [
            FormalLimit::UnsupportedAxiom("sorryAx".into()),
            FormalLimit::LedgerIntegrityFailed("chain break at 4".into()),
            FormalLimit::MismatchedTarget {
                expected: "token_authorization_at_most_once".into(),
                actual: "token_refresh".into(),
            },
            FormalLimit::BoundedCheck("traces up to length 8".into()),
            FormalLimit::TimedOut,
            FormalLimit::SubjectAltered(vec!["statement".into()]),
        ] {
            assert!(
                limits.contains(&expected),
                "missing {expected:?} in {limits:?}"
            );
        }
    }

    #[test]
    fn verifier_success_does_not_confirm_a_ledger_append() {
        let mut facts = clean_facts();
        facts.ledger = LedgerEvidence::NotSupplied;
        let limits = assess(&facts).limits;
        assert!(limits.contains(&FormalLimit::LedgerAppendUnconfirmed));
        facts.ledger = LedgerEvidence::ErrorReported("append refused".into());
        facts.verifier = VerifierEvidence::Failed("model check failed".into());
        let limits = assess(&facts).limits;
        assert!(limits.contains(&FormalLimit::LedgerErrorReported("append refused".into())));
        assert!(limits.contains(&FormalLimit::VerifierFailed("model check failed".into())));
    }

    #[test]
    fn only_exact_solved_status_counts_and_bounds_do_not_block_the_model_claim() {
        assert_eq!(
            NativeProofStatus::from_native(Some("SOLVED")),
            NativeProofStatus::Solved
        );
        assert_eq!(
            NativeProofStatus::from_native(Some("solved")),
            NativeProofStatus::NotSolved("solved".into())
        );
        assert_eq!(
            NativeProofStatus::from_native(None),
            NativeProofStatus::Missing
        );
        let mut facts = clean_facts();
        facts.bound = Some("depth 3".into());
        assert!(!assess(&facts).blocks_model_claim());
        facts.native_status = NativeProofStatus::Missing;
        assert!(assess(&facts).blocks_model_claim());
    }
}
