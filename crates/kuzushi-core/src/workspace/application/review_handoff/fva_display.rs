//! Task 42: property, assumptions and proof limits as a presentation DTO.
//!
//! Model, captured representation, implementation and deployment are kept as
//! four separate subjects. Native result, imported-byte checks, independent
//! replay, mapping and remaining gaps each get their own line. A valid model
//! proof never closes the implementation question, and an unqualified format
//! leaves every subject unassessed. The TUI renders this DTO; it is pure.

use serde::Serialize;

use super::fva_receipt_scope::{
    FormalLimit, FormalReceiptFacts, NativeProofStatus, ReceiptScopeAssessment, ReplayEvidence,
    SubjectByteStatus,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status", content = "detail")]
pub enum SubjectStatus {
    /// The producer reports a result Kuzushi did not replay.
    Reported(String),
    /// A fresh independent replay supports the result.
    Replayed(String),
    /// The question stays open and needs review.
    Open(String),
    /// The evidence does not reach this subject.
    NotCovered(String),
    /// The format or provenance was not assessed.
    Unassessed(String),
}

impl SubjectStatus {
    fn label(&self) -> String {
        match self {
            Self::Reported(text) => format!("reported: {text}"),
            Self::Replayed(text) => format!("replayed: {text}"),
            Self::Open(text) => format!("open: {text}"),
            Self::NotCovered(text) => format!("not covered: {text}"),
            Self::Unassessed(text) => format!("unassessed: {text}"),
        }
    }
}

/// A concrete observation of the implementation, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConcreteObservation {
    None,
    Consistent(String),
    Contradicts(String),
}

/// The formal property under review and its stated assumptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FormalProperty {
    pub name: String,
    pub statement_summary: String,
    pub assumptions: Vec<String>,
}

impl FormalProperty {
    /// The atomic-token property as described in the design.
    pub fn atomic_token() -> Self {
        Self {
            name: "token_authorization_at_most_once".into(),
            statement_summary: "At most one success over a finite trace of abstract atomic steps from an initially fresh token.".into(),
            assumptions: vec![
                "Finite trace of abstract atomic steps.".into(),
                "The token starts fresh.".into(),
                "At most one success is allowed; denying every request also satisfies the property.".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FormalReviewView {
    pub property: FormalProperty,
    pub native_result: String,
    pub imported_bytes: String,
    pub independent_replay: String,
    pub mapping: String,
    pub model: SubjectStatus,
    pub representation: SubjectStatus,
    pub implementation: SubjectStatus,
    pub deployment: SubjectStatus,
    pub gaps: Vec<String>,
}

/// Build the review view from an assessed receipt. Pure.
pub fn build_formal_review_view(
    property: FormalProperty,
    facts: &FormalReceiptFacts,
    assessment: &ReceiptScopeAssessment,
    observation: &ConcreteObservation,
) -> FormalReviewView {
    if !assessment.decoder_qualified {
        return unassessed_view(property, assessment);
    }
    FormalReviewView {
        property,
        native_result: native_result_line(&facts.native_status),
        imported_bytes: imported_bytes_line(&facts.subject_bytes),
        independent_replay: replay_line(&facts.replay),
        mapping: "no mapping evidence: the model proof is not transferred to code".into(),
        model: model_status(facts, assessment),
        representation: SubjectStatus::NotCovered(
            "the model theorem does not cover a compiler representation without a matching capture"
                .into(),
        ),
        implementation: implementation_status(observation),
        deployment: SubjectStatus::NotCovered(
            "binary and environment provenance lie outside the model proof".into(),
        ),
        gaps: gap_lines(&assessment.limits),
    }
}

fn unassessed_view(
    property: FormalProperty,
    assessment: &ReceiptScopeAssessment,
) -> FormalReviewView {
    let reason = "unsupported or unpinned format".to_string();
    FormalReviewView {
        property,
        native_result: "not read: decoder not qualified".into(),
        imported_bytes: "not checked".into(),
        independent_replay: "not performed".into(),
        mapping: "not assessed".into(),
        model: SubjectStatus::Unassessed(reason.clone()),
        representation: SubjectStatus::Unassessed(reason.clone()),
        implementation: SubjectStatus::Unassessed(reason.clone()),
        deployment: SubjectStatus::Unassessed(reason),
        gaps: gap_lines(&assessment.limits),
    }
}

fn native_result_line(status: &NativeProofStatus) -> String {
    match status {
        NativeProofStatus::Solved => "producer reports solved".into(),
        NativeProofStatus::NotSolved(raw) => {
            format!("producer reports {raw:?}; not accepted as solved")
        }
        NativeProofStatus::Missing => "no native status recorded".into(),
    }
}

fn imported_bytes_line(status: &SubjectByteStatus) -> String {
    match status {
        SubjectByteStatus::Verified => "pinned digests match the imported bytes".into(),
        SubjectByteStatus::Altered(labels) => format!("altered: {}", labels.join(", ")),
        SubjectByteStatus::Unchecked => "not fully checked against pinned digests".into(),
    }
}

fn replay_line(replay: &ReplayEvidence) -> String {
    match replay {
        ReplayEvidence::NotPerformed => "not performed".into(),
        ReplayEvidence::Passed { checker } => format!("passed with {checker}"),
        ReplayEvidence::Failed(reason) => format!("failed: {reason}"),
    }
}

fn model_status(facts: &FormalReceiptFacts, assessment: &ReceiptScopeAssessment) -> SubjectStatus {
    if assessment.blocks_model_claim() {
        return SubjectStatus::Open("receipt limits block the model claim; see gaps".into());
    }
    match &facts.replay {
        ReplayEvidence::Passed { checker } => {
            SubjectStatus::Replayed(format!("abstract model replayed with {checker}"))
        }
        _ => SubjectStatus::Reported(
            "abstract model proof reported by the producer; not replayed".into(),
        ),
    }
}

fn implementation_status(observation: &ConcreteObservation) -> SubjectStatus {
    match observation {
        ConcreteObservation::Contradicts(detail) => SubjectStatus::Open(format!(
            "contradictory concrete observation ({detail}); the model status is kept and the bridge needs inspection"
        )),
        ConcreteObservation::Consistent(detail) => SubjectStatus::Open(format!(
            "consistent observation ({detail}) does not establish refinement without an observation map"
        )),
        ConcreteObservation::None => {
            SubjectStatus::NotCovered("no observation map or refinement evidence for actual code".into())
        }
    }
}

fn gap_lines(limits: &[FormalLimit]) -> Vec<String> {
    limits
        .iter()
        .map(|limit| serde_json::to_string(limit).unwrap_or_else(|_| format!("{limit:?}")))
        .collect()
}

/// Plain lines, one fact per line, for TUI and plain renderers.
pub fn render_formal_review_lines(view: &FormalReviewView) -> Vec<String> {
    let mut lines = vec![
        format!("property: {}", view.property.name),
        format!("statement: {}", view.property.statement_summary),
    ];
    lines.extend(
        view.property
            .assumptions
            .iter()
            .map(|item| format!("assumption: {item}")),
    );
    lines.extend([
        format!("native result: {}", view.native_result),
        format!("imported bytes: {}", view.imported_bytes),
        format!("independent replay: {}", view.independent_replay),
        format!("mapping: {}", view.mapping),
        format!("model: {}", view.model.label()),
        format!("representation: {}", view.representation.label()),
        format!("implementation: {}", view.implementation.label()),
        format!("deployment: {}", view.deployment.label()),
    ]);
    lines.extend(view.gaps.iter().map(|gap| format!("gap: {gap}")));
    lines
}

#[cfg(test)]
mod tests {
    use super::super::fva_receipt_scope::tests::clean_facts;
    use super::super::fva_receipt_scope::{assess_receipt_scope, qualified_fva_decoders};
    use super::*;

    fn view(facts: &FormalReceiptFacts, observation: ConcreteObservation) -> FormalReviewView {
        let assessment = assess_receipt_scope(facts, &qualified_fva_decoders());
        build_formal_review_view(
            FormalProperty::atomic_token(),
            facts,
            &assessment,
            &observation,
        )
    }

    #[test]
    fn valid_model_with_failing_fixture_keeps_model_status_and_opens_implementation() {
        let result = view(
            &clean_facts(),
            ConcreteObservation::Contradicts("fixture authorized twice".into()),
        );
        assert!(matches!(result.model, SubjectStatus::Reported(_)));
        assert!(
            matches!(&result.implementation, SubjectStatus::Open(text) if text.contains("bridge"))
        );
        assert!(matches!(
            result.representation,
            SubjectStatus::NotCovered(_)
        ));
        assert!(matches!(result.deployment, SubjectStatus::NotCovered(_)));
    }

    #[test]
    fn subjects_and_facts_render_on_separate_lines() {
        let lines = render_formal_review_lines(&view(&clean_facts(), ConcreteObservation::None));
        for prefix in [
            "native result:",
            "imported bytes:",
            "independent replay: not performed",
            "mapping:",
            "model: reported:",
            "representation: not covered:",
            "implementation: not covered:",
            "deployment: not covered:",
        ] {
            assert_eq!(
                lines.iter().filter(|line| line.starts_with(prefix)).count(),
                1,
                "{prefix}"
            );
        }
        assert!(lines
            .iter()
            .any(|line| line.contains("denying every request")));
        assert!(lines
            .iter()
            .any(|line| line.starts_with("gap: ") && line.contains("replay-not-performed")));
        assert!(lines.iter().all(|line| !line.contains('\u{2014}')));
    }

    #[test]
    fn unsupported_formats_remain_unassessed() {
        let mut facts = clean_facts();
        facts.decoder = None;
        let result = view(
            &facts,
            ConcreteObservation::Consistent("one success".into()),
        );
        for subject in [
            &result.model,
            &result.representation,
            &result.implementation,
            &result.deployment,
        ] {
            assert!(matches!(subject, SubjectStatus::Unassessed(_)));
        }
        assert_eq!(result.gaps, vec!["{\"limit\":\"missing-pin\"}".to_string()]);
    }

    #[test]
    fn blocking_limits_and_replay_change_only_the_model_line() {
        let mut facts = clean_facts();
        facts.timed_out = true;
        assert!(matches!(
            view(&facts, ConcreteObservation::None).model,
            SubjectStatus::Open(_)
        ));
        let mut replayed = clean_facts();
        replayed.replay = ReplayEvidence::Passed {
            checker: "lean 4.x".into(),
        };
        let result = view(&replayed, ConcreteObservation::None);
        assert!(matches!(result.model, SubjectStatus::Replayed(_)));
        assert!(matches!(
            result.implementation,
            SubjectStatus::NotCovered(_)
        ));
    }
}
