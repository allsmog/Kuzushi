//! Review questions and declared obligations (KZ-19).
//!
//! A question can exist without a finding. Its objective stays unanswered
//! until qualified evidence supports or contradicts the named property, and
//! its requirements are listed exactly as declared. No support is invented:
//! the assessment is delegated to `assess_case` with no decision and only the
//! evidence the caller supplies.
use super::manifest::{compare_manifests, InputManifest, InputRole, Recorded};
use crate::findings::assess_case::{
    assess_case, Alignment, CaseFacts, CasePolicy, EvidenceNode, InputStatus, PropertyQuestion,
    Reason, RecordedSourceStatus, ReviewNeed, Support, TargetComparison,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedPresence {
    Present,
    /// Required absence needs an explicit absence receipt on both sides.
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredEvidence {
    Measurement,
    Locator,
    HumanDecision,
}

/// Where a declaration came from and which helper it cites.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclarationSource {
    pub file: String,
    pub line: Option<u32>,
    pub cited_helper: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Requirement {
    /// Manifest key of the required input.
    pub input: String,
    pub role: InputRole,
    pub expected: ExpectedPresence,
    pub evidence: RequiredEvidence,
    pub declared_by: DeclarationSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewQuestion {
    pub id: String,
    pub objective: String,
    pub component: Option<String>,
    pub owner: Option<String>,
    /// Linked finding, if any. A question is valid without one.
    pub finding: Option<String>,
    /// `None` means no declaration exists; coverage is then unknown.
    pub requirements: Option<Vec<Requirement>>,
}

impl ReviewQuestion {
    /// Declared required input keys, sorted and de-duplicated.
    pub fn required_inputs(&self) -> Vec<String> {
        let mut keys = self
            .requirements
            .iter()
            .flatten()
            .map(|requirement| requirement.input.clone())
            .collect::<Vec<_>>();
        keys.sort();
        keys.dedup();
        keys
    }

    /// True only when at least one requirement was explicitly declared.
    pub fn is_declared(&self) -> bool {
        self.requirements
            .as_ref()
            .is_some_and(|requirements| !requirements.is_empty())
    }
}

/// Frozen inputs for one question. `target: None` leaves alignment unchecked.
#[derive(Debug, Clone, Copy)]
pub struct QuestionContext<'a> {
    pub reviewed: Option<&'a InputManifest>,
    pub target: Option<&'a InputManifest>,
    pub property: Option<&'a PropertyQuestion>,
    pub evidence: &'a [EvidenceNode],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectiveState {
    Unanswered,
    Supported,
    Disputed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequirementStatus {
    pub requirement: Requirement,
    /// `None` when no comparison was requested for this question.
    pub comparison: Option<InputStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionAssessment {
    pub question: String,
    pub objective: String,
    pub objective_state: ObjectiveState,
    pub finding: Option<String>,
    pub declared: bool,
    pub requirements: Vec<RequirementStatus>,
    pub alignment: Alignment,
    pub support: Support,
    pub need: ReviewNeed,
    pub reasons: Vec<Reason>,
}

/// Assess one question from frozen inputs. No decision is assumed, so the
/// need is never lower than `unresolved` until a separate review exists.
pub fn assess_question(
    question: &ReviewQuestion,
    context: QuestionContext<'_>,
    policy: &CasePolicy,
) -> QuestionAssessment {
    let target = question_target(question, context);
    let facts = CaseFacts {
        decision: None,
        recorded_source: RecordedSourceStatus::NoDecision,
        target: target.clone(),
        checkout: TargetComparison::NotRequested,
        question: context.property.cloned(),
        evidence: context.evidence.to_vec(),
    };
    let assessment = assess_case(&facts, policy);
    QuestionAssessment {
        question: question.id.clone(),
        objective: question.objective.clone(),
        objective_state: objective_state(assessment.support),
        finding: question.finding.clone(),
        declared: question.is_declared(),
        requirements: requirement_statuses(question, &target),
        alignment: assessment.alignment,
        support: assessment.support,
        need: assessment.need,
        reasons: assessment.reasons,
    }
}

/// Without a reviewed manifest the target cannot be bound to a basis.
fn question_target(question: &ReviewQuestion, context: QuestionContext<'_>) -> TargetComparison {
    match (context.reviewed, context.target) {
        (_, None) => TargetComparison::NotRequested,
        (None, Some(target)) => TargetComparison::Unbound {
            target_id: Some(target.basis.clone()),
        },
        (Some(reviewed), Some(target)) => {
            // Equality of two manifests does not establish that either met
            // the declared requirement. Only refine positive matches. Keep
            // actual changes and indeterminate evidence visible.
            let mut comparison = compare_manifests(reviewed, target, &question.required_inputs());
            if let TargetComparison::Compared(ref mut compared) = comparison {
                for row in &mut compared.inputs {
                    if row.status != InputStatus::Matched {
                        continue;
                    }
                    let permits = |required: &Requirement| {
                        [reviewed, target].iter().all(|manifest| {
                            manifest.entry(&row.input).is_some_and(|entry| {
                                entry.role == required.role
                                    && matches!(
                                        (required.expected, &entry.digest),
                                        (ExpectedPresence::Absent, Recorded::Absent)
                                            | (ExpectedPresence::Present, Recorded::Present(_))
                                    )
                            })
                        })
                    };
                    if !question
                        .requirements
                        .iter()
                        .flatten()
                        .filter(|req| req.input == row.input)
                        .all(permits)
                    {
                        row.status = InputStatus::Incomparable;
                    }
                }
            }
            comparison
        }
    }
}

fn objective_state(support: Support) -> ObjectiveState {
    match support {
        Support::Supported => ObjectiveState::Supported,
        Support::Contradicted | Support::Contested => ObjectiveState::Disputed,
        _ => ObjectiveState::Unanswered,
    }
}

fn requirement_statuses(
    question: &ReviewQuestion,
    target: &TargetComparison,
) -> Vec<RequirementStatus> {
    question
        .requirements
        .iter()
        .flatten()
        .map(|requirement| RequirementStatus {
            requirement: requirement.clone(),
            comparison: input_status(target, &requirement.input),
        })
        .collect()
}

pub(super) fn input_status(target: &TargetComparison, input: &str) -> Option<InputStatus> {
    let TargetComparison::Compared(compared) = target else {
        return None;
    };
    compared
        .inputs
        .iter()
        .find(|comparison| comparison.input == input)
        .map(|comparison| comparison.status)
}
