//! Frozen projections for the board. Every number comes from the existing
//! `kuzushi_core::review_inputs` functions; this module only arranges them.
use super::document::BoardDocument;
use kuzushi_core::findings::assess_case::{CasePolicy, Support, TargetComparison};
use kuzushi_core::review_inputs::{
    assess_question, compare_manifests, list_declared_dependencies, project_coverage,
    review_progress, ChangeState, Counter, CoverageState, DeclaredDependencyList, DependencyFilter,
    DependencyIndex, OwnerFilter, ProgressInputs, QuestionAssessment, QuestionContext,
    QuestionReview, ReverseDependencyView, ReverseLimits, ReviewProgress, ReviewQuestion,
};
use std::collections::BTreeSet;

/// Every change state, in filter cycling order.
pub const CHANGE_STATES: [ChangeState; 7] = [
    ChangeState::Changed,
    ChangeState::Missing,
    ChangeState::Matched,
    ChangeState::Excluded,
    ChangeState::Unstable,
    ChangeState::Incomparable,
    ChangeState::NotCompared,
];

/// One requirement that is not yet satisfied, or a question with no
/// declaration at all (`input` is `None`, so coverage is unknown).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outstanding {
    pub question: String,
    pub input: Option<String>,
    /// Display label: the comparison state or why the row is outstanding.
    pub state: String,
}

pub struct BoardModel {
    pub format: String,
    pub reviewed_basis: String,
    pub target_basis: String,
    pub questions: Vec<ReviewQuestion>,
    pub assessments: Vec<QuestionAssessment>,
    pub outstanding: Vec<Outstanding>,
    pub comparison: TargetComparison,
    pub coverage: CoverageState,
    pub progress: ReviewProgress,
    /// False when no review records were supplied; review counters are
    /// then unknown rather than derived from an empty list.
    pub reviews_supplied: bool,
    pub components_supplied: bool,
    pub affected: ReverseDependencyView,
    pub components: Vec<String>,
    pub owners: Vec<String>,
}

impl BoardModel {
    pub fn build(document: BoardDocument) -> Self {
        let BoardDocument {
            format,
            reviewed,
            target,
            questions,
            derivations,
            changed_inputs,
            components_in_scope,
            coverage_plan,
            attempts,
            receipts,
            reviews,
        } = document;
        let policy = CasePolicy::v1();
        let assessments = questions
            .iter()
            .map(|question| {
                assess_question(
                    question,
                    QuestionContext {
                        reviewed: Some(&reviewed),
                        target: Some(&target),
                        property: None,
                        evidence: &[],
                    },
                    &policy,
                )
            })
            .collect::<Vec<_>>();
        let required = questions
            .iter()
            .flat_map(ReviewQuestion::required_inputs)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let comparison = compare_manifests(&reviewed, &target, &required);
        let coverage = project_coverage(
            coverage_plan.as_ref(),
            attempts.as_deref().unwrap_or_default(),
        );
        let reviews_supplied = reviews.is_some();
        let question_reviews = reviews
            .unwrap_or_default()
            .into_iter()
            .map(|record| QuestionReview {
                support: support_for(&assessments, &record.question),
                question: record.question,
                assigned: record.assigned,
                decision: record.decision,
                evidence: record.evidence,
            })
            .collect::<Vec<_>>();
        let mut progress = review_progress(ProgressInputs {
            components_in_scope: components_in_scope.as_deref(),
            coverage: &coverage,
            questions: &question_reviews,
            receipts: receipts.as_deref().unwrap_or_default(),
        });
        if !reviews_supplied {
            progress.questions_reviewed = Counter::Unknown;
            progress.supported_properties = Counter::Unknown;
            progress.headline = format!(
                "{}, {}",
                progress.components_inspected.phrase("components inspected"),
                Counter::Unknown.phrase("questions reviewed")
            );
        }
        let index = DependencyIndex::new(&questions, &derivations);
        let mut changed_inputs = changed_inputs;
        changed_inputs.extend(kuzushi_core::review_inputs::changed_manifest_keys(
            &reviewed, &target,
        ));
        let affected = index.reverse_view(
            &changed_inputs,
            ReverseLimits {
                max_depth: 16,
                max_inputs: 256,
            },
        );
        let outstanding = outstanding_rows(&assessments);
        let components = distinct(questions.iter().filter_map(|q| q.component.clone()));
        let owners = distinct(
            questions
                .iter()
                .filter_map(|q| q.owner.clone())
                .filter(|owner| !owner.trim().is_empty()),
        );
        Self {
            format,
            reviewed_basis: reviewed.basis.clone(),
            target_basis: target.basis.clone(),
            questions,
            assessments,
            outstanding,
            comparison,
            coverage,
            progress,
            reviews_supplied,
            components_supplied: components_in_scope.is_some(),
            affected,
            components,
            owners,
        }
    }

    pub fn dependencies(&self, filter: &DependencyFilter) -> DeclaredDependencyList {
        list_declared_dependencies(&self.questions, &self.comparison, filter)
    }
}

fn support_for(assessments: &[QuestionAssessment], question: &str) -> Support {
    assessments
        .iter()
        .find(|assessment| assessment.question == question)
        .map_or(Support::Unassessed, |assessment| assessment.support)
}

fn distinct(values: impl Iterator<Item = String>) -> Vec<String> {
    values.collect::<BTreeSet<_>>().into_iter().collect()
}

fn outstanding_rows(assessments: &[QuestionAssessment]) -> Vec<Outstanding> {
    let mut rows = Vec::new();
    for assessment in assessments {
        if !assessment.declared {
            rows.push(Outstanding {
                question: assessment.question.clone(),
                input: None,
                state: "no declaration, coverage unknown".to_owned(),
            });
            continue;
        }
        for status in &assessment.requirements {
            let state = match status.comparison {
                Some(kuzushi_core::findings::assess_case::InputStatus::Matched) => continue,
                Some(other) => label(&other),
                None => "not compared".to_owned(),
            };
            rows.push(Outstanding {
                question: assessment.question.clone(),
                input: Some(status.requirement.input.clone()),
                state,
            });
        }
    }
    rows.sort_by(|a, b| (&a.question, &a.input).cmp(&(&b.question, &b.input)));
    rows
}

/// The serde label of a snake_case enum, such as `not_compared`.
pub fn label<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(text)) => text.replace('_', " "),
        Ok(other) => other.to_string(),
        Err(_) => "unknown".to_owned(),
    }
}

/// Cycle a filter value through `Any`, each option, then (for owners)
/// the explicit unknown-owner filter.
pub fn next_owner(current: &OwnerFilter, owners: &[String]) -> OwnerFilter {
    match current {
        OwnerFilter::Any => owners
            .first()
            .map_or(OwnerFilter::Unknown, |o| OwnerFilter::Owner(o.clone())),
        OwnerFilter::Owner(owner) => owners
            .iter()
            .position(|candidate| candidate == owner)
            .and_then(|index| owners.get(index + 1))
            .map_or(OwnerFilter::Unknown, |o| OwnerFilter::Owner(o.clone())),
        OwnerFilter::Unknown => OwnerFilter::Any,
    }
}

pub fn next_component(current: &Option<String>, components: &[String]) -> Option<String> {
    match current {
        None => components.first().cloned(),
        Some(component) => components
            .iter()
            .position(|candidate| candidate == component)
            .and_then(|index| components.get(index + 1))
            .cloned(),
    }
}

pub fn next_change(current: Option<ChangeState>) -> Option<ChangeState> {
    match current {
        None => CHANGE_STATES.first().copied(),
        Some(state) => CHANGE_STATES
            .iter()
            .position(|candidate| *candidate == state)
            .and_then(|index| CHANGE_STATES.get(index + 1))
            .copied(),
    }
}
