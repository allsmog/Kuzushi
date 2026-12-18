//! Review questions, coverage and spending in one projection (KZ-25).
//!
//! Counters keep their own denominators: inspected components over
//! in-scope components, reviewed questions over assigned questions, and
//! supported properties over assigned questions. A failed check stays listed
//! after the run finishes, an unknown price stays unknown, and evidence
//! without a qualifying human review stays open.
use super::counter::Counter;
use super::coverage::{AttemptOutcome, CellStatus, CellView, CoverageState};
use super::spending::{summarize_spending, SpendingSummary, UsageReceipt};
use crate::findings::assess_case::Support;
use crate::findings::ReviewDecisionVerdict;
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuestionReview {
    pub question: String,
    pub assigned: bool,
    /// The recorded human verdict, if any. Never inferred from evidence.
    pub decision: Option<ReviewDecisionVerdict>,
    pub support: Support,
    /// Evidence records attached to the question.
    pub evidence: usize,
}

impl QuestionReview {
    /// A terminal, non-deferred human verdict. `needs_review` and
    /// `deferred` leave the question open.
    fn has_qualifying_review(&self) -> bool {
        self.decision.is_some_and(|verdict| {
            verdict.is_terminal() && verdict != ReviewDecisionVerdict::Deferred
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ProgressInputs<'a> {
    /// `None` when the in-scope component set was never declared.
    pub components_in_scope: Option<&'a [String]>,
    pub coverage: &'a CoverageState,
    pub questions: &'a [QuestionReview],
    pub receipts: &'a [UsageReceipt],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewProgress {
    pub components_inspected: Counter,
    pub questions_reviewed: Counter,
    pub supported_properties: Counter,
    pub planned_work: Counter,
    /// Cells whose effective status is failed, interrupted or unavailable.
    pub failed_checks: Vec<String>,
    /// Cells that completed after an earlier failed or interrupted attempt.
    pub recovered_checks: Vec<String>,
    /// Assigned questions with evidence and no qualifying human review.
    pub open_evidence: Vec<String>,
    pub spending: SpendingSummary,
    pub headline: String,
}

pub fn review_progress(inputs: ProgressInputs<'_>) -> ReviewProgress {
    let cells = projected_cells(inputs.coverage);
    let assigned = inputs
        .questions
        .iter()
        .filter(|question| question.assigned)
        .collect::<Vec<_>>();
    let components_inspected = components_inspected(inputs.components_in_scope, cells);
    let questions_reviewed = Counter::of(
        assigned
            .iter()
            .filter(|q| q.has_qualifying_review())
            .count(),
        assigned.len(),
    );
    ReviewProgress {
        headline: format!(
            "{}, {}",
            components_inspected.phrase("components inspected"),
            questions_reviewed.phrase("questions reviewed")
        ),
        components_inspected,
        questions_reviewed,
        supported_properties: Counter::of(
            assigned
                .iter()
                .filter(|q| q.support == Support::Supported)
                .count(),
            assigned.len(),
        ),
        planned_work: planned_work(inputs.coverage),
        failed_checks: cell_ids(cells, is_failed),
        recovered_checks: cell_ids(cells, is_recovered),
        open_evidence: open_evidence(&assigned),
        spending: summarize_spending(inputs.receipts),
    }
}

fn projected_cells(coverage: &CoverageState) -> Option<&[CellView]> {
    match coverage {
        CoverageState::Projected(projection) => Some(projection.cells.as_slice()),
        CoverageState::PlanMissing { .. } => None,
    }
}

fn planned_work(coverage: &CoverageState) -> Counter {
    match coverage {
        CoverageState::Projected(projection) => projection.planned_work,
        CoverageState::PlanMissing { .. } => Counter::Unknown,
    }
}

/// A component counts once, and only when it is in scope and at least one
/// of its planned cells completed. Unknown scope or plan stays unknown.
fn components_inspected(scope: Option<&[String]>, cells: Option<&[CellView]>) -> Counter {
    let (Some(scope), Some(cells)) = (scope, cells) else {
        return Counter::Unknown;
    };
    let scope = scope.iter().collect::<BTreeSet<_>>();
    let inspected = cells
        .iter()
        .filter(|view| view.status == CellStatus::Completed)
        .filter_map(|view| view.cell.component.as_ref())
        .filter(|component| scope.contains(component))
        .collect::<BTreeSet<_>>();
    Counter::of(inspected.len(), scope.len())
}

fn is_failed(view: &CellView) -> bool {
    matches!(
        view.status,
        CellStatus::Failed | CellStatus::Interrupted | CellStatus::Unavailable
    )
}

fn is_recovered(view: &CellView) -> bool {
    view.status == CellStatus::Completed
        && view.attempts.iter().any(|attempt| {
            matches!(
                attempt.outcome,
                AttemptOutcome::Failed | AttemptOutcome::Interrupted
            )
        })
}

fn cell_ids(cells: Option<&[CellView]>, select: fn(&CellView) -> bool) -> Vec<String> {
    cells
        .unwrap_or_default()
        .iter()
        .filter(|view| select(view))
        .map(|view| view.cell.id.clone())
        .collect()
}

fn open_evidence(assigned: &[&QuestionReview]) -> Vec<String> {
    let mut open = assigned
        .iter()
        .filter(|question| question.evidence > 0 && !question.has_qualifying_review())
        .map(|question| question.question.clone())
        .collect::<Vec<_>>();
    open.sort();
    open
}
