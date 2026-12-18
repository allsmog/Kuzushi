//! KZ-24 plan cells and attempts; KZ-25 review progress and spending.
use super::fixtures::strings;
use crate::findings::assess_case::Support;
use crate::findings::ReviewDecisionVerdict as Verdict;
use crate::review_inputs::{
    project_coverage, review_progress, summarize_spending, AttemptOutcome, CellAttempt, CellRole,
    CellStatus, Counter, CoveragePlan, CoverageProjection, CoverageState, MinorAmount, PlanCell,
    ProgressInputs, QuestionReview, SpendState, UsageReceipt, SAFE_INTEGER_MAX,
};

fn cell(id: &str, component: &str, check: &str, role: CellRole) -> PlanCell {
    PlanCell {
        id: id.to_owned(),
        subject: format!("component:{component}"),
        component: Some(component.to_owned()),
        check: check.to_owned(),
        configuration: "default".to_owned(),
        basis: "snapshot-r17".to_owned(),
        role,
    }
}

fn plan() -> CoveragePlan {
    CoveragePlan {
        id: "P-1".to_owned(),
        cells: vec![
            cell("C-1", "billing", "inspect", CellRole::Required),
            cell("C-2", "search", "inspect", CellRole::Required),
            cell("C-3", "auth", "inspect", CellRole::Required),
            cell("C-4", "billing", "deep-check", CellRole::Required),
            cell("C-5", "auth", "lint", CellRole::Optional),
        ],
    }
}

fn attempt(id: &str, cell: &str, sequence: u64, outcome: AttemptOutcome) -> CellAttempt {
    CellAttempt {
        id: id.to_owned(),
        cell: cell.to_owned(),
        sequence,
        outcome,
        receipt: Some(format!("receipt-{id}")),
    }
}

fn attempts() -> Vec<CellAttempt> {
    use AttemptOutcome::*;
    vec![
        attempt("A-2", "C-1", 2, Completed),
        attempt("A-1", "C-1", 1, Failed),
        attempt("A-3", "C-2", 3, Completed),
        attempt("A-4", "C-3", 4, Completed),
        attempt("A-5", "C-4", 5, Failed),
        attempt("A-6", "C-9", 6, Completed),
    ]
}

fn projected(state: CoverageState) -> CoverageProjection {
    match state {
        CoverageState::Projected(projection) => projection,
        other => panic!("expected a projected plan, got {other:?}"),
    }
}

fn status_of(projection: &CoverageProjection, id: &str) -> CellStatus {
    projection
        .cells
        .iter()
        .find(|view| view.cell.id == id)
        .map_or(CellStatus::Unknown, |view| view.status)
}

#[test]
fn retry_counts_once_and_failed_skipped_unknown_cells_stay_in_the_breakdown() {
    let projection = projected(project_coverage(Some(&plan()), &attempts()));
    assert_eq!(projection.planned_work, Counter::of(3, 4));
    assert_eq!(status_of(&projection, "C-1"), CellStatus::Completed);
    assert_eq!(status_of(&projection, "C-4"), CellStatus::Failed);
    assert_eq!(status_of(&projection, "C-5"), CellStatus::Unknown);
    assert_eq!(projection.repeated, strings(&["C-1"]));
    assert_eq!(projection.orphan_attempts, strings(&["A-6"]));
    let c1 = projection
        .cells
        .iter()
        .find(|view| view.cell.id == "C-1")
        .expect("C-1");
    let order = c1
        .attempts
        .iter()
        .map(|a| a.id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(order, vec!["A-1", "A-2"]);
    let breakdown = projection
        .breakdown
        .iter()
        .map(|row| (row.role, row.status, row.cells))
        .collect::<Vec<_>>();
    assert_eq!(
        breakdown,
        vec![
            (CellRole::Required, CellStatus::Completed, 3),
            (CellRole::Required, CellStatus::Failed, 1),
            (CellRole::Optional, CellStatus::Unknown, 1),
        ]
    );
}

#[test]
fn exclusions_keep_the_original_denominator() {
    let mut skipped = attempts();
    skipped.push(attempt("A-7", "C-5", 7, AttemptOutcome::Excluded));
    skipped.push(attempt("A-8", "C-4", 8, AttemptOutcome::Skipped));
    let projection = projected(project_coverage(Some(&plan()), &skipped));
    assert_eq!(projection.exclusions, Counter::of(1, 5));
    assert_eq!(projection.planned_work, Counter::of(3, 4));
    assert_eq!(status_of(&projection, "C-4"), CellStatus::Skipped);
}

#[test]
fn conflicting_attempts_at_one_sequence_are_unknown() {
    let tied = [
        attempt("A-1", "C-1", 4, AttemptOutcome::Completed),
        attempt("A-2", "C-1", 4, AttemptOutcome::Failed),
    ];
    let projection = projected(project_coverage(Some(&plan()), &tied));
    assert_eq!(status_of(&projection, "C-1"), CellStatus::Unknown);
}

#[test]
fn missing_empty_and_duplicate_plans_never_invent_a_denominator() {
    assert_eq!(
        project_coverage(None, &attempts()),
        CoverageState::PlanMissing { attempts: 6 }
    );
    let empty = CoveragePlan {
        id: "P-0".to_owned(),
        cells: Vec::new(),
    };
    assert_eq!(
        projected(project_coverage(Some(&empty), &[])).planned_work,
        Counter::NotApplicable
    );
    let mut duplicated = plan();
    duplicated
        .cells
        .push(cell("C-6", "billing", "inspect", CellRole::Required));
    let projection = projected(project_coverage(Some(&duplicated), &attempts()));
    assert_eq!(projection.invalid_cells, strings(&["C-6"]));
    assert_eq!(projection.planned_work, Counter::Unknown);
}

fn review(question: &str, decision: Option<Verdict>, support: Support) -> QuestionReview {
    QuestionReview {
        question: question.to_owned(),
        assigned: true,
        decision,
        support,
        evidence: 2,
    }
}

fn reviews() -> Vec<QuestionReview> {
    vec![
        review("Q-1", Some(Verdict::Confirmed), Support::Supported),
        review(
            "Q-2",
            Some(Verdict::RejectedFalsePositive),
            Support::Unassessed,
        ),
        review("Q-3", Some(Verdict::AcceptedRisk), Support::Indeterminate),
        review("Q-4", Some(Verdict::NeedsReview), Support::Contradicted),
    ]
}

fn receipt(id: &str, units: Option<u64>) -> UsageReceipt {
    UsageReceipt {
        provider: "provider-a".to_owned(),
        receipt: id.to_owned(),
        amount: units.map(|units| MinorAmount {
            units,
            currency: "USD".to_owned(),
            scale: 2,
        }),
    }
}

#[test]
fn progress_shows_reviewed_beside_inspected_with_failures_and_open_evidence() {
    let coverage = project_coverage(Some(&plan()), &attempts());
    let scope = strings(&["auth", "billing", "search"]);
    let receipts = [
        receipt("r-1", Some(120)),
        receipt("r-1", Some(120)),
        receipt("r-2", None),
    ];
    let progress = review_progress(ProgressInputs {
        components_in_scope: Some(scope.as_slice()),
        coverage: &coverage,
        questions: &reviews(),
        receipts: &receipts,
    });
    assert_eq!(
        progress.headline,
        "3 of 3 components inspected, 3 of 4 questions reviewed"
    );
    assert_eq!(progress.supported_properties, Counter::of(1, 4));
    assert_eq!(progress.failed_checks, strings(&["C-4"]));
    assert_eq!(progress.recovered_checks, strings(&["C-1"]));
    assert_eq!(progress.open_evidence, strings(&["Q-4"]));
    assert_eq!(progress.spending.state, SpendState::PriceUnknown);
    assert_eq!(progress.spending.duplicate_deliveries, 1);
    assert_eq!(progress.spending.totals[0].units, 120);
    assert_eq!(progress.spending.unpriced, strings(&["provider-a:r-2"]));
}

#[test]
fn deferred_is_open_and_unknown_scope_or_plan_stays_unknown() {
    let mut questions = reviews();
    questions[0].decision = Some(Verdict::Deferred);
    let missing = project_coverage(None, &[]);
    let progress = review_progress(ProgressInputs {
        components_in_scope: None,
        coverage: &missing,
        questions: &questions,
        receipts: &[],
    });
    assert_eq!(progress.components_inspected, Counter::Unknown);
    assert_eq!(progress.planned_work, Counter::Unknown);
    assert_eq!(progress.questions_reviewed, Counter::of(2, 4));
    assert_eq!(
        progress.headline,
        "components inspected: unknown, 2 of 4 questions reviewed"
    );
    assert_eq!(progress.open_evidence, strings(&["Q-1", "Q-4"]));
    assert_eq!(progress.spending.state, SpendState::NotRecorded);
}

#[test]
fn spending_conflicts_and_overflow_are_never_summed_silently() {
    let conflicting = summarize_spending(&[receipt("r-3", Some(10)), receipt("r-3", Some(99))]);
    assert_eq!(conflicting.state, SpendState::Conflicting);
    assert_eq!(conflicting.conflicting, strings(&["provider-a:r-3"]));
    assert!(conflicting.totals.is_empty());
    let huge = summarize_spending(&[
        receipt("r-4", Some(SAFE_INTEGER_MAX)),
        receipt("r-5", Some(1)),
    ]);
    assert_eq!(huge.state, SpendState::Conflicting);
    let known = summarize_spending(&[receipt("r-6", Some(0))]);
    assert_eq!(known.state, SpendState::Known);
    assert_eq!(known.totals[0].units, 0);
}
