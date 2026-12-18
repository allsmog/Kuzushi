//! Plan cells and attempts (KZ-24).
//!
//! A frozen plan lists unique cells keyed by
//! `(plan, subject, check, configuration, basis, role)`. Attempts point back
//! to one cell and are ordered by producer sequence. Each cell has one
//! effective status: its latest attempt, or `unknown` when never attempted or
//! when two attempts share the latest sequence with different outcomes.
//! Retries never grow the denominator, attempts for unplanned cells are
//! reported as orphans, and a plan with duplicate cells is reported invalid
//! with an unknown planned-work counter instead of a guessed one.
use super::counter::Counter;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CellRole {
    /// Counts toward the planned-work denominator.
    Required,
    Supporting,
    Optional,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanCell {
    pub id: String,
    pub subject: String,
    pub component: Option<String>,
    pub check: String,
    pub configuration: String,
    pub basis: String,
    pub role: CellRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoveragePlan {
    pub id: String,
    pub cells: Vec<PlanCell>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Completed,
    Failed,
    Interrupted,
    Skipped,
    Excluded,
    Unobserved,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CellAttempt {
    pub id: String,
    pub cell: String,
    pub sequence: u64,
    pub outcome: AttemptOutcome,
    pub receipt: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CellStatus {
    Completed,
    Failed,
    Interrupted,
    Skipped,
    Excluded,
    Unobserved,
    Unavailable,
    Unknown,
}

impl From<AttemptOutcome> for CellStatus {
    fn from(outcome: AttemptOutcome) -> Self {
        match outcome {
            AttemptOutcome::Completed => Self::Completed,
            AttemptOutcome::Failed => Self::Failed,
            AttemptOutcome::Interrupted => Self::Interrupted,
            AttemptOutcome::Skipped => Self::Skipped,
            AttemptOutcome::Excluded => Self::Excluded,
            AttemptOutcome::Unobserved => Self::Unobserved,
            AttemptOutcome::Unavailable => Self::Unavailable,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttemptRef {
    pub id: String,
    pub sequence: u64,
    pub outcome: AttemptOutcome,
    pub receipt: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CellView {
    pub cell: PlanCell,
    pub status: CellStatus,
    pub attempts: Vec<AttemptRef>,
    pub repeated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusCount {
    pub role: CellRole,
    pub status: CellStatus,
    pub cells: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageProjection {
    pub plan: String,
    pub cells: Vec<CellView>,
    /// Effective completed required cells / originally required cells.
    pub planned_work: Counter,
    /// Excluded cells / all originally planned cells.
    pub exclusions: Counter,
    pub breakdown: Vec<StatusCount>,
    pub repeated: Vec<String>,
    pub orphan_attempts: Vec<String>,
    /// Cell ids that repeat an id or a cell key. Non-empty makes counters unknown.
    pub invalid_cells: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CoverageState {
    /// No frozen plan exists; every counter is unknown.
    PlanMissing {
        attempts: usize,
    },
    Projected(CoverageProjection),
}

/// Project a frozen plan and its attempts. `None` plan stays unknown.
pub fn project_coverage(plan: Option<&CoveragePlan>, attempts: &[CellAttempt]) -> CoverageState {
    let Some(plan) = plan else {
        return CoverageState::PlanMissing {
            attempts: attempts.len(),
        };
    };
    let mut cells = plan.cells.clone();
    cells.sort_by(|left, right| left.id.cmp(&right.id));
    let by_cell = attempts_by_cell(attempts);
    let views = cells
        .iter()
        .map(|cell| cell_view(cell, by_cell.get(cell.id.as_str())))
        .collect::<Vec<_>>();
    let invalid_cells = invalid_cells(plan);
    CoverageState::Projected(CoverageProjection {
        plan: plan.id.clone(),
        planned_work: planned_work(&views, &invalid_cells),
        exclusions: exclusions(&views, &invalid_cells),
        breakdown: breakdown(&views),
        repeated: ids_where(&views, |view| view.repeated),
        orphan_attempts: orphan_attempts(&cells, attempts),
        invalid_cells,
        cells: views,
    })
}

fn attempts_by_cell(attempts: &[CellAttempt]) -> BTreeMap<&str, Vec<&CellAttempt>> {
    let mut by_cell = BTreeMap::<&str, Vec<&CellAttempt>>::new();
    for attempt in attempts {
        by_cell
            .entry(attempt.cell.as_str())
            .or_default()
            .push(attempt);
    }
    for list in by_cell.values_mut() {
        list.sort_by(|left, right| (left.sequence, &left.id).cmp(&(right.sequence, &right.id)));
    }
    by_cell
}

fn cell_view(cell: &PlanCell, attempts: Option<&Vec<&CellAttempt>>) -> CellView {
    let attempts = attempts.map(Vec::as_slice).unwrap_or_default();
    CellView {
        cell: cell.clone(),
        status: effective_status(attempts),
        attempts: attempts
            .iter()
            .map(|attempt| attempt_ref(attempt))
            .collect(),
        repeated: attempts.len() > 1,
    }
}

fn attempt_ref(attempt: &CellAttempt) -> AttemptRef {
    AttemptRef {
        id: attempt.id.clone(),
        sequence: attempt.sequence,
        outcome: attempt.outcome,
        receipt: attempt.receipt.clone(),
    }
}

/// Latest attempt wins; a tie on the latest sequence with differing
/// outcomes is ambiguous and stays unknown.
fn effective_status(attempts: &[&CellAttempt]) -> CellStatus {
    let Some(last) = attempts.last() else {
        return CellStatus::Unknown;
    };
    let tied = attempts
        .iter()
        .filter(|attempt| attempt.sequence == last.sequence)
        .any(|attempt| attempt.outcome != last.outcome);
    if tied {
        return CellStatus::Unknown;
    }
    last.outcome.into()
}

fn cell_key(cell: &PlanCell) -> (&str, &str, &str, &str, CellRole) {
    (
        cell.subject.as_str(),
        cell.check.as_str(),
        cell.configuration.as_str(),
        cell.basis.as_str(),
        cell.role,
    )
}

fn invalid_cells(plan: &CoveragePlan) -> Vec<String> {
    let mut ids = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut invalid = BTreeSet::new();
    for cell in &plan.cells {
        let fresh_id = ids.insert(cell.id.as_str());
        let fresh_key = keys.insert(cell_key(cell));
        if !(fresh_id && fresh_key) || cell.id.trim().is_empty() {
            invalid.insert(cell.id.clone());
        }
    }
    invalid.into_iter().collect()
}

fn planned_work(views: &[CellView], invalid: &[String]) -> Counter {
    let required = views
        .iter()
        .filter(|view| view.cell.role == CellRole::Required)
        .collect::<Vec<_>>();
    let completed = required
        .iter()
        .filter(|view| view.status == CellStatus::Completed)
        .count();
    let denominator = invalid.is_empty().then_some(required.len());
    Counter::from_optional(completed, denominator)
}

fn exclusions(views: &[CellView], invalid: &[String]) -> Counter {
    let excluded = views
        .iter()
        .filter(|view| view.status == CellStatus::Excluded)
        .count();
    Counter::from_optional(excluded, invalid.is_empty().then_some(views.len()))
}

fn breakdown(views: &[CellView]) -> Vec<StatusCount> {
    let mut counts = BTreeMap::<(CellRole, CellStatus), usize>::new();
    for view in views {
        *counts.entry((view.cell.role, view.status)).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|((role, status), cells)| StatusCount {
            role,
            status,
            cells,
        })
        .collect()
}

fn ids_where(views: &[CellView], select: impl Fn(&CellView) -> bool) -> Vec<String> {
    views
        .iter()
        .filter(|view| select(view))
        .map(|view| view.cell.id.clone())
        .collect()
}

fn orphan_attempts(cells: &[PlanCell], attempts: &[CellAttempt]) -> Vec<String> {
    let planned = cells
        .iter()
        .map(|cell| cell.id.as_str())
        .collect::<BTreeSet<_>>();
    let mut orphans = attempts
        .iter()
        .filter(|attempt| !planned.contains(attempt.cell.as_str()))
        .map(|attempt| attempt.id.clone())
        .collect::<Vec<_>>();
    orphans.sort();
    orphans
}
