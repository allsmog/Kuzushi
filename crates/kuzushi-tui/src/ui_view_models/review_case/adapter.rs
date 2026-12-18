//! The one isolated adapter between recorded shell views and the Review
//! workflow. It reads only the existing `FindingDetailModel` projection,
//! which is itself hydrated from recorded artifacts, so building a case
//! never contacts a provider, runs a tool, or reads the checkout.
//!
//! When core exposes the proposed recorded case read model, replace the
//! body of `review_case_from_recorded_detail` (or add a sibling adapter
//! with the same output) instead of teaching the renderer new sources.

use super::run_recovery::RunRecovery;
use super::{CaseEvidence, PriorDecision, Recorded, ReviewCaseModel, SourceBasis};
use crate::ui_view_models::{DecisionHistoryRow, FindingDetailModel, FindingEvidenceRow};
use crate::ShellApp;

const NO_DECISION: &str = "No human decision is recorded for this finding.";
const NO_BASIS: &str = "The recorded view carries no decision source.";
const NO_REVISION: &str = "No revision was recorded for this observation.";
const NO_NEXT: &str = "No next action is recorded.";

/// Recorded cases for the currently visible Review findings, in the shell's
/// existing visible order.
pub(crate) fn recorded_review_cases(app: &ShellApp) -> Vec<ReviewCaseModel> {
    crate::ui_view_models::findings::projected_visible_findings(app)
        .iter()
        .map(|projected| {
            let detail = crate::ui_view_models::findings::finding_detail_model_for_projection(
                app,
                Some(projected.alias.clone()),
                &projected.finding,
            );
            let stable_id =
                kuzushi_core::findings::finding_observation_identity(&projected.finding);
            review_case_from_recorded_detail(stable_id.to_owned(), &detail)
        })
        .collect()
}

/// Recovery text for the newest recorded run of the current target, when it
/// did not finish. Reads only the cached run summaries the shell already
/// holds; a summary list that is still loading shows nothing rather than a
/// guess, and a failed read is stated as unavailable.
pub(crate) fn recorded_run_recovery(app: &ShellApp) -> Option<RunRecovery> {
    use crate::{RunSummaryEntriesState, ViewDataState};
    let target = app.target()?;
    let entries = match app
        .workbench_cache()
        .borrow()
        .cached_run_summary_entries(Some(target))
    {
        ViewDataState::Ready(RunSummaryEntriesState::Ready(entries)) => entries,
        ViewDataState::Ready(RunSummaryEntriesState::Failed(reason)) => {
            return Some(RunRecovery::unavailable(None, reason));
        }
        ViewDataState::NotRequested | ViewDataState::Loading => return None,
    };
    run_recovery_from_entries(entries)
}

/// The newest readable run decides; unreadable entries only matter when no
/// run could be read at all.
pub(crate) fn run_recovery_from_entries(
    entries: Vec<kuzushi_core::RunSummaryEntry>,
) -> Option<RunRecovery> {
    use kuzushi_core::RunSummaryEntryState;
    let mut unreadable = None;
    let mut newest: Option<kuzushi_core::RunSummary> = None;
    for entry in entries {
        match entry.state {
            RunSummaryEntryState::Ready(summary) => {
                if newest
                    .as_ref()
                    .is_none_or(|seen| summary.started_at_unix > seen.started_at_unix)
                {
                    newest = Some(summary);
                }
            }
            RunSummaryEntryState::Issue(_) => {
                unreadable.get_or_insert(entry.run_id);
            }
        }
    }
    let Some(summary) = newest else {
        return unreadable.map(|run_id| {
            RunRecovery::unavailable(Some(&run_id), "run metadata could not be read")
        });
    };
    let revision = summary.target_git.as_ref().map(revision_label);
    RunRecovery::from_recorded(
        &summary.run_id,
        &summary.status,
        summary.findings,
        revision.as_deref(),
    )
}

fn revision_label(git: &kuzushi_core::RunTargetGitMetadata) -> String {
    let short: String = git.sha.chars().take(7).collect();
    let dirty = if git.dirty { "*" } else { "" };
    format!("rev:{short}{dirty}")
}

/// Map one recorded detail projection into a review case.
pub(crate) fn review_case_from_recorded_detail(
    stable_id: String,
    detail: &FindingDetailModel,
) -> ReviewCaseModel {
    ReviewCaseModel {
        stable_id,
        display_id: display_id(detail),
        title: detail.title.clone(),
        location: detail.location.clone(),
        revision: non_empty(&detail.revision_label, NO_REVISION),
        outcome: outcome(detail),
        blocker: blocker(detail),
        prior: prior_decision(detail.current_decision.as_ref()),
        basis: source_basis(detail),
        evidence: evidence(&detail.evidence),
        limits: limits(detail),
        next_action: next_action(detail),
        checkout: Default::default(),
    }
}

fn display_id(detail: &FindingDetailModel) -> String {
    detail
        .alias
        .clone()
        .filter(|alias| !alias.trim().is_empty())
        .unwrap_or_else(|| detail.identity_label.clone())
}

fn non_empty(value: &str, reason: &'static str) -> Recorded<String> {
    if value.trim().is_empty() || value.trim() == "-" {
        return Recorded::Unavailable(reason);
    }
    Recorded::Present(value.to_string())
}

fn outcome(detail: &FindingDetailModel) -> String {
    if detail.decision.trim().is_empty() {
        return "no decision".into();
    }
    detail.decision.clone()
}

/// The leading recorded blocker: a classified conflict first, then an
/// observation gap, then a warning on the decision source.
fn blocker(detail: &FindingDetailModel) -> Option<String> {
    if let Some(conflict) = detail.decision_conflict.as_deref() {
        let label = crate::ui_view_models::review_conflicts::review_conflict_detail_label(conflict);
        return Some(label.to_string());
    }
    if let Some(gap) = detail.observation_gap.clone() {
        return Some(gap);
    }
    detail
        .decision_basis
        .as_ref()
        .filter(|basis| basis.warning)
        .map(|basis| basis.notice.clone())
}

fn prior_decision(current: Option<&DecisionHistoryRow>) -> Recorded<PriorDecision> {
    let Some(row) = current else {
        return Recorded::Unavailable(NO_DECISION);
    };
    Recorded::Present(PriorDecision {
        verdict: row.verdict.clone(),
        author: row.author.clone(),
        recorded_at: row.created_at.clone(),
        rationale: row.rationale.clone(),
    })
}

fn source_basis(detail: &FindingDetailModel) -> Recorded<SourceBasis> {
    let Some(basis) = &detail.decision_basis else {
        return Recorded::Unavailable(NO_BASIS);
    };
    Recorded::Present(SourceBasis {
        notice: basis.notice.clone(),
        warning: basis.warning,
        rows: basis.rows.clone(),
    })
}

fn evidence(rows: &[FindingEvidenceRow]) -> Vec<CaseEvidence> {
    rows.iter()
        .enumerate()
        .map(|(index, row)| CaseEvidence {
            ordinal: index + 1,
            origin: row.origin.clone(),
            header: row.header.clone(),
            body: evidence_body(row),
            capture: row.capture.clone(),
        })
        .collect()
}

fn evidence_body(row: &FindingEvidenceRow) -> Vec<String> {
    [&row.snippet, &row.rationale]
        .into_iter()
        .filter(|text| !text.trim().is_empty())
        .flat_map(|text| text.lines().map(str::to_string).collect::<Vec<_>>())
        .collect()
}

/// What this view did not check, stated from recorded counts only.
fn limits(detail: &FindingDetailModel) -> Vec<String> {
    let mut limits =
        vec!["Recorded view only. No provider, tool run or checkout read.".to_string()];
    push_overflow(&mut limits, detail.evidence_overflow, "evidence rows");
    push_overflow(&mut limits, detail.dataflow_overflow, "dataflow rows");
    push_overflow(
        &mut limits,
        detail.decision_history_overflow,
        "earlier decisions",
    );
    if let Some(gap) = &detail.observation_gap {
        limits.push(format!("Observation gap: {gap}"));
    }
    limits
}

fn push_overflow(limits: &mut Vec<String>, hidden: usize, noun: &str) {
    if hidden > 0 {
        limits.push(format!("{hidden} more {noun} are recorded but not shown."));
    }
}

fn next_action(detail: &FindingDetailModel) -> Recorded<String> {
    let label = detail.next_action_label.trim();
    match (label.is_empty(), detail.next_command.as_deref()) {
        (true, None) => Recorded::Unavailable(NO_NEXT),
        (true, Some(command)) => Recorded::Present(command.to_string()),
        (false, None) => Recorded::Present(label.to_string()),
        (false, Some(command)) => Recorded::Present(format!("{label} · {command}")),
    }
}
