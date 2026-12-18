//! Draft editor and preview panes. Both say plainly that nothing is saved;
//! neither offers a confirm action because this surface has no writer.
//!
//! The editor never depends on the case still being shown: if a refresh
//! removed it, the draft text stays visible with that fact stated.

use super::panes::chord_label;
use super::PaneRow;
use crate::app::review_workflow::{DecisionDraft, ReviewAction, ReviewWorkflowState};
use crate::ui_view_models::review_case::ReviewCaseModel;
use crate::ui_view_models::review_workflow_layout::wrap_width;

const CURSOR: &str = "▏";

pub(super) fn editor_rows(
    state: &ReviewWorkflowState,
    case: Option<&ReviewCaseModel>,
    width: usize,
) -> Vec<PaneRow> {
    let Some(draft) = state.draft() else {
        return vec![PaneRow::plain("No draft is open.")];
    };
    let mut rows = vec![
        PaneRow::styled(
            format!("DRAFT {} · unsaved, this session", draft.display_id),
            crate::theme::warn(),
        ),
        PaneRow::plain(format!("Proposed  {}", draft.verdict.as_str())),
        PaneRow::plain(format!("Previous  {}", previous_label(draft))),
    ];
    rows.extend(recorded_since_rows(draft, case));
    rows.extend(waiting_rows(state, draft, width));
    rows.push(PaneRow::styled("Reason", crate::theme::muted()));
    rows.extend(reason_rows(draft, width));
    rows
}

/// The decision recorded now, when it is not the one the draft began from.
/// The draft keeps its original `Previous`; nothing is merged or inferred.
fn recorded_since_rows(draft: &DecisionDraft, case: Option<&ReviewCaseModel>) -> Vec<PaneRow> {
    let Some(case) = case.filter(|case| case.stable_id == draft.case_id) else {
        return vec![PaneRow::styled(
            format!("Recorded  {} is not in this view now", draft.display_id),
            crate::theme::warn(),
        )];
    };
    let now = case.prior.present().map(|prior| prior.verdict.clone());
    if now == draft.original_decision {
        return Vec::new();
    }
    let label = now.unwrap_or_else(|| "no recorded decision".into());
    vec![PaneRow::styled(
        format!("Recorded  now {label} · changed since this draft began"),
        crate::theme::warn(),
    )]
}

fn waiting_rows(state: &ReviewWorkflowState, draft: &DecisionDraft, width: usize) -> Vec<PaneRow> {
    if !state.evidence_waiting_for(&draft.case_id) {
        return Vec::new();
    }
    let key = chord_label(state, state.mode(), ReviewAction::Refresh);
    warn_wrap(
        "Evidence  ",
        &format!("newer record waiting. {key} shows it before preview."),
        width,
    )
}

fn reason_rows(draft: &DecisionDraft, width: usize) -> Vec<PaneRow> {
    if draft.reason.is_empty() {
        return vec![PaneRow::styled(
            format!("{CURSOR}(a reason is required)"),
            crate::theme::muted(),
        )];
    }
    let mut text = draft.reason.clone();
    if text.is_char_boundary(draft.cursor) {
        text.insert_str(draft.cursor, CURSOR);
    }
    text.lines()
        .flat_map(|line| wrap_width(line, width.max(1)))
        .map(PaneRow::plain)
        .collect()
}

fn previous_label(draft: &DecisionDraft) -> String {
    draft
        .original_decision
        .clone()
        .unwrap_or_else(|| "no recorded decision".into())
}

pub(super) fn preview_rows(
    state: &ReviewWorkflowState,
    case: &ReviewCaseModel,
    width: usize,
) -> Vec<PaneRow> {
    let (Some(draft), Some(preview)) = (state.draft(), state.preview()) else {
        return vec![PaneRow::plain("No preview is open.")];
    };
    let mut rows = vec![preview_heading(draft, preview.stale)];
    rows.extend(stale_rows(state, preview.stale, width));
    rows.extend([
        PaneRow::plain(format!("Previous  {}", previous_label(draft))),
        PaneRow::plain(format!("Proposed  {}", preview.verdict.as_str())),
    ]);
    rows.extend(labeled_wrap("Reason    ", &preview.reason, width));
    rows.push(PaneRow::plain(format!(
        "Evidence  {}",
        evidence_labels(case)
    )));
    rows.push(PaneRow::plain(format!(
        "Target    recorded case {} · {}",
        case.display_id,
        case.checkout.label()
    )));
    rows.push(PaneRow::styled(
        "Effect    Preview only. Nothing has been saved.",
        crate::theme::warn(),
    ));
    rows
}

fn preview_heading(draft: &DecisionDraft, stale: bool) -> PaneRow {
    let status = if stale {
        "STALE · not saved"
    } else {
        "not saved"
    };
    PaneRow::styled(
        format!("PREVIEW {} · {status}", draft.display_id),
        crate::theme::warn(),
    )
}

/// A stale preview stays readable but says it no longer describes the
/// recorded case, and how to rebuild it.
fn stale_rows(state: &ReviewWorkflowState, stale: bool, width: usize) -> Vec<PaneRow> {
    if !stale {
        return Vec::new();
    }
    let key = chord_label(state, state.mode(), ReviewAction::Refresh);
    warn_wrap(
        "Stale     ",
        &format!("evidence changed after this preview. {key} shows it, then preview again."),
        width,
    )
}

fn warn_wrap(label: &str, text: &str, width: usize) -> Vec<PaneRow> {
    labeled_wrap(label, text, width)
        .into_iter()
        .map(|row| PaneRow::styled(row.text, crate::theme::warn()))
        .collect()
}

fn labeled_wrap(label: &str, text: &str, width: usize) -> Vec<PaneRow> {
    let budget = width.saturating_sub(label.len()).max(1);
    text.lines()
        .flat_map(|line| wrap_width(line, budget))
        .enumerate()
        .map(|(index, line)| {
            let prefix = if index == 0 {
                label.to_string()
            } else {
                " ".repeat(label.len())
            };
            PaneRow::plain(format!("{prefix}{line}"))
        })
        .collect()
}

/// Evidence the preview was built against, by recorded label.
fn evidence_labels(case: &ReviewCaseModel) -> String {
    if case.evidence.is_empty() {
        return "none recorded".into();
    }
    case.evidence
        .iter()
        .map(|evidence| format!("#{} {}", evidence.ordinal, evidence.origin))
        .collect::<Vec<_>>()
        .join(", ")
}
