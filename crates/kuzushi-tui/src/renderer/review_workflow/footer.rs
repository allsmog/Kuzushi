//! Mode-aware footer. Each hint names the chord the dispatcher resolves in
//! the active mode and what that chord does now. Unavailable actions are
//! omitted, the return action is listed first, and hints that do not fit
//! are counted rather than silently dropped. No hint offers a save or a
//! confirm: the rehearsal has no writer.

use super::panes::chord_label;
use crate::app::review_workflow::{ReviewAction, ReviewMode, ReviewWorkflowState};
use crate::ui_view_models::review_case::ReviewCaseModel;
use crate::ui_view_models::review_workflow_layout::{fit_width, ReviewLayout};
use ratatui::text::Line;
use unicode_width::UnicodeWidthStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewHint {
    pub(crate) key: String,
    pub(crate) label: String,
}

pub(super) fn footer_lines(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    layout: &ReviewLayout,
) -> Vec<Line<'static>> {
    let chips = std::iter::once(state.mode().label().to_string())
        .chain(
            review_hints(state, cases)
                .into_iter()
                .map(|hint| format!("{} {}", hint.key, hint.label)),
        )
        .collect::<Vec<_>>();
    pack_chips(
        &chips,
        usize::from(layout.columns),
        usize::from(layout.footer_rows),
    )
    .into_iter()
    .map(|row| Line::styled(row, crate::theme::muted()))
    .collect()
}

/// Hints for the active mode, return action first.
pub(crate) fn review_hints(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
) -> Vec<ReviewHint> {
    let candidates = match state.mode() {
        ReviewMode::Queue => queue_hints(state, cases),
        ReviewMode::Detail => detail_hints(state, cases),
        ReviewMode::Reader => vec![
            (ReviewAction::Back, "back to detail".into()),
            (ReviewAction::MoveDown, "scroll".into()),
            (ReviewAction::PageDown, "page".into()),
        ],
        ReviewMode::Filter => vec![
            (ReviewAction::Back, "cancel, keep prior filter".into()),
            (ReviewAction::ApplyFilter, "apply filter".into()),
        ],
        ReviewMode::Editor => editor_hints(state),
        ReviewMode::Preview => vec![
            (ReviewAction::Back, "cancel preview (no save)".into()),
            (ReviewAction::EditDraft, "edit draft".into()),
        ],
    };
    let mode = state.mode();
    let mut hints = overlay_close_hint(state);
    hints.extend(
        candidates
            .into_iter()
            .chain(refresh_hint(state))
            .filter_map(|(action, label)| hint(state, mode, action, label)),
    );
    hints
}

/// In the queue Esc belongs to the shell and closes the overlay. A session
/// draft survives closing, and the hint says so.
fn overlay_close_hint(state: &ReviewWorkflowState) -> Vec<ReviewHint> {
    if state.mode() != ReviewMode::Queue {
        return Vec::new();
    }
    let label = match state.draft() {
        Some(_) => "close rehearsal, draft kept",
        None => "close rehearsal",
    };
    vec![ReviewHint {
        key: "Esc".into(),
        label: label.into(),
    }]
}

/// Refresh is advertised only while recorded updates are waiting, which
/// is the only time it changes what is shown.
fn refresh_hint(state: &ReviewWorkflowState) -> Option<(ReviewAction, String)> {
    let pending = state.pending_updates()?;
    Some((
        ReviewAction::Refresh,
        format!("show {} waiting", pending.deliveries),
    ))
}

fn hint(
    state: &ReviewWorkflowState,
    mode: ReviewMode,
    action: ReviewAction,
    label: String,
) -> Option<ReviewHint> {
    let key = movement_key(state, mode, action).or_else(|| {
        let key = chord_label(state, mode, action);
        (!key.is_empty()).then_some(key)
    })?;
    Some(ReviewHint { key, label })
}

/// Movement is advertised as its up/down pair.
fn movement_key(
    state: &ReviewWorkflowState,
    mode: ReviewMode,
    action: ReviewAction,
) -> Option<String> {
    let up = match action {
        ReviewAction::MoveDown => ReviewAction::MoveUp,
        ReviewAction::PageDown => ReviewAction::PageUp,
        _ => return None,
    };
    let first = chord_label(state, mode, up);
    let second = chord_label(state, mode, action);
    (!first.is_empty() && !second.is_empty()).then(|| format!("{first}/{second}"))
}

fn queue_hints(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
) -> Vec<(ReviewAction, String)> {
    let mut hints = Vec::new();
    if let Some(selected) = state
        .selection()
        .filter(|_| !state.selection_left_view(cases))
    {
        hints.push((
            ReviewAction::Inspect,
            format!("inspect {}", selected.display_id),
        ));
    }
    hints.push((ReviewAction::MoveDown, "move".into()));
    hints.push((ReviewAction::OpenFilter, "filter".into()));
    if !state.filter().is_empty() {
        hints.push((ReviewAction::ResetFilter, "reset filter".into()));
    }
    hints
}

fn detail_hints(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
) -> Vec<(ReviewAction, String)> {
    let mut hints = vec![(ReviewAction::Back, "back to queue".into())];
    let Some(case) = state.selected_case(cases) else {
        return hints;
    };
    if let Some(item) = case.reader_items().get(state.detail_item()) {
        hints.push((ReviewAction::Inspect, format!("read {}", item.label)));
    }
    hints.push((ReviewAction::MoveDown, "section".into()));
    hints.extend(draft_hints(state, case));
    hints
}

fn draft_hints(state: &ReviewWorkflowState, case: &ReviewCaseModel) -> Vec<(ReviewAction, String)> {
    match state.draft() {
        Some(draft) if draft.case_id == case.stable_id => vec![
            (ReviewAction::StartDraft, "resume draft".into()),
            (ReviewAction::DiscardDraft, "discard draft".into()),
        ],
        // A draft for another case blocks a second one; do not offer it.
        Some(_) => Vec::new(),
        None => vec![(ReviewAction::StartDraft, "draft decision (no save)".into())],
    }
}

/// Preview is hidden while newer evidence for the draft's case is waiting:
/// the key would only explain that a refresh comes first.
fn editor_hints(state: &ReviewWorkflowState) -> Vec<(ReviewAction, String)> {
    let mut hints = vec![(ReviewAction::Back, "keep draft, back".into())];
    let blocked = state
        .draft()
        .is_some_and(|draft| state.evidence_waiting_for(&draft.case_id));
    if !blocked {
        hints.push((ReviewAction::Preview, "preview (no save)".into()));
    }
    hints.push((ReviewAction::CycleVerdict, "change verdict".into()));
    hints
}

/// Greedily pack chips into `rows` lines of `width` cells. When chips
/// remain, the last line ends with a `+N` count so nothing hides silently.
fn pack_chips(chips: &[String], width: usize, rows: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut placed = 0;
    for chip in chips {
        if !place_chip(&mut lines, chip, width, rows) {
            break;
        }
        placed += 1;
    }
    mark_overflow(&mut lines, chips.len() - placed, width);
    lines.resize(rows, String::new());
    lines
}

fn place_chip(lines: &mut Vec<String>, chip: &str, width: usize, rows: usize) -> bool {
    const GAP: &str = "  ";
    let fits_last = lines.last().is_some_and(|line| {
        UnicodeWidthStr::width(line.as_str()) + GAP.len() + UnicodeWidthStr::width(chip) <= width
    });
    if fits_last {
        if let Some(line) = lines.last_mut() {
            line.push_str(GAP);
            line.push_str(chip);
        }
        return true;
    }
    if lines.len() >= rows {
        return false;
    }
    lines.push(fit_width(chip, width));
    true
}

fn mark_overflow(lines: &mut [String], hidden: usize, width: usize) {
    if hidden == 0 {
        return;
    }
    let Some(last) = lines.last_mut() else {
        return;
    };
    let marker = format!("  +{hidden}");
    let keep = width.saturating_sub(UnicodeWidthStr::width(marker.as_str()));
    *last = format!("{}{marker}", fit_width(last, keep));
}
