//! Rows above the panes: recorded updates waiting to be shown, then the
//! latest notice. Both are plain text, so they read the same in monochrome
//! and survive clipping with their essential words first.

use super::panes::chord_label;
use super::PaneRow;
use crate::app::review_workflow::{PendingUpdates, ReviewAction, ReviewWorkflowState};
use crate::ui_view_models::review_workflow_layout::wrap_width;
use unicode_width::UnicodeWidthStr;

/// Changed cases named before the rest are counted as `+N more`.
const LISTED: usize = 3;
/// Bodies at least this tall may give a status line a second row.
const ROOMY_BODY: usize = 12;

/// How the newest recorded run stopped, when it did not finish. A roomy
/// body gets the headline, the last reliable position and the safe next
/// action on separate rows; otherwise one row keeps the text label and the
/// "nothing spent" promise first so clipping cannot drop them.
pub(super) fn run_rows(
    state: &ReviewWorkflowState,
    width: usize,
    body_rows: usize,
) -> Vec<PaneRow> {
    let Some(recovery) = state.run_recovery() else {
        return Vec::new();
    };
    if body_rows < ROOMY_BODY {
        return vec![PaneRow::styled(recovery.compact(), crate::theme::warn())];
    }
    let [headline, reliable, next] = recovery.lines();
    let mut rows: Vec<PaneRow> = wrap_width(&headline, width.max(1))
        .into_iter()
        .take(2)
        .map(|line| PaneRow::styled(line, crate::theme::warn()))
        .collect();
    rows.push(PaneRow::plain(reliable));
    rows.push(PaneRow::plain(next));
    rows
}

/// Count and refresh action first, then which cases changed. One row when
/// it fits or the body is short; otherwise the case list gets its own row.
pub(super) fn pending_rows(
    state: &ReviewWorkflowState,
    width: usize,
    body_rows: usize,
) -> Vec<PaneRow> {
    let Some(pending) = state.pending_updates() else {
        return Vec::new();
    };
    let head = pending_head(state, pending);
    let changed = changed_list(pending);
    let one_line = format!("{head} · {changed}");
    if UnicodeWidthStr::width(one_line.as_str()) <= width || body_rows < ROOMY_BODY {
        return vec![PaneRow::styled(one_line, crate::theme::warn())];
    }
    vec![
        PaneRow::styled(head, crate::theme::warn()),
        PaneRow::styled(changed, crate::theme::warn()),
    ]
}

fn pending_head(state: &ReviewWorkflowState, pending: &PendingUpdates) -> String {
    let count = pending.deliveries;
    let noun = if count == 1 { "update" } else { "updates" };
    let key = chord_label(state, state.mode(), ReviewAction::Refresh);
    if key.is_empty() {
        return format!("{count} {noun} waiting");
    }
    format!("{count} {noun} waiting · {key} refresh")
}

/// `changed F-04, F-02, F-03 +14 more`: overflow is counted, never dropped.
pub(super) fn changed_list(pending: &PendingUpdates) -> String {
    let (listed, more) = pending.listed(LISTED);
    let names = listed
        .iter()
        .map(|case| case.display_id.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if more == 0 {
        return format!("changed {names}");
    }
    format!("changed {names} +{more} more")
}

/// The notice wrapped to one row, or two on a roomy body. A longer notice
/// keeps its remainder on the last row, where fitting marks it with `…`.
pub(super) fn notice_rows(
    state: &ReviewWorkflowState,
    width: usize,
    body_rows: usize,
) -> Vec<PaneRow> {
    let Some(notice) = state.notice() else {
        return Vec::new();
    };
    let limit = if body_rows >= ROOMY_BODY { 2 } else { 1 };
    let mut lines = wrap_width(notice, width.max(1));
    if lines.len() > limit {
        let rest = lines.split_off(limit - 1).join(" ");
        lines.push(rest);
    }
    lines
        .into_iter()
        .map(|line| PaneRow::styled(line, crate::theme::warn()))
        .collect()
}
