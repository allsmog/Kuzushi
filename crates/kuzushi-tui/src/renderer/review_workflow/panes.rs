//! Pane content for the Review workflow. Every builder is pure and returns
//! rows that the frame fits to the pane width.

use super::PaneRow;
use crate::app::review_workflow::{ReviewAction, ReviewMode, ReviewWorkflowState};
use crate::ui_view_models::review_case::{ReaderItem, Recorded, ReviewCaseModel};
use crate::ui_view_models::review_workflow_layout::{wrap_width, ReviewLayoutTier};

const NO_CASE: &str = "No recorded finding is selected.";

pub(super) fn single_pane(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    tier: ReviewLayoutTier,
    width: usize,
    rows: usize,
) -> Vec<PaneRow> {
    if super::mode_replaces_queue(state.mode()) {
        return focus_pane(state, cases, tier, width, rows);
    }
    if tier == ReviewLayoutTier::Card && state.mode() == ReviewMode::Queue {
        return card_rows(state, cases);
    }
    queue_pane(state, cases, width, rows)
}

/// The 40-column focused card: identity, outcome, blocker and checkout
/// first, so the smallest frame keeps what the decision depends on.
fn card_rows(state: &ReviewWorkflowState, cases: &[ReviewCaseModel]) -> Vec<PaneRow> {
    let Some(case) = visible_selected(state, cases) else {
        return queue_status_rows(state, cases);
    };
    let mut rows = vec![
        PaneRow::styled(
            format!("{}  {}", case.display_id, case.outcome),
            crate::theme::accent(),
        ),
        blocker_row(case),
        PaneRow::styled(case.checkout.label(), crate::theme::warn()),
    ];
    rows.extend(prior_rows(case, usize::MAX).into_iter().take(2));
    rows.push(PaneRow::plain(case.title.clone()));
    rows.push(next_row(case));
    rows
}

pub(super) fn queue_pane(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    _width: usize,
    rows: usize,
) -> Vec<PaneRow> {
    let mut out = queue_status_rows(state, cases);
    let visible = state.visible(cases);
    let capacity = rows.saturating_sub(out.len());
    let top = state.viewport_top(&visible, capacity);
    let selected = state.selected_index(&visible);
    out.extend(
        visible
            .iter()
            .enumerate()
            .skip(top)
            .take(capacity)
            .map(|(index, case)| queue_row(case, Some(index) == selected)),
    );
    out
}

fn queue_status_rows(state: &ReviewWorkflowState, cases: &[ReviewCaseModel]) -> Vec<PaneRow> {
    if let Some(edit) = state.filter_edit() {
        return vec![PaneRow::styled(
            format!("Filter: {}▏", edit.text),
            crate::theme::accent(),
        )];
    }
    if cases.is_empty() {
        return vec![
            PaneRow::styled("No recorded findings.", crate::theme::muted()),
            PaneRow::plain("Esc closes. No changes."),
        ];
    }
    let visible = state.visible(cases).len();
    if state.filter().is_empty() {
        return vec![PaneRow::styled(
            format!("All {visible} recorded findings"),
            crate::theme::muted(),
        )];
    }
    filtered_status_rows(state, visible, cases.len())
}

fn filtered_status_rows(state: &ReviewWorkflowState, visible: usize, total: usize) -> Vec<PaneRow> {
    let mut rows = vec![PaneRow::styled(
        format!("Filter \"{}\" · {visible} of {total}", state.filter()),
        crate::theme::accent(),
    )];
    if visible == 0 {
        let reset = chord_label(state, ReviewMode::Queue, ReviewAction::ResetFilter);
        rows.push(PaneRow::styled(
            format!("No findings match. {reset} resets the filter."),
            crate::theme::warn(),
        ));
    }
    rows
}

fn queue_row(case: &ReviewCaseModel, selected: bool) -> PaneRow {
    let marker = if selected { "▸" } else { " " };
    let text = format!(
        "{marker}{} {} · {}",
        case.display_id, case.outcome, case.title
    );
    if selected {
        return PaneRow::styled(text, crate::theme::accent());
    }
    PaneRow::plain(text)
}

pub(super) fn focus_pane(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    tier: ReviewLayoutTier,
    width: usize,
    rows: usize,
) -> Vec<PaneRow> {
    let case = state.selected_case(cases);
    // A draft stays readable even when its case left the recorded view.
    if state.mode() == ReviewMode::Editor {
        return super::draft_view::editor_rows(state, case, width);
    }
    let Some(case) = case else {
        return vec![PaneRow::styled(NO_CASE, crate::theme::muted())];
    };
    match state.mode() {
        ReviewMode::Reader => reader_rows(state, case, width),
        ReviewMode::Preview => super::draft_view::preview_rows(state, case, width),
        _ => detail_with_comparison(state, case, tier, width, rows),
    }
}

fn detail_with_comparison(
    state: &ReviewWorkflowState,
    case: &ReviewCaseModel,
    tier: ReviewLayoutTier,
    width: usize,
    rows: usize,
) -> Vec<PaneRow> {
    let comparison = comparison_rows(case, tier);
    let available = rows.saturating_sub(comparison.len());
    let mut out = scrolled_detail(state, case, width, available);
    out.resize(available, PaneRow::plain(""));
    out.extend(comparison);
    out
}

/// Detail rows starting where the selected section stays in view.
fn scrolled_detail(
    state: &ReviewWorkflowState,
    case: &ReviewCaseModel,
    width: usize,
    rows: usize,
) -> Vec<PaneRow> {
    let (lines, selected_line) = detail_rows(state, case, width);
    let top = (selected_line + 1).saturating_sub(rows.max(1));
    lines.into_iter().skip(top).take(rows).collect()
}

/// Returns the rows and the row index of the selected section heading.
fn detail_rows(
    state: &ReviewWorkflowState,
    case: &ReviewCaseModel,
    width: usize,
) -> (Vec<PaneRow>, usize) {
    let mut rows = detail_header_rows(case);
    let mut selected_line = 0;
    let marking = state.mode() == ReviewMode::Detail;
    for (index, item) in case.reader_items().iter().enumerate() {
        let selected = marking && index == state.detail_item();
        if selected {
            selected_line = rows.len();
        }
        rows.push(section_heading(item, selected));
        rows.extend(section_summary(case, index, item, width));
    }
    rows.extend(draft_rows(state, case));
    (rows, selected_line)
}

fn detail_header_rows(case: &ReviewCaseModel) -> Vec<PaneRow> {
    let revision = match &case.revision {
        Recorded::Present(revision) => format!("observed {revision}"),
        Recorded::Unavailable(_) => "revision unrecorded".into(),
    };
    vec![
        PaneRow::styled(
            format!("{} · {} · {revision}", case.display_id, case.outcome),
            crate::theme::accent(),
        ),
        PaneRow::plain(case.title.clone()),
        PaneRow::plain(format!("Location  {}", case.location)),
        blocker_row(case),
        PaneRow::styled(
            format!("{} · no working-tree read", case.checkout.label()),
            crate::theme::warn(),
        ),
        next_row(case),
    ]
}

fn section_heading(item: &ReaderItem, selected: bool) -> PaneRow {
    if selected {
        return PaneRow::styled(format!("▸ {}", item.label), crate::theme::accent());
    }
    PaneRow::plain(format!("  {}", item.label))
}

/// The prior rationale is always shown in full; other sections show
/// their first recorded line so the reader holds the rest.
fn section_summary(
    case: &ReviewCaseModel,
    index: usize,
    item: &ReaderItem,
    width: usize,
) -> Vec<PaneRow> {
    if index == 0 {
        return prior_rows(case, width);
    }
    let take = if index == 1 { 3 } else { 1 };
    item.lines
        .iter()
        .take(take)
        .map(|line| PaneRow::styled(format!("    {line}"), crate::theme::muted()))
        .collect()
}

fn prior_rows(case: &ReviewCaseModel, width: usize) -> Vec<PaneRow> {
    let Recorded::Present(prior) = &case.prior else {
        return vec![PaneRow::styled(
            "    No recorded decision",
            crate::theme::muted(),
        )];
    };
    let mut rows = vec![PaneRow::plain(format!(
        "    {} · {} · {}",
        prior.verdict, prior.author, prior.recorded_at
    ))];
    let budget = width.saturating_sub(4).max(1);
    rows.extend(
        wrap_width(&format!("Rationale: {}", prior.rationale), budget)
            .into_iter()
            .map(|line| PaneRow::plain(format!("    {line}"))),
    );
    rows
}

fn draft_rows(state: &ReviewWorkflowState, case: &ReviewCaseModel) -> Vec<PaneRow> {
    match state.draft() {
        Some(draft) if draft.case_id == case.stable_id => vec![PaneRow::styled(
            format!("Draft {} · unsaved, this session", draft.verdict.as_str()),
            crate::theme::warn(),
        )],
        _ => Vec::new(),
    }
}

fn blocker_row(case: &ReviewCaseModel) -> PaneRow {
    match &case.blocker {
        Some(blocker) => PaneRow::styled(format!("Blocker   {blocker}"), crate::theme::warn()),
        None => PaneRow::plain("Blocker   none recorded"),
    }
}

fn next_row(case: &ReviewCaseModel) -> PaneRow {
    match &case.next_action {
        Recorded::Present(next) => PaneRow::plain(format!("Next      {next}")),
        Recorded::Unavailable(reason) => {
            PaneRow::styled(format!("Next      {reason}"), crate::theme::muted())
        }
    }
}

/// Recorded source comparison for wide frames. The three bases carry
/// distinct labels; the target is never claimed without a checkout read.
fn comparison_rows(case: &ReviewCaseModel, tier: ReviewLayoutTier) -> Vec<PaneRow> {
    if !matches!(tier, ReviewLayoutTier::Wide | ReviewLayoutTier::Triple) {
        return Vec::new();
    }
    let original = match &case.revision {
        Recorded::Present(revision) => format!("Original  observed on {revision}"),
        Recorded::Unavailable(reason) => format!("Original  {reason}"),
    };
    let reviewed = match &case.basis {
        Recorded::Present(basis) => format!("Reviewed  {}", basis.notice),
        Recorded::Unavailable(reason) => format!("Reviewed  {reason}"),
    };
    vec![
        PaneRow::styled("RECORDED SOURCE COMPARISON", crate::theme::muted()),
        PaneRow::plain(original),
        PaneRow::plain(reviewed),
        PaneRow::styled(
            format!("Target    {} · not compared", case.checkout.label()),
            crate::theme::warn(),
        ),
        PaneRow::styled(
            format!("          {}", case.checkout.explanation()),
            crate::theme::muted(),
        ),
    ]
}

fn reader_rows(state: &ReviewWorkflowState, case: &ReviewCaseModel, width: usize) -> Vec<PaneRow> {
    let items = case.reader_items();
    let Some(item) = items.get(state.detail_item()).or(items.last()) else {
        return vec![PaneRow::plain(NO_CASE)];
    };
    let body = wrapped_item(item, width);
    let offset = state.reader_offset().min(body.len().saturating_sub(1));
    let mut rows = vec![PaneRow::styled(
        format!("{} · {}", item.label, case.display_id),
        crate::theme::accent(),
    )];
    rows.extend(body.into_iter().skip(offset));
    rows
}

pub(super) fn context_pane(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    width: usize,
    _rows: usize,
) -> Vec<PaneRow> {
    let Some(case) = state.selected_case(cases) else {
        return Vec::new();
    };
    let items = case.reader_items();
    let Some(item) = items.get(state.detail_item()) else {
        return Vec::new();
    };
    let mut rows = vec![PaneRow::styled(
        format!("CONTEXT · {}", item.label),
        crate::theme::muted(),
    )];
    rows.extend(wrapped_item(item, width));
    rows
}

fn wrapped_item(item: &ReaderItem, width: usize) -> Vec<PaneRow> {
    item.lines
        .iter()
        .flat_map(|line| wrap_width(line, width.max(1)))
        .map(PaneRow::plain)
        .collect()
}

fn visible_selected<'a>(
    state: &ReviewWorkflowState,
    cases: &'a [ReviewCaseModel],
) -> Option<&'a ReviewCaseModel> {
    let visible = state.visible(cases);
    state
        .selected_index(&visible)
        .and_then(|index| visible.get(index).copied())
}

pub(super) fn chord_label(
    state: &ReviewWorkflowState,
    mode: ReviewMode,
    action: ReviewAction,
) -> String {
    state
        .keymap()
        .chord_for(mode, action)
        .map(|chord| chord.label())
        .unwrap_or_default()
}
