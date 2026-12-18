//! Ratatui projection of the keyboard Review workflow.
//!
//! The frame is always exactly `rows` lines of at most `columns` cells:
//! one orientation row, the body, a separator, and one or two footer rows
//! whose hints come from the same keymap that dispatches keys. Below the
//! layout floor an explicit resize message keeps a safe exit visible.

mod draft_view;
mod footer;
mod panes;
mod status;

use crate::app::review_workflow::{ReviewMode, ReviewWorkflowState};
use crate::ui_view_models::review_case::ReviewCaseModel;
use crate::ui_view_models::review_workflow_layout::{
    fit_width, pad_width, review_layout, ReviewLayout, ReviewLayoutTier, MIN_COLUMNS, MIN_ROWS,
};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

/// One styled row of pane content before it is fitted to a column.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PaneRow {
    pub(crate) text: String,
    pub(crate) style: Style,
}

impl PaneRow {
    pub(crate) fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            style: Style::default(),
        }
    }

    pub(crate) fn styled(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }
}

/// Paint the workflow into `area` of a Ratatui buffer.
pub(crate) fn paint_review_workflow(
    buf: &mut Buffer,
    area: Rect,
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
) {
    let lines = review_workflow_lines(state, cases, area.width, area.height);
    for (row, line) in (area.y..area.y.saturating_add(area.height)).zip(lines.iter()) {
        let _ = buf.set_line(area.x, row, line, area.width);
    }
}

pub(crate) fn review_workflow_lines(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    columns: u16,
    rows: u16,
) -> Vec<Line<'static>> {
    let layout = review_layout(columns, rows);
    if layout.tier == ReviewLayoutTier::TooSmall {
        return too_small_lines(columns, rows);
    }
    let width = usize::from(columns);
    let mut lines = vec![orientation_line(state, cases, width)];
    lines.extend(body_lines(state, cases, &layout));
    lines.push(Line::styled("─".repeat(width), crate::theme::muted()));
    lines.extend(footer::footer_lines(state, cases, &layout));
    lines
}

fn too_small_lines(columns: u16, rows: u16) -> Vec<Line<'static>> {
    let width = usize::from(columns);
    let message = [
        format!("Review needs {MIN_COLUMNS}×{MIN_ROWS}."),
        "Resize the terminal.".to_string(),
        "Esc returns one level.".to_string(),
    ];
    (0..usize::from(rows))
        .map(|index| {
            let text = message.get(index).map(String::as_str).unwrap_or("");
            Line::styled(fit_width(text, width), crate::theme::warn())
        })
        .collect()
}

fn orientation_line(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    width: usize,
) -> Line<'static> {
    let visible = state.visible(cases);
    let position = state
        .selected_index(&visible)
        .map(|index| (index + 1).to_string())
        .unwrap_or_else(|| "–".into());
    let subject = state
        .selection()
        .map(|selected| selected.display_id.as_str())
        .unwrap_or("none");
    let text = format!(
        "REVIEW · {} · {subject} {position}/{} · Recorded",
        state.mode().label(),
        visible.len()
    );
    Line::styled(
        fit_width(&text, width),
        Style::default().add_modifier(Modifier::BOLD),
    )
}

fn body_lines(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    layout: &ReviewLayout,
) -> Vec<Line<'static>> {
    let rows = usize::from(layout.body_rows);
    let width = usize::from(layout.columns);
    let budget = rows / 2;
    let mut status = status::pending_rows(state, width, rows);
    status.extend(status::notice_rows(state, width, rows));
    // An interrupted run always keeps at least its one-row label; it gets
    // the full explanation only when that still leaves room for the
    // pending count and the latest notice.
    let run = status::run_rows(state, width, rows);
    let others = status
        .len()
        .min(budget.saturating_sub(usize::from(!run.is_empty())));
    status.truncate(others);
    let mut status_rows = if run.len() > budget.saturating_sub(others) {
        status::run_rows(state, width, 0)
    } else {
        run
    };
    status_rows.extend(status);
    let mut status = status_rows;
    status.truncate(budget);
    let remaining = rows.saturating_sub(status.len());
    let columns = pane_columns(state, cases, layout, remaining);
    let mut lines: Vec<Line<'static>> = status.iter().map(|row| fitted_line(row, width)).collect();
    lines.extend(join_columns(&columns, remaining));
    lines
}

/// Columns for the current tier: (rows, width) per pane, left to right.
fn pane_columns(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    layout: &ReviewLayout,
    rows: usize,
) -> Vec<(Vec<PaneRow>, usize)> {
    if layout.tier.is_single_pane() {
        let width = usize::from(layout.columns);
        return vec![(
            panes::single_pane(state, cases, layout.tier, width, rows),
            width,
        )];
    }
    let queue_width = usize::from(layout.queue_width);
    let detail_width = usize::from(layout.detail_width());
    let mut columns = vec![
        (
            panes::queue_pane(state, cases, queue_width, rows),
            queue_width,
        ),
        (
            panes::focus_pane(state, cases, layout.tier, detail_width, rows),
            detail_width,
        ),
    ];
    if layout.context_width > 0 {
        let width = usize::from(layout.context_width);
        columns.push((panes::context_pane(state, cases, width, rows), width));
    }
    columns
}

fn fitted_line(row: &PaneRow, width: usize) -> Line<'static> {
    Line::styled(fit_width(&row.text, width), row.style)
}

/// Lay panes side by side with a one-cell `│` gutter, exactly `rows` high.
fn join_columns(columns: &[(Vec<PaneRow>, usize)], rows: usize) -> Vec<Line<'static>> {
    (0..rows)
        .map(|index| {
            let mut spans = Vec::new();
            for (position, (pane, width)) in columns.iter().enumerate() {
                if position > 0 {
                    spans.push(Span::styled("│", crate::theme::muted()));
                }
                spans.push(cell_span(pane.get(index), *width, columns.len() == 1));
            }
            Line::from(spans)
        })
        .collect()
}

/// A single pane is fitted without padding; side-by-side panes are padded
/// so the gutter stays aligned.
fn cell_span(row: Option<&PaneRow>, width: usize, single: bool) -> Span<'static> {
    let Some(row) = row else {
        return Span::raw(if single {
            String::new()
        } else {
            " ".repeat(width)
        });
    };
    let text = if single {
        fit_width(&row.text, width)
    } else {
        pad_width(&row.text, width)
    };
    Span::styled(text, row.style)
}

/// Plain transcript of the frame, for scripted output and tests.
#[cfg(test)]
pub(crate) fn review_workflow_text(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    columns: u16,
    rows: u16,
) -> String {
    review_workflow_lines(state, cases, columns, rows)
        .iter()
        .map(|line| line.to_string().trim_end().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// True when the mode shows full-screen content in single-pane tiers.
pub(crate) fn mode_replaces_queue(mode: ReviewMode) -> bool {
    !matches!(mode, ReviewMode::Queue | ReviewMode::Filter)
}

#[cfg(test)]
#[path = "review_workflow/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "review_workflow/recovery_tests.rs"]
mod recovery_tests;
