//! Pure geometry for the keyboard Review workflow.
//!
//! Pane count derives from display cells left after the orientation row,
//! footer and separator. A resize recomputes geometry only; selection,
//! filter, focus and anchors live in `app::review_workflow` and survive it.

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Below this the workflow shows an explicit resize message.
pub(crate) const MIN_COLUMNS: u16 = 36;
pub(crate) const MIN_ROWS: u16 = 10;
/// Content minima for side-by-side panes.
pub(crate) const QUEUE_MIN: u16 = 28;
pub(crate) const DETAIL_MIN: u16 = 48;
pub(crate) const CONTEXT_MIN: u16 = 40;
const FOOTER_WRAP_BELOW: u16 = 70;
const TALL_ROWS: u16 = 60;
const WIDE_COLUMNS: u16 = 120;
const TRIPLE_COLUMNS: u16 = 160;
const TRIPLE_ROWS: u16 = 40;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReviewLayoutTier {
    /// Too small to keep the required labels; show a resize message.
    TooSmall,
    /// One focused card, one orientation row, two action rows (40×12).
    Card,
    /// Compact queue rows, full-screen detail on demand (60×20).
    Rows,
    /// Queue beside detail (80×24).
    Split,
    /// Queue beside detail with history using the extra height (96×89).
    Tall,
    /// Queue beside evidence, recorded source comparison below (120×36).
    Wide,
    /// Queue, case and contextual evidence (160×48).
    Triple,
}

impl ReviewLayoutTier {
    pub(crate) fn is_single_pane(self) -> bool {
        matches!(self, ReviewLayoutTier::Card | ReviewLayoutTier::Rows)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReviewLayout {
    pub(crate) tier: ReviewLayoutTier,
    pub(crate) columns: u16,
    pub(crate) rows: u16,
    pub(crate) footer_rows: u16,
    pub(crate) body_rows: u16,
    pub(crate) queue_width: u16,
    pub(crate) context_width: u16,
}

impl ReviewLayout {
    /// Columns left for the case detail after the queue and context panes
    /// and their one-cell gutters.
    pub(crate) fn detail_width(&self) -> u16 {
        let gutters = u16::from(self.queue_width > 0) + u16::from(self.context_width > 0);
        self.columns
            .saturating_sub(self.queue_width)
            .saturating_sub(self.context_width)
            .saturating_sub(gutters)
    }
}

pub(crate) fn review_layout(columns: u16, rows: u16) -> ReviewLayout {
    let tier = layout_tier(columns, rows);
    let footer_rows = footer_rows(tier, columns);
    // One orientation row and one separator row above the footer.
    let body_rows = rows.saturating_sub(footer_rows).saturating_sub(2);
    let (queue_width, context_width) = pane_widths(tier, columns);
    ReviewLayout {
        tier,
        columns,
        rows,
        footer_rows,
        body_rows,
        queue_width,
        context_width,
    }
}

fn layout_tier(columns: u16, rows: u16) -> ReviewLayoutTier {
    if columns < MIN_COLUMNS || rows < MIN_ROWS {
        return ReviewLayoutTier::TooSmall;
    }
    if columns < 60 {
        return ReviewLayoutTier::Card;
    }
    if columns < QUEUE_MIN + DETAIL_MIN + 1 {
        return ReviewLayoutTier::Rows;
    }
    wide_tier(columns, rows)
}

fn wide_tier(columns: u16, rows: u16) -> ReviewLayoutTier {
    if columns >= TRIPLE_COLUMNS && rows >= TRIPLE_ROWS {
        return ReviewLayoutTier::Triple;
    }
    if columns >= WIDE_COLUMNS {
        return ReviewLayoutTier::Wide;
    }
    if rows >= TALL_ROWS {
        return ReviewLayoutTier::Tall;
    }
    ReviewLayoutTier::Split
}

fn footer_rows(tier: ReviewLayoutTier, columns: u16) -> u16 {
    if tier == ReviewLayoutTier::Card || columns < FOOTER_WRAP_BELOW {
        return 2;
    }
    1
}

fn pane_widths(tier: ReviewLayoutTier, columns: u16) -> (u16, u16) {
    match tier {
        ReviewLayoutTier::TooSmall | ReviewLayoutTier::Card | ReviewLayoutTier::Rows => (0, 0),
        ReviewLayoutTier::Split | ReviewLayoutTier::Tall => (QUEUE_MIN.max(columns / 3), 0),
        ReviewLayoutTier::Wide => (QUEUE_MIN.max(columns / 4), 0),
        ReviewLayoutTier::Triple => (QUEUE_MIN.max(columns / 5), CONTEXT_MIN.max(columns / 4)),
    }
}

/// Truncate to `width` terminal cells on grapheme boundaries, ending with
/// an ellipsis when anything was dropped.
pub(crate) fn fit_width(text: &str, width: usize) -> String {
    if UnicodeWidthStr::width(text) <= width {
        return text.to_string();
    }
    if width == 0 {
        return String::new();
    }
    let mut out = take_graphemes(text, width - 1);
    out.push('…');
    out
}

fn take_graphemes(text: &str, budget: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for grapheme in text.graphemes(true) {
        let cells = UnicodeWidthStr::width(grapheme);
        if used + cells > budget {
            break;
        }
        used += cells;
        out.push_str(grapheme);
    }
    out
}

/// Wrap at spaces into rows of at most `width` cells. Words are not
/// hyphenated; a token wider than a row (a long path) breaks on grapheme
/// boundaries where it must.
pub(crate) fn wrap_width(text: &str, width: usize) -> Vec<String> {
    if width == 0 {
        return Vec::new();
    }
    let mut rows = vec![String::new()];
    for word in text.split(' ') {
        push_word(&mut rows, word, width);
    }
    rows
}

fn last_row_width(rows: &[String]) -> usize {
    rows.last()
        .map(|row| UnicodeWidthStr::width(row.as_str()))
        .unwrap_or(0)
}

fn push_word(rows: &mut Vec<String>, word: &str, width: usize) {
    let used = last_row_width(rows);
    let cells = UnicodeWidthStr::width(word);
    if used > 0 && used + 1 + cells <= width {
        append(rows, " ");
        append(rows, word);
        return;
    }
    if used > 0 {
        rows.push(String::new());
    }
    if cells <= width {
        append(rows, word);
        return;
    }
    hard_break(rows, word, width);
}

fn hard_break(rows: &mut Vec<String>, word: &str, width: usize) {
    for grapheme in word.graphemes(true) {
        let used = last_row_width(rows);
        if used > 0 && used + UnicodeWidthStr::width(grapheme) > width {
            rows.push(String::new());
        }
        append(rows, grapheme);
    }
}

fn append(rows: &mut [String], text: &str) {
    if let Some(row) = rows.last_mut() {
        row.push_str(text);
    }
}

/// Right-pad with spaces to exactly `width` cells (after fitting).
pub(crate) fn pad_width(text: &str, width: usize) -> String {
    let fitted = fit_width(text, width);
    let fill = width.saturating_sub(UnicodeWidthStr::width(fitted.as_str()));
    format!("{fitted}{}", " ".repeat(fill))
}

#[cfg(test)]
#[path = "review_workflow_layout/tests.rs"]
mod tests;
