//! Calm background-updates queue for non-blocking async continuity.
//!
//! Completed background runs accumulate here without overwriting earlier unseen
//! notices and without moving the operator's cursor or list position until they
//! choose to view and apply them.

use super::super::*;
use ratatui::style::Style;

/// Maximum pending background updates held before overflow is counted and
/// disclosed rather than silently overwriting earlier unseen notices.
pub(crate) const MAX_PENDING_BACKGROUND_UPDATES: usize = 16;

const SINGLE_PREFIX: &str = "Done in background: ";
const VIEW_CUE: &str = " — press [b] to view updates";
const POSITION_REASSURANCE: &str = "Your current list position stays unchanged until you apply.";
const PREVIEW_FOOTER: &str =
    "Press [Enter] to apply updates or [Esc] to keep reviewing where you are.";

/// One completed background run waiting for the operator to inspect or apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackgroundUpdateItem {
    pub(crate) summary: String,
    pub(crate) affected_finding_count: usize,
    pub(crate) upgraded_label: Option<String>,
    pub(crate) run_id: String,
}

/// Bounded queue of completed background updates with explicit overflow
/// disclosure and calm plain-English rendering.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BackgroundUpdatesQueue {
    items: Vec<BackgroundUpdateItem>,
    dropped_count: usize,
}

impl BackgroundUpdatesQueue {
    /// Creates an empty background-updates queue.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Records a completed background run without overwriting earlier unseen
    /// updates. Once the queue reaches 16 pending items, additional overflow
    /// updates increment `dropped_count` for explicit disclosure.
    pub(crate) fn push(&mut self, item: BackgroundUpdateItem) {
        if self.items.len() < MAX_PENDING_BACKGROUND_UPDATES {
            self.items.push(item);
        } else {
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
    }

    /// Pending items retained in arrival order.
    pub(crate) fn items(&self) -> &[BackgroundUpdateItem] {
        &self.items
    }

    /// Number of retained pending items (at most 16).
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    /// Number of overflow updates omitted after reaching the queue bound.
    pub(crate) fn dropped_count(&self) -> usize {
        self.dropped_count
    }

    /// Total completed background runs since the last acknowledgment.
    pub(crate) fn total_finished_count(&self) -> usize {
        self.items.len().saturating_add(self.dropped_count)
    }

    /// Returns `true` when there are no pending or dropped background updates.
    pub(crate) fn is_empty(&self) -> bool {
        self.items.is_empty() && self.dropped_count == 0
    }

    /// Clears all pending updates and resets overflow accounting once reviewed.
    pub(crate) fn acknowledge_all(&mut self) {
        self.items.clear();
        self.dropped_count = 0;
    }

    /// Renders one calm, non-blocking plain-English banner line fitted to
    /// `width`, or `None` when no updates are pending.
    pub(crate) fn banner_line(&self, width: usize) -> Option<Line<'static>> {
        if self.is_empty() || width == 0 {
            return None;
        }
        let text = self.banner_text(width);
        Some(Line::from(Span::styled(fit(&text, width), theme::accent())))
    }

    /// Renders a calm plain-English preview for when the operator presses `b`,
    /// reassuring them that their current list position remains untouched.
    pub(crate) fn preview_lines(&self, width: usize) -> Vec<Line<'static>> {
        if self.is_empty() || width == 0 {
            return Vec::new();
        }
        let mut lines = Vec::new();
        lines.extend(wrap_styled(
            &self.preview_heading(),
            width,
            theme::heading(),
        ));
        lines.extend(wrap_styled(POSITION_REASSURANCE, width, theme::muted()));
        for item in &self.items {
            lines.extend(item_preview_lines(item, width));
        }
        lines.extend(dropped_disclosure_lines(self.dropped_count, width));
        lines.extend(wrap_styled(PREVIEW_FOOTER, width, theme::accent()));
        lines
    }

    fn banner_text(&self, width: usize) -> String {
        if self.items.len() == 1 && self.dropped_count == 0 {
            return single_item_banner(&self.items[0].summary, width);
        }
        multi_item_banner(self.total_finished_count(), self.dropped_count, width)
    }

    fn preview_heading(&self) -> String {
        let total = self.total_finished_count();
        let noun = if total == 1 { "run" } else { "runs" };
        format!("Background updates ({total} {noun} finished)")
    }
}

/// Optional header helper rendering a `BackgroundUpdatesQueue` banner line.
pub(in crate::renderer::views) fn background_updates_banner_line(
    queue: &BackgroundUpdatesQueue,
    width: usize,
) -> Option<Line<'static>> {
    queue.banner_line(width)
}

fn single_item_banner(summary: &str, width: usize) -> String {
    let cleaned = collapse_whitespace(summary);
    let full = format!("{SINGLE_PREFIX}{cleaned}{VIEW_CUE}");
    if display_width(&full) <= width {
        return full;
    }
    let chrome_width = display_width(SINGLE_PREFIX) + display_width(VIEW_CUE);
    let summary_budget = width.saturating_sub(chrome_width);
    if summary_budget >= 10 {
        return format!("{SINGLE_PREFIX}{}{VIEW_CUE}", fit(&cleaned, summary_budget));
    }
    narrow_single_banner(width)
}

fn narrow_single_banner(width: usize) -> String {
    let compact = "Done in background — press [b] to view";
    if display_width(compact) <= width {
        return compact.to_string();
    }
    fit("Background update — press [b]", width)
}

fn multi_item_banner(total: usize, dropped: usize, width: usize) -> String {
    let full = multi_full_text(total, dropped);
    if display_width(&full) <= width {
        return full;
    }
    let medium = format!("{total} background runs finished{VIEW_CUE}");
    if display_width(&medium) <= width {
        return medium;
    }
    narrow_multi_banner(total, dropped, width)
}

fn multi_full_text(total: usize, dropped: usize) -> String {
    if dropped == 0 {
        format!("{total} background runs finished{VIEW_CUE}")
    } else {
        format!("{total} background runs finished ({dropped} not queued){VIEW_CUE}")
    }
}

fn narrow_multi_banner(total: usize, dropped: usize, width: usize) -> String {
    let compact = if dropped == 0 {
        format!("{total} background runs done — [b] view")
    } else {
        format!("{total} runs finished (+{dropped} more) — [b] view")
    };
    fit(&compact, width)
}

fn item_preview_lines(item: &BackgroundUpdateItem, width: usize) -> Vec<Line<'static>> {
    let summary = collapse_whitespace(&item.summary);
    let detail = item_detail_suffix(item);
    let text = if detail.is_empty() {
        format!("• {summary}")
    } else {
        format!("• {summary} ({detail})")
    };
    wrap_styled(&text, width, theme::primary())
}

fn item_detail_suffix(item: &BackgroundUpdateItem) -> String {
    let mut parts = Vec::new();
    if item.affected_finding_count == 1 {
        parts.push("1 finding updated".to_string());
    } else if item.affected_finding_count > 1 {
        parts.push(format!("{} findings updated", item.affected_finding_count));
    }
    if let Some(label) = item.upgraded_label.as_deref() {
        let cleaned = collapse_whitespace(label);
        if !cleaned.is_empty() {
            parts.push(cleaned);
        }
    }
    parts.join(", ")
}

fn dropped_disclosure_lines(dropped: usize, width: usize) -> Vec<Line<'static>> {
    if dropped == 0 {
        return Vec::new();
    }
    let noun = if dropped == 1 { "update" } else { "updates" };
    let message = format!(
        "{dropped} additional background {noun} not shown (queue capped at {MAX_PENDING_BACKGROUND_UPDATES}; earlier unseen updates were kept)."
    );
    wrap_styled(&message, width, theme::warn())
}

fn wrap_styled(text: &str, width: usize, style: Style) -> Vec<Line<'static>> {
    wrap_text(text, width)
        .into_iter()
        .map(|chunk| Line::from(Span::styled(chunk, style)))
        .collect()
}

fn collapse_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::renderer::surface_lints::{
        lint_duplication, lint_jargon, lint_separators_and_truncation, SurfaceLine,
    };

    fn sample_item(index: usize) -> BackgroundUpdateItem {
        BackgroundUpdateItem {
            summary: format!("Verification confirmed token_verify_{index}.rs"),
            affected_finding_count: 1,
            upgraded_label: Some("confirmed".to_string()),
            run_id: format!("run-{index}"),
        }
    }

    #[test]
    fn empty_queue_renders_no_banner_or_preview() {
        let queue = BackgroundUpdatesQueue::new();
        assert!(queue.is_empty());
        assert_eq!(queue.len(), 0);
        assert_eq!(queue.dropped_count(), 0);
        assert!(queue.banner_line(80).is_none());
        assert!(queue.preview_lines(80).is_empty());
    }

    #[test]
    fn single_update_banner_uses_calm_plain_english() {
        let mut queue = BackgroundUpdatesQueue::new();
        queue.push(BackgroundUpdateItem {
            summary: "Verification confirmed token_verify.rs".to_string(),
            affected_finding_count: 1,
            upgraded_label: Some("confirmed".to_string()),
            run_id: "run-1".to_string(),
        });

        let wide = background_updates_banner_line(&queue, 120)
            .expect("banner")
            .to_string();
        assert_eq!(
            wide,
            "Done in background: Verification confirmed token_verify.rs — press [b] to view updates"
        );
    }

    #[test]
    fn multiple_updates_banner_summarizes_count_in_plain_english() {
        let mut queue = BackgroundUpdatesQueue::new();
        queue.push(sample_item(1));
        queue.push(sample_item(2));

        let text = queue.banner_line(120).expect("banner").to_string();
        assert_eq!(
            text,
            "2 background runs finished — press [b] to view updates"
        );
    }

    #[test]
    fn queue_caps_at_16_without_overwriting_earlier_unseen_updates_and_discloses_dropped() {
        let mut queue = BackgroundUpdatesQueue::new();
        for i in 1..=19 {
            queue.push(sample_item(i));
        }
        assert_eq!(queue.len(), MAX_PENDING_BACKGROUND_UPDATES);
        assert_eq!(queue.dropped_count(), 3);
        assert_eq!(queue.total_finished_count(), 19);
        assert_eq!(queue.items()[0].run_id, "run-1");
        assert_eq!(queue.items()[15].run_id, "run-16");

        let banner = queue.banner_line(120).expect("banner").to_string();
        assert!(banner.contains("19 background runs finished"), "{banner}");
        assert!(banner.contains("3 not queued"), "{banner}");

        let preview = queue
            .preview_lines(80)
            .into_iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            preview.contains("3 additional background updates not shown"),
            "{preview}"
        );
        assert!(
            preview.contains("earlier unseen updates were kept"),
            "{preview}"
        );

        queue.acknowledge_all();
        assert!(queue.is_empty());
        assert_eq!(queue.dropped_count(), 0);
        assert!(queue.banner_line(80).is_none());
    }

    #[test]
    fn preview_lines_reassure_operator_that_list_position_stays_unchanged() {
        let mut queue = BackgroundUpdatesQueue::new();
        queue.push(BackgroundUpdateItem {
            summary: "Verification confirmed token_verify.rs".to_string(),
            affected_finding_count: 2,
            upgraded_label: Some("upgraded to high".to_string()),
            run_id: "run-7".to_string(),
        });

        let lines = queue.preview_lines(80);
        let text = lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            text.contains("Your current list position stays unchanged until you apply."),
            "{text}"
        );
        assert!(
            text.contains("Verification confirmed token_verify.rs"),
            "{text}"
        );
        assert!(text.contains("2 findings updated"), "{text}");
        assert!(text.contains("upgraded to high"), "{text}");
        assert!(lines.iter().all(|line| line.width() <= 80));
    }

    #[test]
    fn narrow_widths_and_unicode_never_overflow_or_panic() {
        let mut queue = BackgroundUpdatesQueue::new();
        queue.push(BackgroundUpdateItem {
            summary: "認証チェックが完了しました: token_verify_🔐.rs".to_string(),
            affected_finding_count: 1,
            upgraded_label: Some("確認済み".to_string()),
            run_id: "run-unicode".to_string(),
        });

        for width in [12usize, 24, 40, 60, 80, 120] {
            let banner = queue.banner_line(width).expect("banner");
            assert!(
                banner.width() <= width,
                "banner width {width} exceeded: {} ({})",
                banner.width(),
                banner
            );
            let preview = queue.preview_lines(width);
            assert!(
                preview.iter().all(|line| line.width() <= width),
                "preview width {width} exceeded"
            );
        }
    }

    #[test]
    fn banner_and_preview_avoid_jargon_and_pass_surface_lints() {
        let mut queue = BackgroundUpdatesQueue::new();
        queue.push(sample_item(1));
        queue.push(sample_item(2));

        let mut corpus = Vec::new();
        for width in [40usize, 60, 80, 120] {
            let banner = queue.banner_line(width).unwrap().to_string();
            corpus.push(SurfaceLine {
                source: format!("async_banner:{width}"),
                number: 1,
                text: banner,
            });
            for (idx, line) in queue.preview_lines(width).into_iter().enumerate() {
                corpus.push(SurfaceLine {
                    source: format!("async_preview:{width}"),
                    number: idx + 1,
                    text: line.to_string(),
                });
            }
        }
        for line in &corpus {
            for forbidden in ["BUGS:", "BG:", "PoC", "outcome entropy", "cursor frozen"] {
                assert!(
                    !line.text.contains(forbidden),
                    "forbidden jargon `{forbidden}` in: {}",
                    line.text
                );
            }
        }
        assert!(lint_jargon(&corpus).is_empty());
        assert!(lint_duplication(&corpus).is_empty());
        assert!(lint_separators_and_truncation(&corpus).is_empty());
    }
}
