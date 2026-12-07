//! Persistent plain-English `Focus:` strip for cockpit orientation.
//!
//! Renders at most one calm line summarizing what the operator is currently
//! inspecting (area/path, active check, pinned findings, repository status).
//! Returns `None` when empty so zero extra chrome appears until focus is set.

use super::super::*;
use ratatui::style::Style;

const FOCUS_PREFIX: &str = "Focus: ";
const SEPARATOR: &str = " · ";
const SEPARATOR_WIDTH: usize = 3;

/// Pure orientation landmarks shown in the persistent `Focus:` strip.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FocusStripModel {
    pub(crate) active_area: Option<String>,
    pub(crate) checking_note: Option<String>,
    pub(crate) pinned_count: usize,
    pub(crate) repo_status: Option<String>,
}

struct FocusSegment {
    text: String,
    style: Style,
    is_path: bool,
}

impl FocusStripModel {
    /// Returns `true` when no focus landmark is populated.
    pub(crate) fn is_empty(&self) -> bool {
        self.segments().is_empty()
    }

    /// Renders one plain-English focus line fitted to `width`, or `None` when
    /// no landmark is set (or `width == 0`).
    pub(crate) fn render_line(&self, width: usize) -> Option<Line<'static>> {
        let segments = self.segments();
        if segments.is_empty() || width == 0 {
            return None;
        }
        Some(render_segments(segments, width))
    }

    fn segments(&self) -> Vec<FocusSegment> {
        [
            self.area_segment(),
            self.checking_segment(),
            self.pinned_segment(),
            self.repo_status_segment(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn area_segment(&self) -> Option<FocusSegment> {
        let area = clean_text(self.active_area.as_deref())?;
        let is_path = area.contains('/');
        Some(FocusSegment {
            text: area,
            style: theme::primary(),
            is_path,
        })
    }

    fn checking_segment(&self) -> Option<FocusSegment> {
        let note = clean_text(self.checking_note.as_deref())?;
        Some(FocusSegment {
            text: format_checking_note(&note),
            style: theme::accent(),
            is_path: false,
        })
    }

    fn pinned_segment(&self) -> Option<FocusSegment> {
        (self.pinned_count > 0).then(|| FocusSegment {
            text: format!("{} pinned", self.pinned_count),
            style: theme::primary(),
            is_path: false,
        })
    }

    fn repo_status_segment(&self) -> Option<FocusSegment> {
        let status = clean_text(self.repo_status.as_deref())?;
        let style = repo_status_style(&status);
        Some(FocusSegment {
            text: status,
            style,
            is_path: false,
        })
    }
}

/// Optional header helper rendering a `FocusStripModel` as one plain-English
/// line, or `None` when empty.
pub(in crate::renderer::views) fn focus_strip_line(
    model: &FocusStripModel,
    width: usize,
) -> Option<Line<'static>> {
    model.render_line(width)
}

fn render_segments(segments: Vec<FocusSegment>, width: usize) -> Line<'static> {
    let prefix_width = display_width(FOCUS_PREFIX);
    if width <= prefix_width {
        return Line::from(Span::styled(fit("Focus:", width), theme::label()));
    }
    let mut spans = vec![Span::styled(FOCUS_PREFIX.to_string(), theme::label())];
    let mut used = prefix_width;
    let mut iter = segments.into_iter();
    if let Some(first) = iter.next() {
        push_primary_segment(&mut spans, &mut used, width, first);
    }
    for segment in iter {
        push_trailing_segment(&mut spans, &mut used, width, segment);
    }
    Line::from(spans)
}

fn push_primary_segment(
    spans: &mut Vec<Span<'static>>,
    used: &mut usize,
    width: usize,
    segment: FocusSegment,
) {
    let remaining = width.saturating_sub(*used);
    let fitted = fit_segment_text(&segment.text, remaining, segment.is_path);
    *used += display_width(&fitted);
    spans.push(Span::styled(fitted, segment.style));
}

fn push_trailing_segment(
    spans: &mut Vec<Span<'static>>,
    used: &mut usize,
    width: usize,
    segment: FocusSegment,
) {
    let segment_width = display_width(&segment.text);
    if used.saturating_add(SEPARATOR_WIDTH + segment_width) > width {
        return;
    }
    spans.push(Span::styled(SEPARATOR.to_string(), theme::subtle()));
    spans.push(Span::styled(segment.text, segment.style));
    *used += SEPARATOR_WIDTH + segment_width;
}

fn fit_segment_text(text: &str, max_width: usize, is_path: bool) -> String {
    if display_width(text) <= max_width {
        return text.to_string();
    }
    if is_path {
        fit_path(text, max_width)
    } else {
        fit(text, max_width)
    }
}

fn format_checking_note(note: &str) -> String {
    let lower = note.to_ascii_lowercase();
    if lower.starts_with("checking ") {
        note.to_string()
    } else {
        format!("Checking {note}")
    }
}

fn repo_status_style(status: &str) -> Style {
    let lower = status.to_ascii_lowercase();
    let is_dirty = lower.contains("dirty")
        || lower.contains("modified")
        || lower.contains("uncommitted")
        || lower.contains("changed");
    if is_dirty {
        theme::warn()
    } else {
        theme::muted()
    }
}

fn clean_text(raw: Option<&str>) -> Option<String> {
    let cleaned = raw?.split_whitespace().collect::<Vec<_>>().join(" ");
    (!cleaned.is_empty()).then_some(cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::renderer::surface_lints::{
        lint_duplication, lint_jargon, lint_separators_and_truncation, SurfaceLine,
    };

    fn sample_focus() -> FocusStripModel {
        FocusStripModel {
            active_area: Some("/api/v2/webhooks".to_string()),
            checking_note: Some("SSRF".to_string()),
            pinned_count: 2,
            repo_status: Some("repo clean".to_string()),
        }
    }

    #[test]
    fn empty_focus_model_renders_nothing() {
        assert!(FocusStripModel::default().is_empty());
        assert!(focus_strip_line(&FocusStripModel::default(), 120).is_none());

        let whitespace_only = FocusStripModel {
            active_area: Some("   \n\t ".to_string()),
            checking_note: Some("".to_string()),
            pinned_count: 0,
            repo_status: Some("  ".to_string()),
        };
        assert!(whitespace_only.is_empty());
        assert!(whitespace_only.render_line(80).is_none());
        assert!(sample_focus().render_line(0).is_none());
    }

    #[test]
    fn full_focus_strip_renders_plain_english_landmarks() {
        let line = focus_strip_line(&sample_focus(), 120).expect("focus line");
        assert_eq!(
            line.to_string(),
            "Focus: /api/v2/webhooks · Checking SSRF · 2 pinned · repo clean"
        );
    }

    #[test]
    fn checking_note_does_not_duplicate_checking_prefix() {
        let model = FocusStripModel {
            checking_note: Some("Checking auth bypass".to_string()),
            ..FocusStripModel::default()
        };
        let text = model.render_line(80).expect("line").to_string();
        assert_eq!(text, "Focus: Checking auth bypass");
    }

    #[test]
    fn narrow_widths_compact_gracefully_without_panicking_or_overflow() {
        let model = sample_focus();
        for width in [40usize, 60, 80, 120] {
            let line = model.render_line(width).expect("line");
            let text = line.to_string();
            assert!(
                line.width() <= width,
                "width {width} exceeded: {} ({text})",
                line.width()
            );
            assert!(
                text.starts_with("Focus: /api/v2/webhooks"),
                "{width}: {text}"
            );
            assert!(
                !text.ends_with(" ·"),
                "trailing separator at {width}: {text}"
            );
        }
        assert_eq!(
            model.render_line(40).unwrap().to_string(),
            "Focus: /api/v2/webhooks · Checking SSRF"
        );
        assert_eq!(
            model.render_line(60).unwrap().to_string(),
            "Focus: /api/v2/webhooks · Checking SSRF · 2 pinned"
        );
    }

    #[test]
    fn narrow_unicode_paths_and_notes_never_panic_mid_utf8() {
        let model = FocusStripModel {
            active_area: Some("/services/認証ゲートウェイ/ウェブフック/handler_🔐.rs".to_string()),
            checking_note: Some("外部リクエスト検証".to_string()),
            pinned_count: 3,
            repo_status: Some("repo modified".to_string()),
        };
        for width in [1usize, 5, 7, 12, 24, 40, 60, 80, 120] {
            let line = model.render_line(width).expect("line");
            assert!(
                line.width() <= width,
                "width {width} exceeded: {} ({})",
                line.width(),
                line
            );
        }
    }

    #[test]
    fn rendered_focus_strip_passes_surface_lints_and_avoids_jargon() {
        let model = sample_focus();
        let corpus: Vec<SurfaceLine> = [40usize, 60, 80, 120]
            .into_iter()
            .enumerate()
            .map(|(index, width)| SurfaceLine {
                source: format!("focus_strip:{width}"),
                number: index + 1,
                text: model.render_line(width).unwrap().to_string(),
            })
            .collect();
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

    #[test]
    fn orientation_helper_combines_focus_strip_and_background_updates() {
        let focus = sample_focus();
        let mut updates = super::super::BackgroundUpdatesQueue::new();
        updates.push(super::super::BackgroundUpdateItem {
            summary: "Verification confirmed token_verify.rs".to_string(),
            affected_finding_count: 1,
            upgraded_label: Some("confirmed".to_string()),
            run_id: "run-1".to_string(),
        });

        let lines = super::super::phase_header_orientation_lines(Some(&focus), Some(&updates), 120);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].to_string().starts_with("Focus: /api/v2/webhooks"));
        assert!(lines[1]
            .to_string()
            .contains("Done in background: Verification confirmed token_verify.rs"));
        assert!(super::super::phase_header_orientation_lines(None, None, 120).is_empty());
    }
}
