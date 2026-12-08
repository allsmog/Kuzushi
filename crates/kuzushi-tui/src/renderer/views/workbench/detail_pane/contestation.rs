//! Plain-English "Correct the AI" card and contextual Review direct-action bar.
//!
//! Pure state, key reducer, plain-text projection, and Ratatui widget renderer
//! with zero jargon and bounded inputs.

use super::{blank_line, push_wrapped};
use crate::renderer::shared::text::{display_width, fit, wrap_text};
use crate::renderer::theme;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::prelude::{Frame, Line, Modifier, Rect, Span, Style};
use ratatui::widgets::{Block, Borders, Paragraph};

pub(crate) const MAX_NOTE_CHARS: usize = 500;
const FOOTER_WIDE: &str = "[Enter] Save correction  [v] Save & verify now  [Esc] Cancel";
const FOOTER_COMPACT: &str = "[Enter] Save  [v] Verify  [Esc] Cancel";
const REPO_SCOPE_LABEL: &str =
    "Whole repository (reused in future scans & reviews; saved in .kuzushi)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CorrectAiReason {
    #[default]
    SafetyCheckBypassed,
    AuthBoundaryWrong,
    UnreachableOrTestOnly,
    DifferentOrMissingDetail,
}

impl CorrectAiReason {
    pub(crate) const ALL: [Self; 4] = [
        Self::SafetyCheckBypassed,
        Self::AuthBoundaryWrong,
        Self::UnreachableOrTestOnly,
        Self::DifferentOrMissingDetail,
    ];

    pub(crate) const fn number(self) -> usize {
        self as usize + 1
    }

    pub(crate) fn from_digit(ch: char) -> Option<Self> {
        let idx = ch.to_digit(10).and_then(|d| d.checked_sub(1))? as usize;
        Self::ALL.get(idx).copied()
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::SafetyCheckBypassed => "The safety check can be bypassed or doesn't apply here",
            Self::AuthBoundaryWrong => "The authentication or trust boundary is wrong",
            Self::UnreachableOrTestOnly => "This code is unreachable or test-only",
            Self::DifferentOrMissingDetail => "Different issue or missing detail",
        }
    }

    pub(crate) fn step(self, delta: usize) -> Self {
        let idx = (self as usize + delta) % Self::ALL.len();
        Self::ALL.get(idx).copied().unwrap_or(self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CorrectAiScope {
    #[default]
    FindingOnly,
    WholeRepository,
}

impl CorrectAiScope {
    pub(crate) const fn toggle(self) -> Self {
        match self {
            Self::FindingOnly => Self::WholeRepository,
            Self::WholeRepository => Self::FindingOnly,
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::FindingOnly => "Just this finding",
            Self::WholeRepository => REPO_SCOPE_LABEL,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct CorrectAiDraft {
    pub(crate) finding_label: String,
    pub(crate) reason: CorrectAiReason,
    pub(crate) scope: CorrectAiScope,
    pub(crate) note: String,
}

impl CorrectAiDraft {
    pub(crate) fn new(finding_label: impl Into<String>) -> Self {
        Self {
            finding_label: finding_label.into(),
            ..Self::default()
        }
    }

    pub(crate) fn push_note_char(&mut self, ch: char) -> bool {
        if ch.is_control() || self.note.chars().count() >= MAX_NOTE_CHARS {
            return false;
        }
        self.note.push(ch);
        true
    }

    pub(crate) fn pop_note_char(&mut self) -> Option<char> {
        self.note.pop()
    }

    pub(crate) fn clear_note(&mut self) {
        self.note.clear();
    }

    pub(crate) fn set_note(&mut self, value: &str) {
        let ok = |c: &char| !c.is_control();
        self.note = value.chars().filter(ok).take(MAX_NOTE_CHARS).collect();
    }

    pub(crate) fn toggle_scope(&mut self) {
        self.scope = self.scope.toggle();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CorrectAiOutcome {
    Stay,
    Cancel,
    SaveOnly,
    SaveAndVerify,
}

pub(crate) fn reduce_correct_ai_key(draft: &mut CorrectAiDraft, key: KeyEvent) -> CorrectAiOutcome {
    match key.code {
        KeyCode::Esc => CorrectAiOutcome::Cancel,
        KeyCode::Enter => CorrectAiOutcome::SaveOnly,
        KeyCode::Char(ch) => reduce_char_key(draft, ch, key.modifiers),
        other => reduce_nav_key(draft, other),
    }
}

fn reduce_nav_key(draft: &mut CorrectAiDraft, code: KeyCode) -> CorrectAiOutcome {
    match code {
        KeyCode::Up => draft.reason = draft.reason.step(3),
        KeyCode::Down => draft.reason = draft.reason.step(1),
        KeyCode::Tab | KeyCode::BackTab => draft.toggle_scope(),
        KeyCode::Backspace => drop(draft.pop_note_char()),
        _ => {}
    }
    CorrectAiOutcome::Stay
}

fn reduce_char_key(draft: &mut CorrectAiDraft, ch: char, mods: KeyModifiers) -> CorrectAiOutcome {
    if mods.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) {
        return match ch {
            'v' | 'V' => CorrectAiOutcome::SaveAndVerify,
            _ => CorrectAiOutcome::Stay,
        };
    }
    if draft.note.is_empty() {
        return reduce_empty_note_char(draft, ch);
    }
    draft.push_note_char(ch);
    CorrectAiOutcome::Stay
}

fn reduce_empty_note_char(draft: &mut CorrectAiDraft, ch: char) -> CorrectAiOutcome {
    if let Some(reason) = CorrectAiReason::from_digit(ch) {
        draft.reason = reason;
        return CorrectAiOutcome::Stay;
    }
    if ch == 'v' {
        return CorrectAiOutcome::SaveAndVerify;
    }
    draft.push_note_char(ch);
    CorrectAiOutcome::Stay
}

pub(crate) fn render_correct_ai_card(frame: &mut Frame<'_>, area: Rect, draft: &CorrectAiDraft) {
    if area.width < 4 || area.height < 3 {
        return;
    }
    let accent = theme::accent();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(accent)
        .title(Span::styled(" Correct the AI ", accent));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let body = Paragraph::new(correct_ai_plain_lines(draft, inner.width as usize));
    frame.render_widget(body, inner);
}

pub(crate) fn correct_ai_plain_lines(draft: &CorrectAiDraft, width: usize) -> Vec<Line<'static>> {
    let w = width.max(16);
    let mut out = Vec::new();
    let heading = match draft.finding_label.trim() {
        "" => "Correct the AI".into(),
        label => format!("Correct the AI · {label}"),
    };
    let bold = theme::heading().add_modifier(Modifier::BOLD);
    let muted = theme::muted();
    put(&mut out, &heading, w, bold);
    put(&mut out, "Why do you disagree with the AI?", w, muted);
    push_reason_choices(&mut out, draft.reason, w);
    out.push(blank_line());
    push_scope_choices(&mut out, draft.scope, w);
    out.push(blank_line());
    push_note_input(&mut out, &draft.note, w);
    out.push(blank_line());
    push_card_footer(&mut out, w);
    out
}

fn put(out: &mut Vec<Line<'static>>, text: &str, w: usize, style: Style) {
    push_wrapped(out, text, w, "", style);
}

fn push_reason_choices(out: &mut Vec<Line<'static>>, selected: CorrectAiReason, w: usize) {
    for reason in CorrectAiReason::ALL {
        let active = reason == selected;
        let prefix = format!("{} [{}] ", if active { "▶" } else { " " }, reason.number());
        let style = choice_style(active, theme::primary());
        push_prefixed(out, &prefix, reason.label(), w, style);
    }
}

fn push_scope_choices(out: &mut Vec<Line<'static>>, selected: CorrectAiScope, w: usize) {
    put(out, "Apply to (press Tab to switch):", w, theme::label());
    for scope in [CorrectAiScope::FindingOnly, CorrectAiScope::WholeRepository] {
        let active = scope == selected;
        let radio = if active { "(●) " } else { "( ) " };
        let style = choice_style(active, theme::muted());
        push_prefixed(out, radio, scope.label(), w, style);
    }
}

fn choice_style(active: bool, inactive: Style) -> Style {
    if active {
        theme::accent().add_modifier(Modifier::BOLD)
    } else {
        inactive
    }
}

fn push_note_input(out: &mut Vec<Line<'static>>, note: &str, w: usize) {
    let n = note.chars().count();
    let hdr = format!("Note (optional, {n}/{MAX_NOTE_CHARS}):");
    put(out, &hdr, w, theme::label());
    let (body, style) = if note.is_empty() {
        ("Type a short note, or leave blank.", theme::muted())
    } else {
        (note, theme::primary())
    };
    push_wrapped(out, body, w, "  ", style);
}

fn push_card_footer(out: &mut Vec<Line<'static>>, w: usize) {
    let mut rows = [FOOTER_WIDE, FOOTER_COMPACT].into_iter();
    if let Some(row) = rows.find(|s| display_width(s) <= w) {
        out.push(Line::styled(row, theme::muted()));
    } else {
        put(out, FOOTER_COMPACT, w, theme::muted());
    }
}

fn push_prefixed(out: &mut Vec<Line<'static>>, first: &str, value: &str, w: usize, style: Style) {
    let pre_w = display_width(first);
    let (pad, budget) = (" ".repeat(pre_w), w.saturating_sub(pre_w).max(1));
    for (idx, chunk) in wrap_text(value, budget).into_iter().enumerate() {
        let pre = Span::styled(if idx == 0 { first } else { &pad }.to_string(), style);
        out.push(Line::from(vec![pre, Span::styled(chunk, style)]));
    }
}

type Chip = (&'static str, &'static str, u8, bool);

const CHIPS: [Chip; 8] = [
    ("[a]", "Confirm", 1, false),
    ("[d]", "Dismiss", 1, false),
    ("[c]", "Correct AI", 4, false),
    ("[l]", "List", 7, false),
    ("[v]", "Verify", 5, false),
    ("[b]", "Updates", 2, true),
    ("[i]", "More", 6, false),
    ("[:]", "All", 3, false),
];

pub(crate) fn review_direct_action_bar_line(
    width: usize,
    has_background_updates: bool,
) -> Line<'static> {
    if width == 0 {
        return Line::raw(String::new());
    }
    let keep = |c: &Chip| has_background_updates || !c.3;
    let chips: Vec<_> = CHIPS.into_iter().filter(keep).collect();
    let total: usize = chips.iter().map(|c| c.0.len() + 1 + c.1.len()).sum();
    let wide = total + chips.len().saturating_sub(1) * 2 <= width;
    let gap = if wide { "  " } else { " " };
    let fitted = select_fitting_chips(&chips, width, gap.len());
    if fitted.is_empty() {
        return Line::styled(fit("[a] Confirm [:] All", width), theme::muted());
    }
    render_action_chips(&fitted, gap)
}

fn select_fitting_chips(chips: &[Chip], width: usize, gap: usize) -> Vec<Chip> {
    let mut ranked: Vec<_> = chips.iter().copied().enumerate().collect();
    ranked.sort_by_key(|&(i, c)| (c.2, i));
    let (mut chosen, mut used) = (Vec::new(), 0usize);
    for (i, c) in ranked {
        let extra = c.0.len() + 1 + c.1.len() + usize::from(!chosen.is_empty()) * gap;
        if used + extra <= width {
            used += extra;
            chosen.push((i, c));
        }
    }
    chosen.sort_by_key(|&(i, _)| i);
    chosen.into_iter().map(|(_, c)| c).collect()
}

fn render_action_chips(chips: &[Chip], gap: &'static str) -> Line<'static> {
    let mut spans = Vec::with_capacity(chips.len() * 4);
    for (pos, &c) in chips.iter().enumerate() {
        if pos > 0 {
            spans.push(Span::raw(gap));
        }
        let (ks, ls) = if c.3 {
            (theme::warn().add_modifier(Modifier::BOLD), theme::warn())
        } else {
            (theme::accent(), theme::muted())
        };
        let (k, l) = (Span::styled(c.0, ks), Span::styled(c.1, ls));
        spans.extend([k, Span::raw(" "), l]);
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl_key(ch: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
    }

    fn lines_text(lines: &[Line<'static>]) -> String {
        lines
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn key_reducer_selects_numbered_reasons_and_arrows() {
        let mut draft = CorrectAiDraft::new("src/webhook.rs:88");
        assert_eq!(draft.reason, CorrectAiReason::SafetyCheckBypassed);

        for (digit, expected) in [
            ('2', CorrectAiReason::AuthBoundaryWrong),
            ('3', CorrectAiReason::UnreachableOrTestOnly),
            ('4', CorrectAiReason::DifferentOrMissingDetail),
            ('1', CorrectAiReason::SafetyCheckBypassed),
        ] {
            let outcome = reduce_correct_ai_key(&mut draft, key(KeyCode::Char(digit)));
            assert_eq!(outcome, CorrectAiOutcome::Stay);
            assert_eq!(draft.reason, expected);
        }

        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Down)),
            CorrectAiOutcome::Stay
        );
        assert_eq!(draft.reason, CorrectAiReason::AuthBoundaryWrong);
        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Up)),
            CorrectAiOutcome::Stay
        );
        assert_eq!(draft.reason, CorrectAiReason::SafetyCheckBypassed);
        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Up)),
            CorrectAiOutcome::Stay
        );
        assert_eq!(draft.reason, CorrectAiReason::DifferentOrMissingDetail);
        assert_eq!(draft.reason.label(), "Different issue or missing detail");
    }

    #[test]
    fn key_reducer_toggles_scope_with_tab_and_handles_enter_esc_and_verify() {
        let mut draft = CorrectAiDraft::new("F-0001");
        assert_eq!(draft.scope, CorrectAiScope::FindingOnly);
        assert_eq!(draft.scope.label(), "Just this finding");

        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Tab)),
            CorrectAiOutcome::Stay
        );
        assert_eq!(draft.scope, CorrectAiScope::WholeRepository);
        assert!(draft.scope.label().contains("saved in .kuzushi"));
        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Tab)),
            CorrectAiOutcome::Stay
        );
        assert_eq!(draft.scope, CorrectAiScope::FindingOnly);

        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Char('v'))),
            CorrectAiOutcome::SaveAndVerify
        );
        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Enter)),
            CorrectAiOutcome::SaveOnly
        );
        assert_eq!(
            reduce_correct_ai_key(&mut draft, key(KeyCode::Esc)),
            CorrectAiOutcome::Cancel
        );
    }

    #[test]
    fn key_reducer_supports_typing_backspace_utf8_and_note_bound() {
        let mut draft = CorrectAiDraft::new("F-0002");
        for ch in "bypass via line 42 — café".chars() {
            let outcome = reduce_correct_ai_key(&mut draft, key(KeyCode::Char(ch)));
            assert_eq!(outcome, CorrectAiOutcome::Stay);
        }
        assert_eq!(draft.note, "bypass via line 42 — café");

        // Ctrl+v still triggers Save & Verify while a note is present.
        assert_eq!(
            reduce_correct_ai_key(&mut draft, ctrl_key('v')),
            CorrectAiOutcome::SaveAndVerify
        );

        reduce_correct_ai_key(&mut draft, key(KeyCode::Backspace));
        assert_eq!(draft.note, "bypass via line 42 — caf");

        draft.clear_note();
        assert_eq!(draft.note, "");

        // Enforce 500-char limit and control-char rejection.
        assert!(!draft.push_note_char('\n'));
        assert!(!draft.push_note_char('\0'));
        let oversized = format!("{}\t\n", "a".repeat(MAX_NOTE_CHARS + 25));
        draft.set_note(&oversized);
        assert_eq!(draft.note.chars().count(), MAX_NOTE_CHARS);
        assert!(!draft.push_note_char('z'));
    }

    #[test]
    fn correct_ai_card_renders_plain_english_within_every_width() {
        let mut draft = CorrectAiDraft::new("src/webhook.rs:88");
        draft.reason = CorrectAiReason::AuthBoundaryWrong;
        draft.scope = CorrectAiScope::WholeRepository;
        draft.set_note("Allowlist uses prefix match, so evil-trusted.example passes.");

        for width in [40, 60, 80, 120] {
            let lines = correct_ai_plain_lines(&draft, width);
            for line in &lines {
                assert!(
                    line.width() <= width,
                    "width {width} exceeded by {:?} ({})",
                    line.to_string(),
                    line.width()
                );
            }
            let text = lines_text(&lines);
            let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(words.contains("Correct the AI"), "{width}: {text}");
            assert!(words.contains("[1] The safety check can be bypassed or doesn't apply here"));
            assert!(words.contains("[2] The authentication or trust boundary is wrong"));
            assert!(words.contains("[3] This code is unreachable or test-only"));
            assert!(words.contains("[4] Different issue or missing detail"));
            assert!(words.contains("( ) Just this finding"));
            assert!(words.contains(
                "(●) Whole repository (reused in future scans & reviews; saved in .kuzushi)"
            ));
            assert!(words.contains("Allowlist uses prefix match"));
            assert!(words.contains("[Enter]") && words.contains("[v]") && words.contains("[Esc]"));
            for banned in ["TP", "FP", "Jury", "Pile", "BUGS:"] {
                assert!(!text.contains(banned), "jargon {banned} in: {text}");
            }
        }
    }

    #[test]
    fn render_correct_ai_card_paints_widget_cleanly() {
        let draft = CorrectAiDraft::new("F-0001");
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|frame| {
                render_correct_ai_card(frame, frame.area(), &draft);
            })
            .expect("draw card");
        let buffer = terminal.backend().buffer();
        let top_row: String = (0..80).map(|x| buffer[(x, 0)].symbol()).collect();
        assert!(top_row.contains("Correct the AI"), "{top_row}");
    }

    #[test]
    fn direct_action_bar_matches_plain_english_copy_and_compacts_without_overflow() {
        let wide = review_direct_action_bar_line(120, false);
        assert_eq!(
            wide.to_string(),
            "[a] Confirm  [d] Dismiss  [c] Correct AI  [l] List  [v] Verify  [i] More  [:] All"
        );

        let wide_updates = review_direct_action_bar_line(120, true);
        assert!(wide_updates.to_string().contains("[b] Updates"));
        assert!(wide_updates.width() <= 120);

        for width in [40, 60, 80, 120] {
            for has_updates in [false, true] {
                let line = review_direct_action_bar_line(width, has_updates);
                let text = line.to_string();
                assert!(
                    line.width() <= width,
                    "width {width} updates={has_updates} overflowed: {text} ({})",
                    line.width()
                );
                assert!(text.contains("[a] Confirm"), "width {width}: {text}");
                assert!(text.contains("[d] Dismiss"), "width {width}: {text}");
                assert!(
                    !text.ends_with("..."),
                    "unexpected truncation at {width}: {text}"
                );
                if has_updates {
                    assert!(text.contains("[b] Updates"), "width {width}: {text}");
                }
                for banned in ["TP", "FP", "Jury", "Pile", "BUGS:"] {
                    assert!(!text.contains(banned), "jargon {banned} in: {text}");
                }
            }
        }
    }
}
