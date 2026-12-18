//! Keyboard Review workflow state: queue → detail → reader, and
//! detail → draft → preview → cancel. It owns navigation and unsaved text
//! only. There is no write effect: the outcome type cannot express one, so
//! rehearsing a review records nothing and requests no checkout read.
//!
//! Selection is a stable identity, never a row index. A resize changes
//! geometry only. A refresh never moves the selection or discards a draft;
//! a row that leaves the filtered view is announced, not replaced.
//! Background changes are counted and held until the operator refreshes
//! (`updates`); the shell wiring lives in `panel`.

pub(crate) mod draft;
pub(crate) mod keymap;
mod panel;
mod transitions;
pub(crate) mod updates;

use crate::ui_view_models::review_case::run_recovery::RunRecovery;
use crate::ui_view_models::review_case::ReviewCaseModel;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
pub(crate) use draft::{DecisionDraft, PreviewToken};
pub(crate) use keymap::{ReviewAction, ReviewKeymap, ReviewMode};
pub(crate) use panel::ReviewPanel;
pub(crate) use updates::PendingUpdates;

/// What the shell should do with a key after the workflow saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReviewKeyOutcome {
    /// The workflow acted on the key.
    Handled,
    /// The workflow owns the key here but it had no effect (release,
    /// held repeat of a non-movement key, unavailable action).
    Absorbed,
    /// Not ours; the shell's existing bindings apply.
    NotOwned,
    /// The operator asked to see recorded changes. The owner of the
    /// displayed cases reads them and calls `apply_refresh`.
    RefreshRequested,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SelectedCase {
    pub(crate) stable_id: String,
    pub(crate) display_id: String,
}

/// Everything needed to return one level to exactly where the operator was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReturnPoint {
    pub(crate) mode: ReviewMode,
    pub(crate) selection: Option<SelectedCase>,
    pub(crate) filter: String,
    pub(crate) anchor: Option<String>,
    pub(crate) detail_item: usize,
    pub(crate) reader_offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilterEdit {
    pub(crate) text: String,
    pub(crate) prior: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ReviewWorkflowState {
    mode: Option<ReviewMode>,
    selection: Option<SelectedCase>,
    filter: String,
    filter_edit: Option<FilterEdit>,
    /// Stable id of the top visible queue row; survives resize.
    anchor: Option<String>,
    detail_item: usize,
    reader_offset: usize,
    returns: Vec<ReturnPoint>,
    draft: Option<DecisionDraft>,
    preview: Option<PreviewToken>,
    notice: Option<String>,
    /// Background changes not yet shown; see `updates`.
    pending: Option<PendingUpdates>,
    /// How the newest recorded run stopped, when it did not finish. Set
    /// only on open or explicit refresh, like the displayed cases.
    run_recovery: Option<RunRecovery>,
    page_rows: usize,
    keymap: ReviewKeymap,
}

impl ReviewWorkflowState {
    #[cfg(test)]
    pub(crate) fn new(cases: &[ReviewCaseModel]) -> Self {
        Self::new_at(cases, None)
    }

    /// Start on `preferred` when it is a visible case, so opening the
    /// rehearsal keeps the row the operator already had selected.
    pub(crate) fn new_at(cases: &[ReviewCaseModel], preferred: Option<&str>) -> Self {
        let mut state = Self::default();
        state.selection = preferred
            .and_then(|id| cases.iter().find(|case| case.stable_id == id))
            .map(selected);
        state.select_first_if_unset(cases);
        state
    }

    #[cfg(test)]
    pub(crate) fn with_keymap(mut self, keymap: ReviewKeymap) -> Self {
        self.keymap = keymap;
        self
    }

    pub(crate) fn mode(&self) -> ReviewMode {
        self.mode.unwrap_or(ReviewMode::Queue)
    }

    pub(crate) fn keymap(&self) -> &ReviewKeymap {
        &self.keymap
    }

    pub(crate) fn selection(&self) -> Option<&SelectedCase> {
        self.selection.as_ref()
    }

    pub(crate) fn filter(&self) -> &str {
        &self.filter
    }

    pub(crate) fn filter_edit(&self) -> Option<&FilterEdit> {
        self.filter_edit.as_ref()
    }

    #[cfg(test)]
    pub(crate) fn anchor(&self) -> Option<&str> {
        self.anchor.as_deref()
    }

    pub(crate) fn detail_item(&self) -> usize {
        self.detail_item
    }

    pub(crate) fn reader_offset(&self) -> usize {
        self.reader_offset
    }

    #[cfg(test)]
    pub(crate) fn return_depth(&self) -> usize {
        self.returns.len()
    }

    pub(crate) fn draft(&self) -> Option<&DecisionDraft> {
        self.draft.as_ref()
    }

    pub(crate) fn preview(&self) -> Option<&PreviewToken> {
        self.preview.as_ref()
    }

    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    pub(crate) fn run_recovery(&self) -> Option<&RunRecovery> {
        self.run_recovery.as_ref()
    }

    /// Show how the newest recorded run stopped. Selection, mode, filter,
    /// anchor, draft and preview are untouched: explaining interrupted work
    /// never moves the operator, and it offers no action that spends.
    pub(crate) fn set_run_recovery(&mut self, recovery: Option<RunRecovery>) {
        self.run_recovery = recovery;
    }

    /// Rows a page key moves; the shell reports it after layout.
    pub(crate) fn set_page_rows(&mut self, rows: usize) {
        self.page_rows = rows.max(1);
    }

    /// Cases visible under the applied filter, in recorded order.
    pub(crate) fn visible<'a>(&self, cases: &'a [ReviewCaseModel]) -> Vec<&'a ReviewCaseModel> {
        cases
            .iter()
            .filter(|case| case.matches_filter(&self.filter))
            .collect()
    }

    /// Position of the selection in the visible rows, if it is visible.
    pub(crate) fn selected_index(&self, visible: &[&ReviewCaseModel]) -> Option<usize> {
        let selected = self.selection.as_ref()?;
        visible
            .iter()
            .position(|case| case.stable_id == selected.stable_id)
    }

    pub(crate) fn selected_case<'a>(
        &self,
        cases: &'a [ReviewCaseModel],
    ) -> Option<&'a ReviewCaseModel> {
        let selected = self.selection.as_ref()?;
        cases
            .iter()
            .find(|case| case.stable_id == selected.stable_id)
    }

    /// The selection exists but the applied filter or a refresh hid it.
    pub(crate) fn selection_left_view(&self, cases: &[ReviewCaseModel]) -> bool {
        self.selection.is_some() && self.selected_index(&self.visible(cases)).is_none()
    }

    /// First visible row to draw so the selection stays in view. Uses the
    /// remembered anchor when the selection still fits under it, so a
    /// shrink-then-grow resize returns to the same scroll position.
    pub(crate) fn viewport_top(&self, visible: &[&ReviewCaseModel], capacity: usize) -> usize {
        let capacity = capacity.max(1);
        let anchored = self
            .anchor
            .as_ref()
            .and_then(|id| visible.iter().position(|case| &case.stable_id == id))
            .unwrap_or(0)
            .min(visible.len().saturating_sub(capacity));
        let Some(selected) = self.selected_index(visible) else {
            return anchored;
        };
        if selected < anchored {
            return selected;
        }
        if selected >= anchored + capacity {
            return selected + 1 - capacity;
        }
        anchored
    }

    /// Key entry point. Ctrl+C always belongs to the shell.
    pub(crate) fn handle_key(
        &mut self,
        event: KeyEvent,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        if is_shell_interrupt(&event) {
            return ReviewKeyOutcome::NotOwned;
        }
        if event.kind == KeyEventKind::Release {
            return self.absorb_if_text_mode();
        }
        match self.keymap.resolve(self.mode(), &event) {
            Some(action) => self.dispatch(action, event.kind, cases),
            None => self.handle_unbound(event),
        }
    }

    /// Paste is text. It edits a filter or draft and never confirms,
    /// previews or moves the list.
    pub(crate) fn handle_paste(&mut self, text: &str) -> ReviewKeyOutcome {
        match self.mode() {
            ReviewMode::Editor => self.edit_draft(|draft| draft.insert(text)),
            ReviewMode::Filter => self.edit_filter(|edit| edit.text.push_str(&single_line(text))),
            _ => ReviewKeyOutcome::NotOwned,
        }
    }

    fn absorb_if_text_mode(&self) -> ReviewKeyOutcome {
        if self.mode().owns_text() {
            return ReviewKeyOutcome::Absorbed;
        }
        ReviewKeyOutcome::NotOwned
    }

    fn dispatch(
        &mut self,
        action: ReviewAction,
        kind: KeyEventKind,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        if kind == KeyEventKind::Repeat && !action.repeatable() {
            return ReviewKeyOutcome::Absorbed;
        }
        self.apply(action, cases)
    }

    /// Text modes own every remaining key so typed digits or command
    /// letters never reach the list underneath.
    fn handle_unbound(&mut self, event: KeyEvent) -> ReviewKeyOutcome {
        match self.mode() {
            ReviewMode::Editor => self.edit_draft_with_key(event),
            ReviewMode::Filter => self.edit_filter_with_key(event),
            _ => ReviewKeyOutcome::NotOwned,
        }
    }

    fn edit_draft_with_key(&mut self, event: KeyEvent) -> ReviewKeyOutcome {
        match event.code {
            KeyCode::Char(c) if is_text_modifier(event.modifiers) => {
                self.edit_draft(|draft| draft.insert(&c.to_string()))
            }
            // Enter is a newline inside the reason; it can never commit.
            KeyCode::Enter => self.edit_draft(|draft| draft.insert("\n")),
            KeyCode::Backspace => self.edit_draft(DecisionDraft::backspace),
            KeyCode::Left => self.edit_draft(DecisionDraft::move_left),
            KeyCode::Right => self.edit_draft(DecisionDraft::move_right),
            _ => ReviewKeyOutcome::Absorbed,
        }
    }

    fn edit_filter_with_key(&mut self, event: KeyEvent) -> ReviewKeyOutcome {
        match event.code {
            KeyCode::Char(c) if is_text_modifier(event.modifiers) => {
                self.edit_filter(|edit| edit.text.push(c))
            }
            KeyCode::Backspace => self.edit_filter(|edit| {
                edit.text.pop();
            }),
            _ => ReviewKeyOutcome::Absorbed,
        }
    }

    fn edit_draft(&mut self, edit: impl FnOnce(&mut DecisionDraft)) -> ReviewKeyOutcome {
        let Some(draft) = self.draft.as_mut() else {
            return ReviewKeyOutcome::Absorbed;
        };
        edit(draft);
        self.notice = None;
        ReviewKeyOutcome::Handled
    }

    fn edit_filter(&mut self, edit: impl FnOnce(&mut FilterEdit)) -> ReviewKeyOutcome {
        let Some(filter) = self.filter_edit.as_mut() else {
            return ReviewKeyOutcome::Absorbed;
        };
        edit(filter);
        ReviewKeyOutcome::Handled
    }

    fn select_first_if_unset(&mut self, cases: &[ReviewCaseModel]) {
        if self.selection.is_some() {
            return;
        }
        self.selection = self.visible(cases).first().map(|case| selected(case));
    }
}

fn selected(case: &ReviewCaseModel) -> SelectedCase {
    SelectedCase {
        stable_id: case.stable_id.clone(),
        display_id: case.display_id.clone(),
    }
}

fn is_shell_interrupt(event: &KeyEvent) -> bool {
    event.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(event.code, KeyCode::Char('c') | KeyCode::Char('d'))
}

fn is_text_modifier(modifiers: KeyModifiers) -> bool {
    modifiers.difference(KeyModifiers::SHIFT).is_empty()
}

fn single_line(text: &str) -> String {
    text.replace(['\r', '\n'], " ")
}

#[cfg(test)]
#[path = "review_workflow/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "review_workflow/update_tests.rs"]
mod update_tests;

#[cfg(test)]
#[path = "review_workflow/recovery_tests.rs"]
mod recovery_tests;
