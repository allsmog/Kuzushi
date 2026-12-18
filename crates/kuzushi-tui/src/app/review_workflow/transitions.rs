//! Per-mode reducers for resolved Review actions, the return stack, and
//! refresh handling. Each reducer touches navigation or unsaved text only.

use super::{
    selected, DecisionDraft, FilterEdit, PreviewToken, ReturnPoint, ReviewAction, ReviewKeyOutcome,
    ReviewMode, ReviewWorkflowState,
};
use crate::ui_view_models::review_case::ReviewCaseModel;

const NOTHING_SAVED: &str = "Nothing was saved.";

impl ReviewWorkflowState {
    pub(super) fn apply(
        &mut self,
        action: ReviewAction,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        // The owner of the displayed cases performs the refresh.
        if action == ReviewAction::Refresh {
            return ReviewKeyOutcome::RefreshRequested;
        }
        match self.mode() {
            ReviewMode::Queue => self.apply_queue(action, cases),
            ReviewMode::Detail => self.apply_detail(action, cases),
            ReviewMode::Reader => self.apply_reader(action),
            ReviewMode::Filter => self.apply_filter(action, cases),
            ReviewMode::Editor => self.apply_editor(action, cases),
            ReviewMode::Preview => self.apply_preview(action),
        }
    }

    /// Re-read after the recorded cases changed. Never moves the selection,
    /// never discards a draft, and invalidates a preview whose case changed.
    pub(crate) fn on_cases_changed(&mut self, cases: &[ReviewCaseModel]) {
        self.invalidate_stale_preview(cases);
        self.announce_vanished_selection(cases);
        self.select_first_if_unset(cases);
    }

    fn apply_queue(&mut self, action: ReviewAction, cases: &[ReviewCaseModel]) -> ReviewKeyOutcome {
        match action {
            ReviewAction::Inspect => self.open_detail(cases),
            ReviewAction::OpenFilter => self.open_filter(),
            ReviewAction::ResetFilter => self.reset_filter(cases),
            other => self.move_in_queue(other, cases),
        }
    }

    fn apply_detail(
        &mut self,
        action: ReviewAction,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        match action {
            ReviewAction::Inspect => self.open_reader(),
            ReviewAction::Back => self.pop_return(),
            ReviewAction::StartDraft => self.start_or_resume_draft(cases),
            ReviewAction::DiscardDraft => self.discard_draft(),
            other => self.move_detail_item(other, cases),
        }
    }

    fn apply_reader(&mut self, action: ReviewAction) -> ReviewKeyOutcome {
        if action == ReviewAction::Back {
            return self.pop_return();
        }
        let step = self.step_for(action);
        self.reader_offset = offset_by(self.reader_offset, step, usize::MAX);
        ReviewKeyOutcome::Handled
    }

    fn apply_filter(
        &mut self,
        action: ReviewAction,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        let edit = self.filter_edit.take();
        if action == ReviewAction::ApplyFilter {
            self.filter = edit
                .map(|edit| edit.text.trim().to_string())
                .unwrap_or_default();
            self.notice = None;
            self.announce_vanished_selection(cases);
        }
        self.set_mode(ReviewMode::Queue);
        ReviewKeyOutcome::Handled
    }

    fn apply_editor(
        &mut self,
        action: ReviewAction,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        match action {
            ReviewAction::Preview => self.freeze_preview(cases),
            ReviewAction::CycleVerdict => self.edit_draft(DecisionDraft::cycle_verdict),
            ReviewAction::Back => {
                self.notice = Some(format!("Draft kept for this session. {NOTHING_SAVED}"));
                self.pop_return()
            }
            _ => ReviewKeyOutcome::Absorbed,
        }
    }

    fn apply_preview(&mut self, action: ReviewAction) -> ReviewKeyOutcome {
        self.preview = None;
        if action == ReviewAction::EditDraft {
            self.set_mode(ReviewMode::Editor);
            return ReviewKeyOutcome::Handled;
        }
        self.notice = Some(format!(
            "Preview canceled. {NOTHING_SAVED} Draft kept for this session."
        ));
        self.pop_return()
    }

    fn set_mode(&mut self, mode: ReviewMode) {
        self.mode = Some(mode);
    }

    fn push_return(&mut self) {
        self.returns.push(ReturnPoint {
            mode: self.mode(),
            selection: self.selection.clone(),
            filter: self.filter.clone(),
            anchor: self.anchor.clone(),
            detail_item: self.detail_item,
            reader_offset: self.reader_offset,
        });
    }

    fn pop_return(&mut self) -> ReviewKeyOutcome {
        let Some(point) = self.returns.pop() else {
            self.set_mode(ReviewMode::Queue);
            return ReviewKeyOutcome::Handled;
        };
        self.mode = Some(point.mode);
        self.selection = point.selection;
        self.filter = point.filter;
        self.anchor = point.anchor;
        self.detail_item = point.detail_item;
        self.reader_offset = point.reader_offset;
        ReviewKeyOutcome::Handled
    }

    fn open_detail(&mut self, cases: &[ReviewCaseModel]) -> ReviewKeyOutcome {
        if self.selection_left_view(cases) || self.selection.is_none() {
            return ReviewKeyOutcome::Absorbed;
        }
        self.push_return();
        self.set_mode(ReviewMode::Detail);
        self.detail_item = 0;
        ReviewKeyOutcome::Handled
    }

    fn open_reader(&mut self) -> ReviewKeyOutcome {
        self.push_return();
        self.set_mode(ReviewMode::Reader);
        self.reader_offset = 0;
        ReviewKeyOutcome::Handled
    }

    fn open_filter(&mut self) -> ReviewKeyOutcome {
        self.filter_edit = Some(FilterEdit {
            text: self.filter.clone(),
            prior: self.filter.clone(),
        });
        self.set_mode(ReviewMode::Filter);
        ReviewKeyOutcome::Handled
    }

    fn reset_filter(&mut self, cases: &[ReviewCaseModel]) -> ReviewKeyOutcome {
        if self.filter.is_empty() {
            return ReviewKeyOutcome::Absorbed;
        }
        self.filter.clear();
        self.notice = None;
        self.select_first_if_unset(cases);
        ReviewKeyOutcome::Handled
    }

    fn step_for(&self, action: ReviewAction) -> isize {
        let page = isize::try_from(self.page_rows.max(1)).unwrap_or(1);
        match action {
            ReviewAction::MoveUp => -1,
            ReviewAction::MoveDown => 1,
            ReviewAction::PageUp => -page,
            ReviewAction::PageDown => page,
            _ => 0,
        }
    }

    fn move_in_queue(
        &mut self,
        action: ReviewAction,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        let step = self.step_for(action);
        let visible = self.visible(cases);
        if step == 0 || visible.is_empty() {
            return ReviewKeyOutcome::NotOwned;
        }
        let next = match self.selected_index(&visible) {
            Some(index) => offset_by(index, step, visible.len() - 1),
            None if step > 0 => 0,
            None => visible.len() - 1,
        };
        self.selection = visible.get(next).map(|case| selected(case));
        self.notice = None;
        let top = self.viewport_top(&visible, self.page_rows);
        self.anchor = visible.get(top).map(|case| case.stable_id.clone());
        ReviewKeyOutcome::Handled
    }

    fn move_detail_item(
        &mut self,
        action: ReviewAction,
        cases: &[ReviewCaseModel],
    ) -> ReviewKeyOutcome {
        let step = self.step_for(action);
        let Some(case) = self.selected_case(cases).filter(|_| step != 0) else {
            return ReviewKeyOutcome::Absorbed;
        };
        let last = case.reader_items().len().saturating_sub(1);
        self.detail_item = offset_by(self.detail_item, step, last);
        ReviewKeyOutcome::Handled
    }

    fn start_or_resume_draft(&mut self, cases: &[ReviewCaseModel]) -> ReviewKeyOutcome {
        let Some(case) = self.selected_case(cases) else {
            return ReviewKeyOutcome::Absorbed;
        };
        if let Some(other) = self.draft.as_ref().filter(|d| d.case_id != case.stable_id) {
            self.notice = Some(format!(
                "A draft for {} is kept for this session. Discard it there first.",
                other.display_id
            ));
            return ReviewKeyOutcome::Absorbed;
        }
        let draft = DecisionDraft::for_case(case);
        self.draft.get_or_insert(draft);
        self.push_return();
        self.set_mode(ReviewMode::Editor);
        ReviewKeyOutcome::Handled
    }

    fn discard_draft(&mut self) -> ReviewKeyOutcome {
        if self.draft.take().is_none() {
            return ReviewKeyOutcome::Absorbed;
        }
        self.preview = None;
        self.notice = Some(format!("Draft discarded. {NOTHING_SAVED}"));
        ReviewKeyOutcome::Handled
    }

    fn freeze_preview(&mut self, cases: &[ReviewCaseModel]) -> ReviewKeyOutcome {
        let Some(draft) = self.draft.as_ref() else {
            return ReviewKeyOutcome::Absorbed;
        };
        if !draft.has_reason() {
            self.notice = Some("A reason is required before preview.".into());
            return ReviewKeyOutcome::Handled;
        }
        // A preview must describe the evidence the operator can see.
        if self.evidence_waiting_for(&draft.case_id) {
            self.notice = Some(self.refresh_first_notice(&draft.display_id));
            return ReviewKeyOutcome::Handled;
        }
        let Some(case) = cases.iter().find(|case| case.stable_id == draft.case_id) else {
            self.notice = Some(format!(
                "{} is no longer recorded here. The draft is kept.",
                draft.display_id
            ));
            return ReviewKeyOutcome::Absorbed;
        };
        self.preview = Some(PreviewToken::freeze(draft, case));
        self.notice = None;
        self.set_mode(ReviewMode::Preview);
        ReviewKeyOutcome::Handled
    }

    fn invalidate_stale_preview(&mut self, cases: &[ReviewCaseModel]) {
        let Some(token) = self.preview.as_mut() else {
            return;
        };
        let case = cases.iter().find(|case| case.stable_id == token.case_id);
        if token.still_matches(case) {
            // The shown evidence is what the preview was built from.
            token.stale = false;
            return;
        }
        let label = self
            .draft
            .as_ref()
            .map(|d| d.display_id.clone())
            .unwrap_or_default();
        self.preview = None;
        if self.mode() == ReviewMode::Preview {
            self.set_mode(ReviewMode::Editor);
        }
        self.notice = Some(format!(
            "Evidence for {label} changed. Review the draft and preview again."
        ));
    }

    fn announce_vanished_selection(&mut self, cases: &[ReviewCaseModel]) {
        if !self.selection_left_view(cases) {
            return;
        }
        let Some(selection) = self.selection.as_ref() else {
            return;
        };
        // Offer a reset only when a filter is what hid the row.
        let reset = self
            .keymap
            .chord_for(ReviewMode::Queue, ReviewAction::ResetFilter)
            .filter(|_| !self.filter.is_empty())
            .map(|chord| format!(" {} resets the filter;", chord.label()))
            .unwrap_or_default();
        self.notice = Some(format!(
            "{} left this view.{reset} j/k chooses another row.",
            selection.display_id
        ));
    }
}

/// Move `index` by `step`, clamped to `0..=last`.
fn offset_by(index: usize, step: isize, last: usize) -> usize {
    index.saturating_add_signed(step).min(last)
}
