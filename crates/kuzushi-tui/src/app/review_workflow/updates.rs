//! Recorded changes that arrive while the rehearsal is open.
//!
//! A background delivery is counted and held, never applied: the displayed
//! rows, the selection, the scroll anchor and any draft stay exactly as the
//! operator left them. Two things do react at once, because showing them
//! unchanged would be untrue:
//!
//! * a preview built from a case that changed is labeled stale, and
//! * a new preview for a changed case is refused until the operator
//!   refreshes and sees the newer evidence.
//!
//! Only the explicit Refresh action replaces the displayed cases.

use super::draft::case_signature;
use super::{selected, SelectedCase};
use super::{ReviewAction, ReviewMode, ReviewWorkflowState};
use crate::ui_view_models::review_case::ReviewCaseModel;
use std::collections::{HashMap, HashSet};

/// Background changes the operator has not refreshed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingUpdates {
    /// Deliveries that changed recorded cases since the last refresh.
    pub(crate) deliveries: usize,
    /// Every changed case: changed or added in latest order, then removed.
    pub(crate) changed: Vec<SelectedCase>,
}

impl PendingUpdates {
    /// The first `limit` changed cases and how many more are not listed.
    pub(crate) fn listed(&self, limit: usize) -> (&[SelectedCase], usize) {
        let shown = self.changed.len().min(limit);
        (&self.changed[..shown], self.changed.len() - shown)
    }

    pub(crate) fn touches(&self, stable_id: &str) -> bool {
        self.changed.iter().any(|case| case.stable_id == stable_id)
    }
}

/// Cases whose recorded content differs between two reads, by stable id.
pub(crate) fn changed_cases(
    displayed: &[ReviewCaseModel],
    latest: &[ReviewCaseModel],
) -> Vec<SelectedCase> {
    let before: HashMap<&str, u64> = displayed
        .iter()
        .map(|case| (case.stable_id.as_str(), case_signature(case)))
        .collect();
    let after: HashSet<&str> = latest.iter().map(|case| case.stable_id.as_str()).collect();
    let mut changed: Vec<SelectedCase> = latest
        .iter()
        .filter(|case| before.get(case.stable_id.as_str()) != Some(&case_signature(case)))
        .map(selected)
        .collect();
    changed.extend(
        displayed
            .iter()
            .filter(|case| !after.contains(case.stable_id.as_str()))
            .map(selected),
    );
    changed
}

impl ReviewWorkflowState {
    pub(crate) fn pending_updates(&self) -> Option<&PendingUpdates> {
        self.pending.as_ref()
    }

    /// Record one background delivery without showing it. Returns true when
    /// what the overlay renders changed (count, list or preview staleness).
    pub(crate) fn note_background_cases(
        &mut self,
        displayed: &[ReviewCaseModel],
        latest: &[ReviewCaseModel],
    ) -> bool {
        let before = (self.pending.clone(), self.preview_is_stale());
        let changed = changed_cases(displayed, latest);
        self.pending = if changed.is_empty() {
            None
        } else {
            let deliveries = self.pending.as_ref().map_or(0, |p| p.deliveries);
            Some(PendingUpdates {
                deliveries: deliveries.saturating_add(1),
                changed,
            })
        };
        self.mark_preview_against(latest);
        before != (self.pending.clone(), self.preview_is_stale())
    }

    /// Show `latest`. Selection, anchor and draft text are kept; a preview
    /// whose case changed is withdrawn and must be built again.
    pub(crate) fn apply_refresh(
        &mut self,
        displayed: &[ReviewCaseModel],
        latest: &[ReviewCaseModel],
    ) {
        let changed = changed_cases(displayed, latest).len();
        self.pending = None;
        self.notice = Some(refresh_notice(changed));
        self.on_cases_changed(latest);
    }

    /// Forget waiting updates because the caller is about to show a fresh
    /// read (reopening the overlay).
    pub(crate) fn clear_pending(&mut self) {
        self.pending = None;
    }

    pub(crate) fn preview_is_stale(&self) -> bool {
        self.preview.as_ref().is_some_and(|preview| preview.stale)
    }

    /// True when newer evidence for `stable_id` is waiting to be shown.
    pub(crate) fn evidence_waiting_for(&self, stable_id: &str) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|pending| pending.touches(stable_id))
    }

    /// Notice for a preview refused because its evidence is out of date.
    pub(super) fn refresh_first_notice(&self, display_id: &str) -> String {
        let chord = self
            .keymap
            .chord_for(self.mode(), ReviewAction::Refresh)
            .or_else(|| {
                self.keymap
                    .chord_for(ReviewMode::Queue, ReviewAction::Refresh)
            })
            .map(|chord| chord.label())
            .unwrap_or_else(|| "Refresh".into());
        format!("Newer evidence for {display_id} is waiting. {chord} shows it; then preview again.")
    }

    fn mark_preview_against(&mut self, latest: &[ReviewCaseModel]) {
        let Some(preview) = self.preview.as_mut() else {
            return;
        };
        let case = latest.iter().find(|case| case.stable_id == preview.case_id);
        preview.stale = !preview.still_matches(case);
    }
}

fn refresh_notice(changed: usize) -> String {
    match changed {
        0 => "Already current. Nothing changed. Nothing was saved.".into(),
        1 => "Refreshed. 1 recorded case changed. Selection and draft kept.".into(),
        n => format!("Refreshed. {n} recorded cases changed. Selection and draft kept."),
    }
}
