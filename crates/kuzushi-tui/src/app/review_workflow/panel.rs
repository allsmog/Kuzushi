//! The recorded rehearsal overlay as the shell owns it.
//!
//! F8 on Workbench Review opens it over the existing queue. Closing it keeps
//! a session draft in memory for this workspace. No key can dispatch a saved
//! decision, start work or read the checkout: the only effect a key can have
//! outside the overlay is reading recorded cases on an explicit refresh.
//!
//! Recorded cases are read in the background at a bounded cadence and held
//! as `latest`. They are shown only on open or on the Refresh action, so a
//! completion never moves the selection, replaces rows under the cursor or
//! takes focus.

use super::{is_shell_interrupt, ReviewKeyOutcome, ReviewMode, ReviewWorkflowState};
use crate::ui_view_models::review_case::adapter::{recorded_review_cases, recorded_run_recovery};
use crate::ui_view_models::review_case::ReviewCaseModel;
use crossterm::event::{KeyCode, KeyEvent};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Without a ledger revision change, background reads of recorded cases
/// happen at most this often. Hydrated detail (decision source, evidence)
/// can change without a revision bump, so a bounded re-read still runs.
pub(crate) const OBSERVE_INTERVAL: Duration = Duration::from_millis(500);

/// Findings revision and review-decision revision at one read.
type LedgerRevision = (u64, u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observation {
    revision: LedgerRevision,
    at: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct ReviewPanel {
    pub(crate) open: bool,
    pub(crate) state: ReviewWorkflowState,
    /// The cases on screen. Replaced only on open or explicit refresh.
    pub(crate) cases: Vec<ReviewCaseModel>,
    workspace: Option<PathBuf>,
    /// The newest background read when it differs from `cases`.
    latest: Option<Vec<ReviewCaseModel>>,
    observed: Option<Observation>,
}

impl ReviewPanel {
    /// Hold a background read without showing it. Returns true when the
    /// overlay must redraw (update count, changed list or stale preview).
    pub(crate) fn observe(&mut self, latest: Vec<ReviewCaseModel>) -> bool {
        let seen = self.latest.as_ref().unwrap_or(&self.cases);
        if *seen == latest {
            return false;
        }
        let changed = self.state.note_background_cases(&self.cases, &latest);
        self.latest = (latest != self.cases).then_some(latest);
        changed
    }

    /// Show `latest` because the operator asked. Selection, anchor and the
    /// draft text and cursor are kept; a preview of a changed case is
    /// withdrawn so it must be built again from what is now on screen.
    pub(crate) fn refresh(&mut self, latest: Vec<ReviewCaseModel>) {
        self.state.apply_refresh(&self.cases, &latest);
        self.cases = latest;
        self.latest = None;
    }

    /// True when a background read is waiting to be shown.
    #[cfg(test)]
    pub(crate) fn has_waiting_read(&self) -> bool {
        self.latest.is_some()
    }

    fn reopen(&mut self, cases: Vec<ReviewCaseModel>) {
        self.state.clear_pending();
        self.state.on_cases_changed(&cases);
        self.cases = cases;
        self.latest = None;
        self.open = true;
    }

    fn observation_due(&self, revision: LedgerRevision, now: Instant, background: bool) -> bool {
        let Some(last) = self.observed else {
            return true;
        };
        if last.revision != revision {
            return true;
        }
        background && now.saturating_duration_since(last.at) >= OBSERVE_INTERVAL
    }
}

impl crate::ShellApp {
    pub(crate) fn open_review_panel(&mut self) {
        let cases = recorded_review_cases(self);
        let workspace = self.target_owned();
        let fresh = workspace != self.review_panel.workspace
            || self.review_panel.state.selection().is_none();
        if fresh {
            let cursor = self.review_cursor_identity();
            self.review_panel.state = ReviewWorkflowState::new_at(&cases, cursor.as_deref());
        }
        self.review_panel.state.keymap = self.ui().review_shortcuts();
        // Reopening after an interrupted run resumes inspection where the
        // operator was; it only re-reads recorded status and spends nothing.
        let recovery = recorded_run_recovery(self);
        self.review_panel.state.set_run_recovery(recovery);
        self.review_panel.workspace = workspace;
        self.mark_review_panel_observed(Instant::now());
        self.review_panel.reopen(cases);
    }

    pub(crate) fn review_panel_key(&mut self, key: KeyEvent) -> bool {
        if let Some(owned) = self.review_panel_guard(key) {
            return owned;
        }
        self.sync_review_page_rows();
        let panel = &mut self.review_panel;
        let outcome = panel.state.handle_key(key, &panel.cases);
        if outcome == ReviewKeyOutcome::RefreshRequested {
            self.refresh_review_panel(Instant::now());
        }
        true
    }

    /// Called after background work was applied. Reads recorded cases when
    /// the ledgers moved, or at a bounded cadence after other background
    /// changes, and holds the result without showing it.
    pub(crate) fn observe_review_panel_changes(
        &mut self,
        now: Instant,
        background_changed: bool,
    ) -> bool {
        if !self.review_panel.open || self.review_panel.workspace != self.target_owned() {
            return false;
        }
        let revision = self.review_ledger_revision();
        if !self
            .review_panel
            .observation_due(revision, now, background_changed)
        {
            return false;
        }
        let latest = recorded_review_cases(self);
        self.mark_review_panel_observed(now);
        self.review_panel.observe(latest)
    }

    /// Keys the overlay must not route to the workflow: the shell's
    /// interrupt, a target switch, and Esc from the queue, which closes it.
    fn review_panel_guard(&mut self, key: KeyEvent) -> Option<bool> {
        if is_shell_interrupt(&key) {
            return Some(false);
        }
        if self.review_panel.workspace != self.target_owned() {
            self.review_panel = ReviewPanel::default();
            return Some(true);
        }
        if key.code == KeyCode::Esc && self.review_panel.state.mode() == ReviewMode::Queue {
            self.review_panel.open = false;
            return Some(true);
        }
        None
    }

    fn sync_review_page_rows(&mut self) {
        let viewport = self.viewport();
        let layout = crate::ui_view_models::review_workflow_layout::review_layout(
            viewport.columns,
            viewport.rows,
        );
        self.review_panel
            .state
            .set_page_rows(usize::from(layout.body_rows).max(1));
    }

    fn refresh_review_panel(&mut self, now: Instant) {
        let latest = recorded_review_cases(self);
        let recovery = recorded_run_recovery(self);
        self.mark_review_panel_observed(now);
        self.review_panel.refresh(latest);
        self.review_panel.state.set_run_recovery(recovery);
    }

    fn mark_review_panel_observed(&mut self, now: Instant) {
        self.review_panel.observed = Some(Observation {
            revision: self.review_ledger_revision(),
            at: now,
        });
    }

    fn review_ledger_revision(&self) -> LedgerRevision {
        (self.findings_revision(), self.review_decisions_revision())
    }

    /// Stable identity of the Workbench Review row under the cursor.
    fn review_cursor_identity(&self) -> Option<String> {
        crate::ui_view_models::visible_finding_at_cursor(self).map(|(_, finding)| {
            kuzushi_core::findings::finding_observation_identity(&finding).to_owned()
        })
    }
}

#[cfg(test)]
#[path = "panel_tests.rs"]
mod tests;
