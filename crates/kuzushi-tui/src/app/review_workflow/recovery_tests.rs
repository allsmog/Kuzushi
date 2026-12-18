//! Interrupted-run recovery inside the rehearsal: explaining a partial,
//! canceled or unreadable run never moves the operator, never discards a
//! draft, and offers no key that spends.

use super::*;
use crate::ui_view_models::review_case::run_recovery::{RunInterruption, RunRecovery};
use crate::ui_view_models::review_case::tests_support::six_cases;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn partial() -> RunRecovery {
    RunRecovery::from_recorded("R-9", "partial", Some(2), Some("rev:abc1234")).unwrap()
}

#[test]
fn setting_recovery_keeps_selection_mode_draft_and_anchor() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.set_page_rows(3);
    for key in [
        press(KeyCode::Char('j')),
        press(KeyCode::Enter),
        press(KeyCode::Char('a')),
    ] {
        state.handle_key(key, &cases);
    }
    for c in "Helper changed".chars() {
        state.handle_key(press(KeyCode::Char(c)), &cases);
    }
    let before = state.clone();

    state.set_run_recovery(Some(partial()));

    assert_eq!(state.selection(), before.selection());
    assert_eq!(state.mode(), before.mode());
    assert_eq!(state.draft(), before.draft());
    assert_eq!(state.anchor(), before.anchor());
    assert_eq!(state.preview(), before.preview());
    assert_eq!(state.return_depth(), before.return_depth());
    assert_eq!(
        state.run_recovery().map(|run| run.kind),
        Some(RunInterruption::Partial)
    );
}

#[test]
fn refresh_after_an_interruption_keeps_the_recovery_and_the_selection() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.handle_key(press(KeyCode::Char('j')), &cases);
    state.set_run_recovery(Some(RunRecovery::unavailable(
        Some("R-3"),
        "run metadata could not be read",
    )));
    let selected = state.selection().cloned();

    state.apply_refresh(&cases, &cases);

    assert_eq!(state.selection().cloned(), selected);
    assert_eq!(
        state.run_recovery().map(|run| run.kind),
        Some(RunInterruption::Unavailable)
    );
}

#[test]
fn no_key_clears_the_explanation_of_interrupted_work() {
    // `ReviewKeyOutcome` has no variant for a write or a run, so no key can
    // spend; this checks that no key can hide why the run stopped either.
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.set_run_recovery(Some(partial()));
    for c in ('a'..='z').chain('A'..='Z').chain('0'..='9') {
        let mut probe = state.clone();
        probe.handle_key(press(KeyCode::Char(c)), &cases);
        assert!(
            probe.run_recovery().is_some(),
            "{c} must not clear the explanation of interrupted work"
        );
    }
}
