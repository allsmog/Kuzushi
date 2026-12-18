//! Background changes while the rehearsal is open: counted and held, never
//! applied without the Refresh action; drafts and selection survive; a
//! preview of a changed case is stale and cannot be rebuilt from old
//! evidence.

use super::keymap::ReviewChord;
use super::updates::changed_cases;
use super::*;
use crate::ui_view_models::review_case::tests_support::six_cases;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ch(c: char) -> KeyEvent {
    press(KeyCode::Char(c))
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn send(state: &mut ReviewWorkflowState, cases: &[ReviewCaseModel], keys: &[KeyEvent]) {
    for key in keys {
        state.handle_key(*key, cases);
    }
}

fn type_text(state: &mut ReviewWorkflowState, cases: &[ReviewCaseModel], text: &str) {
    for c in text.chars() {
        state.handle_key(ch(c), cases);
    }
}

/// The six fixture cases as a later read: every case's recorded content
/// differs from `six_cases()` and from every other read number.
fn read(n: usize) -> Vec<ReviewCaseModel> {
    six_cases()
        .into_iter()
        .map(|mut case| {
            case.title = format!("{} (read {n})", case.title);
            case
        })
        .collect()
}

/// F-04 in the editor with a reason typed and the cursor moved left of
/// the last three graphemes.
fn editing_f04() -> (ReviewWorkflowState, Vec<ReviewCaseModel>) {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.set_page_rows(3);
    send(
        &mut state,
        &cases,
        &[ch('j'), press(KeyCode::Enter), ch('a')],
    );
    type_text(&mut state, &cases, "Helper default changed");
    send(
        &mut state,
        &cases,
        &[
            press(KeyCode::Left),
            press(KeyCode::Left),
            press(KeyCode::Left),
        ],
    );
    (state, cases)
}

fn draft_text_and_cursor(state: &ReviewWorkflowState) -> Option<(String, usize)> {
    state
        .draft()
        .map(|draft| (draft.reason.clone(), draft.cursor))
}

#[test]
fn seventeen_deliveries_are_counted_with_overflow_and_move_nothing() {
    let (mut state, cases) = editing_f04();
    let before = state.clone();
    for n in 1..=17 {
        state.note_background_cases(&cases, &read(n));
    }
    let pending = state.pending_updates().expect("updates are waiting");
    assert_eq!(pending.deliveries, 17);
    assert_eq!(pending.changed.len(), 6);
    let (listed, more) = pending.listed(3);
    assert_eq!(
        listed
            .iter()
            .map(|case| case.display_id.as_str())
            .collect::<Vec<_>>(),
        ["F-01", "F-04", "F-02"]
    );
    assert_eq!(more, 3);
    // Focus, selection, scroll anchor, section and the draft are untouched.
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert_eq!(state.selection(), before.selection());
    assert_eq!(state.anchor(), before.anchor());
    assert_eq!(state.detail_item(), before.detail_item());
    assert_eq!(
        draft_text_and_cursor(&state),
        draft_text_and_cursor(&before)
    );
    assert_eq!(state.notice(), before.notice());
}

#[test]
fn a_read_matching_the_shown_cases_clears_the_waiting_count() {
    let (mut state, cases) = editing_f04();
    assert!(state.note_background_cases(&cases, &read(1)));
    // Reverting to what is shown clears the waiting count.
    assert!(state.note_background_cases(&cases, &cases));
    assert!(state.pending_updates().is_none());
    assert!(!state.note_background_cases(&cases, &cases));
}

#[test]
fn a_changed_preview_is_labeled_stale_without_taking_focus() {
    let (mut state, cases) = editing_f04();
    send(&mut state, &cases, &[ctrl('p')]);
    assert_eq!(state.mode(), ReviewMode::Preview);
    assert!(state.note_background_cases(&cases, &read(1)));
    assert_eq!(state.mode(), ReviewMode::Preview);
    assert!(state.preview_is_stale());
    assert!(state.draft().is_some());
    // Evidence that changes back makes the preview current again.
    state.note_background_cases(&cases, &cases);
    assert!(!state.preview_is_stale());
}

#[test]
fn an_unrelated_change_leaves_the_preview_current() {
    let (mut state, cases) = editing_f04();
    send(&mut state, &cases, &[ctrl('p')]);
    let mut latest = cases.clone();
    latest[0].title = "Header row is localized (edited)".into();
    state.note_background_cases(&cases, &latest);
    assert!(!state.preview_is_stale());
    assert!(!state.evidence_waiting_for("s-04"));
    assert!(state.evidence_waiting_for("s-01"));
}

#[test]
fn changed_evidence_blocks_preview_until_refresh_and_reconfirmation() {
    let (mut state, cases) = editing_f04();
    let typed = draft_text_and_cursor(&state);
    let latest = read(1);
    state.note_background_cases(&cases, &latest);
    // The stale action is refused; text and cursor stay where they were.
    assert_eq!(
        state.handle_key(ctrl('p'), &cases),
        ReviewKeyOutcome::Handled
    );
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert!(state.preview().is_none());
    assert_eq!(
        state.notice(),
        Some("Newer evidence for F-04 is waiting. Ctrl+L shows it; then preview again.")
    );
    assert_eq!(draft_text_and_cursor(&state), typed);
    // Refresh is requested by the key and performed by the case owner.
    assert_eq!(
        state.handle_key(ctrl('l'), &cases),
        ReviewKeyOutcome::RefreshRequested
    );
    state.apply_refresh(&cases, &latest);
    assert!(state.pending_updates().is_none());
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert_eq!(draft_text_and_cursor(&state), typed);
    assert_eq!(
        state.selection().map(|s| s.display_id.as_str()),
        Some("F-04")
    );
    // Explicit reconfirmation builds the preview from the shown evidence.
    send(&mut state, &latest, &[ctrl('p')]);
    assert_eq!(state.mode(), ReviewMode::Preview);
    assert!(state
        .preview()
        .is_some_and(|preview| preview.still_matches(latest.get(1))));
    // Cancel keeps the original decision and the recorded cases intact.
    send(&mut state, &latest, &[press(KeyCode::Esc)]);
    assert_eq!(state.mode(), ReviewMode::Detail);
    assert_eq!(
        state
            .draft()
            .and_then(|draft| draft.original_decision.as_deref()),
        Some("rejected_false_positive")
    );
}

#[test]
fn refreshing_a_stale_preview_returns_to_the_editor_with_text_and_cursor() {
    let (mut state, cases) = editing_f04();
    let typed = draft_text_and_cursor(&state);
    send(&mut state, &cases, &[ctrl('p')]);
    let latest = read(1);
    state.note_background_cases(&cases, &latest);
    state.apply_refresh(&cases, &latest);
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert!(state.preview().is_none());
    assert_eq!(draft_text_and_cursor(&state), typed);
    assert_eq!(
        state.notice(),
        Some("Evidence for F-04 changed. Review the draft and preview again.")
    );
}

#[test]
fn refresh_with_nothing_waiting_says_so_and_changes_nothing() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    send(&mut state, &cases, &[ch('j')]);
    assert_eq!(
        state.handle_key(ctrl('l'), &cases),
        ReviewKeyOutcome::RefreshRequested
    );
    state.apply_refresh(&cases, &cases);
    assert_eq!(
        state.notice(),
        Some("Already current. Nothing changed. Nothing was saved.")
    );
    assert_eq!(
        state.selection().map(|s| s.display_id.as_str()),
        Some("F-04")
    );
}

#[test]
fn refresh_keeps_a_selection_whose_case_was_removed_and_says_so() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    send(&mut state, &cases, &[ch('j')]);
    let mut latest = cases.clone();
    latest.remove(1);
    state.note_background_cases(&cases, &latest);
    state.apply_refresh(&cases, &latest);
    assert_eq!(
        state.selection().map(|s| s.display_id.as_str()),
        Some("F-04")
    );
    // No filter hid it, so no filter reset is offered.
    assert_eq!(
        state.notice(),
        Some("F-04 left this view. j/k chooses another row.")
    );
}

#[test]
fn removed_and_added_cases_are_both_reported_as_changed() {
    let displayed = six_cases();
    let mut latest = displayed.clone();
    let removed = latest.remove(2);
    let mut added = removed.clone();
    added.stable_id = "s-07".into();
    added.display_id = "F-07".into();
    latest.push(added);
    let changed = changed_cases(&displayed, &latest);
    assert_eq!(
        changed
            .iter()
            .map(|case| case.display_id.as_str())
            .collect::<Vec<_>>(),
        ["F-07", "F-02"]
    );
}

#[test]
fn refresh_is_not_owned_by_the_filter_field_and_types_nothing() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    send(&mut state, &cases, &[ctrl('f')]);
    assert_eq!(
        state.handle_key(ctrl('l'), &cases),
        ReviewKeyOutcome::Absorbed
    );
    assert_eq!(state.filter_edit().map(|edit| edit.text.as_str()), Some(""));
}

#[test]
fn a_held_refresh_chord_does_not_repeat() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    let held = KeyEvent::new_with_kind(
        KeyCode::Char('l'),
        KeyModifiers::CONTROL,
        KeyEventKind::Repeat,
    );
    assert_eq!(state.handle_key(held, &cases), ReviewKeyOutcome::Absorbed);
}

#[test]
fn a_remapped_refresh_chord_drives_dispatch_and_the_waiting_notice() {
    let mut keymap = ReviewKeymap::default();
    for mode in [ReviewMode::Queue, ReviewMode::Detail, ReviewMode::Editor] {
        assert_eq!(
            keymap.remap(
                mode,
                ReviewAction::Refresh,
                ReviewChord::plain(KeyCode::F(5))
            ),
            Ok(())
        );
    }
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases).with_keymap(keymap);
    assert_eq!(
        state.handle_key(ctrl('l'), &cases),
        ReviewKeyOutcome::NotOwned
    );
    assert_eq!(
        state.handle_key(press(KeyCode::F(5)), &cases),
        ReviewKeyOutcome::RefreshRequested
    );
    send(
        &mut state,
        &cases,
        &[ch('j'), press(KeyCode::Enter), ch('a')],
    );
    type_text(&mut state, &cases, "reason");
    state.note_background_cases(&cases, &read(1));
    send(&mut state, &cases, &[ctrl('p')]);
    assert!(state
        .notice()
        .is_some_and(|notice| notice.contains("F5 shows it")));
}

#[test]
fn opening_at_the_shell_cursor_keeps_that_row() {
    let cases = six_cases();
    let state = ReviewWorkflowState::new_at(&cases, Some("s-03"));
    assert_eq!(
        state.selection().map(|s| s.display_id.as_str()),
        Some("F-03")
    );
    let unknown = ReviewWorkflowState::new_at(&cases, Some("gone"));
    assert_eq!(
        unknown.selection().map(|s| s.display_id.as_str()),
        Some("F-01")
    );
}
