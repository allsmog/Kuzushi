use super::keymap::{KeymapError, ReviewChord};
use super::*;
use crate::ui_view_models::review_case::tests_support::{case, dismissed_detail, six_cases};
use crate::ui_view_models::review_case::CheckoutState;
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn ch(c: char) -> KeyEvent {
    press(KeyCode::Char(c))
}

fn with_kind(event: KeyEvent, kind: KeyEventKind) -> KeyEvent {
    KeyEvent::new_with_kind(event.code, event.modifiers, kind)
}

fn send(state: &mut ReviewWorkflowState, cases: &[ReviewCaseModel], keys: &[KeyEvent]) {
    for key in keys {
        let outcome = state.handle_key(*key, cases);
        assert_ne!(
            outcome,
            ReviewKeyOutcome::NotOwned,
            "{key:?} in {:?}",
            state.mode()
        );
    }
}

fn type_text(state: &mut ReviewWorkflowState, cases: &[ReviewCaseModel], text: &str) {
    for c in text.chars() {
        state.handle_key(ch(c), cases);
    }
}

fn selected_id(state: &ReviewWorkflowState) -> Option<&str> {
    state
        .selection()
        .map(|selected| selected.display_id.as_str())
}

fn at_f04() -> (ReviewWorkflowState, Vec<ReviewCaseModel>) {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.set_page_rows(3);
    send(&mut state, &cases, &[ch('j')]);
    (state, cases)
}

#[test]
fn keyboard_rehearsal_inspects_previews_cancels_and_returns_without_writing() {
    let (mut state, cases) = at_f04();
    let before = cases.clone();
    let anchor = state.anchor().map(str::to_string);
    send(&mut state, &cases, &[press(KeyCode::Enter)]);
    assert_eq!(state.mode(), ReviewMode::Detail);
    // Source basis (receipt switch), then back to detail at the same section.
    send(&mut state, &cases, &[ch('j'), press(KeyCode::Enter)]);
    assert_eq!(state.mode(), ReviewMode::Reader);
    send(&mut state, &cases, &[press(KeyCode::Esc)]);
    assert_eq!((state.mode(), state.detail_item()), (ReviewMode::Detail, 1));
    // Recorded evidence row.
    send(
        &mut state,
        &cases,
        &[ch('j'), press(KeyCode::Enter), press(KeyCode::Esc)],
    );
    assert_eq!(state.detail_item(), 2);
    // Draft: an empty reason stays in edit mode.
    send(&mut state, &cases, &[ch('a'), ctrl('p')]);
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert_eq!(state.notice(), Some("A reason is required before preview."));
    type_text(&mut state, &cases, "Helper default changed");
    send(&mut state, &cases, &[ctrl('p')]);
    assert_eq!(state.mode(), ReviewMode::Preview);
    assert!(state.preview().is_some());
    // Cancel returns to the same item, then to the same queue row.
    send(&mut state, &cases, &[press(KeyCode::Esc)]);
    assert_eq!(state.mode(), ReviewMode::Detail);
    assert!(state
        .notice()
        .is_some_and(|notice| notice.contains("Nothing was saved.")));
    send(&mut state, &cases, &[press(KeyCode::Esc)]);
    assert_eq!(state.mode(), ReviewMode::Queue);
    assert_eq!(selected_id(&state), Some("F-04"));
    assert_eq!(state.anchor().map(str::to_string), anchor);
    assert_eq!(state.return_depth(), 0);
    // Nothing recorded changed and no checkout was read.
    assert_eq!(cases, before);
    assert!(cases
        .iter()
        .all(|case| case.checkout == CheckoutState::Unchecked));
    assert_eq!(
        state.draft().map(|draft| draft.reason.as_str()),
        Some("Helper default changed")
    );
}

#[test]
fn enter_in_the_reason_is_a_newline_and_never_previews() {
    let (mut state, cases) = at_f04();
    send(&mut state, &cases, &[press(KeyCode::Enter), ch('a')]);
    type_text(&mut state, &cases, "line one");
    send(&mut state, &cases, &[press(KeyCode::Enter)]);
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert!(state.preview().is_none());
    assert_eq!(
        state.draft().map(|draft| draft.reason.as_str()),
        Some("line one\n")
    );
}

#[test]
fn paste_edits_text_only_and_never_confirms_or_moves_the_list() {
    let (mut state, cases) = at_f04();
    assert_eq!(state.handle_paste("jjj\n"), ReviewKeyOutcome::NotOwned);
    assert_eq!(selected_id(&state), Some("F-04"));
    send(&mut state, &cases, &[press(KeyCode::Enter), ch('a')]);
    assert_eq!(
        state.handle_paste("pasted\r\nreason"),
        ReviewKeyOutcome::Handled
    );
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert_eq!(
        state.draft().map(|draft| draft.reason.as_str()),
        Some("pasted\nreason")
    );
    send(&mut state, &cases, &[ctrl('p')]);
    assert_eq!(state.handle_paste("e"), ReviewKeyOutcome::NotOwned);
    assert_eq!(state.mode(), ReviewMode::Preview);
}

#[test]
fn held_and_released_keys_only_move() {
    let (mut state, cases) = at_f04();
    let held_enter = with_kind(press(KeyCode::Enter), KeyEventKind::Repeat);
    assert_eq!(
        state.handle_key(held_enter, &cases),
        ReviewKeyOutcome::Absorbed
    );
    assert_eq!(state.mode(), ReviewMode::Queue);
    let released_enter = with_kind(press(KeyCode::Enter), KeyEventKind::Release);
    assert_eq!(
        state.handle_key(released_enter, &cases),
        ReviewKeyOutcome::NotOwned
    );
    assert_eq!(state.mode(), ReviewMode::Queue);
    let held_down = with_kind(ch('j'), KeyEventKind::Repeat);
    assert_eq!(
        state.handle_key(held_down, &cases),
        ReviewKeyOutcome::Handled
    );
    assert_eq!(selected_id(&state), Some("F-02"));
}

#[test]
fn held_preview_chord_cannot_open_a_preview() {
    let (mut state, cases) = at_f04();
    send(&mut state, &cases, &[press(KeyCode::Enter), ch('a')]);
    type_text(&mut state, &cases, "reason");
    let held = with_kind(ctrl('p'), KeyEventKind::Repeat);
    assert_eq!(state.handle_key(held, &cases), ReviewKeyOutcome::Absorbed);
    assert_eq!(state.mode(), ReviewMode::Editor);
}

#[test]
fn interrupt_belongs_to_the_shell_in_every_mode() {
    let (mut state, cases) = at_f04();
    let journey: [&[KeyEvent]; 3] = [&[], &[press(KeyCode::Enter)], &[ch('a')]];
    for keys in journey {
        send(&mut state, &cases, keys);
        assert_eq!(
            state.handle_key(ctrl('c'), &cases),
            ReviewKeyOutcome::NotOwned
        );
    }
    assert_eq!(state.mode(), ReviewMode::Editor);
}

#[test]
fn queue_leaves_unowned_keys_to_the_existing_shell_bindings() {
    let (mut state, cases) = at_f04();
    for key in [
        press(KeyCode::Esc),
        ch('D'),
        ch('/'),
        ch('1'),
        press(KeyCode::BackTab),
    ] {
        assert_eq!(
            state.handle_key(key, &cases),
            ReviewKeyOutcome::NotOwned,
            "{key:?}"
        );
    }
    assert_eq!(selected_id(&state), Some("F-04"));
}

#[test]
fn filter_esc_restores_the_prior_filter_and_digits_never_move_the_list() {
    let (mut state, cases) = at_f04();
    send(&mut state, &cases, &[ctrl('f')]);
    assert_eq!(
        state.filter_edit().map(|edit| edit.prior.as_str()),
        Some("")
    );
    type_text(&mut state, &cases, "j2k");
    assert_eq!(selected_id(&state), Some("F-04"));
    send(&mut state, &cases, &[press(KeyCode::Esc)]);
    assert_eq!((state.mode(), state.filter()), (ReviewMode::Queue, ""));
    send(&mut state, &cases, &[ctrl('f')]);
    type_text(&mut state, &cases, "export");
    send(&mut state, &cases, &[press(KeyCode::Enter)]);
    assert_eq!(state.filter(), "export");
    assert_eq!(state.visible(&cases).len(), 2);
    assert_eq!(selected_id(&state), Some("F-04"));
}

#[test]
fn a_row_that_leaves_the_filter_is_announced_not_replaced() {
    let (mut state, cases) = at_f04();
    send(&mut state, &cases, &[ctrl('f')]);
    type_text(&mut state, &cases, "localized");
    send(&mut state, &cases, &[press(KeyCode::Enter)]);
    assert_eq!(selected_id(&state), Some("F-04"));
    assert!(state.selection_left_view(&cases));
    assert!(state
        .notice()
        .is_some_and(|notice| notice.starts_with("F-04 left this view.")));
    // Enter cannot open a hidden row.
    assert_eq!(
        state.handle_key(press(KeyCode::Enter), &cases),
        ReviewKeyOutcome::Absorbed
    );
    // Reset brings the same finding back.
    send(&mut state, &cases, &[ctrl('r')]);
    assert!(!state.selection_left_view(&cases));
    assert_eq!(selected_id(&state), Some("F-04"));
}

#[test]
fn refresh_keeps_selection_and_draft_and_invalidates_a_changed_preview() {
    let (mut state, mut cases) = at_f04();
    send(&mut state, &cases, &[press(KeyCode::Enter), ch('a')]);
    type_text(&mut state, &cases, "Still a header only");
    send(&mut state, &cases, &[ctrl('p')]);
    // Seventeen unrelated refreshes leave the preview intact.
    for _ in 0..17 {
        state.on_cases_changed(&cases);
    }
    assert_eq!(state.mode(), ReviewMode::Preview);
    // A new evidence row on the same case invalidates it.
    let mut detail = dismissed_detail();
    detail.evidence.push(detail.evidence[0].clone());
    cases[1] = case("s-04", &detail);
    state.on_cases_changed(&cases);
    assert_eq!(state.mode(), ReviewMode::Editor);
    assert!(state.preview().is_none());
    assert!(state
        .notice()
        .is_some_and(|notice| notice.contains("preview again")));
    assert_eq!(
        state.draft().map(|draft| draft.reason.as_str()),
        Some("Still a header only")
    );
    assert_eq!(selected_id(&state), Some("F-04"));
}

#[test]
fn removed_case_keeps_selection_and_says_so() {
    let (mut state, mut cases) = at_f04();
    cases.remove(1);
    state.on_cases_changed(&cases);
    assert_eq!(selected_id(&state), Some("F-04"));
    assert!(state
        .notice()
        .is_some_and(|notice| notice.contains("F-04 left this view")));
}

#[test]
fn viewport_anchor_survives_a_shrink_and_grow() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.set_page_rows(4);
    send(&mut state, &cases, &[ch('j'), ch('j'), ch('j'), ch('j')]);
    let visible = state.visible(&cases);
    let wide_top = state.viewport_top(&visible, 4);
    assert_eq!(wide_top, 1);
    // A two-row viewport scrolls to keep the selection visible...
    assert_eq!(state.viewport_top(&visible, 2), 3);
    // ...and growing back restores the remembered anchor.
    assert_eq!(state.viewport_top(&visible, 4), wide_top);
    assert_eq!(state.anchor(), Some("s-04"));
}

#[test]
fn only_one_session_draft_and_discard_is_explicit() {
    let (mut state, cases) = at_f04();
    send(&mut state, &cases, &[press(KeyCode::Enter), ch('a')]);
    type_text(&mut state, &cases, "kept");
    send(
        &mut state,
        &cases,
        &[press(KeyCode::Esc), press(KeyCode::Esc), ch('j')],
    );
    send(&mut state, &cases, &[press(KeyCode::Enter)]);
    assert_eq!(
        state.handle_key(ch('a'), &cases),
        ReviewKeyOutcome::Absorbed
    );
    assert!(state
        .notice()
        .is_some_and(|notice| notice.contains("A draft for F-04")));
    assert_eq!(state.handle_key(ch('X'), &cases), ReviewKeyOutcome::Handled);
    assert!(state.draft().is_none());
    assert_eq!(state.handle_key(ch('a'), &cases), ReviewKeyOutcome::Handled);
    assert_eq!(
        state.draft().map(|draft| draft.display_id.as_str()),
        Some("F-02")
    );
}

#[test]
fn draft_cursor_moves_by_grapheme() {
    let detail = dismissed_detail();
    let mut draft = DecisionDraft::for_case(&case("s-04", &detail));
    assert_eq!(
        draft.original_decision.as_deref(),
        Some("rejected_false_positive")
    );
    draft.insert("e\u{301}漢");
    draft.move_left();
    draft.backspace();
    assert_eq!(draft.reason, "漢");
    draft.move_right();
    draft.backspace();
    assert_eq!(draft.reason, "");
    draft.backspace();
    assert_eq!(draft.cursor, 0);
}

#[test]
fn default_keymap_has_one_owner_per_chord() {
    assert!(ReviewKeymap::default().collisions().is_empty());
}

#[test]
fn remapped_chord_drives_dispatch_and_rejects_collisions() {
    let mut keymap = ReviewKeymap::default();
    let taken = keymap.remap(
        ReviewMode::Detail,
        ReviewAction::StartDraft,
        ReviewChord::plain(KeyCode::Enter),
    );
    assert_eq!(
        taken,
        Err(KeymapError::Collision {
            mode: ReviewMode::Detail,
            owner: ReviewAction::Inspect
        })
    );
    let printable = keymap.remap(
        ReviewMode::Editor,
        ReviewAction::Preview,
        ReviewChord::plain(KeyCode::Char('p')),
    );
    assert_eq!(
        printable,
        Err(KeymapError::PrintableInTextMode {
            mode: ReviewMode::Editor
        })
    );
    assert_eq!(
        keymap.remap(
            ReviewMode::Detail,
            ReviewAction::StartDraft,
            ReviewChord::plain(KeyCode::Char('w'))
        ),
        Ok(())
    );
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases).with_keymap(keymap);
    send(&mut state, &cases, &[press(KeyCode::Enter)]);
    assert_eq!(
        state.handle_key(ch('a'), &cases),
        ReviewKeyOutcome::NotOwned
    );
    assert_eq!(state.handle_key(ch('w'), &cases), ReviewKeyOutcome::Handled);
    assert_eq!(state.mode(), ReviewMode::Editor);
}

#[test]
fn uppercase_chords_match_with_or_without_a_reported_shift() {
    let keymap = ReviewKeymap::default();
    let shifted = KeyEvent::new(KeyCode::Char('X'), KeyModifiers::SHIFT);
    assert_eq!(
        keymap.resolve(ReviewMode::Detail, &shifted),
        Some(ReviewAction::DiscardDraft)
    );
    assert_eq!(
        keymap.resolve(ReviewMode::Detail, &ch('X')),
        Some(ReviewAction::DiscardDraft)
    );
    assert_eq!(keymap.resolve(ReviewMode::Detail, &ch('x')), None);
}
