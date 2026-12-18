use super::footer::review_hints;
use super::*;
use crate::app::review_workflow::keymap::ReviewChord;
use crate::app::review_workflow::{ReviewAction, ReviewKeymap};
use crate::ui_view_models::review_case::tests_support::six_cases;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

const SIZES: [(u16, u16); 6] = [(40, 12), (60, 20), (80, 24), (96, 89), (120, 36), (160, 48)];

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn drive(state: &mut ReviewWorkflowState, cases: &[ReviewCaseModel], keys: &[KeyEvent]) {
    for event in keys {
        state.handle_key(*event, cases);
    }
}

fn typed(state: &mut ReviewWorkflowState, cases: &[ReviewCaseModel], text: &str) {
    for c in text.chars() {
        state.handle_key(key(KeyCode::Char(c)), cases);
    }
}

/// Queue state with F-04 (second row) selected.
fn at_f04() -> (ReviewWorkflowState, Vec<ReviewCaseModel>) {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    drive(&mut state, &cases, &[key(KeyCode::Char('j'))]);
    (state, cases)
}

fn detail_f04() -> (ReviewWorkflowState, Vec<ReviewCaseModel>) {
    let (mut state, cases) = at_f04();
    drive(&mut state, &cases, &[key(KeyCode::Enter)]);
    (state, cases)
}

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn assert_frame_fits(
    state: &ReviewWorkflowState,
    cases: &[ReviewCaseModel],
    columns: u16,
    rows: u16,
) {
    let lines = review_workflow_lines(state, cases, columns, rows);
    assert_eq!(lines.len(), usize::from(rows), "{columns}x{rows}");
    for line in &lines {
        assert!(
            line.width() <= usize::from(columns),
            "{columns}x{rows}: {line}"
        );
    }
}

#[test]
fn every_design_size_fits_exactly_in_every_mode() {
    let (mut state, cases) = detail_f04();
    for (columns, rows) in SIZES {
        assert_frame_fits(&state, &cases, columns, rows);
    }
    drive(&mut state, &cases, &[key(KeyCode::Char('a'))]);
    typed(&mut state, &cases, "Default now selects 漢字 first_row");
    for (columns, rows) in SIZES {
        assert_frame_fits(&state, &cases, columns, rows);
    }
    drive(&mut state, &cases, &[ctrl('p')]);
    for (columns, rows) in SIZES {
        assert_frame_fits(&state, &cases, columns, rows);
    }
}

#[test]
fn every_size_keeps_mode_subject_blocker_checkout_and_return_visible() {
    let (state, cases) = detail_f04();
    for (columns, rows) in SIZES {
        let text = review_workflow_text(&state, &cases, columns, rows);
        for required in [
            "DETAIL",
            "F-04",
            "Blocker",
            "Checkout unchecked",
            "Esc back to queue",
        ] {
            assert!(
                text.contains(required),
                "{columns}x{rows} missing {required}:\n{text}"
            );
        }
    }
}

#[test]
fn compact_card_shows_identity_outcome_blocker_checkout_and_return() {
    let (state, cases) = at_f04();
    let text = review_workflow_text(&state, &cases, 40, 12);
    for required in [
        "QUEUE",
        "F-04 2/6",
        "F-04  rejected_false_positive",
        "Blocker",
        "Checkout unchecked",
        "Esc close rehearsal",
        "Enter inspect F-04",
    ] {
        assert!(text.contains(required), "missing {required}:\n{text}");
    }
}

#[test]
fn sixty_columns_shows_many_rows_and_the_active_filter() {
    let (mut state, cases) = at_f04();
    let text = review_workflow_text(&state, &cases, 60, 20);
    for id in ["F-01", "F-04", "F-02", "F-03", "F-05", "F-06"] {
        assert!(text.contains(id), "missing {id}:\n{text}");
    }
    drive(&mut state, &cases, &[ctrl('f')]);
    typed(&mut state, &cases, "export");
    drive(&mut state, &cases, &[key(KeyCode::Enter)]);
    let filtered = review_workflow_text(&state, &cases, 60, 20);
    assert!(
        filtered.contains("Filter \"export\" · 2 of 6"),
        "{filtered}"
    );
    assert!(filtered.contains("▸F-04"), "{filtered}");
    assert!(filtered.contains("Ctrl+R reset filter"), "{filtered}");
}

#[test]
fn sixty_columns_detail_reads_the_old_rationale_and_the_receipt_switch() {
    let (state, cases) = detail_f04();
    let text = words(&review_workflow_text(&state, &cases, 60, 20));
    assert!(
        text.contains("O-17 contained a header only. Headers do not count."),
        "{text}"
    );
    assert!(text.contains("Decision source"), "{text}");
}

#[test]
fn eighty_columns_pairs_the_queue_with_rationale_change_and_observation() {
    let (state, cases) = detail_f04();
    let text = review_workflow_text(&state, &cases, 80, 24);
    for required in [
        "▸F-04",
        "Changed  src/defaults.rs:8",
        "Rationale: O-17 contained a header only.",
        "Evidence #1 one data row",
        "Location  src/export.rs:42",
        "Checkout unchecked · no working-tree read",
    ] {
        assert!(text.contains(required), "missing {required}:\n{text}");
    }
}

#[test]
fn wide_frames_label_original_reviewed_and_target_distinctly() {
    let (state, cases) = detail_f04();
    for (columns, rows) in [(120, 36), (160, 48)] {
        let text = review_workflow_text(&state, &cases, columns, rows);
        assert!(text.contains("Original  observed on R17"), "{text}");
        assert!(
            text.contains("Reviewed  Later source changed after this decision."),
            "{text}"
        );
        assert!(text.contains("Target    Checkout unchecked"), "{text}");
    }
    let narrow = review_workflow_text(&state, &cases, 80, 24);
    assert!(!narrow.contains("RECORDED SOURCE COMPARISON"));
}

#[test]
fn widest_frame_adds_contextual_evidence_for_the_selected_section() {
    let (mut state, cases) = detail_f04();
    drive(
        &mut state,
        &cases,
        &[key(KeyCode::Char('j')), key(KeyCode::Char('j'))],
    );
    let text = review_workflow_text(&state, &cases, 160, 48);
    assert!(
        text.contains("CONTEXT · Evidence #1 one data row"),
        "{text}"
    );
    assert!(text.contains("Capture  R18"), "{text}");
}

#[test]
fn below_the_floor_shows_a_resize_message_with_a_safe_exit() {
    let (state, cases) = detail_f04();
    for (columns, rows) in [(30, 8), (35, 24), (80, 9), (12, 3)] {
        let lines = review_workflow_lines(&state, &cases, columns, rows);
        assert_eq!(lines.len(), usize::from(rows));
        assert!(lines
            .iter()
            .all(|line| line.width() <= usize::from(columns)));
    }
    let text = review_workflow_text(&state, &cases, 30, 8);
    assert!(text.contains("Review needs 36×10."));
    assert!(text.contains("Esc returns one level."));
}

#[test]
fn wide_characters_never_overflow_the_buffer() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    drive(&mut state, &cases, &[key(KeyCode::End)]);
    for _ in 0..5 {
        drive(&mut state, &cases, &[key(KeyCode::Char('j'))]);
    }
    for (columns, rows) in SIZES {
        let area = Rect::new(0, 0, columns, rows);
        let mut buffer = Buffer::empty(area);
        paint_review_workflow(&mut buffer, area, &state, &cases);
        let text = review_workflow_text(&state, &cases, columns, rows);
        assert!(text.contains("F-06"), "{columns}x{rows}:\n{text}");
    }
}

#[test]
fn footer_names_the_effect_of_enter_and_esc_in_each_mode() {
    let (mut state, cases) = at_f04();
    let labels = |state: &ReviewWorkflowState| {
        review_hints(state, &cases)
            .into_iter()
            .map(|hint| format!("{} {}", hint.key, hint.label))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        labels(&state)[..2],
        ["Esc close rehearsal", "Enter inspect F-04"]
    );
    drive(&mut state, &cases, &[key(KeyCode::Enter)]);
    assert_eq!(
        labels(&state)[..2],
        ["Esc back to queue", "Enter read Prior decision"]
    );
    drive(&mut state, &cases, &[key(KeyCode::Enter)]);
    assert_eq!(labels(&state)[0], "Esc back to detail");
    drive(
        &mut state,
        &cases,
        &[key(KeyCode::Esc), key(KeyCode::Char('a'))],
    );
    let editor = labels(&state);
    assert_eq!(editor[0], "Esc keep draft, back");
    assert!(editor.contains(&"Ctrl+P preview (no save)".to_string()));
    assert!(!editor.iter().any(|hint| hint.starts_with("Enter")));
}

#[test]
fn preview_hides_any_confirm_and_says_nothing_is_saved() {
    let (mut state, cases) = detail_f04();
    drive(&mut state, &cases, &[key(KeyCode::Char('a'))]);
    typed(&mut state, &cases, "The helper now selects one row");
    drive(&mut state, &cases, &[ctrl('p')]);
    let hints = review_hints(&state, &cases);
    assert!(hints.iter().all(|hint| hint.key != "Enter"));
    assert!(hints
        .iter()
        .all(|hint| !hint.label.contains("save") || hint.label.contains("no save")));
    let text = review_workflow_text(&state, &cases, 80, 24);
    for required in [
        "PREVIEW F-04 · not saved",
        "Previous  rejected_false_positive",
        "Proposed  needs_review",
        "Evidence  #1 O-18",
        "Target    recorded case F-04 · Checkout unchecked",
        "Effect    Preview only. Nothing has been saved.",
    ] {
        assert!(text.contains(required), "missing {required}:\n{text}");
    }
}

#[test]
fn footer_follows_a_remapped_binding() {
    let mut keymap = ReviewKeymap::default();
    let remapped = keymap.remap(
        ReviewMode::Detail,
        ReviewAction::StartDraft,
        ReviewChord::plain(KeyCode::Char('w')),
    );
    assert!(remapped.is_ok());
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases).with_keymap(keymap);
    drive(&mut state, &cases, &[key(KeyCode::Enter)]);
    let hints = review_hints(&state, &cases);
    assert!(hints
        .iter()
        .any(|hint| hint.key == "w" && hint.label.starts_with("draft")));
    assert!(hints.iter().all(|hint| hint.key != "a"));
}

#[test]
fn empty_filter_result_offers_a_reset_and_names_the_hidden_selection() {
    let (mut state, cases) = at_f04();
    drive(&mut state, &cases, &[ctrl('f')]);
    typed(&mut state, &cases, "zzz");
    drive(&mut state, &cases, &[key(KeyCode::Enter)]);
    for (columns, rows) in [(40, 12), (80, 24)] {
        let text = words(&review_workflow_text(&state, &cases, columns, rows));
        assert!(
            text.contains("F-04 left this view."),
            "{columns}x{rows}: {text}"
        );
    }
    let text = review_workflow_text(&state, &cases, 60, 20);
    assert!(
        text.contains("No findings match. Ctrl+R resets the filter."),
        "{text}"
    );
    assert!(!text.contains("Enter inspect"), "{text}");
}

#[test]
fn resize_between_two_panes_and_one_keeps_selection_focus_and_filter() {
    let (mut state, cases) = at_f04();
    drive(&mut state, &cases, &[ctrl('f')]);
    typed(&mut state, &cases, "export");
    drive(
        &mut state,
        &cases,
        &[key(KeyCode::Enter), key(KeyCode::Enter)],
    );
    let before = state.clone();
    for (columns, rows) in [(120, 36), (60, 20), (40, 12), (120, 36)] {
        let text = review_workflow_text(&state, &cases, columns, rows);
        assert!(
            text.contains("DETAIL · F-04 1/2"),
            "{columns}x{rows}:\n{text}"
        );
    }
    assert_eq!(state, before);
}

/// The fixture as a later read: every case's recorded content changed.
fn later_read(n: usize) -> Vec<ReviewCaseModel> {
    six_cases()
        .into_iter()
        .map(|mut case| {
            case.title = format!("{} (read {n})", case.title);
            case
        })
        .collect()
}

/// F-04 in the editor with a reason, then seventeen background reads.
fn editing_with_seventeen_waiting() -> (ReviewWorkflowState, Vec<ReviewCaseModel>) {
    let (mut state, cases) = detail_f04();
    drive(&mut state, &cases, &[key(KeyCode::Char('a'))]);
    typed(&mut state, &cases, "Helper default changed");
    for n in 1..=17 {
        state.note_background_cases(&cases, &later_read(n));
    }
    (state, cases)
}

#[test]
fn waiting_updates_are_counted_at_every_size_and_block_only_the_preview() {
    let (state, cases) = editing_with_seventeen_waiting();
    for (columns, rows) in SIZES {
        assert_frame_fits(&state, &cases, columns, rows);
        let text = review_workflow_text(&state, &cases, columns, rows);
        for required in [
            "17 updates waiting · Ctrl+L refresh",
            "EDIT",
            "F-04",
            "Helper",
        ] {
            assert!(
                text.contains(required),
                "{columns}x{rows} missing {required}:\n{text}"
            );
        }
        if columns >= 60 {
            assert!(
                text.contains("changed F-01, F-04, F-02 +3 more"),
                "{columns}x{rows} lost the overflow count:\n{text}"
            );
        }
    }
    // A single-pane frame keeps the wrapped sentence contiguous.
    let single = words(&review_workflow_text(&state, &cases, 60, 20));
    assert!(
        single.contains("Evidence newer record waiting. Ctrl+L shows it before preview."),
        "{single}"
    );
    let hints = review_hints(&state, &cases)
        .into_iter()
        .map(|hint| format!("{} {}", hint.key, hint.label))
        .collect::<Vec<_>>();
    assert!(
        !hints.iter().any(|hint| hint.starts_with("Ctrl+P")),
        "{hints:?}"
    );
    assert!(
        hints.contains(&"Ctrl+L show 17 waiting".to_string()),
        "{hints:?}"
    );
    assert_eq!(hints[0], "Esc keep draft, back");
}

#[test]
fn refresh_hint_appears_only_while_updates_wait() {
    let (state, cases) = at_f04();
    assert!(review_hints(&state, &cases)
        .iter()
        .all(|hint| hint.key != "Ctrl+L"));
}

#[test]
fn a_stale_preview_is_labeled_at_every_size_and_offers_no_confirm() {
    let (mut state, cases) = detail_f04();
    drive(&mut state, &cases, &[key(KeyCode::Char('a'))]);
    typed(&mut state, &cases, "The helper now selects one row");
    drive(&mut state, &cases, &[ctrl('p')]);
    state.note_background_cases(&cases, &later_read(1));
    for (columns, rows) in SIZES {
        assert_frame_fits(&state, &cases, columns, rows);
        let text = review_workflow_text(&state, &cases, columns, rows);
        assert!(
            text.contains("PREVIEW F-04 · STALE"),
            "{columns}x{rows}:\n{text}"
        );
    }
    let text = words(&review_workflow_text(&state, &cases, 60, 20));
    assert!(
        text.contains(
            "Stale evidence changed after this preview. Ctrl+L shows it, then preview again."
        ),
        "{text}"
    );
    assert!(
        text.contains("Preview only. Nothing has been saved."),
        "{text}"
    );
    let hints = review_hints(&state, &cases);
    assert!(hints.iter().all(|hint| hint.key != "Enter"));
    assert_eq!(hints[0].label, "cancel preview (no save)");
}

#[test]
fn a_refreshed_decision_is_shown_beside_the_one_the_draft_began_from() {
    let (mut state, cases) = detail_f04();
    drive(&mut state, &cases, &[key(KeyCode::Char('a'))]);
    typed(&mut state, &cases, "reason");
    let mut latest = cases.clone();
    if let crate::ui_view_models::review_case::Recorded::Present(prior) = &mut latest[1].prior {
        prior.verdict = "confirmed".into();
    }
    state.note_background_cases(&cases, &latest);
    state.apply_refresh(&cases, &latest);
    let text = review_workflow_text(&state, &latest, 120, 36);
    assert!(text.contains("Previous  rejected_false_positive"), "{text}");
    assert!(
        text.contains("Recorded  now confirmed · changed since this draft began"),
        "{text}"
    );
}

#[test]
fn a_draft_stays_readable_when_a_refresh_removes_its_case() {
    let (mut state, cases) = detail_f04();
    drive(&mut state, &cases, &[key(KeyCode::Char('a'))]);
    typed(&mut state, &cases, "keep this text");
    let mut latest = cases.clone();
    latest.remove(1);
    state.note_background_cases(&cases, &latest);
    state.apply_refresh(&cases, &latest);
    for (columns, rows) in SIZES {
        let text = review_workflow_text(&state, &latest, columns, rows);
        assert!(text.contains("keep this text"), "{columns}x{rows}:\n{text}");
        assert!(text.contains("DRAFT F-04"), "{columns}x{rows}:\n{text}");
    }
    let text = review_workflow_text(&state, &latest, 80, 24);
    assert!(
        text.contains("Recorded  F-04 is not in this view now"),
        "{text}"
    );
}

#[test]
fn an_empty_recorded_view_says_so_and_keeps_a_safe_exit() {
    let state = ReviewWorkflowState::new(&[]);
    for (columns, rows) in SIZES {
        assert_frame_fits(&state, &[], columns, rows);
        let text = words(&review_workflow_text(&state, &[], columns, rows));
        assert!(
            text.contains("No recorded findings."),
            "{columns}x{rows}: {text}"
        );
        assert!(
            text.contains("Esc close rehearsal"),
            "{columns}x{rows}: {text}"
        );
    }
}

#[test]
fn closing_with_a_draft_names_what_survives() {
    let (mut state, cases) = detail_f04();
    drive(
        &mut state,
        &cases,
        &[key(KeyCode::Char('a')), key(KeyCode::Char('x'))],
    );
    drive(&mut state, &cases, &[key(KeyCode::Esc), key(KeyCode::Esc)]);
    assert_eq!(state.mode(), ReviewMode::Queue);
    assert_eq!(
        review_hints(&state, &cases)[0].label,
        "close rehearsal, draft kept"
    );
}

#[test]
fn wide_frames_explain_why_the_checkout_was_not_compared() {
    let (state, cases) = detail_f04();
    for (columns, rows) in [(120, 36), (160, 48)] {
        let text = review_workflow_text(&state, &cases, columns, rows);
        assert!(
            text.contains("Target    Checkout unchecked · not compared"),
            "{text}"
        );
        assert!(text.contains("No working-tree bytes were read."), "{text}");
    }
}

#[test]
fn eighty_columns_returns_from_the_rationale_to_the_same_selected_row() {
    let (mut state, cases) = detail_f04();
    let detail = review_workflow_text(&state, &cases, 80, 24);
    assert!(detail.contains("Rationale: O-17 contained a header only."));
    drive(&mut state, &cases, &[key(KeyCode::Esc)]);
    let queue = review_workflow_text(&state, &cases, 80, 24);
    assert!(queue.contains("QUEUE · F-04 2/6"), "{queue}");
    assert!(queue.contains("▸F-04"), "{queue}");
}

#[test]
fn every_status_has_a_text_label_without_color() {
    let (mut state, cases) = editing_with_seventeen_waiting();
    drive(&mut state, &cases, &[key(KeyCode::Esc)]);
    // Unstyled transcript only: no label may depend on color.
    let text = review_workflow_text(&state, &cases, 80, 24);
    for label in [
        "DETAIL",
        "▸ Prior decision",
        "updates waiting",
        "Blocker   Later source changed",
        "Checkout unchecked",
        "Draft needs_review · unsaved, this session",
    ] {
        assert!(text.contains(label), "missing {label}:\n{text}");
    }
}

#[test]
fn combining_marks_and_double_width_glyphs_survive_clipping() {
    let mut cases = six_cases();
    cases[1].title = "Cafe\u{301} 漢字 export drops the header row".into();
    cases[1].location = "src/漢字/e\u{301}xport.rs:42".into();
    let mut state = ReviewWorkflowState::new(&cases);
    drive(&mut state, &cases, &[key(KeyCode::Char('j'))]);
    for mode_keys in [&[][..], &[key(KeyCode::Enter)][..]] {
        drive(&mut state, &cases, mode_keys);
        for (columns, rows) in SIZES.into_iter().chain([(41, 12), (61, 20)]) {
            assert_frame_fits(&state, &cases, columns, rows);
            let text = review_workflow_text(&state, &cases, columns, rows);
            for (index, _) in text.match_indices("Cafe") {
                assert!(
                    text[index + 4..].starts_with('\u{301}'),
                    "{columns}x{rows} split a grapheme:\n{text}"
                );
            }
            assert!(
                text.lines().all(|line| !line.starts_with('\u{301}')),
                "{columns}x{rows} orphaned a combining mark:\n{text}"
            );
        }
    }
}

#[test]
fn reader_shows_unavailable_reasons_instead_of_substitutes() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    drive(
        &mut state,
        &cases,
        &[key(KeyCode::Enter), key(KeyCode::Enter)],
    );
    let text = review_workflow_text(&state, &cases, 80, 24);
    assert!(text.contains("Prior decision · F-01"), "{text}");
    assert!(
        text.contains("Unavailable: No human decision is recorded"),
        "{text}"
    );
}
