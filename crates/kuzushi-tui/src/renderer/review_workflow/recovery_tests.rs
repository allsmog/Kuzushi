//! Interrupted-run recovery in the rendered overlay: text labels that read
//! the same without color, the last reliable position on roomy frames, a
//! one-row label that survives every size, and an unmoved selection.

use super::*;
use crate::ui_view_models::review_case::run_recovery::RunRecovery;
use crate::ui_view_models::review_case::tests_support::six_cases;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use unicode_width::UnicodeWidthStr;

const SIZES: [(u16, u16); 6] = [(40, 12), (60, 20), (80, 24), (96, 89), (120, 36), (160, 48)];

fn interrupted_at_f04(recovery: RunRecovery) -> (ReviewWorkflowState, Vec<ReviewCaseModel>) {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.handle_key(
        KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE),
        &cases,
    );
    state.set_run_recovery(Some(recovery));
    (state, cases)
}

fn canceled() -> RunRecovery {
    RunRecovery::from_recorded("R-12", "canceled", Some(4), Some("rev:abc1234")).unwrap()
}

#[test]
fn interruption_label_and_selection_survive_every_size() {
    let (state, cases) = interrupted_at_f04(canceled());
    for (columns, rows) in SIZES {
        let lines = review_workflow_lines(&state, &cases, columns, rows);
        assert_eq!(lines.len(), usize::from(rows), "{columns}x{rows}");
        for line in &lines {
            let text = line.to_string();
            assert!(
                UnicodeWidthStr::width(text.as_str()) <= usize::from(columns),
                "{columns}x{rows} overflows: {text:?}"
            );
        }
        let text = review_workflow_text(&state, &cases, columns, rows);
        if review_layout(columns, rows).tier == ReviewLayoutTier::TooSmall {
            continue;
        }
        assert!(text.contains("CANCELED"), "{columns}x{rows}:\n{text}");
        assert!(text.contains("F-04 2/6"), "{columns}x{rows}:\n{text}");
    }
}

#[test]
fn roomy_frame_states_last_reliable_position_and_safe_next_action() {
    let (state, cases) = interrupted_at_f04(canceled());
    let text = review_workflow_text(&state, &cases, 160, 48);
    assert!(text.contains("CANCELED run R-12"), "{text}");
    assert!(
        text.contains("Last reliable position: 4 findings recorded at rev:abc1234"),
        "{text}"
    );
    assert!(
        text.contains("Safe next: inspect recorded cases here."),
        "{text}"
    );
    assert!(text.contains("unknown, not passed"), "{text}");
}

#[test]
fn short_frame_keeps_one_text_row_that_never_implies_a_pass() {
    let (state, cases) = interrupted_at_f04(RunRecovery::unavailable(
        Some("R-5"),
        "run metadata could not be read",
    ));
    // 12 rows leaves a body under the roomy threshold, so the compact form.
    let text = review_workflow_text(&state, &cases, 80, 12);
    let row = text
        .lines()
        .find(|line| line.contains("RUN RECORD UNAVAILABLE"))
        .unwrap_or_else(|| panic!("label missing:\n{text}"));
    assert!(row.contains("unknown"), "{row}");
    assert!(!row.to_lowercase().contains("clean"), "{row}");
}

#[test]
fn recovery_does_not_crowd_out_the_latest_notice_on_a_roomy_frame() {
    let (mut state, cases) = interrupted_at_f04(canceled());
    state.apply_refresh(&cases, &cases);
    let text = review_workflow_text(&state, &cases, 120, 36);
    assert!(text.contains("CANCELED"), "{text}");
    assert!(text.contains("Already current."), "{text}");
}

#[test]
fn no_recovery_row_when_the_run_finished() {
    let cases = six_cases();
    let mut state = ReviewWorkflowState::new(&cases);
    state.set_run_recovery(RunRecovery::from_recorded(
        "R-1",
        "completed",
        Some(0),
        None,
    ));
    let text = review_workflow_text(&state, &cases, 120, 36);
    assert!(!text.contains("Last reliable position"), "{text}");
    assert!(!text.contains("unknown, not passed"), "{text}");
}
