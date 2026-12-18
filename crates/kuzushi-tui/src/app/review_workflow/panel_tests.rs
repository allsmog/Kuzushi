//! The rehearsal overlay inside a real shell: F8 entry at the shell cursor,
//! one key owner while open, background changes held until refresh, and no
//! write, dispatch or checkout read on any path.

use super::*;
use crate::app::{InputMode, ShellView, WorkbenchPage};
use crate::ui_view_models::review_case::tests_support::six_cases;
use crate::TerminalViewport;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use kuzushi_core::{Finding, Severity, V2Config, WorkspaceTarget};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn inert_finding(rule: &str, line: u32, message: &str) -> Finding {
    Finding::new_tool(
        "native",
        rule,
        "src/export.rs",
        line,
        Some(line),
        Severity::Low,
        message,
    )
}

fn review_app() -> (tempfile::TempDir, crate::ShellApp) {
    let root = tempfile::tempdir().unwrap();
    let workspace = WorkspaceTarget::new(root.path()).unwrap();
    let mut app = crate::ShellApp::new(V2Config::default(), Some(&workspace));
    app.set_shell_view(ShellView::Workbench);
    app.router
        .workbench_mut()
        .set_page(Some(WorkbenchPage::Review));
    app.set_findings(vec![
        inert_finding("r1", 3, "Inert fixture one"),
        inert_finding("r2", 5, "Inert fixture two"),
        inert_finding("r3", 7, "Inert fixture three"),
    ]);
    app.set_input_mode(InputMode::Navigate);
    app.set_viewport(TerminalViewport::new(80, 24));
    (root, app)
}

fn press_all(app: &mut crate::ShellApp, keys: &[KeyEvent]) {
    for event in keys {
        assert!(app.reduce_key(*event).handled, "{event:?}");
    }
}

fn type_text(app: &mut crate::ShellApp, text: &str) {
    for c in text.chars() {
        app.reduce_key(key(KeyCode::Char(c)));
    }
}

fn selected_stable_id(app: &crate::ShellApp) -> Option<String> {
    app.review_panel
        .state
        .selection()
        .map(|selected| selected.stable_id.clone())
}

fn draft_reason(app: &crate::ShellApp) -> Option<String> {
    app.review_panel
        .state
        .draft()
        .map(|draft| draft.reason.clone())
}

#[test]
fn f8_opens_on_the_shell_cursor_row_and_esc_returns_without_work() {
    let (_root, mut app) = review_app();
    app.router.findings_mut().set_cursor(1);
    let cursored = crate::ui_view_models::visible_finding_at_cursor(&app).map(|(_, finding)| {
        kuzushi_core::findings::finding_observation_identity(&finding).to_owned()
    });
    press_all(&mut app, &[key(KeyCode::F(8))]);
    assert!(app.review_panel.open);
    assert_eq!(selected_stable_id(&app), cursored);
    press_all(&mut app, &[key(KeyCode::Esc)]);
    assert!(!app.review_panel.open);
    assert_eq!(app.router.findings().cursor(), 1);
    assert!(!app.has_running_work());
}

#[test]
fn a_full_rehearsal_writes_nothing_and_reopening_resumes_the_same_row() {
    let (_root, mut app) = review_app();
    let ledgers = (app.findings_revision(), app.review_decisions_revision());
    let findings = app.findings().to_vec();
    press_all(&mut app, &[key(KeyCode::F(8)), key(KeyCode::Char('j'))]);
    let row = selected_stable_id(&app);
    press_all(
        &mut app,
        &[
            key(KeyCode::Enter),
            key(KeyCode::Enter),
            key(KeyCode::Esc),
            key(KeyCode::Char('a')),
        ],
    );
    type_text(&mut app, "Recorded helper change explains it");
    press_all(
        &mut app,
        &[
            ctrl('p'),
            key(KeyCode::Esc),
            key(KeyCode::Esc),
            key(KeyCode::Esc),
        ],
    );
    assert!(!app.review_panel.open);
    assert_eq!(
        (app.findings_revision(), app.review_decisions_revision()),
        ledgers
    );
    assert_eq!(app.findings(), findings.as_slice());
    assert!(!app.has_running_work());
    // Reopening resumes inspection at the same row with the draft kept.
    press_all(&mut app, &[key(KeyCode::F(8))]);
    assert_eq!(app.review_panel.state.mode(), ReviewMode::Queue);
    assert_eq!(selected_stable_id(&app), row);
    assert_eq!(
        draft_reason(&app).as_deref(),
        Some("Recorded helper change explains it")
    );
}

#[test]
fn paste_while_editing_reaches_only_the_draft() {
    let (_root, mut app) = review_app();
    press_all(
        &mut app,
        &[
            key(KeyCode::F(8)),
            key(KeyCode::Enter),
            key(KeyCode::Char('a')),
        ],
    );
    assert!(app.reduce_paste("pasted reason\nsecond line").handled);
    assert_eq!(
        draft_reason(&app).as_deref(),
        Some("pasted reason\nsecond line")
    );
    assert_eq!(app.review_panel.state.mode(), ReviewMode::Editor);
    assert_eq!(app.input(), "");
}

#[test]
fn seventeen_background_completions_wait_for_an_explicit_refresh() {
    let (_root, mut app) = review_app();
    press_all(
        &mut app,
        &[
            key(KeyCode::F(8)),
            key(KeyCode::Enter),
            key(KeyCode::Char('a')),
        ],
    );
    type_text(&mut app, "kept");
    let shown = app.review_panel.cases.clone();
    let row = selected_stable_id(&app);
    let now = std::time::Instant::now();
    for n in 0..17 {
        // A recorded change that keeps each finding's stable identity.
        let finding = &mut app.findings_mut()[n % 3];
        finding.title = format!("{} (completion {n})", finding.title);
        app.observe_review_panel_changes(now, true);
    }
    let pending = app.review_panel.state.pending_updates().cloned();
    assert_eq!(pending.map(|pending| pending.deliveries), Some(17));
    assert_eq!(
        app.review_panel.cases, shown,
        "rows never change underneath"
    );
    assert_eq!(app.review_panel.state.mode(), ReviewMode::Editor);
    assert_eq!(selected_stable_id(&app), row);
    assert_eq!(draft_reason(&app).as_deref(), Some("kept"));
    // The operator asks; the newest recorded read is shown.
    press_all(&mut app, &[ctrl('l')]);
    assert!(app.review_panel.state.pending_updates().is_none());
    assert!(!app.review_panel.has_waiting_read());
    assert_ne!(app.review_panel.cases, shown);
    assert_eq!(selected_stable_id(&app), row);
    assert_eq!(draft_reason(&app).as_deref(), Some("kept"));
    assert_eq!(app.review_panel.state.mode(), ReviewMode::Editor);
}

#[test]
fn idle_background_reads_are_bounded_and_closed_overlays_read_nothing() {
    let (_root, mut app) = review_app();
    assert!(!app.observe_review_panel_changes(std::time::Instant::now(), true));
    press_all(&mut app, &[key(KeyCode::F(8))]);
    // Taken after opening, so the open-time read is never in the future.
    let now = std::time::Instant::now();
    // Same ledgers inside the interval: no read.
    assert!(!app
        .review_panel
        .observation_due(app.review_ledger_revision(), now, true));
    let later = now + OBSERVE_INTERVAL;
    assert!(app
        .review_panel
        .observation_due(app.review_ledger_revision(), later, true));
    // Without any background change nothing is read at all.
    assert!(!app
        .review_panel
        .observation_due(app.review_ledger_revision(), later, false));
    // An unchanged read is not an update.
    assert!(!app.observe_review_panel_changes(later, true));
    assert!(app.review_panel.state.pending_updates().is_none());
}

#[test]
fn an_identical_background_read_counts_once() {
    let cases = six_cases();
    let mut panel = ReviewPanel {
        open: true,
        state: ReviewWorkflowState::new(&cases),
        cases: cases.clone(),
        ..Default::default()
    };
    let mut latest = cases.clone();
    latest[1].title = "Empty selection emits one data row".into();
    assert!(panel.observe(latest.clone()));
    assert!(!panel.observe(latest.clone()));
    assert_eq!(panel.state.pending_updates().map(|p| p.deliveries), Some(1));
    assert_eq!(panel.cases, cases);
    // Back to what is shown: nothing is waiting any more.
    assert!(panel.observe(cases.clone()));
    assert!(!panel.has_waiting_read());
    assert!(panel.state.pending_updates().is_none());
}
