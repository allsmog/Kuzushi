use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

fn returning_to(view: ShellView) -> ShellApp {
    let mut app = ShellApp::new(V2Config::default(), None);
    app.router
        .workbench_mut()
        .set_page(Some(WorkbenchPage::Scan));
    let mut session =
        ActivitySession::new("owned-input-return").with_run_focus_origin(RunFocusOrigin {
            view,
            input_mode: InputMode::Navigate,
            auto_return: true,
        });
    session.mark_run_focus_terminal_pending("partial");
    app.set_activity(Some(session));
    app.set_shell_view(ShellView::Activity);
    app.set_input_mode(InputMode::Prompt);
    app
}

#[test]
fn foreground_completion_keeps_newer_draft_cursor_and_printable_keys() {
    for origin in [
        ShellView::Recommend,
        ShellView::Logs,
        ShellView::Workbench,
        ShellView::Setup,
    ] {
        let mut app = returning_to(origin);
        app.set_input("inspect α ");
        app.move_cursor_left();
        let cursor = app.editor().cursor();

        assert!(app.finalize_run_focus_if_idle());
        assert_eq!(app.shell_view(), origin);
        assert_eq!(app.input_mode(), InputMode::Prompt, "{origin:?}");
        assert_eq!(app.editor().cursor(), cursor);
        let update = app.reduce_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
        assert!(update.handled && update.effects.is_empty());
        assert_eq!(app.input(), "inspect αj ");
    }
}

#[test]
fn foreground_completion_retains_collapsed_multiline_paste_and_undo() {
    let mut app = returning_to(ShellView::Logs);
    app.set_input("inspect ");
    let update = app.reduce_paste("first α\nsecond β\n");
    assert!(update.handled && update.effects.is_empty());
    let visible = app.input().to_string();
    let expanded = app.editor().expanded_input();
    let cursor = app.editor().cursor();

    assert!(app.finalize_run_focus_if_idle());
    assert_eq!(app.input_mode(), InputMode::Prompt);
    assert_eq!(app.input(), visible);
    assert_eq!(app.editor().expanded_input(), expanded);
    assert_eq!(app.editor().cursor(), cursor);
    assert!(app.editor_mut().restore_last_cleared_input());
    assert_eq!(app.input(), "inspect ");
}

#[test]
fn empty_completion_restores_navigation_without_a_new_command() {
    let mut app = returning_to(ShellView::Logs);
    assert!(app.finalize_run_focus_if_idle());
    assert_eq!(app.shell_view(), ShellView::Logs);
    assert_eq!(app.input_mode(), InputMode::Navigate);
    assert!(app.input().is_empty());
}

#[cfg(unix)]
#[test]
fn held_dispatcher_does_not_delay_foreground_origin_and_draft_return() {
    let mut app = returning_to(ShellView::Logs);
    app.set_input("keep this α draft");
    app.set_cursor(5);
    let mut held = crate::app::owned_dispatcher_test_support::HeldDispatcher::hold(&mut app);

    assert!(held.finalize_run_focus_if_idle());
    assert_eq!(held.shell_view(), ShellView::Logs);
    assert_eq!((held.input(), held.cursor()), ("keep this α draft", 5));
    assert!(held.has_running_work());
    assert!(!held.directory().join("dispatcher-stop.json").exists());
}

#[test]
fn background_completion_keeps_the_operators_new_view_and_draft() {
    let mut app = returning_to(ShellView::Logs);
    app.activity_mut().unwrap().run_focus_backgrounded = true;
    app.set_shell_view(ShellView::Recommend);
    app.set_input("held draft α");
    assert!(app.finalize_run_focus_if_idle());
    assert_eq!(app.shell_view(), ShellView::Recommend);
    assert_eq!(app.input_mode(), InputMode::Prompt);
    assert_eq!(app.input(), "held draft α");
}

#[test]
fn paused_review_choices_do_not_hold_foreground_completion_in_run_focus() {
    let mut app = returning_to(ShellView::Campaign);
    app.engagement
        .queue_plan(vec![PlanningTaskId::TriageFindings]);
    app.engagement.pause_planning_queue();
    app.set_input("held Review draft");
    app.set_cursor(4);
    assert!(app.finalize_run_focus_if_idle());
    assert_eq!(app.shell_view(), ShellView::Campaign);
    assert_eq!((app.input(), app.cursor()), ("held Review draft", 4));
    assert_eq!(
        app.engagement.pop_queued_task(),
        Some(PlanningTaskId::TriageFindings)
    );
    assert!(app.engagement.planning_paused());
}

#[test]
fn runnable_planning_continuation_still_holds_the_run_focus_sequence() {
    let mut app = returning_to(ShellView::Campaign);
    app.engagement
        .queue_plan(vec![PlanningTaskId::TriageFindings]);
    assert!(!app.finalize_run_focus_if_idle());
    assert_eq!(app.shell_view(), ShellView::Activity);
}

#[test]
fn background_completion_with_paused_choices_never_steals_focus() {
    let mut app = returning_to(ShellView::Campaign);
    app.engagement
        .queue_plan(vec![PlanningTaskId::TriageFindings]);
    app.engagement.pause_planning_queue();
    app.activity_mut().unwrap().run_focus_backgrounded = true;
    app.set_shell_view(ShellView::Report);
    app.set_input("newer draft");
    app.set_cursor(2);
    assert!(app.finalize_run_focus_if_idle());
    assert_eq!(app.shell_view(), ShellView::Report);
    assert_eq!((app.input(), app.cursor()), ("newer draft", 2));
}

fn workbench_result_ready_app() -> (tempfile::TempDir, ShellApp) {
    let target = tempfile::tempdir().unwrap();
    let workspace_target = kuzushi_core::WorkspaceTarget::new(target.path()).unwrap();
    let mut app = ShellApp::new(V2Config::default(), Some(&workspace_target));
    let snapshot = kuzushi_core::workflow_attempts::PhaseTargetSnapshot::capture(target.path());
    let completed = kuzushi_core::workflow_attempts::PhaseAttemptCompleted::new(
        WorkflowPhase::Scan,
        vec!["workbench-scan-result".into()],
        snapshot.clone(),
        kuzushi_core::workflow_attempts::PhaseAttemptOutcome::Completed,
    );
    let ledger = kuzushi_core::workflow_attempts::PhaseAttemptLedger::from_events(vec![
        kuzushi_core::workflow_attempts::PhaseAttemptEvent::PhaseAttemptCompleted(completed),
    ])
    .unwrap();
    app.engagement
        .set_phase_attempt_projection_health(Some(snapshot), ledger, false);
    app.router
        .workbench_mut()
        .set_page(Some(WorkbenchPage::Scan));
    let mut session =
        ActivitySession::new("workbench-scan-result").with_run_focus_origin(RunFocusOrigin {
            view: ShellView::Workbench,
            input_mode: InputMode::Prompt,
            auto_return: true,
        });
    session.mark_run_focus_terminal_pending("completed");
    app.set_activity(Some(session));
    app.set_shell_view(ShellView::Activity);
    app.set_input_mode(InputMode::Prompt);
    (target, app)
}

#[test]
fn workbench_prompt_launch_arms_navigate_when_result_card_opens() {
    let (_target, mut app) = workbench_result_ready_app();

    assert!(app.finalize_run_focus_if_idle());
    assert_eq!(app.shell_view(), ShellView::Workbench);
    assert!(app.phase_result_is_open());
    assert_eq!(app.input_mode(), InputMode::Navigate);
    assert!(app.phase_result_keys_are_available());
}

#[test]
fn workbench_prompt_launch_preserves_in_flight_draft_even_when_result_card_opens() {
    let (_target, mut app) = workbench_result_ready_app();
    app.set_input("keep draft");

    assert!(app.finalize_run_focus_if_idle());
    assert_eq!(app.shell_view(), ShellView::Workbench);
    assert_eq!(app.input_mode(), InputMode::Prompt);
    assert_eq!(app.input(), "keep draft");
}
