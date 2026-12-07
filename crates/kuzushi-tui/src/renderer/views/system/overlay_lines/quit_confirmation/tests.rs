use super::*;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use kuzushi_core::V2Config;

fn app_with_disclosures() -> ShellApp {
    let mut app = ShellApp::new(V2Config::default(), None);
    app.set_input("unsaved shell draft".to_string());
    app.steer_queue_mut().enqueue(crate::app::QueuedCommand {
        raw: "run semgrep:scan".to_string(),
        summary: "semgrep".to_string(),
    });
    app.session_mut().set_session_budget_usd(Some(2.0));
    app.router.setup_mut().begin_budget_edit(None);
    app.router.setup_mut().insert_budget_text("9");
    let planner = app.engagement.planning_picker_mut();
    planner.set_option_edit(Some(crate::app::PlanningOptionEdit::new(
        crate::app::PlanningTaskId::GatherRepoContext,
        "scope",
        "hidden scope",
    )));
    planner
        .selected_mut()
        .insert(crate::app::PlanningTaskId::ScanSemgrep);
    planner.set_return_to_setup(false);
    app.set_shell_view(ShellView::QuitConfirm);
    app
}

/// The label of every real NOT SAVED disclosure row, e.g. `command draft`.
fn disclosure_labels(app: &ShellApp) -> Vec<String> {
    let model = crate::ui_view_models::quit_confirm_model(app);
    let section = model
        .sections
        .iter()
        .find(|section| section.title == "NOT SAVED")
        .expect("not-saved section");
    section
        .rows
        .iter()
        .map(|row| {
            let label = row.trim_start().trim_start_matches('!').trim_start();
            label.split("   ").next().unwrap().to_string()
        })
        .collect()
}

fn assert_every_disclosure_seen(app: &ShellApp, seen: &str) {
    let labels = disclosure_labels(app);
    assert!(labels.len() >= 6, "{labels:?}");
    for label in labels {
        assert!(seen.contains(&label), "missing disclosure {label}");
    }
}

#[test]
fn narrow_quit_overlay_wraps_disclosures_and_pins_actions_while_scrolling() {
    for origin in [None, Some(ShellView::Recommend)] {
        let mut app = app_with_disclosures();
        app.router.set_overlay_origin(origin);
        app.set_viewport(crate::TerminalViewport::new(80, 18));
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(80, 18)).unwrap();
        terminal
            .draw(|frame| crate::renderer::render_app(frame, &app))
            .unwrap();
        let first = format!("{:?}", terminal.backend().buffer());
        assert!(first.contains("CONFIRM SESSION EXIT"));
        assert!(first.contains("y/Y exit"));
        assert!(first.contains("n/N/Esc stay"));
        let update = app.reduce_key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
        assert!(update.handled && update.effects.is_empty());
        terminal
            .draw(|frame| crate::renderer::render_app(frame, &app))
            .unwrap();
        let last = format!("{:?}", terminal.backend().buffer());
        assert!(
            last.contains("command draft"),
            "scroll={}\n{last}",
            app.router.quit_confirm_scroll()
        );
        assert!(last.contains("y/Y exit"));
        assert!(last.contains("n/N/Esc stay"));
        assert_ne!(first, last);
        let before_up = app.router.quit_confirm_scroll();
        app.reduce_key(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
        assert!(app.router.quit_confirm_scroll() < before_up);
        app.reduce_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
        assert_ne!(app.shell_view(), ShellView::QuitConfirm);
        assert_eq!(app.input(), "unsaved shell draft");
        assert_eq!(app.router.quit_confirm_scroll(), 0);
    }
}

#[test]
fn quit_actions_and_every_disclosure_are_reachable_at_constrained_sizes() {
    let mut app = app_with_disclosures();
    for width in [40, 60, 80, 120] {
        let mut text = String::new();
        for offset in 0..100 {
            app.router.set_quit_confirm_scroll(offset);
            let lines = quit_overlay_lines(&app, Rect::new(0, 0, width, 12));
            assert!(lines.len() <= 8);
            assert!(lines.iter().all(|line| line.width() <= width as usize));
            let page = lines
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            assert!(page.contains("y/Y exit"));
            assert!(page.contains("n/N/Esc stay"));
            text.push_str(&page);
        }
        assert_every_disclosure_seen(&app, &text);
    }
}

mod viewport;
