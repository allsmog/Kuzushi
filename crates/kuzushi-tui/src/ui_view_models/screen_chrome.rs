//! The status and footer rows that the overlay and system screens
//! (command palette, confirm, doctor, keymap, quit, theme, update) share.

use super::{cost_model, format_session_cost};
use crate::ShellApp;

/// The `KUZUSHI target … ctx … model … module … cost …` status row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScreenStatus {
    pub(crate) target: String,
    pub(crate) ctx: String,
    pub(crate) model: String,
    pub(crate) module: String,
    pub(crate) cost: String,
}

/// The stage, findings, keybind, and prompt rows below a screen body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScreenFooter {
    pub(crate) stage: String,
    pub(crate) findings: usize,
    pub(crate) keybinds: Vec<(String, String)>,
    pub(crate) prompt_module: Option<String>,
}

/// Status row for a screen that does not inspect the context snapshot.
pub(crate) fn screen_status(app: &ShellApp, module: &str) -> ScreenStatus {
    screen_status_with_context(app, module, "not built")
}

pub(crate) fn screen_status_with_context(app: &ShellApp, module: &str, ctx: &str) -> ScreenStatus {
    ScreenStatus {
        target: app
            .target()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "none".to_string()),
        ctx: ctx.to_string(),
        model: app
            .config()
            .model
            .clone()
            .unwrap_or_else(|| "unconfigured".to_string()),
        module: module.to_string(),
        cost: session_cost_cell(app),
    }
}

fn session_cost_cell(app: &ShellApp) -> String {
    cost_model(app)
        .budget_status
        .map(|status| status.cells[1].clone())
        .unwrap_or_else(|| format_session_cost(0.0))
}

pub(crate) fn screen_footer(
    app: &ShellApp,
    stage: impl Into<String>,
    keybinds: Vec<(String, String)>,
    prompt_module: Option<&str>,
) -> ScreenFooter {
    ScreenFooter {
        stage: stage.into(),
        findings: app.findings_total_count(),
        keybinds,
        prompt_module: prompt_module.map(str::to_string),
    }
}

pub(crate) fn keybinds(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(key, label)| (key.to_string(), label.to_string()))
        .collect()
}
