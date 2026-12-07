//! Renders the shared status and footer rows of the overlay and system
//! screens from `ui_view_models::{ScreenStatus, ScreenFooter}`.

use super::*;
use crate::ui_view_models::{ScreenFooter, ScreenStatus};

pub(crate) fn screen_status_line(status: &ScreenStatus) -> Line<'static> {
    Line::raw(format!(
        " KUZUSHI  target {}  ctx ✓ {}  model {}  module {}  cost {}",
        status.target, status.ctx, status.model, status.module, status.cost
    ))
}

pub(crate) fn screen_footer_stage_line(width: usize, footer: &ScreenFooter) -> String {
    let left = format!(" stage {} · routing direct", footer.stage);
    let right = format!("Ctrl+C quit · findings {}", footer.findings);
    let gap = width
        .saturating_sub(display_width(&left) + display_width(&right))
        .saturating_sub(1);
    format!("{left}{}{right}", " ".repeat(gap))
}

pub(crate) fn screen_footer_keybind_line(footer: &ScreenFooter) -> String {
    let body = footer
        .keybinds
        .iter()
        .map(|(key, label)| format!("{key} {label}"))
        .collect::<Vec<_>>()
        .join("   ");
    format!(" {body}")
}

pub(crate) fn screen_prompt_line(footer: &ScreenFooter) -> String {
    match footer.prompt_module.as_deref() {
        Some(module) => format!(" kuzushi ({module})>"),
        None => " kuzushi>".to_string(),
    }
}
