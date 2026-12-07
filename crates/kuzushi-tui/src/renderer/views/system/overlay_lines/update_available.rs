use super::super::{
    screen_footer_keybind_line, screen_footer_stage_line, screen_prompt_line, screen_status_line,
};
use super::raw;
use crate::ui_view_models::{update_available_model, UpdateAvailableModel};
use crate::ShellApp;
use ratatui::layout::Rect;
use ratatui::text::Line;

pub(crate) fn update_available_lines(app: &ShellApp, area: Rect) -> Vec<Line<'static>> {
    update_available_model_lines(update_available_model(app), area.width as usize)
}

fn update_available_model_lines(model: UpdateAvailableModel, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![screen_status_line(&model.status), raw("─".repeat(width))];
    lines.push(raw(String::new()));
    lines.extend(model.body_rows.into_iter().map(raw));
    lines.push(raw(String::new()));
    lines.push(raw("─".repeat(width)));
    lines.push(raw(screen_footer_stage_line(width, &model.footer)));
    lines.push(raw(screen_footer_keybind_line(&model.footer)));
    lines.push(raw(screen_prompt_line(&model.footer)));
    lines
}
