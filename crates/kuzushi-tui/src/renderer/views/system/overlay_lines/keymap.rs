use super::super::{
    screen_footer_keybind_line, screen_footer_stage_line, screen_prompt_line, screen_status_line,
};
use super::{blank, raw};
use crate::ui_view_models::{keymap_model, KeymapModel};
use crate::{KeymapBindingRow, KeymapSection, ShellApp};
use ratatui::layout::Rect;
use ratatui::text::Line;

pub(crate) fn keymap_lines(app: &ShellApp, area: Rect) -> Vec<Line<'static>> {
    keymap_model_lines(keymap_model(app), area.width as usize)
}

fn keymap_model_lines(model: KeymapModel, width: usize) -> Vec<Line<'static>> {
    let mut lines = vec![
        screen_status_line(&model.status),
        raw("─".repeat(width)),
        blank(),
        raw(format!(" {}  ●  /help or ?", model.event_time)),
        blank(),
    ];
    push_keymap_sections(&mut lines, width, model.sections);
    lines.push(blank());
    lines.push(raw(format!("   {}", model.note)));
    lines.push(blank());
    lines.push(raw("─".repeat(width)));
    lines.push(raw(screen_footer_stage_line(width, &model.footer)));
    lines.push(raw(screen_footer_keybind_line(&model.footer)));
    lines.push(raw(screen_prompt_line(&model.footer)));
    lines
}

fn push_keymap_sections(
    lines: &mut Vec<Line<'static>>,
    width: usize,
    sections: Vec<KeymapSection>,
) {
    for (index, section) in sections.into_iter().enumerate() {
        if index > 0 {
            lines.push(blank());
        }
        lines.push(keymap_section_divider(width, &section.name, &section.blurb));
        lines.extend(
            section
                .rows
                .into_iter()
                .flat_map(|row| keymap_binding_lines(row, width)),
        );
    }
}

fn keymap_section_divider(width: usize, name: &str, blurb: &str) -> Line<'static> {
    let prefix = format!(" ── {name} {blurb} ");
    let fill = width
        .saturating_sub(prefix.chars().count())
        .saturating_sub(1);
    raw(format!("{prefix}{}", "─".repeat(fill.max(1))))
}

fn keymap_binding_lines(row: KeymapBindingRow, width: usize) -> Vec<Line<'static>> {
    let text = if width < 60 {
        format!(" {} · {}", row.keys, row.action)
    } else {
        format!(" {:<18} {}", row.keys, row.action)
    };
    crate::renderer::shared::text::wrap_document_lines(
        vec![raw(text)],
        width.min(u16::MAX as usize) as u16,
    )
}
