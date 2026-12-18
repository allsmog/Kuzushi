//! Ratatui rendering for the board. Pure: draws `TabContent` into a frame.
use super::content::{headline, safe, tab_content, TabContent};
use super::model::BoardModel;
use super::state::{BoardState, Tab};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::Frame;

pub const MIN_WIDTH: u16 = 40;
pub const MIN_HEIGHT: u16 = 10;
/// At or above this width the selected row's detail is shown beside the list.
pub const DETAIL_WIDTH: u16 = 110;

pub const KEY_HINTS: &str =
    "1-5/Tab switch  j/k move  c component  o owner  x change  r reset  ? help  q quit";

pub fn render(frame: &mut Frame, model: &BoardModel, state: &BoardState) {
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let message = format!(
            "Terminal too small for the review board. Need {MIN_WIDTH}x{MIN_HEIGHT}. Press q to quit."
        );
        frame.render_widget(Paragraph::new(message).wrap(Wrap { trim: true }), area);
        return;
    }
    let content = tab_content(model, state);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);
    render_header(frame, model, chunks[0]);
    render_tabs(frame, state.tab, chunks[1]);
    render_body(frame, &content, state, chunks[2]);
    frame.render_widget(Paragraph::new(KEY_HINTS), chunks[3]);
    if state.help {
        render_help(frame, area);
    }
}

fn render_header(frame: &mut Frame, model: &BoardModel, area: Rect) {
    let lines = vec![
        Line::from(Span::styled(
            format!("Review board (read-only, offline)  {}", safe(&model.format)),
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(headline(model)),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_tabs(frame: &mut Frame, current: Tab, area: Rect) {
    let mut spans = Vec::new();
    for (index, tab) in Tab::ALL.iter().enumerate() {
        let text = format!(" {} {} ", index + 1, tab.title());
        let style = if *tab == current {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
        };
        spans.push(Span::styled(text, style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_body(frame: &mut Frame, content: &TabContent, state: &BoardState, area: Rect) {
    let show_detail = area.width >= DETAIL_WIDTH && !content.detail.is_empty();
    let (list_area, detail_area) = if show_detail {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(area);
        (split[0], Some(split[1]))
    } else {
        (area, None)
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .title(state.tab.title());
    let inner = block.inner(list_area);
    frame.render_widget(block, list_area);
    let summary_height = (content.summary.len() as u16).min(inner.height.saturating_sub(1));
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(summary_height), Constraint::Min(1)])
        .split(inner);
    let summary = content
        .summary
        .iter()
        .map(|line| Line::from(line.as_str()))
        .collect::<Vec<_>>();
    frame.render_widget(Paragraph::new(summary), parts[0]);
    render_rows(frame, content, state.selected, parts[1]);
    if let Some(detail_area) = detail_area {
        let lines = content
            .detail
            .iter()
            .map(|line| Line::from(line.as_str()))
            .collect::<Vec<_>>();
        let detail = Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::ALL).title("Detail"));
        frame.render_widget(detail, detail_area);
    }
}

/// First visible row so the selection stays on screen.
pub fn window_start(selected: usize, height: usize) -> usize {
    if height == 0 {
        return 0;
    }
    selected.saturating_sub(height - 1)
}

fn render_rows(frame: &mut Frame, content: &TabContent, selected: usize, area: Rect) {
    if content.rows.is_empty() {
        frame.render_widget(
            Paragraph::new(content.empty.as_str()).wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let height = usize::from(area.height);
    let start = window_start(selected, height);
    let lines = content
        .rows
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(index, row)| {
            if index == selected {
                Line::from(Span::styled(
                    format!("> {row}"),
                    Style::default().add_modifier(Modifier::REVERSED),
                ))
            } else {
                Line::from(format!("  {row}"))
            }
        })
        .collect::<Vec<_>>();
    frame.render_widget(Paragraph::new(lines), area);
}

fn render_help(frame: &mut Frame, area: Rect) {
    let width = area.width.min(64);
    let height = area.height.min(14);
    let popup = Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    };
    let lines = vec![
        Line::from("Read-only view of supplied review facts."),
        Line::from("Nothing is recorded, fetched or executed."),
        Line::from(""),
        Line::from("1-5, Tab, Left/Right  switch tab"),
        Line::from("j/k, Up/Down, PgUp/PgDn, g/G  move"),
        Line::from("c  cycle component filter"),
        Line::from("o  cycle owner filter (ends with unknown)"),
        Line::from("x  cycle change filter"),
        Line::from("r  reset filters"),
        Line::from("q, Esc  quit. Any other key closes help."),
    ];
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(Block::default().borders(Borders::ALL).title("Help")),
        popup,
    );
}

/// Row count for the current tab, used to clamp navigation.
pub fn row_count(model: &BoardModel, state: &BoardState) -> usize {
    tab_content(model, state).rows.len()
}
