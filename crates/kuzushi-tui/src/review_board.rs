//! `kuzushi review board FILE`: an interactive, read-only, offline terminal
//! viewer for review questions, outstanding requirements, coverage, spending
//! and explicitly declared dependencies (register rows KZ-25 and KZ-33).
//!
//! The board never opens a locator, writes a record, reads a clock, prices
//! usage or contacts a service. Every counter comes from
//! `kuzushi_core::review_inputs`; absent facts render as unknown or not
//! supplied rather than zero. See `docs/review-board.md`.
mod content;
mod document;
mod model;
mod state;
mod view;

#[cfg(test)]
mod tests;

pub use document::{
    parse_document, BoardDocument, ReviewRecord, REVIEW_BOARD_FORMAT, REVIEW_INPUTS_FORMAT,
};

use anyhow::{ensure, Context, Result};
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use model::BoardModel;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use state::{BoardState, Flow};
use std::io::{IsTerminal, Stdout};

/// Parse `document` (either `kuzushi.review-inputs/1` or
/// `kuzushi.review-board/1`) and show it until the user quits.
///
/// The document is validated before the terminal is touched, so a bad file
/// fails with a plain error and leaves the screen unchanged.
pub fn run(document: &[u8]) -> Result<()> {
    let board = Board::from_bytes(document)?;
    ensure!(
        std::io::stdout().is_terminal() && std::io::stdin().is_terminal(),
        "The review board needs an interactive terminal"
    );
    let interrupt = crate::app::TerminalInterrupt::install()?;
    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(std::io::stdout()))
        .context("Could not start the terminal")?;
    board.event_loop(&mut terminal, &interrupt)
}

/// A loaded board and its navigation state. Separated from the terminal so
/// tests can drive it with `TestBackend` and synthetic keys.
struct Board {
    model: BoardModel,
    state: BoardState,
}

impl Board {
    fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let document = document::load(bytes)?;
        Ok(Self {
            model: BoardModel::build(document),
            state: BoardState::default(),
        })
    }

    fn draw(&self, frame: &mut ratatui::Frame) {
        view::render(frame, &self.model, &self.state);
    }

    fn key(&mut self, key: event::KeyEvent) -> Flow {
        let rows = view::row_count(&self.model, &self.state);
        let flow = self.state.handle_key(key, &self.model, rows);
        let rows = view::row_count(&self.model, &self.state);
        self.state.clamp(rows);
        flow
    }

    fn event_loop(
        mut self,
        terminal: &mut Terminal<CrosstermBackend<Stdout>>,
        interrupt: &crate::app::TerminalInterrupt,
    ) -> Result<()> {
        loop {
            terminal
                .draw(|frame| self.draw(frame))
                .context("Could not draw the review board")?;
            loop {
                ensure!(!interrupt.requested(), "Review board interrupted");
                if event::poll(std::time::Duration::from_millis(80))? {
                    break;
                }
            }
            match event::read().context("Could not read terminal input")? {
                Event::Key(key) => {
                    if self.key(key) == Flow::Quit {
                        return Ok(());
                    }
                }
                // Resize and other events just redraw.
                _ => {}
            }
        }
    }
}

/// Restores the terminal on every exit path, including errors.
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        enable_raw_mode().context("Could not enable raw mode")?;
        if let Err(error) = execute!(
            std::io::stdout(),
            EnterAlternateScreen,
            event::EnableBracketedPaste
        ) {
            let _ = disable_raw_mode();
            return Err(error).context("Could not open the alternate screen");
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(
            std::io::stdout(),
            event::DisableBracketedPaste,
            crossterm::cursor::Show,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
    }
}
