//! Navigation and filter state. Keys only move the view; nothing is written.
use super::model::{next_change, next_component, next_owner, BoardModel};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use kuzushi_core::review_inputs::{DependencyFilter, OwnerFilter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Questions,
    Outstanding,
    Coverage,
    Spending,
    Dependencies,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Tab::Questions,
        Tab::Outstanding,
        Tab::Coverage,
        Tab::Spending,
        Tab::Dependencies,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Questions => "Questions",
            Tab::Outstanding => "Outstanding",
            Tab::Coverage => "Coverage",
            Tab::Spending => "Spending",
            Tab::Dependencies => "Dependencies",
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|tab| *tab == self).unwrap_or(0)
    }

    fn offset(self, delta: isize) -> Tab {
        let len = Tab::ALL.len() as isize;
        let next = (self.index() as isize + delta).rem_euclid(len) as usize;
        Tab::ALL.get(next).copied().unwrap_or(Tab::Questions)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Quit,
}

#[derive(Debug, Clone)]
pub struct BoardState {
    pub tab: Tab,
    pub selected: usize,
    pub filter: DependencyFilter,
    pub help: bool,
}

impl Default for BoardState {
    fn default() -> Self {
        Self {
            tab: Tab::Questions,
            selected: 0,
            filter: DependencyFilter::default(),
            help: false,
        }
    }
}

const PAGE: usize = 10;

impl BoardState {
    /// Apply one key. `rows` is the row count of the current tab so the
    /// selection stays in range.
    pub fn handle_key(&mut self, key: KeyEvent, model: &BoardModel, rows: usize) -> Flow {
        if key.kind != KeyEventKind::Press {
            return Flow::Continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Flow::Quit;
        }
        if self.help {
            // Any key closes help; quit keys still quit.
            self.help = false;
            return match key.code {
                KeyCode::Char('q') => Flow::Quit,
                _ => Flow::Continue,
            };
        }
        let last = rows.saturating_sub(1);
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Flow::Quit,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => self.switch(self.tab.offset(1)),
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.switch(self.tab.offset(-1))
            }
            KeyCode::Char(digit @ '1'..='5') => {
                let index = (digit as usize).saturating_sub('1' as usize);
                if let Some(tab) = Tab::ALL.get(index) {
                    self.switch(*tab);
                }
            }
            KeyCode::Down | KeyCode::Char('j') => self.selected = (self.selected + 1).min(last),
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::PageDown => self.selected = (self.selected + PAGE).min(last),
            KeyCode::PageUp => self.selected = self.selected.saturating_sub(PAGE),
            KeyCode::Home | KeyCode::Char('g') => self.selected = 0,
            KeyCode::End | KeyCode::Char('G') => self.selected = last,
            KeyCode::Char('c') => {
                self.filter.component = next_component(&self.filter.component, &model.components);
                self.focus_dependencies();
            }
            KeyCode::Char('o') => {
                self.filter.owner = next_owner(&self.filter.owner, &model.owners);
                self.focus_dependencies();
            }
            KeyCode::Char('x') => {
                self.filter.change = next_change(self.filter.change);
                self.focus_dependencies();
            }
            KeyCode::Char('r') => {
                self.filter = DependencyFilter::default();
                self.focus_dependencies();
            }
            _ => {}
        }
        Flow::Continue
    }

    fn switch(&mut self, tab: Tab) {
        if self.tab != tab {
            self.tab = tab;
            self.selected = 0;
        }
    }

    /// Filter keys always act on the dependency list and show it.
    fn focus_dependencies(&mut self) {
        self.tab = Tab::Dependencies;
        self.selected = 0;
    }

    pub fn clamp(&mut self, rows: usize) {
        self.selected = self.selected.min(rows.saturating_sub(1));
    }

    pub fn owner_label(&self) -> String {
        match &self.filter.owner {
            OwnerFilter::Any => "any".to_owned(),
            OwnerFilter::Owner(owner) => owner.clone(),
            OwnerFilter::Unknown => "unknown ownership".to_owned(),
        }
    }
}
