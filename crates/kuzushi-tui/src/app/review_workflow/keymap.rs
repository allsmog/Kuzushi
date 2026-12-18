//! One resolved keymap for the Review workflow. Dispatch and the footer
//! both read this table, so a remapped chord changes what is shown and
//! what runs together. Each (mode, chord) pair has exactly one owner.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ReviewMode {
    Queue,
    Detail,
    Reader,
    Filter,
    Editor,
    Preview,
}

impl ReviewMode {
    pub(crate) fn label(self) -> &'static str {
        match self {
            ReviewMode::Queue => "QUEUE",
            ReviewMode::Detail => "DETAIL",
            ReviewMode::Reader => "READER",
            ReviewMode::Filter => "FILTER",
            ReviewMode::Editor => "EDIT",
            ReviewMode::Preview => "PREVIEW",
        }
    }

    /// Modes whose printable keys are text, never commands.
    pub(crate) fn owns_text(self) -> bool {
        matches!(self, ReviewMode::Filter | ReviewMode::Editor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ReviewAction {
    MoveUp,
    MoveDown,
    PageUp,
    PageDown,
    Inspect,
    Back,
    OpenFilter,
    ApplyFilter,
    ResetFilter,
    StartDraft,
    DiscardDraft,
    CycleVerdict,
    Preview,
    EditDraft,
    /// Show recorded changes that arrived in the background. Only this
    /// action replaces the displayed cases while the overlay is open.
    Refresh,
}

impl ReviewAction {
    /// Only movement may repeat; a held key never opens, saves or previews.
    pub(crate) fn repeatable(self) -> bool {
        matches!(
            self,
            ReviewAction::MoveUp
                | ReviewAction::MoveDown
                | ReviewAction::PageUp
                | ReviewAction::PageDown
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct ReviewChord {
    pub(crate) code: KeyCode,
    pub(crate) modifiers: KeyModifiers,
}

impl ReviewChord {
    pub(crate) const fn plain(code: KeyCode) -> Self {
        Self {
            code,
            modifiers: KeyModifiers::NONE,
        }
    }

    pub(crate) const fn ctrl(c: char) -> Self {
        Self {
            code: KeyCode::Char(c),
            modifiers: KeyModifiers::CONTROL,
        }
    }

    /// Shift is implied by an uppercase character, so it is not part of
    /// a character chord's identity.
    pub(crate) fn from_event(event: &KeyEvent) -> Self {
        let mut modifiers = event.modifiers;
        if matches!(event.code, KeyCode::Char(_)) {
            modifiers.remove(KeyModifiers::SHIFT);
        }
        Self {
            code: event.code,
            modifiers,
        }
    }

    fn is_printable(&self) -> bool {
        matches!(self.code, KeyCode::Char(_)) && self.modifiers.is_empty()
    }

    pub(crate) fn label(&self) -> String {
        let key = code_label(self.code);
        if self.modifiers.contains(KeyModifiers::CONTROL) {
            return format!("Ctrl+{}", key.to_uppercase());
        }
        key
    }
}

fn code_label(code: KeyCode) -> String {
    match code {
        KeyCode::Char(c) => c.to_string(),
        KeyCode::Enter => "Enter".into(),
        KeyCode::Esc => "Esc".into(),
        KeyCode::Tab => "Tab".into(),
        KeyCode::PageUp => "PgUp".into(),
        KeyCode::PageDown => "PgDn".into(),
        KeyCode::Up => "↑".into(),
        KeyCode::Down => "↓".into(),
        KeyCode::F(number) => format!("F{number}"),
        other => format!("{other:?}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewBinding {
    pub(crate) mode: ReviewMode,
    pub(crate) action: ReviewAction,
    pub(crate) chord: ReviewChord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KeymapError {
    /// Another action in the same mode already owns the chord.
    Collision {
        mode: ReviewMode,
        owner: ReviewAction,
    },
    /// A bare printable key would be typed as text in this mode.
    PrintableInTextMode { mode: ReviewMode },
    /// The action is not available in the named mode.
    NotBound {
        mode: ReviewMode,
        action: ReviewAction,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReviewKeymap {
    bindings: Vec<ReviewBinding>,
}

impl Default for ReviewKeymap {
    fn default() -> Self {
        Self {
            bindings: default_bindings(),
        }
    }
}

impl ReviewKeymap {
    pub(crate) fn resolve(&self, mode: ReviewMode, event: &KeyEvent) -> Option<ReviewAction> {
        let chord = ReviewChord::from_event(event);
        self.bindings
            .iter()
            .find(|binding| binding.mode == mode && binding.chord == chord)
            .map(|binding| binding.action)
    }

    /// First chord bound to `action` in `mode`; the footer shows this one.
    pub(crate) fn chord_for(&self, mode: ReviewMode, action: ReviewAction) -> Option<ReviewChord> {
        self.bindings
            .iter()
            .find(|binding| binding.mode == mode && binding.action == action)
            .map(|binding| binding.chord)
    }

    /// A deliberately small override vocabulary for rehearsal. Navigation,
    /// cancel and interrupt keys always retain their current owners.
    pub(crate) fn configure(&mut self, action: &str, values: &[String]) -> Result<(), String> {
        use ReviewAction as A;
        use ReviewMode as M;
        let (which, modes): (_, &[M]) = match action {
            "preview" => (A::Preview, &[M::Editor]),
            "filter" => (A::OpenFilter, &[M::Queue]),
            "draft" => (A::StartDraft, &[M::Detail]),
            "refresh" => (
                A::Refresh,
                &[M::Queue, M::Detail, M::Reader, M::Editor, M::Preview],
            ),
            _ => return Err("Unknown review_rehearsal action".into()),
        };
        let [value] = values else {
            return Err("Choose one rehearsal shortcut, F4 through F7".into());
        };
        let number = match value.to_ascii_lowercase().as_str() {
            "f4" => 4,
            "f5" => 5,
            "f6" => 6,
            "f7" => 7,
            _ => return Err("Rehearsal shortcuts accept F4 through F7".into()),
        };
        for &mode in modes {
            self.remap(mode, which, ReviewChord::plain(KeyCode::F(number)))
                .map_err(|_| "Conflicting rehearsal shortcuts".to_owned())?;
        }
        Ok(())
    }

    /// Replace every chord for `action` in `mode` with `chord`.
    pub(crate) fn remap(
        &mut self,
        mode: ReviewMode,
        action: ReviewAction,
        chord: ReviewChord,
    ) -> Result<(), KeymapError> {
        self.check_remap(mode, action, chord)?;
        self.bindings
            .retain(|binding| !(binding.mode == mode && binding.action == action));
        self.bindings.push(ReviewBinding {
            mode,
            action,
            chord,
        });
        Ok(())
    }

    fn check_remap(
        &self,
        mode: ReviewMode,
        action: ReviewAction,
        chord: ReviewChord,
    ) -> Result<(), KeymapError> {
        if self.chord_for(mode, action).is_none() {
            return Err(KeymapError::NotBound { mode, action });
        }
        if mode.owns_text() && chord.is_printable() {
            return Err(KeymapError::PrintableInTextMode { mode });
        }
        let owner = self.bindings.iter().find(|binding| {
            binding.mode == mode && binding.chord == chord && binding.action != action
        });
        match owner {
            Some(owner) => Err(KeymapError::Collision {
                mode,
                owner: owner.action,
            }),
            None => Ok(()),
        }
    }

    /// Every (mode, chord) pair has one owner.
    #[cfg(test)]
    pub(crate) fn collisions(&self) -> Vec<(ReviewMode, ReviewChord)> {
        let mut seen = std::collections::HashMap::new();
        let mut collisions = Vec::new();
        for binding in &self.bindings {
            let key = (binding.mode, binding.chord);
            if seen
                .insert(key, binding.action)
                .is_some_and(|prior| prior != binding.action)
            {
                collisions.push(key);
            }
        }
        collisions
    }
}

fn default_bindings() -> Vec<ReviewBinding> {
    use ReviewAction as A;
    use ReviewMode as M;
    let mut bindings = Vec::new();
    for mode in [M::Queue, M::Detail, M::Reader] {
        push_movement(&mut bindings, mode);
    }
    // Refresh is a control chord, so it is safe in the draft editor too.
    // The filter field is left out: it is a short-lived text prompt.
    for mode in [M::Queue, M::Detail, M::Reader, M::Editor, M::Preview] {
        bindings.push(ReviewBinding {
            mode,
            action: A::Refresh,
            chord: ReviewChord::ctrl('l'),
        });
    }
    let table = [
        (M::Queue, A::Inspect, ReviewChord::plain(KeyCode::Enter)),
        (M::Queue, A::OpenFilter, ReviewChord::ctrl('f')),
        (M::Queue, A::ResetFilter, ReviewChord::ctrl('r')),
        (M::Detail, A::Inspect, ReviewChord::plain(KeyCode::Enter)),
        (M::Detail, A::Back, ReviewChord::plain(KeyCode::Esc)),
        (
            M::Detail,
            A::StartDraft,
            ReviewChord::plain(KeyCode::Char('a')),
        ),
        (
            M::Detail,
            A::DiscardDraft,
            ReviewChord::plain(KeyCode::Char('X')),
        ),
        (M::Reader, A::Back, ReviewChord::plain(KeyCode::Esc)),
        (
            M::Filter,
            A::ApplyFilter,
            ReviewChord::plain(KeyCode::Enter),
        ),
        (M::Filter, A::Back, ReviewChord::plain(KeyCode::Esc)),
        (M::Editor, A::Preview, ReviewChord::ctrl('p')),
        (M::Editor, A::CycleVerdict, ReviewChord::plain(KeyCode::Tab)),
        (M::Editor, A::Back, ReviewChord::plain(KeyCode::Esc)),
        (
            M::Preview,
            A::EditDraft,
            ReviewChord::plain(KeyCode::Char('e')),
        ),
        (M::Preview, A::Back, ReviewChord::plain(KeyCode::Esc)),
    ];
    bindings.extend(
        table
            .into_iter()
            .map(|(mode, action, chord)| ReviewBinding {
                mode,
                action,
                chord,
            }),
    );
    bindings
}

fn push_movement(bindings: &mut Vec<ReviewBinding>, mode: ReviewMode) {
    let moves = [
        (ReviewAction::MoveUp, KeyCode::Up),
        (ReviewAction::MoveUp, KeyCode::Char('k')),
        (ReviewAction::MoveDown, KeyCode::Down),
        (ReviewAction::MoveDown, KeyCode::Char('j')),
        (ReviewAction::PageUp, KeyCode::PageUp),
        (ReviewAction::PageDown, KeyCode::PageDown),
    ];
    bindings.extend(moves.into_iter().map(|(action, code)| ReviewBinding {
        mode,
        action,
        chord: ReviewChord::plain(code),
    }));
}
