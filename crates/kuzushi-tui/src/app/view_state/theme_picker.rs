#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemePickerStatus {
    pub target: String,
    pub ctx: String,
    pub model: String,
    pub module: String,
    pub cost: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemePaletteRow {
    pub name: String,
    pub background: String,
    pub foreground: String,
    pub accent: String,
    pub severity: String,
    pub blurb: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemePickerFooter {
    pub stage: String,
    pub findings: usize,
    pub keybinds: Vec<(String, String)>,
    pub prompt_module: String,
}

impl ThemePaletteRow {
    pub fn new(
        name: impl Into<String>,
        background: impl Into<String>,
        foreground: impl Into<String>,
        accent: impl Into<String>,
        severity: impl Into<String>,
        blurb: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            background: background.into(),
            foreground: foreground.into(),
            accent: accent.into(),
            severity: severity.into(),
            blurb: blurb.into(),
        }
    }
}
