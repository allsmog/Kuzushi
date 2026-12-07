#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemePaletteRow {
    pub name: String,
    pub background: String,
    pub foreground: String,
    pub accent: String,
    pub severity: String,
    pub blurb: String,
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
