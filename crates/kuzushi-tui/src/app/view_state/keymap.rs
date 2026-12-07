#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeymapSection {
    pub name: String,
    pub blurb: String,
    pub rows: Vec<KeymapBindingRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeymapBindingRow {
    pub keys: String,
    pub action: String,
}

impl KeymapSection {
    pub fn new(
        name: impl Into<String>,
        blurb: impl Into<String>,
        rows: Vec<KeymapBindingRow>,
    ) -> Self {
        Self {
            name: name.into(),
            blurb: blurb.into(),
            rows,
        }
    }
}

impl KeymapBindingRow {
    pub fn new(keys: impl Into<String>, action: impl Into<String>) -> Self {
        Self {
            keys: keys.into(),
            action: action.into(),
        }
    }
}
