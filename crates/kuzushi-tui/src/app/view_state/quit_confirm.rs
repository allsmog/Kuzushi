#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuitConfirmSection {
    pub title: String,
    pub rows: Vec<String>,
}

impl QuitConfirmSection {
    pub fn new(title: impl Into<String>, rows: Vec<String>) -> Self {
        Self {
            title: title.into(),
            rows,
        }
    }
}
