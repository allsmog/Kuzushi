//! Casual, non-committal "Saved lists" scratchpad for organizing findings during Review.
//!
//! Saved lists let an operator group findings into temporary scratch buckets
//! (for example `check-later` or `ssrf-chain`) before committing formal verdicts.
//! They never alter ledger truth, decisions, or SARIF/report exports.

use super::{push_wrapped, section_line};
use crate::renderer::shared::text::display_width;
use crate::renderer::theme;
use ratatui::prelude::Line;
use std::collections::BTreeMap;
use std::fmt;

pub(crate) const MAX_SAVED_LISTS: usize = 16;
pub(crate) const MAX_ENTRIES_PER_LIST: usize = 200;
pub(crate) const MAX_LIST_NAME_CHARS: usize = 64;
pub(crate) const SAVED_LISTS_HEADER: &str = "SAVED LISTS (scratch notes, not in reports)";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SavedListError {
    InvalidListName,
    InvalidFindingKey,
    TooManyLists,
    ListFull,
}

impl SavedListError {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::InvalidListName => "List name cannot be empty or contain control characters.",
            Self::InvalidFindingKey => {
                "Finding reference cannot be empty or contain control characters."
            }
            Self::TooManyLists => "Saved lists limit reached (maximum 16 lists).",
            Self::ListFull => "This saved list is full (maximum 200 findings).",
        }
    }
}

impl fmt::Display for SavedListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SavedListSummary {
    pub(crate) name: String,
    pub(crate) count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct ReviewSavedLists {
    lists: BTreeMap<String, Vec<String>>,
}

impl ReviewSavedLists {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    pub(crate) fn list_count(&self) -> usize {
        self.lists.len()
    }

    pub(crate) fn add_to_list(
        &mut self,
        list_name: &str,
        finding_key: &str,
    ) -> Result<bool, SavedListError> {
        let name = validate_list_name(list_name)?;
        let key = validate_finding_key(finding_key)?;
        if !self.lists.contains_key(&name) && self.lists.len() >= MAX_SAVED_LISTS {
            return Err(SavedListError::TooManyLists);
        }
        let entries = self.lists.entry(name).or_default();
        insert_unique_entry(entries, key)
    }

    pub(crate) fn remove_from_list(&mut self, list_name: &str, finding_key: &str) -> bool {
        let name = list_name.trim();
        let key = finding_key.trim();
        let Some(entries) = self.lists.get_mut(name) else {
            return false;
        };
        let before = entries.len();
        entries.retain(|existing| existing != key);
        let removed = entries.len() != before;
        if entries.is_empty() {
            self.lists.remove(name);
        }
        removed
    }

    pub(crate) fn lists_for_finding(&self, finding_key: &str) -> Vec<String> {
        let key = finding_key.trim();
        self.lists
            .iter()
            .filter(|(_, entries)| entries.iter().any(|entry| entry == key))
            .map(|(name, _)| name.clone())
            .collect()
    }

    pub(crate) fn entries_in_list(&self, list_name: &str) -> &[String] {
        self.lists
            .get(list_name.trim())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub(crate) fn summaries(&self) -> Vec<SavedListSummary> {
        self.lists
            .iter()
            .map(|(name, entries)| SavedListSummary {
                name: name.clone(),
                count: entries.len(),
            })
            .collect()
    }

    pub(crate) fn render_saved_lists_lines(&self, width: usize) -> Vec<Line<'static>> {
        let budget = width.max(16);
        let mut lines = Vec::new();
        push_saved_lists_header(&mut lines, budget);
        if self.lists.is_empty() {
            push_wrapped(
                &mut lines,
                "No saved lists yet. Press [l] to group findings while reviewing.",
                budget,
                "  ",
                theme::muted(),
            );
            return lines;
        }
        push_saved_list_rows(&mut lines, &self.summaries(), budget);
        push_wrapped(
            &mut lines,
            "Scratchpad only — saved lists never change decisions or reports.",
            budget,
            "  ",
            theme::muted(),
        );
        lines
    }
}

fn validate_list_name(raw: &str) -> Result<String, SavedListError> {
    if raw.chars().any(char::is_control) {
        return Err(SavedListError::InvalidListName);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_LIST_NAME_CHARS {
        return Err(SavedListError::InvalidListName);
    }
    Ok(trimmed.to_string())
}

fn validate_finding_key(raw: &str) -> Result<String, SavedListError> {
    if raw.chars().any(char::is_control) {
        return Err(SavedListError::InvalidFindingKey);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(SavedListError::InvalidFindingKey);
    }
    Ok(trimmed.to_string())
}

fn insert_unique_entry(entries: &mut Vec<String>, key: String) -> Result<bool, SavedListError> {
    if entries.iter().any(|existing| existing == &key) {
        return Ok(false);
    }
    if entries.len() >= MAX_ENTRIES_PER_LIST {
        return Err(SavedListError::ListFull);
    }
    entries.push(key);
    Ok(true)
}

fn push_saved_lists_header(lines: &mut Vec<Line<'static>>, width: usize) {
    let decorated_width = display_width(SAVED_LISTS_HEADER) + 6;
    if decorated_width <= width {
        lines.push(section_line(SAVED_LISTS_HEADER));
        return;
    }
    push_wrapped(lines, SAVED_LISTS_HEADER, width, "", theme::label());
}

fn push_saved_list_rows(
    lines: &mut Vec<Line<'static>>,
    summaries: &[SavedListSummary],
    width: usize,
) {
    for summary in summaries {
        let noun = if summary.count == 1 {
            "finding"
        } else {
            "findings"
        };
        let row = format!("• {} ({} {noun})", summary.name, summary.count);
        push_wrapped(lines, &row, width, "  ", theme::primary());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines_text(lines: &[Line<'static>]) -> String {
        lines
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn add_remove_dedup_and_lookup_work_across_lists() {
        let mut lists = ReviewSavedLists::new();
        assert!(lists.is_empty());

        assert_eq!(lists.add_to_list("check-later", "F-0001"), Ok(true));
        // Duplicate entry is a no-op returning Ok(false).
        assert_eq!(lists.add_to_list("check-later", "F-0001"), Ok(false));
        assert_eq!(lists.add_to_list("ssrf-chain", "F-0001"), Ok(true));
        assert_eq!(lists.add_to_list("ssrf-chain", "fp3_abcd1234"), Ok(true));

        assert_eq!(
            lists.lists_for_finding("F-0001"),
            vec!["check-later".to_string(), "ssrf-chain".to_string()]
        );
        assert_eq!(
            lists.summaries(),
            vec![
                SavedListSummary {
                    name: "check-later".to_string(),
                    count: 1,
                },
                SavedListSummary {
                    name: "ssrf-chain".to_string(),
                    count: 2,
                },
            ]
        );
        assert_eq!(
            lists.entries_in_list("ssrf-chain"),
            &["F-0001", "fp3_abcd1234"]
        );

        // Removing the last entry drops the empty list cleanly.
        assert!(lists.remove_from_list("check-later", "F-0001"));
        assert!(!lists.remove_from_list("check-later", "F-0001"));
        assert_eq!(lists.list_count(), 1);
        assert_eq!(
            lists.lists_for_finding("F-0001"),
            vec!["ssrf-chain".to_string()]
        );
    }

    #[test]
    fn rejects_empty_and_control_char_names_and_keys() {
        let mut lists = ReviewSavedLists::new();

        for invalid in ["", "   ", "bad\nname", "bad\tname", "bad\0name", "\r"] {
            assert_eq!(
                lists.add_to_list(invalid, "F-0001"),
                Err(SavedListError::InvalidListName),
                "list name: {invalid:?}"
            );
            assert_eq!(
                lists.add_to_list("valid-list", invalid),
                Err(SavedListError::InvalidFindingKey),
                "finding key: {invalid:?}"
            );
        }

        let too_long = "a".repeat(MAX_LIST_NAME_CHARS + 1);
        assert_eq!(
            lists.add_to_list(&too_long, "F-0001"),
            Err(SavedListError::InvalidListName)
        );
    }

    #[test]
    fn enforces_max_lists_and_max_entries_per_list_bounds() {
        let mut lists = ReviewSavedLists::new();
        for idx in 0..MAX_SAVED_LISTS {
            assert_eq!(
                lists.add_to_list(&format!("list-{idx:02}"), "F-0001"),
                Ok(true)
            );
        }
        assert_eq!(
            lists.add_to_list("list-overflow", "F-0001"),
            Err(SavedListError::TooManyLists)
        );

        let mut single = ReviewSavedLists::new();
        for idx in 0..MAX_ENTRIES_PER_LIST {
            assert_eq!(
                single.add_to_list("check-later", &format!("F-{idx:04}")),
                Ok(true)
            );
        }
        // Re-adding an already-present item still succeeds cleanly as a no-op.
        assert_eq!(single.add_to_list("check-later", "F-0000"), Ok(false));
        assert_eq!(
            single.add_to_list("check-later", "F-overflow"),
            Err(SavedListError::ListFull)
        );
    }

    #[test]
    fn renders_scratch_note_label_at_every_width_without_overflow() {
        let mut lists = ReviewSavedLists::new();
        for width in [40, 60, 80, 120] {
            let empty_lines = lists.render_saved_lists_lines(width);
            assert!(empty_lines.iter().all(|line| line.width() <= width));
            let empty_words = lines_text(&empty_lines)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                empty_words.contains(SAVED_LISTS_HEADER),
                "{width}: {empty_words}"
            );
        }

        lists.add_to_list("check-later", "F-0001").expect("add");
        lists.add_to_list("ssrf-chain", "F-0001").expect("add");
        lists.add_to_list("ssrf-chain", "F-0002").expect("add");

        for width in [40, 60, 80, 120] {
            let lines = lists.render_saved_lists_lines(width);
            for line in &lines {
                assert!(
                    line.width() <= width,
                    "width {width} exceeded by {:?} ({})",
                    line.to_string(),
                    line.width()
                );
            }
            let text = lines_text(&lines);
            let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(words.contains(SAVED_LISTS_HEADER), "{width}: {words}");
            assert!(
                words.contains("check-later (1 finding)"),
                "{width}: {words}"
            );
            assert!(
                words.contains("ssrf-chain (2 findings)"),
                "{width}: {words}"
            );
            assert!(words.contains("never change decisions or reports"));
            for banned in ["TP", "FP", "Jury", "Pile", "BUGS:"] {
                assert!(!text.contains(banned), "jargon {banned} in: {text}");
            }
        }
    }
}
