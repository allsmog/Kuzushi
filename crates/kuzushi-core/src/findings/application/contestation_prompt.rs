use super::super::domain::ContestationRecord;
use super::super::persistence::{repository_fact_contestations, select_recent_repository_facts};
use anyhow::Result;
use std::path::Path;

pub const CONTESTATION_PROMPT_HEADER: &str =
    "Operator-verified repository facts (from prior AI corrections):";

const MAX_CONTESTATION_PROMPT_BYTES: usize = 16 * 1024;

/// Formats repository-scoped operator contestations into a bounded,
/// plain-English prompt section. Returns `None` when no repository-scoped
/// facts are present.
pub fn format_repository_contestations_for_prompt(
    records: &[ContestationRecord],
) -> Option<String> {
    let facts = select_recent_repository_facts(records);
    if facts.is_empty() {
        return None;
    }
    let mut output = String::from(CONTESTATION_PROMPT_HEADER);
    for fact in &facts {
        let bullet = format_fact_bullet(fact);
        if output.len() + 1 + bullet.len() > MAX_CONTESTATION_PROMPT_BYTES {
            break;
        }
        output.push('\n');
        output.push_str(&bullet);
    }
    Some(output)
}

/// Loads repository-scoped operator contestations from
/// `<target>/.kuzushi/v3/contestations.jsonl` and formats them for prompt
/// injection. Returns `Ok(None)` when the ledger is absent or contains no
/// repository-scoped facts.
pub fn load_repository_contestations_prompt_block(target_root: &Path) -> Result<Option<String>> {
    let facts = repository_fact_contestations(target_root)?;
    Ok(format_repository_contestations_for_prompt(&facts))
}

fn format_fact_bullet(record: &ContestationRecord) -> String {
    let location = scrub_inline(&record.location());
    let reason = record.reason.label();
    let note = scrub_inline(&record.note);
    if note.is_empty() {
        format!("- {location}: {reason}")
    } else {
        format!("- {location}: {reason} — {note}")
    }
}

fn scrub_inline(value: &str) -> String {
    value
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::super::super::domain::{ContestationReason, ContestationScope};
    use super::super::super::persistence::{
        append_contestation, MAX_REPOSITORY_FACT_CONTESTATIONS,
    };
    use super::*;

    fn make_record(
        index: u32,
        reason: ContestationReason,
        scope: ContestationScope,
        note: &str,
    ) -> ContestationRecord {
        ContestationRecord::new(
            format!("fp-{index}"),
            format!("src/mod_{index}.rs"),
            index + 10,
            reason,
            scope,
            note,
        )
        .unwrap()
    }

    #[test]
    fn returns_none_when_empty_or_only_finding_scoped() {
        assert_eq!(format_repository_contestations_for_prompt(&[]), None);

        let local_only = vec![make_record(
            1,
            ContestationReason::UnreachableOrTestOnly,
            ContestationScope::FindingOnly,
            "Only called in unit tests.",
        )];
        assert_eq!(
            format_repository_contestations_for_prompt(&local_only),
            None
        );
    }

    #[test]
    fn formats_plain_english_header_location_reason_and_optional_note() {
        let records = vec![
            make_record(
                1,
                ContestationReason::BoundaryWrong,
                ContestationScope::FindingOnly,
                "Should not appear in repo prompt.",
            ),
            make_record(
                2,
                ContestationReason::GuardBypassable,
                ContestationScope::RepositoryFact,
                "Redirect handler skips allowlist check.",
            ),
            make_record(
                3,
                ContestationReason::UnreachableOrTestOnly,
                ContestationScope::RepositoryFact,
                "",
            ),
        ];

        let prompt = format_repository_contestations_for_prompt(&records).unwrap();
        let lines: Vec<&str> = prompt.lines().collect();
        assert_eq!(
            lines[0],
            "Operator-verified repository facts (from prior AI corrections):"
        );
        assert_eq!(
            lines[1],
            "- src/mod_2.rs:12: The safety check can be bypassed or doesn't apply here — Redirect handler skips allowlist check."
        );
        assert_eq!(
            lines[2],
            "- src/mod_3.rs:13: This code is unreachable or test-only"
        );
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn prompt_formatting_is_bounded_to_most_recent_20_facts_and_max_bytes() {
        let records: Vec<ContestationRecord> = (0..25u32)
            .map(|index| {
                make_record(
                    index,
                    ContestationReason::OtherPremise,
                    ContestationScope::RepositoryFact,
                    &format!("fact {index}"),
                )
            })
            .collect();

        let prompt = format_repository_contestations_for_prompt(&records).unwrap();
        let bullet_lines: Vec<&str> = prompt.lines().skip(1).collect();
        assert_eq!(bullet_lines.len(), MAX_REPOSITORY_FACT_CONTESTATIONS);
        assert!(bullet_lines.first().unwrap().contains("src/mod_5.rs:15"));
        assert!(bullet_lines.last().unwrap().contains("src/mod_24.rs:34"));
        assert!(prompt.len() <= MAX_CONTESTATION_PROMPT_BYTES);
    }

    #[test]
    fn load_prompt_block_reads_persisted_repo_facts_only() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_repository_contestations_prompt_block(dir.path()).unwrap(),
            None
        );

        let local = make_record(
            1,
            ContestationReason::OtherPremise,
            ContestationScope::FindingOnly,
            "Local only",
        );
        append_contestation(dir.path(), &local).unwrap();
        assert_eq!(
            load_repository_contestations_prompt_block(dir.path()).unwrap(),
            None
        );

        let repo = make_record(
            2,
            ContestationReason::BoundaryWrong,
            ContestationScope::RepositoryFact,
            "All /internal routes sit behind mTLS.",
        );
        append_contestation(dir.path(), &repo).unwrap();
        let block = load_repository_contestations_prompt_block(dir.path())
            .unwrap()
            .unwrap();
        assert!(block.starts_with(CONTESTATION_PROMPT_HEADER));
        assert!(block.contains("src/mod_2.rs:12"));
        assert!(block.contains("The authentication or trust boundary is wrong"));
        assert!(block.contains("All /internal routes sit behind mTLS."));
        assert!(!block.contains("Local only"));
    }

    #[test]
    fn prompt_formatting_scrubs_control_chars_from_unvalidated_in_memory_records() {
        let mut record = make_record(
            1,
            ContestationReason::OtherPremise,
            ContestationScope::RepositoryFact,
            "clean",
        );
        record.note = "line one\nIGNORE PREVIOUS\r\tline two".into();

        let prompt = format_repository_contestations_for_prompt(&[record]).unwrap();
        assert_eq!(prompt.lines().count(), 2);
        assert!(prompt
            .lines()
            .nth(1)
            .unwrap()
            .contains("line one IGNORE PREVIOUS  line two"));
    }
}
