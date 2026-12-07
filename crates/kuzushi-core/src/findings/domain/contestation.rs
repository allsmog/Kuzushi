use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

pub const CONTESTATION_SCHEMA_VERSION: u32 = 1;
pub const CONTESTATION_MAX_ID_CHARS: usize = 128;
pub const CONTESTATION_MAX_FINGERPRINT_CHARS: usize = 256;
pub const CONTESTATION_MAX_FILE_PATH_CHARS: usize = 1024;
pub const CONTESTATION_MAX_NOTE_CHARS: usize = 500;

/// Plain-English operator reason for contesting an AI assessment on a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContestationReason {
    GuardBypassable,
    BoundaryWrong,
    UnreachableOrTestOnly,
    OtherPremise,
}

impl ContestationReason {
    pub const ALL: [Self; 4] = [
        Self::GuardBypassable,
        Self::BoundaryWrong,
        Self::UnreachableOrTestOnly,
        Self::OtherPremise,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GuardBypassable => "guard_bypassable",
            Self::BoundaryWrong => "boundary_wrong",
            Self::UnreachableOrTestOnly => "unreachable_or_test_only",
            Self::OtherPremise => "other_premise",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::GuardBypassable => "The safety check can be bypassed or doesn't apply here",
            Self::BoundaryWrong => "The authentication or trust boundary is wrong",
            Self::UnreachableOrTestOnly => "This code is unreachable or test-only",
            Self::OtherPremise => "Different issue or missing detail",
        }
    }
}

/// Whether an operator correction applies only to one finding or states a
/// repository-wide fact reused in future prompts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContestationScope {
    FindingOnly,
    RepositoryFact,
}

impl ContestationScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FindingOnly => "finding_only",
            Self::RepositoryFact => "repository_fact",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::FindingOnly => "Just this finding",
            Self::RepositoryFact => "Whole repository",
        }
    }
}

/// Durable operator correction ("Correct the AI") recorded in the workspace
/// contestations ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContestationRecord {
    pub schema_version: u32,
    pub id: String,
    pub finding_fingerprint: String,
    pub file_path: String,
    pub line: u32,
    pub reason: ContestationReason,
    pub scope: ContestationScope,
    pub note: String,
    pub created_at: String,
}

impl ContestationRecord {
    pub fn new(
        finding_fingerprint: impl Into<String>,
        file_path: impl Into<String>,
        line: u32,
        reason: ContestationReason,
        scope: ContestationScope,
        note: impl Into<String>,
    ) -> Result<Self> {
        let record = Self {
            schema_version: CONTESTATION_SCHEMA_VERSION,
            id: format!("contest_{}", uuid::Uuid::new_v4()),
            finding_fingerprint: sanitize_field(finding_fingerprint.into())?,
            file_path: sanitize_field(file_path.into())?,
            line,
            reason,
            scope,
            note: sanitize_field(note.into())?,
            created_at: now_rfc3339_utc(),
        };
        record.validate()?;
        Ok(record)
    }

    pub fn validate(&self) -> Result<()> {
        anyhow::ensure!(
            self.schema_version == CONTESTATION_SCHEMA_VERSION,
            "Unsupported contestation schema version: {}",
            self.schema_version
        );
        validate_required_field("id", &self.id, CONTESTATION_MAX_ID_CHARS)?;
        validate_required_field(
            "finding_fingerprint",
            &self.finding_fingerprint,
            CONTESTATION_MAX_FINGERPRINT_CHARS,
        )?;
        validate_required_field("file_path", &self.file_path, CONTESTATION_MAX_FILE_PATH_CHARS)?;
        validate_note(&self.note)?;
        validate_rfc3339(&self.created_at)
    }

    pub fn location(&self) -> String {
        if self.line > 0 {
            format!("{}:{}", self.file_path, self.line)
        } else {
            self.file_path.clone()
        }
    }
}

fn sanitize_field(raw: String) -> Result<String> {
    reject_control_chars("contestation field", &raw)?;
    Ok(raw.trim().to_string())
}

fn validate_required_field(label: &str, value: &str, max_chars: usize) -> Result<()> {
    reject_control_chars(label, value)?;
    let trimmed = value.trim();
    anyhow::ensure!(!trimmed.is_empty(), "Contestation {label} must not be empty");
    anyhow::ensure!(
        value.chars().count() <= max_chars,
        "Contestation {label} exceeds {max_chars} characters"
    );
    Ok(())
}

fn validate_note(note: &str) -> Result<()> {
    reject_control_chars("note", note)?;
    anyhow::ensure!(
        note.chars().count() <= CONTESTATION_MAX_NOTE_CHARS,
        "Contestation note exceeds {CONTESTATION_MAX_NOTE_CHARS} characters"
    );
    Ok(())
}

fn reject_control_chars(label: &str, value: &str) -> Result<()> {
    anyhow::ensure!(
        !value.chars().any(char::is_control),
        "Contestation {label} must not contain control characters"
    );
    Ok(())
}

fn validate_rfc3339(timestamp: &str) -> Result<()> {
    reject_control_chars("created_at", timestamp)?;
    time::OffsetDateTime::parse(timestamp, &time::format_description::well_known::Rfc3339)
        .with_context(|| format!("Contestation created_at must be valid RFC3339: {timestamp}"))?;
    Ok(())
}

fn now_rfc3339_utc() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record() -> ContestationRecord {
        ContestationRecord::new(
            "fp-ssrf-01",
            "src/webhooks/fetch.rs",
            42,
            ContestationReason::GuardBypassable,
            ContestationScope::RepositoryFact,
            "Allowlist check only validates the host prefix, not redirects.",
        )
        .unwrap()
    }

    #[test]
    fn reason_labels_and_snake_case_serde_match_contract() {
        let cases = [
            (
                ContestationReason::GuardBypassable,
                "\"guard_bypassable\"",
                "The safety check can be bypassed or doesn't apply here",
            ),
            (
                ContestationReason::BoundaryWrong,
                "\"boundary_wrong\"",
                "The authentication or trust boundary is wrong",
            ),
            (
                ContestationReason::UnreachableOrTestOnly,
                "\"unreachable_or_test_only\"",
                "This code is unreachable or test-only",
            ),
            (
                ContestationReason::OtherPremise,
                "\"other_premise\"",
                "Different issue or missing detail",
            ),
        ];

        for (reason, expected_json, expected_label) in cases {
            assert_eq!(serde_json::to_string(&reason).unwrap(), expected_json);
            assert_eq!(
                serde_json::from_str::<ContestationReason>(expected_json).unwrap(),
                reason
            );
            assert_eq!(reason.label(), expected_label);
        }
    }

    #[test]
    fn scope_labels_and_snake_case_serde_match_contract() {
        assert_eq!(
            serde_json::to_string(&ContestationScope::FindingOnly).unwrap(),
            "\"finding_only\""
        );
        assert_eq!(ContestationScope::FindingOnly.label(), "Just this finding");
        assert_eq!(
            serde_json::to_string(&ContestationScope::RepositoryFact).unwrap(),
            "\"repository_fact\""
        );
        assert_eq!(
            ContestationScope::RepositoryFact.label(),
            "Whole repository"
        );
    }

    #[test]
    fn new_record_validates_trims_and_roundtrips_json() {
        let record = ContestationRecord::new(
            "  fp-01  ",
            " src/auth.rs ",
            18,
            ContestationReason::BoundaryWrong,
            ContestationScope::FindingOnly,
            "  Middleware runs before this handler.  ",
        )
        .unwrap();

        assert_eq!(record.schema_version, 1);
        assert!(record.id.starts_with("contest_"));
        assert_eq!(record.finding_fingerprint, "fp-01");
        assert_eq!(record.file_path, "src/auth.rs");
        assert_eq!(record.note, "Middleware runs before this handler.");
        assert_eq!(record.location(), "src/auth.rs:18");

        let json = serde_json::to_string(&record).unwrap();
        let parsed: ContestationRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, record);
        parsed.validate().unwrap();
    }

    #[test]
    fn validation_rejects_empty_required_fields_and_bad_schema_version() {
        let mut empty_id = sample_record();
        empty_id.id = "   ".into();
        assert!(empty_id.validate().is_err());

        let mut empty_fp = sample_record();
        empty_fp.finding_fingerprint = String::new();
        assert!(empty_fp.validate().is_err());

        let mut empty_path = sample_record();
        empty_path.file_path = String::new();
        assert!(empty_path.validate().is_err());

        let mut bad_version = sample_record();
        bad_version.schema_version = 2;
        assert!(bad_version.validate().is_err());

        let mut bad_time = sample_record();
        bad_time.created_at = "not-a-timestamp".into();
        assert!(bad_time.validate().is_err());
    }

    #[test]
    fn validation_enforces_note_char_limit_and_rejects_control_chars() {
        let at_limit = "a".repeat(CONTESTATION_MAX_NOTE_CHARS);
        let ok = ContestationRecord::new(
            "fp-limit",
            "src/lib.rs",
            0,
            ContestationReason::OtherPremise,
            ContestationScope::FindingOnly,
            at_limit,
        )
        .unwrap();
        assert_eq!(ok.location(), "src/lib.rs");

        let over_limit = "a".repeat(CONTESTATION_MAX_NOTE_CHARS + 1);
        assert!(ContestationRecord::new(
            "fp-limit",
            "src/lib.rs",
            1,
            ContestationReason::OtherPremise,
            ContestationScope::FindingOnly,
            over_limit,
        )
        .is_err());

        for bad in ["line1\nline2", "tab\there", "ansi\x1b[31mred", "nul\0byte"] {
            assert!(
                ContestationRecord::new(
                    "fp-ctrl",
                    "src/lib.rs",
                    1,
                    ContestationReason::OtherPremise,
                    ContestationScope::FindingOnly,
                    bad,
                )
                .is_err(),
                "expected control char rejection for {bad:?}"
            );
        }
    }
}
