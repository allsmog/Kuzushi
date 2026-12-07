use crate::run_artifacts::{RunSummary, RunTargetGitMetadata};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_TRAIL_SCOPES: usize = 12;
pub const MAX_TRAIL_RULED_OUT: usize = 20;
pub const MAX_TRAIL_CORRECTIONS: usize = 12;
const MAX_INLINE_TEXT_CHARS: usize = 220;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrailScopeEntry {
    pub scope: String,
    pub phase: String,
    pub target_revision: Option<String>,
    pub outcome: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrailDismissalKind {
    FalseAlarm,
    Deferred,
    AcceptableRisk,
    WontFix,
    TestOnly,
    Suppressed,
}

impl TrailDismissalKind {
    pub fn plain_label(self) -> &'static str {
        match self {
            Self::FalseAlarm => "Ruled out (false alarm)",
            Self::Deferred => "Deferred for later",
            Self::AcceptableRisk => "Accepted risk",
            Self::WontFix => "Won't fix",
            Self::TestOnly => "Test-only code",
            Self::Suppressed => "Suppressed",
        }
    }

    pub fn from_raw(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "false_positive" | "false-positive" | "false_alarm" | "rejected_false_positive"
            | "fp" => Some(Self::FalseAlarm),
            "deferred" | "defer" | "no_time_to_fix" | "no-time-to-fix" => Some(Self::Deferred),
            "acceptable_risk" | "acceptable-risk" | "accepted_risk" | "by_design" => {
                Some(Self::AcceptableRisk)
            }
            "wont_fix" | "wont-fix" | "will_not_fix" => Some(Self::WontFix),
            "used_in_tests" | "used-in-tests" | "test_only" => Some(Self::TestOnly),
            "suppressed" => Some(Self::Suppressed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrailRuledOutEntry {
    pub title: String,
    pub location: Option<String>,
    pub kind: TrailDismissalKind,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrailCorrection {
    pub subject: String,
    pub previous_claim: Option<String>,
    pub operator_note: String,
    pub author: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationTrailInput {
    pub audited_scopes: Vec<TrailScopeEntry>,
    pub ruled_out: Vec<TrailRuledOutEntry>,
    pub corrections: Vec<TrailCorrection>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrailSection {
    pub heading: String,
    pub items: Vec<String>,
    pub omitted_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct InvestigationTrail {
    pub sections: Vec<TrailSection>,
}

impl InvestigationTrail {
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }
}

pub fn build_investigation_trail(input: &InvestigationTrailInput) -> InvestigationTrail {
    let scopes = build_section("Audited Scope & Phases", &input.audited_scopes, MAX_TRAIL_SCOPES, format_scope_entry);
    let ruled_out = build_section("Ruled Out & Deferred Findings", &input.ruled_out, MAX_TRAIL_RULED_OUT, format_ruled_out_entry);
    let corrections = build_section("Operator Corrections & Disputed Claims", &input.corrections, MAX_TRAIL_CORRECTIONS, format_correction_entry);
    InvestigationTrail { sections: [scopes, ruled_out, corrections].into_iter().flatten().collect() }
}

pub fn render_investigation_trail_markdown(trail: &InvestigationTrail) -> Option<String> {
    if trail.is_empty() {
        return None;
    }
    let mut blocks = vec!["## What We Checked & Ruled Out".to_string()];
    blocks.extend(trail.sections.iter().map(render_section_block));
    Some(format!("{}\n", blocks.join("\n\n")))
}

pub fn append_investigation_trail_markdown(mut report_markdown: String, trail: &InvestigationTrail) -> String {
    let Some(section) = render_investigation_trail_markdown(trail) else {
        return report_markdown;
    };
    if !report_markdown.ends_with('\n') {
        report_markdown.push('\n');
    }
    report_markdown.push('\n');
    report_markdown.push_str(&section);
    report_markdown
}

pub fn scope_entry_from_run_summary(summary: &RunSummary) -> Option<TrailScopeEntry> {
    let scope = clean_inline(summary.tool.as_deref()?)?;
    let phase = plain_phase_for_tool(&scope).to_string();
    let target_revision = summary.target_git.as_ref().map(format_target_revision);
    let outcome = plain_run_outcome(&summary.status);
    Some(TrailScopeEntry { scope, phase, target_revision, outcome })
}

pub fn ruled_out_entries_from_findings_json(value: &Value) -> Vec<TrailRuledOutEntry> {
    let items = value.as_array().or_else(|| value.get("findings").and_then(Value::as_array));
    items.map(|list| list.iter().filter_map(ruled_out_from_finding_json).collect()).unwrap_or_default()
}

fn build_section<T>(heading: &str, entries: &[T], limit: usize, fmt: fn(&T) -> Option<String>) -> Option<TrailSection> {
    let formatted = entries.iter().filter_map(fmt).collect::<Vec<_>>();
    if formatted.is_empty() {
        return None;
    }
    let omitted_count = formatted.len().saturating_sub(limit);
    Some(TrailSection { heading: heading.to_string(), items: formatted.into_iter().take(limit).collect(), omitted_count })
}

fn render_section_block(section: &TrailSection) -> String {
    let mut lines = vec![format!("### {}", section.heading)];
    lines.extend(section.items.iter().map(|item| format!("- {item}")));
    if section.omitted_count > 0 {
        lines.push(format!("- ... and {} more", section.omitted_count));
    }
    lines.join("\n")
}

fn format_scope_entry(entry: &TrailScopeEntry) -> Option<String> {
    let scope = clean_inline(&entry.scope)?;
    let phase = clean_inline(&entry.phase).unwrap_or_else(|| "Scan".to_string());
    let outcome = clean_inline(&entry.outcome).unwrap_or_else(|| "Recorded".to_string());
    let rev = clean_opt(entry.target_revision.as_deref()).map(|r| format!(" on `{r}`")).unwrap_or_default();
    Some(format!("**{phase}** — `{scope}`{rev}: {outcome}"))
}

fn format_ruled_out_entry(entry: &TrailRuledOutEntry) -> Option<String> {
    let title = clean_inline(&entry.title)?;
    let loc = clean_opt(entry.location.as_deref()).map(|l| format!(" (`{l}`)")).unwrap_or_default();
    let label = entry.kind.plain_label();
    let reason = clean_inline(&entry.reason).unwrap_or_else(|| "No additional note recorded.".to_string());
    Some(format!("**{title}**{loc} — {label}: {reason}"))
}

fn format_correction_entry(entry: &TrailCorrection) -> Option<String> {
    let subject = clean_inline(&entry.subject)?;
    let note = clean_inline(&entry.operator_note)?;
    let author = clean_opt(entry.author.as_deref()).map(|who| format!(" ({who})")).unwrap_or_default();
    let prior = clean_opt(entry.previous_claim.as_deref()).map(|c| format!(" — previously claimed \"{c}\"")).unwrap_or_default();
    Some(format!("**{subject}**{author}: {note}{prior}"))
}

fn ruled_out_from_finding_json(item: &Value) -> Option<TrailRuledOutEntry> {
    let kind = dismissal_kind_from_finding(item)?;
    let title = first_text(item, &["title", "ruleId", "rule_id", "fingerprint"]).unwrap_or_else(|| "Untitled finding".to_string());
    let reason = clean_opt(item.pointer("/reviewDecision/reason").and_then(Value::as_str))
        .or_else(|| first_text(item, &["dismissNote", "triageRationale", "rationale", "reason", "note"]))
        .unwrap_or_else(|| "No additional note recorded.".to_string());
    Some(TrailRuledOutEntry { title, location: finding_location(item), kind, reason })
}

fn dismissal_kind_from_finding(item: &Value) -> Option<TrailDismissalKind> {
    let fields = [
        item.get("dismissReason"),
        item.get("dismissalReason"),
        item.pointer("/reviewDecision/verdict"),
        item.get("triageVerdict"),
        item.get("verdict"),
    ];
    if let Some(kind) = fields.into_iter().flatten().filter_map(Value::as_str).find_map(TrailDismissalKind::from_raw) {
        return Some(kind);
    }
    item.get("suppressed").and_then(Value::as_bool).filter(|flag| *flag).map(|_| TrailDismissalKind::Suppressed)
}

fn finding_location(item: &Value) -> Option<String> {
    let path = first_text(item, &["filePath", "file_path", "file", "location"])?;
    let line = item.get("startLine").or_else(|| item.get("start_line")).or_else(|| item.get("line")).and_then(Value::as_u64);
    Some(match line {
        Some(line) if !path.contains(':') => format!("{path}:{line}"),
        _ => path,
    })
}

fn first_text(item: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().filter_map(|key| item.get(*key).and_then(Value::as_str)).find_map(clean_inline)
}

fn plain_phase_for_tool(tool: &str) -> &'static str {
    match tool.split(':').next().unwrap_or(tool) {
        "threat-model" | "context" | "attack-surface" | "recon" | "repository-inventory" | "module-recommender" => "Map",
        "triage" => "Review",
        "verify" => "Prove",
        "patch" => "Fix",
        "report" | "pr-comment" => "Report",
        _ => "Scan",
    }
}

fn plain_run_outcome(status: &str) -> String {
    match status.trim().to_ascii_lowercase().as_str() {
        "completed" | "ok" | "succeeded" => "Completed".to_string(),
        "failed" | "error" => "Stopped with an error".to_string(),
        "cancelled" | "canceled" => "Cancelled".to_string(),
        "running" => "In progress".to_string(),
        other => clean_inline(other).unwrap_or_else(|| "Recorded".to_string()),
    }
}

fn format_target_revision(git: &RunTargetGitMetadata) -> String {
    let sha: String = git.sha.trim().chars().take(12).collect();
    let state = if git.dirty { "dirty" } else { "clean" };
    match clean_opt(git.branch.as_deref()) {
        Some(branch) => format!("{sha} ({branch}, {state})"),
        None => format!("{sha} (detached, {state})"),
    }
}

fn clean_opt(raw: Option<&str>) -> Option<String> {
    raw.and_then(clean_inline)
}

fn clean_inline(raw: &str) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    Some(truncate_chars(&collapsed, MAX_INLINE_TEXT_CHARS))
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let kept: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{kept}…")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn empty_input_renders_none_so_empty_runs_produce_no_filler() {
        let trail = build_investigation_trail(&InvestigationTrailInput::default());

        assert!(trail.is_empty());
        assert_eq!(render_investigation_trail_markdown(&trail), None);
        let original = "# Kuzushi Run Report - r1\n".to_string();
        assert_eq!(
            append_investigation_trail_markdown(original.clone(), &trail),
            original
        );
    }

    #[test]
    fn renders_all_three_plain_english_sections_without_jargon() {
        let trail = build_investigation_trail(&InvestigationTrailInput {
            audited_scopes: vec![TrailScopeEntry {
                scope: "secret-scan:scan".to_string(),
                phase: "Scan".to_string(),
                target_revision: Some("abc123def456 (main, clean)".to_string()),
                outcome: "Completed".to_string(),
            }],
            ruled_out: vec![
                TrailRuledOutEntry {
                    title: "Hardcoded fixture token".to_string(),
                    location: Some("tests/fixtures.rs:14".to_string()),
                    kind: TrailDismissalKind::FalseAlarm,
                    reason: "Test-only stub credential, never deployed.".to_string(),
                },
                TrailRuledOutEntry {
                    title: "Legacy redirect check".to_string(),
                    location: Some("src/auth.rs:88".to_string()),
                    kind: TrailDismissalKind::Deferred,
                    reason: "Revisit after SSO migration lands.".to_string(),
                },
            ],
            corrections: vec![TrailCorrection {
                subject: "Search query builder".to_string(),
                previous_claim: Some("unparameterized string SQL".to_string()),
                operator_note: "Uses sqlx compile-time bound parameters.".to_string(),
                author: Some("operator".to_string()),
            }],
        });

        let markdown = render_investigation_trail_markdown(&trail).expect("non-empty trail");
        assert!(markdown.starts_with("## What We Checked & Ruled Out\n"));
        assert!(markdown.contains("### Audited Scope & Phases"));
        assert!(markdown
            .contains("- **Scan** — `secret-scan:scan` on `abc123def456 (main, clean)`: Completed"));
        assert!(markdown.contains("### Ruled Out & Deferred Findings"));
        assert!(markdown.contains(
            "- **Hardcoded fixture token** (`tests/fixtures.rs:14`) — Ruled out (false alarm): Test-only stub credential, never deployed."
        ));
        assert!(markdown.contains(
            "- **Legacy redirect check** (`src/auth.rs:88`) — Deferred for later: Revisit after SSO migration lands."
        ));
        assert!(markdown.contains("### Operator Corrections & Disputed Claims"));
        assert!(markdown.contains(
            "- **Search query builder** (operator): Uses sqlx compile-time bound parameters. — previously claimed \"unparameterized string SQL\""
        ));
        assert!(!markdown.contains("TP"));
        assert!(!markdown.contains("FP"));
        assert!(!markdown.contains("signal_only"));
        assert!(!markdown.contains("validated"));
    }

    #[test]
    fn bounds_large_sections_and_discloses_omitted_counts() {
        let ruled_out = (0..25)
            .map(|idx| TrailRuledOutEntry {
                title: format!("Finding {idx}"),
                location: None,
                kind: TrailDismissalKind::FalseAlarm,
                reason: "Not reachable in production.".to_string(),
            })
            .collect();
        let trail = build_investigation_trail(&InvestigationTrailInput {
            audited_scopes: Vec::new(),
            ruled_out,
            corrections: Vec::new(),
        });

        assert_eq!(trail.sections.len(), 1);
        assert_eq!(trail.sections[0].items.len(), MAX_TRAIL_RULED_OUT);
        assert_eq!(trail.sections[0].omitted_count, 5);
        let markdown = render_investigation_trail_markdown(&trail).unwrap();
        assert!(markdown.contains("- ... and 5 more"));
        assert!(markdown.contains("Finding 19"));
        assert!(!markdown.contains("Finding 20"));
    }

    #[test]
    fn extracts_scope_from_run_summary_with_target_revision() {
        let mut summary = RunSummary::running(
            "run-42",
            "tool",
            Some("threat-model:build".to_string()),
            "/repo".to_string(),
        );
        summary.status = "completed".to_string();
        summary.target_git = Some(RunTargetGitMetadata {
            sha: "0123456789abcdef9999".to_string(),
            branch: Some("main".to_string()),
            dirty: false,
        });

        let entry = scope_entry_from_run_summary(&summary).expect("scope entry");
        assert_eq!(entry.phase, "Map");
        assert_eq!(entry.scope, "threat-model:build");
        assert_eq!(
            entry.target_revision.as_deref(),
            Some("0123456789ab (main, clean)")
        );
        assert_eq!(entry.outcome, "Completed");
    }

    #[test]
    fn extracts_ruled_out_and_deferred_entries_from_findings_json() {
        let findings = json!([
            {
                "title": "Real SQLi",
                "filePath": "src/db.rs",
                "startLine": 12,
                "triageVerdict": "true_positive"
            },
            {
                "title": "Demo secret",
                "filePath": "examples/demo.rs",
                "startLine": 9,
                "dismissReason": "false_positive",
                "dismissNote": "Example placeholder only."
            },
            {
                "title": "Old TLS cipher",
                "filePath": "src/tls.rs",
                "startLine": 44,
                "reviewDecision": {
                    "verdict": "deferred",
                    "reason": "Scheduled for Q3 transport upgrade."
                }
            }
        ]);

        let entries = ruled_out_entries_from_findings_json(&findings);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].kind, TrailDismissalKind::FalseAlarm);
        assert_eq!(entries[0].location.as_deref(), Some("examples/demo.rs:9"));
        assert_eq!(entries[0].reason, "Example placeholder only.");
        assert_eq!(entries[1].kind, TrailDismissalKind::Deferred);
        assert_eq!(entries[1].location.as_deref(), Some("src/tls.rs:44"));
        assert_eq!(entries[1].reason, "Scheduled for Q3 transport upgrade.");
    }

    #[test]
    fn truncates_unicode_text_without_panicking_mid_character() {
        let long_reason = "é".repeat(300);
        let trail = build_investigation_trail(&InvestigationTrailInput {
            audited_scopes: Vec::new(),
            ruled_out: vec![TrailRuledOutEntry {
                title: "Unicode check".to_string(),
                location: None,
                kind: TrailDismissalKind::Suppressed,
                reason: long_reason,
            }],
            corrections: Vec::new(),
        });
        let markdown = render_investigation_trail_markdown(&trail).unwrap();
        assert!(markdown.contains('…'));
    }

    #[test]
    fn build_run_report_with_trail_appends_scopes_ruled_out_and_corrections() {
        let temp = tempfile::tempdir().unwrap();
        let mut summary = RunSummary::running(
            "run-trail",
            "tool",
            Some("secret-scan:scan".to_string()),
            temp.path().display().to_string(),
        );
        summary.status = "completed".to_string();
        summary.target_git = Some(RunTargetGitMetadata {
            sha: "abcdef1234567890".to_string(),
            branch: Some("main".to_string()),
            dirty: false,
        });
        crate::run_artifacts::write_run_summary(temp.path(), &summary).unwrap();
        crate::run_artifacts::write_run_artifact_json(
            temp.path(),
            "run-trail",
            "findings.json",
            "findings",
            &json!([{
                "title": "Fixture key",
                "filePath": "tests/keys.rs",
                "startLine": 5,
                "dismissReason": "false_positive",
                "dismissNote": "Unit test fixture only."
            }]),
        )
        .unwrap();

        let report = crate::report::build_run_report_with_trail(
            temp.path(),
            Some("run-trail"),
            &|_| true,
            &[TrailCorrection {
                subject: "Webhook parser".to_string(),
                previous_claim: Some("unauthenticated endpoint".to_string()),
                operator_note: "HMAC signature middleware enforces auth upstream.".to_string(),
                author: Some("operator".to_string()),
            }],
        )
        .unwrap();

        assert!(report
            .report_markdown
            .contains("## What We Checked & Ruled Out"));
        assert!(report
            .report_markdown
            .contains("`secret-scan:scan` on `abcdef123456 (main, clean)`: Completed"));
        assert!(report
            .report_markdown
            .contains("**Fixture key** (`tests/keys.rs:5`) — Ruled out (false alarm): Unit test fixture only."));
        assert!(report
            .report_markdown
            .contains("**Webhook parser** (operator): HMAC signature middleware enforces auth upstream."));
    }
}
