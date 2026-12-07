//! Plain-English comparison between scanner tools and automated AI review.
//!
//! Preserves disagreement instead of collapsing multi-source findings into a
//! single score, and reads directly from `finding.triage` so recording a human
//! review decision never hides the AI's original reasoning.

use kuzushi_core::findings::TriageAuthor;
use kuzushi_core::{Finding, TriageVerdict};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolsVsAiStance {
    Disputed,
    Agreed,
    NeedsCheck,
    Corroborated,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ToolsVsAiModel {
    pub(crate) stance: ToolsVsAiStance,
    pub(crate) headline: String,
    pub(crate) tools_line: String,
    pub(crate) ai_verdict_line: Option<String>,
    pub(crate) ai_rationale: Option<String>,
    pub(crate) check_prompt: Option<&'static str>,
}

/// Build a plain-English `Tools vs. AI` summary when either automated triage
/// exists or multiple distinct tools independently flagged the finding.
pub(crate) fn tools_vs_ai_model(finding: &Finding) -> Option<ToolsVsAiModel> {
    let tools = unique_tool_names(finding);
    let ai_triage = automated_triage(finding);
    if ai_triage.is_none() && tools.len() < 2 {
        return None;
    }
    let tools_phrase = count_tools_phrase(tools.len());
    let tools_line = format!("Tools flagged: {}", display_tool_list(&tools));
    let Some(triage) = ai_triage else {
        return Some(corroborated_model(&tools_phrase, tools_line));
    };
    Some(triaged_model(triage, &tools_phrase, tools_line))
}

fn automated_triage(finding: &Finding) -> Option<&kuzushi_core::TriageOutcome> {
    if finding.triaged_by == Some(TriageAuthor::Human) {
        return None;
    }
    finding.triage.as_ref()
}

fn unique_tool_names(finding: &Finding) -> Vec<String> {
    let names: BTreeSet<String> = finding
        .sources
        .iter()
        .map(|source| source.tool.trim())
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    if !names.is_empty() {
        return names.into_iter().collect();
    }
    let fallback = finding.tool.trim();
    (!fallback.is_empty())
        .then(|| vec![fallback.to_string()])
        .unwrap_or_default()
}

fn count_tools_phrase(count: usize) -> String {
    match count {
        0 => "A tool".to_string(),
        1 => "1 tool".to_string(),
        n => format!("{n} tools"),
    }
}

fn display_tool_list(tools: &[String]) -> String {
    if tools.is_empty() {
        "scanner".to_string()
    } else {
        tools.join(", ")
    }
}

fn corroborated_model(tools_phrase: &str, tools_line: String) -> ToolsVsAiModel {
    ToolsVsAiModel {
        stance: ToolsVsAiStance::Corroborated,
        headline: format!(
            "Corroborated: {tools_phrase} independently flagged this (no AI review yet)"
        ),
        tools_line,
        ai_verdict_line: None,
        ai_rationale: None,
        check_prompt: None,
    }
}

fn triaged_model(
    triage: &kuzushi_core::TriageOutcome,
    tools_phrase: &str,
    tools_line: String,
) -> ToolsVsAiModel {
    let (stance, headline, ai_verdict, check_prompt) =
        classify_verdict(triage.verdict, tools_phrase);
    let rationale = triage.rationale.trim();
    ToolsVsAiModel {
        stance,
        headline,
        tools_line,
        ai_verdict_line: Some(format!("AI review: {ai_verdict}")),
        ai_rationale: (!rationale.is_empty()).then(|| rationale.to_string()),
        check_prompt,
    }
}

fn classify_verdict(
    verdict: TriageVerdict,
    tools_phrase: &str,
) -> (ToolsVsAiStance, String, &'static str, Option<&'static str>) {
    match verdict {
        TriageVerdict::FalsePositive => (
            ToolsVsAiStance::Disputed,
            format!("Disputed: {tools_phrase} flagged this, but AI review thinks it is safe"),
            "Thinks safe (false alarm)",
            Some("Check whether the AI's reason for calling this safe holds up in code."),
        ),
        TriageVerdict::ByDesign => (
            ToolsVsAiStance::Disputed,
            format!(
                "Disputed: {tools_phrase} flagged this, but AI review thinks it is intended behavior"
            ),
            "Thinks intended behavior",
            Some("Check whether this behavior is actually intended and safe."),
        ),
        TriageVerdict::TruePositive => (
            ToolsVsAiStance::Agreed,
            format!("Agreed: {tools_phrase} and AI review agree this is a real issue"),
            "Agrees it is a real issue",
            None,
        ),
        TriageVerdict::NeedsReview => (
            ToolsVsAiStance::NeedsCheck,
            format!("Needs check: {tools_phrase} flagged this; AI review is unsure"),
            "Unsure — needs human review",
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuzushi_core::findings::FindingSource;
    use kuzushi_core::TriageOutcome;

    fn sample_finding(tools: &[&str], verdict: Option<TriageVerdict>, rationale: &str) -> Finding {
        let mut finding = Finding {
            tool: tools.first().copied().unwrap_or("semgrep").to_string(),
            sources: tools
                .iter()
                .map(|tool| FindingSource {
                    tool: (*tool).to_string(),
                    vuln_source: None,
                    source_signature: format!("{tool}:sig"),
                    first_scan_id: "scan-1".into(),
                    last_scan_id: "scan-1".into(),
                    first_seen_at: "2026-12-07T00:00:00Z".into(),
                    last_seen_at: "2026-12-07T00:00:00Z".into(),
                })
                .collect(),
            ..Default::default()
        };
        if let Some(verdict) = verdict {
            finding.triaged_by = Some(TriageAuthor::Auto);
            finding.triage = Some(TriageOutcome {
                verdict,
                confidence: 0.72,
                rationale: rationale.to_string(),
                ..Default::default()
            });
        }
        finding
    }

    #[test]
    fn flags_dispute_in_plain_english_when_tools_and_ai_disagree() {
        let finding = sample_finding(
            &["semgrep", "cpg-taint"],
            Some(TriageVerdict::FalsePositive),
            "Host allowlist checked at line 74.",
        );
        let model = tools_vs_ai_model(&finding).expect("disputed summary");
        assert_eq!(model.stance, ToolsVsAiStance::Disputed);
        assert_eq!(
            model.headline,
            "Disputed: 2 tools flagged this, but AI review thinks it is safe"
        );
        assert_eq!(model.tools_line, "Tools flagged: cpg-taint, semgrep");
        assert_eq!(
            model.ai_verdict_line.as_deref(),
            Some("AI review: Thinks safe (false alarm)")
        );
        assert_eq!(
            model.ai_rationale.as_deref(),
            Some("Host allowlist checked at line 74.")
        );
        assert!(model.check_prompt.is_some());
    }

    #[test]
    fn reports_agreement_and_corroboration_without_jargon() {
        let agreed = sample_finding(
            &["semgrep"],
            Some(TriageVerdict::TruePositive),
            "Untrusted input reaches SQL query.",
        );
        let agreed_model = tools_vs_ai_model(&agreed).expect("agreed summary");
        assert_eq!(agreed_model.stance, ToolsVsAiStance::Agreed);
        assert!(agreed_model.headline.contains("agree this is a real issue"));
        assert!(agreed_model.check_prompt.is_none());

        let multi = sample_finding(&["semgrep", "codeql"], None, "");
        let multi_model = tools_vs_ai_model(&multi).expect("corroborated summary");
        assert_eq!(multi_model.stance, ToolsVsAiStance::Corroborated);
        assert!(multi_model
            .headline
            .contains("2 tools independently flagged"));
    }

    #[test]
    fn omits_section_for_single_untriaged_tool_and_never_mislabels_human_triage() {
        let single = sample_finding(&["semgrep"], None, "");
        assert!(tools_vs_ai_model(&single).is_none());

        let mut human = sample_finding(&["semgrep"], Some(TriageVerdict::FalsePositive), "ok");
        human.triaged_by = Some(TriageAuthor::Human);
        assert!(tools_vs_ai_model(&human).is_none());
    }
}
