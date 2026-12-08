//! Plain-English past-review summary and contrastive prior-decision helper for
//! the review-yield surface.
//!
//! Translates historical confirmed/rejected reviewer counts into calm human
//! wording without claiming vulnerability probability or model confirmation.

use kuzushi_core::review_yield::domain::ReviewYieldSignal;

/// Human decision recorded on a previously reviewed similar finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PriorReviewVerdict {
    Confirmed,
    Dismissed,
}

/// Minimal metadata for the closest previously decided finding so the operator
/// can contrast the current path against earlier human judgment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClosestPriorDecision {
    pub(crate) verdict: PriorReviewVerdict,
    pub(crate) location: String,
    pub(crate) note: Option<String>,
}

/// Builds a plain-English 1-line summary from `ReviewYieldSignal` counts when
/// both confirmed (`positive_count`) and rejected (`negative_count`) counts
/// are populated.
pub(crate) fn past_review_summary_for_signal(signal: &ReviewYieldSignal) -> Option<String> {
    Some(past_review_summary_from_counts(
        signal.positive_count?,
        signal.negative_count?,
    ))
}

/// Builds a plain-English 1-line summary from historical confirmed (`positive`)
/// and false-alarm (`negative`) reviewer counts.
pub(crate) fn past_review_summary_from_counts(positive: u32, negative: u32) -> String {
    let total = u64::from(positive) + u64::from(negative);
    if total == 0 {
        return "Past reviews on similar issues: none yet".to_string();
    }
    let alarms = false_alarm_count_label(negative);
    let balance = history_balance_label(positive, total);
    format!("Past reviews on similar issues: {positive} real, {alarms} ({balance})")
}

/// Parses the canonical `support_label` (`"42 (31 confirmed · 11 rejected)"`)
/// into the same plain-English 1-line summary, falling back honestly if a
/// caller constructed a non-standard label.
pub(crate) fn past_review_summary_from_support_label(support_label: &str) -> String {
    match parse_support_counts(support_label) {
        Some((positive, negative)) => past_review_summary_from_counts(positive, negative),
        None => format!("Past reviews on similar issues: {}", support_label.trim()),
    }
}

/// Formats a plain-English contrastive line when a similar previously-decided
/// finding exists, or `None` when none is available.
pub(crate) fn closest_prior_comparison_line(
    prior: Option<&ClosestPriorDecision>,
) -> Option<String> {
    let prior = prior?;
    let location = collapse_whitespace(&prior.location);
    if location.is_empty() {
        return None;
    }
    let detail = optional_note_clause(prior.note.as_deref());
    Some(match prior.verdict {
        PriorReviewVerdict::Dismissed => {
            format!("Similar dismissed earlier: {location}{detail} — check how this path differs.")
        }
        PriorReviewVerdict::Confirmed => format!(
            "Similar confirmed earlier: {location}{detail} — compare whether this path shares the same gap."
        ),
    })
}

fn false_alarm_count_label(negative: u32) -> String {
    if negative == 1 {
        "1 false alarm".to_string()
    } else {
        format!("{negative} false alarms")
    }
}

fn history_balance_label(positive: u32, total: u64) -> &'static str {
    let positive_pct = u64::from(positive).saturating_mul(100);
    if positive_pct >= total.saturating_mul(65) {
        "mostly real"
    } else if positive_pct <= total.saturating_mul(35) {
        "mostly false alarms"
    } else {
        "mixed history — worth a closer look"
    }
}

fn parse_support_counts(support_label: &str) -> Option<(u32, u32)> {
    let inner = support_label.split_once('(')?.1.strip_suffix(')')?;
    let (confirmed_part, rejected_part) = inner.split_once(" · ")?;
    let positive = confirmed_part
        .strip_suffix(" confirmed")?
        .trim()
        .parse()
        .ok()?;
    let negative = rejected_part
        .strip_suffix(" rejected")?
        .trim()
        .parse()
        .ok()?;
    Some((positive, negative))
}

fn optional_note_clause(note: Option<&str>) -> String {
    let Some(cleaned) = note
        .map(collapse_whitespace)
        .filter(|text| !text.is_empty())
    else {
        return String::new();
    };
    format!(" ({cleaned})")
}

fn collapse_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuzushi_core::review_yield::domain::ReviewYieldEligibility;

    fn signal_with_counts(positive: Option<u32>, negative: Option<u32>) -> ReviewYieldSignal {
        ReviewYieldSignal {
            model_id: "review-tree-v1".to_string(),
            task_id: "review-yield".to_string(),
            feature_schema_id: "features".to_string(),
            leaf_id: Some(1),
            smoothed_positive_rate: Some(0.74),
            credible_interval_95: Some((0.59, 0.85)),
            positive_count: positive,
            negative_count: negative,
            leaf_entropy_bits: Some(0.83),
            decision_path: Vec::new(),
            eligibility: ReviewYieldEligibility::Eligible,
        }
    }

    #[test]
    fn past_review_summary_covers_mostly_real_mixed_and_mostly_false_alarms() {
        assert_eq!(
            past_review_summary_from_counts(31, 11),
            "Past reviews on similar issues: 31 real, 11 false alarms (mostly real)"
        );
        assert_eq!(
            past_review_summary_from_counts(5, 5),
            "Past reviews on similar issues: 5 real, 5 false alarms (mixed history — worth a closer look)"
        );
        assert_eq!(
            past_review_summary_from_counts(2, 18),
            "Past reviews on similar issues: 2 real, 18 false alarms (mostly false alarms)"
        );
        assert_eq!(
            past_review_summary_from_counts(3, 1),
            "Past reviews on similar issues: 3 real, 1 false alarm (mostly real)"
        );
        assert_eq!(
            past_review_summary_from_counts(0, 0),
            "Past reviews on similar issues: none yet"
        );
    }

    #[test]
    fn past_review_summary_from_signal_and_support_label_agree() {
        let signal = signal_with_counts(Some(31), Some(11));
        assert_eq!(
            past_review_summary_for_signal(&signal).as_deref(),
            Some("Past reviews on similar issues: 31 real, 11 false alarms (mostly real)")
        );
        assert_eq!(
            past_review_summary_from_support_label("42 (31 confirmed · 11 rejected)"),
            "Past reviews on similar issues: 31 real, 11 false alarms (mostly real)"
        );
        let super::super::ReviewYieldDetailModel::Signal(view) =
            super::super::detail_for_signal(&signal, None)
        else {
            panic!("expected eligible signal view model");
        };
        assert_eq!(
            view.human_summary(),
            "Past reviews on similar issues: 31 real, 11 false alarms (mostly real)"
        );
        assert!(past_review_summary_for_signal(&signal_with_counts(Some(3), None)).is_none());
    }

    #[test]
    fn closest_prior_comparison_formats_dismissed_and_confirmed_cases() {
        let dismissed = ClosestPriorDecision {
            verdict: PriorReviewVerdict::Dismissed,
            location: "avatar.rs:51".to_string(),
            note: None,
        };
        assert_eq!(
            closest_prior_comparison_line(Some(&dismissed)).as_deref(),
            Some("Similar dismissed earlier: avatar.rs:51 — check how this path differs.")
        );

        let confirmed = ClosestPriorDecision {
            verdict: PriorReviewVerdict::Confirmed,
            location: "auth/session.rs:88".to_string(),
            note: Some("missing owner check".to_string()),
        };
        assert_eq!(
            closest_prior_comparison_line(Some(&confirmed)).as_deref(),
            Some(
                "Similar confirmed earlier: auth/session.rs:88 (missing owner check) — compare whether this path shares the same gap."
            )
        );

        let blank = ClosestPriorDecision {
            verdict: PriorReviewVerdict::Dismissed,
            location: "   ".to_string(),
            note: None,
        };
        assert!(closest_prior_comparison_line(Some(&blank)).is_none());
        assert!(closest_prior_comparison_line(None).is_none());
    }

    #[test]
    fn plain_english_summaries_avoid_ml_jargon_and_probability_claims() {
        let samples = [
            past_review_summary_from_counts(31, 11),
            past_review_summary_from_counts(5, 5),
            past_review_summary_from_counts(2, 18),
            closest_prior_comparison_line(Some(&ClosestPriorDecision {
                verdict: PriorReviewVerdict::Dismissed,
                location: "avatar.rs:51".to_string(),
                note: None,
            }))
            .unwrap(),
        ];
        for text in samples {
            let lower = text.to_ascii_lowercase();
            for forbidden in [
                "probability",
                "confirmed by model",
                "outcome entropy",
                "bugs:",
                "bg:",
                "poc",
                "cursor frozen",
            ] {
                assert!(
                    !lower.contains(forbidden),
                    "forbidden term `{forbidden}` in: {text}"
                );
            }
        }
    }
}
