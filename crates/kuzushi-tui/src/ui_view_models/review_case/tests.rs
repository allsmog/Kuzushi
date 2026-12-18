use super::tests_support::{case, dismissed_detail, undecided_detail};
use super::*;

#[test]
fn adapter_keeps_the_prior_rationale_verbatim_and_the_checkout_unchecked() {
    let case = case("s-04", &dismissed_detail());
    let prior = case.prior.present().cloned();
    assert_eq!(
        prior.map(|prior| prior.rationale),
        Some("O-17 contained a header only. Headers do not count.".to_string())
    );
    assert_eq!(case.display_id, "F-04");
    assert_eq!(case.stable_id, "s-04");
    assert_eq!(case.checkout, CheckoutState::Unchecked);
    assert_eq!(case.checkout.label(), "Checkout unchecked");
}

#[test]
fn missing_recorded_facts_are_named_gaps_never_inferred_decisions() {
    let case = case("s-01", &undecided_detail("F-01", "Header row is localized"));
    assert!(matches!(case.prior, Recorded::Unavailable(_)));
    assert!(matches!(case.basis, Recorded::Unavailable(_)));
    assert!(matches!(case.revision, Recorded::Unavailable(_)));
    assert!(matches!(case.next_action, Recorded::Unavailable(_)));
    assert_eq!(case.outcome, "no decision");
    assert_eq!(case.blocker, None);
    let reader = case.reader_items();
    assert!(reader[0].lines[0].starts_with("Unavailable: "));
    assert!(reader[1].lines[0].starts_with("Unavailable: "));
}

#[test]
fn source_warning_becomes_the_leading_blocker_after_conflicts_and_gaps() {
    let mut detail = dismissed_detail();
    assert_eq!(
        case("a", &detail).blocker.as_deref(),
        Some("Later source changed after this decision.")
    );
    detail.observation_gap = Some("Observed on an earlier scan".into());
    assert_eq!(
        case("a", &detail).blocker.as_deref(),
        Some("Observed on an earlier scan")
    );
    detail.decision_conflict = Some("unrecognized_conflict_kind".into());
    assert!(case("a", &detail).blocker.is_some());
    assert_ne!(
        case("a", &detail).blocker.as_deref(),
        Some("Observed on an earlier scan")
    );
}

#[test]
fn reader_items_follow_decision_source_evidence_limits_order() {
    let items = case("s-04", &dismissed_detail()).reader_items();
    let labels = items
        .iter()
        .map(|item| item.label.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        labels,
        [
            "Prior decision",
            "Decision source",
            "Evidence #1 one data row",
            "Limits"
        ]
    );
    let evidence = &items[2].lines;
    assert!(evidence.contains(&"Capture  R18".to_string()));
    assert!(evidence.contains(&"Example".to_string()));
    let limits = items[3].lines.join("\n");
    assert!(limits.contains("No working-tree bytes were read"));
}

#[test]
fn limits_report_recorded_overflow_counts_only() {
    let mut detail = dismissed_detail();
    detail.evidence_overflow = 3;
    detail.decision_history_overflow = 1;
    let limits = case("s-04", &detail).limits.join("\n");
    assert!(limits.contains("3 more evidence rows are recorded but not shown."));
    assert!(limits.contains("1 more earlier decisions are recorded but not shown."));
    assert!(!limits.contains("dataflow"));
}

#[test]
fn filter_matches_visible_row_fields_case_insensitively() {
    let case = case("s-04", &dismissed_detail());
    assert!(case.matches_filter(""));
    assert!(case.matches_filter("f-04"));
    assert!(case.matches_filter("EXPORT.RS"));
    assert!(case.matches_filter("rejected"));
    assert!(!case.matches_filter("defaults.rs"));
}

#[test]
fn next_action_combines_label_and_command_when_both_are_recorded() {
    let mut detail = dismissed_detail();
    detail.next_command = Some("open F-04".into());
    assert_eq!(
        case("s-04", &detail).next_action,
        Recorded::Present("Open O-18 and compare the helper · open F-04".into())
    );
}
