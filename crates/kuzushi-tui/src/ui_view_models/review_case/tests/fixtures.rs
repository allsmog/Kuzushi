//! Synthetic, test-only review cases modeled on the design fixture
//! (empty selection exporter, R17 dismissal, R18 observation). They pass
//! through the production adapter so tests exercise the real mapping.

use crate::ui_view_models::finding_review_source::FindingReviewSourceModel;
use crate::ui_view_models::review_case::adapter::review_case_from_recorded_detail;
use crate::ui_view_models::review_case::ReviewCaseModel;
use crate::ui_view_models::{DecisionHistoryRow, FindingDetailModel, FindingEvidenceRow};

pub(crate) fn dismissed_detail() -> FindingDetailModel {
    FindingDetailModel {
        alias: Some("F-04".into()),
        identity_label: "id-f04".into(),
        title: "Empty selection emits zero data rows".into(),
        location: "src/export.rs:42".into(),
        revision_label: "R17".into(),
        decision: "rejected_false_positive".into(),
        current_decision: Some(DecisionHistoryRow {
            verdict: "rejected_false_positive".into(),
            author: "human".into(),
            created_at: "2026-11-02".into(),
            rationale: "O-17 contained a header only. Headers do not count.".into(),
        }),
        decision_basis: Some(FindingReviewSourceModel {
            notice: "Later source changed after this decision.".into(),
            warning: true,
            rows: vec!["Changed  src/defaults.rs:8".into()],
            provenance: Vec::new(),
        }),
        evidence: vec![FindingEvidenceRow {
            origin: "O-18".into(),
            header: "one data row".into(),
            snippet: "name\nExample".into(),
            rationale: "expected 0 data rows".into(),
            capture: Some("R18".into()),
        }],
        next_action_label: "Open O-18 and compare the helper".into(),
        ..Default::default()
    }
}

pub(crate) fn undecided_detail(alias: &str, title: &str) -> FindingDetailModel {
    FindingDetailModel {
        alias: Some(alias.into()),
        identity_label: format!("id-{alias}"),
        title: title.into(),
        location: "src/report.rs:7".into(),
        ..Default::default()
    }
}

pub(crate) fn case(stable_id: &str, detail: &FindingDetailModel) -> ReviewCaseModel {
    review_case_from_recorded_detail(stable_id.into(), detail)
}

/// Six cases; F-04 is second so `2/6` orientation is exercised.
pub(crate) fn six_cases() -> Vec<ReviewCaseModel> {
    vec![
        case("s-01", &undecided_detail("F-01", "Header row is localized")),
        case("s-04", &dismissed_detail()),
        case(
            "s-02",
            &undecided_detail("F-02", "Export path accepts dots"),
        ),
        case(
            "s-03",
            &undecided_detail("F-03", "Report title is truncated"),
        ),
        case("s-05", &undecided_detail("F-05", "Guide link is stale")),
        case("s-06", &undecided_detail("F-06", "漢字 column name width")),
    ]
}
