//! Shared presenter. CLI plain output and the TUI detail pane render the same
//! rows; neither re-derives meaning. Text from untrusted records is stripped
//! of control characters. Every reason stays listed even when a terminal
//! hides it.
use super::view::*;
use super::ReviewCaseResponse;
use crate::findings::assess_case::{
    Alignment, NextAction, Reason, ReviewNeed, Support, TargetComparison,
};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewCaseReasonLine {
    pub code: &'static str,
    pub subject: String,
    pub refs: String,
    pub next: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewCasePresentation {
    pub status: &'static str,
    pub headline: String,
    pub need: &'static str,
    pub next: &'static str,
    pub rows: Vec<(&'static str, String)>,
    pub reasons: Vec<ReviewCaseReasonLine>,
}

impl ReviewCasePresentation {
    /// Subject, target, need and one next action come first.
    pub fn plain_lines(&self) -> Vec<String> {
        let mut lines = vec![self.headline.clone()];
        lines.extend(
            self.rows
                .iter()
                .map(|(label, value)| format!("{label:<10} {value}")),
        );
        if !self.reasons.is_empty() {
            lines.push("Reasons".to_owned());
        }
        lines.extend(self.reasons.iter().map(reason_text));
        lines
    }
}

fn reason_text(reason: &ReviewCaseReasonLine) -> String {
    format!(
        "  {} {}{} -> {}",
        reason.code, reason.subject, reason.refs, reason.next
    )
}

pub fn present_review_case(response: &ReviewCaseResponse) -> ReviewCasePresentation {
    match response {
        ReviewCaseResponse::Case(case) => present_case(case),
        other => present_unavailable(other),
    }
}

fn present_unavailable(response: &ReviewCaseResponse) -> ReviewCasePresentation {
    let (status, headline) = unavailable_text(response);
    ReviewCasePresentation {
        status,
        headline,
        need: "unknown",
        next: "refresh_read",
        rows: Vec::new(),
        reasons: Vec::new(),
    }
}

fn unavailable_text(response: &ReviewCaseResponse) -> (&'static str, String) {
    match response {
        ReviewCaseResponse::NoRecordedInvestigation => (
            "no_recorded_investigation",
            "No recorded investigation in this workspace.".to_owned(),
        ),
        ReviewCaseResponse::NotFound { reference } => (
            "not_found",
            format!("No finding matches {}.", clean(reference)),
        ),
        ReviewCaseResponse::Unavailable { code, detail } => (
            "unavailable",
            format!("Unavailable ({}): {}", code.as_str(), clean(detail)),
        ),
        ReviewCaseResponse::Stale { .. } => (
            "stale",
            "The read position changed since this view; refresh required.".to_owned(),
        ),
        _ => (
            "changed_during_read",
            "Findings changed during the read; refresh required.".to_owned(),
        ),
    }
}

fn present_case(case: &ReviewCaseV1) -> ReviewCasePresentation {
    let assessment = &case.assessment;
    let next = assessment
        .reasons
        .first()
        .map(|reason| next_text(reason.next))
        .unwrap_or("show_decision_scope");
    ReviewCasePresentation {
        status: "case",
        headline: subject_line(&case.subject),
        need: need_text(assessment.need),
        next,
        rows: case_rows(case, next),
        reasons: assessment.reasons.iter().map(reason_line).collect(),
    }
}

fn subject_line(subject: &CaseSubject) -> String {
    format!(
        "{} {} ({}) {}:{}",
        subject.alias.as_deref().unwrap_or(&subject.reference),
        clean(&subject.rule_id),
        subject.severity.as_str(),
        clean(&subject.file_path),
        subject.start_line
    )
}

fn case_rows(case: &ReviewCaseV1, next: &'static str) -> Vec<(&'static str, String)> {
    let assessment = &case.assessment;
    vec![
        ("Target", target_text(&case.target)),
        ("Need", need_text(assessment.need).to_owned()),
        ("Next", next.to_owned()),
        ("Decision", decision_text(&case.decision)),
        ("Observed", basis_text(&case.observed)),
        ("Later", basis_text(&case.later_observation)),
        ("Reviewed", reviewed_text(&case.reviewed)),
        (
            "Checkout",
            checkout_text(&case.checkout, assessment.checkout),
        ),
        ("Support", support_text(assessment.support).to_owned()),
        ("Legacy", legacy_text(&case.legacy)),
        ("Read", token_text(&case.token)),
    ]
}

fn target_text(target: &CaseTarget) -> String {
    match &target.comparison {
        TargetComparison::NotRequested => "recorded history only; no comparison requested".into(),
        TargetComparison::Unbound { target_id } => format!(
            "{} could not be bound to the decision basis",
            clean(target_id.as_deref().unwrap_or("target"))
        ),
        TargetComparison::Compared(_) if target.mode == CaseTargetMode::Checkout => {
            "explicit checkout compared by the cited file only".into()
        }
        TargetComparison::Compared(compared) => format!(
            "named run {} compared by recorded revision only",
            clean(&compared.target_id)
        ),
    }
}

fn decision_text(decision: &CaseAvailability<CaseDecision>) -> String {
    let Some(decision) = decision.present() else {
        return "not recorded; unreviewed, never inferred".to_owned();
    };
    let id = decision
        .decision_id
        .map(|id| format!("#{id}"))
        .unwrap_or_else(|| "without a decision record".to_owned());
    format!(
        "{} by {} {} ({}): {}",
        decision.verdict.as_str(),
        clean(&decision.author),
        id,
        decision.origin,
        clean(&decision.rationale)
    )
}

fn basis_text(basis: &CaseAvailability<CaseObservedBasis>) -> String {
    match basis.present() {
        Some(basis) => format!(
            "run {} snapshot {} (revision {})",
            clean(&basis.run_id),
            clean(&basis.snapshot_hash),
            lookup_text(&basis.run_lookup)
        ),
        None => "not recorded".to_owned(),
    }
}

fn lookup_text(lookup: &super::super::RecordedRunLookup) -> &'static str {
    use super::super::RecordedRunLookup::*;
    match lookup {
        Found { .. } => "recorded",
        Unreadable => "run summary unreadable",
        OtherTarget => "run belongs to another target",
        NoGitMetadata => "not recorded",
        InvalidCommit => "invalid commit",
        LimitReached => "lookup limit reached",
    }
}

fn reviewed_text(reviewed: &CaseAvailability<CaseReviewedCapture>) -> String {
    match reviewed {
        CaseAvailability::Present(capture) => format!(
            "explicit capture tree {} cited {}",
            clean(&capture.tree_hash),
            clean(capture.cited_path.as_deref().unwrap_or("none"))
        ),
        CaseAvailability::Invalid => {
            "capture invalid or not bound to this decision and target; not used".to_owned()
        }
        CaseAvailability::Unsupported => {
            "capture uses an unsupported schema version; not used".to_owned()
        }
        _ => "no explicit capture; observation-only basis".to_owned(),
    }
}

fn checkout_text(checkout: &CaseCheckout, alignment: Alignment) -> String {
    if !checkout.touched {
        return "unchecked; checkout not read".to_owned();
    }
    format!(
        "{} (explicitly inspected, {})",
        alignment_text(alignment),
        checkout.compared_scope
    )
}

fn legacy_text(legacy: &LegacyReviewOutcome) -> String {
    format!(
        "complete filter {}; source {}; conflict {}; SARIF checkout {}",
        if legacy.complete_filter_member {
            "included"
        } else {
            "excluded"
        },
        legacy
            .source_applicability
            .map(applicability_text)
            .unwrap_or("not classified"),
        legacy.conflict.as_deref().unwrap_or("none"),
        legacy.sarif_checkout_applicability
    )
}

fn applicability_text(value: super::super::WorkspaceReviewSourceApplicability) -> &'static str {
    use super::super::WorkspaceReviewSourceApplicability::*;
    match value {
        LatestObservation => "latest_observation",
        MatchingRecordedSource => "matching_recorded_source",
        ReassessmentRequired => "reassessment_required",
        LaterSourceUnverified => "later_source_unverified",
        UnrecordedSource => "unrecorded_source",
    }
}

fn token_text(token: &super::ReviewReadToken) -> String {
    format!(
        "generation {} seq {} token {}",
        token.generation, token.applied_seq, token.digest
    )
}

fn reason_line(reason: &Reason) -> ReviewCaseReasonLine {
    let mut refs = String::new();
    if !reason.inputs.is_empty() {
        refs.push_str(&format!(" inputs [{}]", clean(&reason.inputs.join(", "))));
    }
    if !reason.evidence.is_empty() {
        refs.push_str(&format!(
            " evidence [{}]",
            clean(&reason.evidence.join(", "))
        ));
    }
    ReviewCaseReasonLine {
        code: reason.code.as_str(),
        subject: clean(&reason.subject),
        refs,
        next: next_text(reason.next),
    }
}

pub(super) fn need_text(need: ReviewNeed) -> &'static str {
    match need {
        ReviewNeed::NoNewBlocker => "no new blocker for the recorded question",
        ReviewNeed::Required => "review required",
        ReviewNeed::Unresolved => "unresolved",
    }
}

fn support_text(support: Support) -> &'static str {
    match support {
        Support::Unassessed => "unassessed; no named property measured",
        Support::Unsupported => "unsupported",
        Support::Indeterminate => "indeterminate",
        Support::Supported => "supported for this observation only",
        Support::Contradicted => "contradicted",
        Support::Contested => "contested",
    }
}

fn alignment_text(alignment: Alignment) -> &'static str {
    match alignment {
        Alignment::Unchecked => "unchecked",
        Alignment::ExactInDeclaredScope => "exact in declared scope",
        Alignment::Changed => "changed",
        Alignment::ConfirmScope => "confirm scope",
        Alignment::Unknown => "unknown",
    }
}

fn next_text(next: NextAction) -> &'static str {
    serde_plain_token(next)
}

/// The snake_case wire token, so plain text and JSON name actions alike.
fn serde_plain_token(next: NextAction) -> &'static str {
    use NextAction::*;
    match next {
        SelectSubject => "select_subject",
        RefreshRead => "refresh_read",
        RequestTargetComparison => "request_target_comparison",
        ConfirmScope => "confirm_scope",
        ReviewDirtyCapture => "review_dirty_capture",
        ShowDecisionScope => "show_decision_scope",
        CompareChangedInput => "compare_changed_input",
        RequestMissingInput => "request_missing_input",
        InspectRunHistory => "inspect_run_history",
        InspectArtifact => "inspect_artifact",
        InspectAncestry => "inspect_ancestry",
        OpenObservation => "open_observation",
        ReconcileEvidence => "reconcile_evidence",
        RequestObservation => "request_observation",
        RecordDecision => "record_decision",
        ResolveFollowUp => "resolve_follow_up",
        ResolveConflict => "resolve_conflict",
    }
}

/// Strip control characters (including terminal escapes) from untrusted text.
pub(super) fn clean(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control()).collect()
}
