//! Review need from the historical decision, the target and the checkout.
//! The strongest need wins; nothing here can upgrade a decision to assurance.
use super::model::{Alignment, DecisionFact, RecordedSourceStatus, ReviewNeed, Support};
use super::reasons::{Reason, ReasonCode};
use crate::findings::ReviewDecisionVerdict;

pub(super) fn target_need(alignment: Alignment, support: Support) -> ReviewNeed {
    if support.is_adverse() {
        return ReviewNeed::Required;
    }
    match alignment {
        Alignment::Changed | Alignment::ConfirmScope => ReviewNeed::Required,
        Alignment::Unknown => ReviewNeed::Unresolved,
        Alignment::Unchecked | Alignment::ExactInDeclaredScope => support_need(support),
    }
}

fn support_need(support: Support) -> ReviewNeed {
    match support {
        Support::Supported | Support::Unassessed => ReviewNeed::NoNewBlocker,
        _ => ReviewNeed::Unresolved,
    }
}

/// A changed live checkout requires review; an unknown or unchecked checkout
/// is reported in its own field and never lowers or raises the recorded need.
pub(super) fn checkout_need(checkout: Alignment) -> ReviewNeed {
    if checkout == Alignment::Changed {
        ReviewNeed::Required
    } else {
        ReviewNeed::NoNewBlocker
    }
}

pub(super) fn decision_need(
    decision: Option<&DecisionFact>,
    recorded: RecordedSourceStatus,
) -> (ReviewNeed, Vec<Reason>) {
    let Some(decision) = decision.filter(|decision| decision.verdict.is_terminal()) else {
        return (
            ReviewNeed::Unresolved,
            vec![Reason::new(ReasonCode::Unreviewed, "decision")],
        );
    };
    if decision.conflict.is_some() {
        return (
            ReviewNeed::Required,
            vec![Reason::new(ReasonCode::DecisionConflict, &decision.id)],
        );
    }
    terminal_decision_need(decision, recorded)
}

fn terminal_decision_need(
    decision: &DecisionFact,
    recorded: RecordedSourceStatus,
) -> (ReviewNeed, Vec<Reason>) {
    let (mut need, mut reasons) = recorded_source_need(recorded, &decision.id);
    if decision.verdict == ReviewDecisionVerdict::Deferred {
        need = need.max(ReviewNeed::Unresolved);
        reasons.push(Reason::new(ReasonCode::DecisionDeferred, &decision.id));
    }
    if !decision.reviewed_capture {
        reasons.push(Reason::new(ReasonCode::ObservationOnly, &decision.id));
    }
    (need, reasons)
}

fn recorded_source_need(
    recorded: RecordedSourceStatus,
    decision_id: &str,
) -> (ReviewNeed, Vec<Reason>) {
    use RecordedSourceStatus::*;
    let code = match recorded {
        LatestObservation | MatchingRecordedSource => return (ReviewNeed::NoNewBlocker, vec![]),
        ReassessmentRequired => return source_changed(decision_id),
        RunLookupLimit => ReasonCode::RunLookupLimit,
        LaterSourceUnverified | UnrecordedSource | NoDecision => ReasonCode::InputMissing,
    };
    (
        ReviewNeed::Unresolved,
        vec![Reason::new(code, decision_id).with_inputs(vec!["recorded-source".to_owned()])],
    )
}

fn source_changed(decision_id: &str) -> (ReviewNeed, Vec<Reason>) {
    (
        ReviewNeed::Required,
        vec![Reason::new(ReasonCode::SourceChanged, decision_id)
            .with_inputs(vec!["recorded-source".to_owned()])],
    )
}
