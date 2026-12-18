//! Target alignment: compares a reviewed basis with a requested target.
//!
//! ```text
//! no comparison requested                    -> unchecked
//! target identity or scope cannot be bound   -> unknown
//! a required input is known different        -> changed
//! requirements empty, incomplete or unstable -> unknown
//! dirty, context caution or other change     -> confirm_scope
//! complete match under clean policy          -> exact_in_declared_scope
//! ```
use super::model::{Alignment, ComparedTarget, InputComparison, InputStatus, TargetComparison};
use super::reasons::{Reason, ReasonCode};
use std::collections::{BTreeMap, BTreeSet};

/// Build a comparison of two named snapshots from logical path to raw
/// content digest maps. A required input absent on both sides is `excluded`;
/// absent on one side is `missing`. Neither side is ever filled from a checkout.
pub fn compare_named_snapshots(
    target_id: &str,
    dirty: Option<bool>,
    required: &[String],
    reviewed: &BTreeMap<String, String>,
    target: &BTreeMap<String, String>,
) -> TargetComparison {
    let required = required.iter().cloned().collect::<BTreeSet<_>>();
    TargetComparison::Compared(ComparedTarget {
        target_id: target_id.to_owned(),
        dirty,
        requirements_declared: !required.is_empty(),
        inputs: required
            .iter()
            .map(|input| InputComparison {
                input: input.clone(),
                status: compare_input(reviewed.get(input), target.get(input)),
            })
            .collect(),
        undeclared_change: undeclared_change(&required, reviewed, target),
        context_caution: false,
    })
}

fn compare_input(before: Option<&String>, after: Option<&String>) -> InputStatus {
    match (before, after) {
        (Some(before), Some(after)) if before.trim().is_empty() || after.trim().is_empty() => {
            InputStatus::Missing
        }
        (Some(before), Some(after)) if before == after => InputStatus::Matched,
        (Some(_), Some(_)) => InputStatus::Changed,
        (None, None) => InputStatus::Excluded,
        _ => InputStatus::Missing,
    }
}

fn undeclared_change(
    required: &BTreeSet<String>,
    reviewed: &BTreeMap<String, String>,
    target: &BTreeMap<String, String>,
) -> bool {
    reviewed
        .keys()
        .chain(target.keys())
        .filter(|path| !required.contains(*path))
        .any(|path| reviewed.get(path) != target.get(path))
}

pub(super) fn classify_target(comparison: &TargetComparison) -> (Alignment, Vec<Reason>) {
    match comparison {
        TargetComparison::NotRequested => (
            Alignment::Unchecked,
            vec![Reason::new(ReasonCode::NoTargetRequested, "target")],
        ),
        other => classify_requested(other),
    }
}

/// The checkout dimension states `unchecked` without a reason row, so an
/// untouched checkout never competes with the case headline.
pub(super) fn classify_checkout(comparison: &TargetComparison) -> (Alignment, Vec<Reason>) {
    match comparison {
        TargetComparison::NotRequested => (Alignment::Unchecked, Vec::new()),
        other => classify_requested(other),
    }
}

fn classify_requested(comparison: &TargetComparison) -> (Alignment, Vec<Reason>) {
    match comparison {
        TargetComparison::Compared(target) => classify_compared(target),
        _ => (
            Alignment::Unknown,
            vec![Reason::new(
                ReasonCode::ScopeMismatch,
                comparison.target_id().unwrap_or("target"),
            )],
        ),
    }
}

fn classify_compared(target: &ComparedTarget) -> (Alignment, Vec<Reason>) {
    if target.target_id.trim().is_empty() {
        return (
            Alignment::Unknown,
            vec![Reason::new(ReasonCode::ScopeMismatch, "target")],
        );
    }
    let mut changed = input_reasons(target, |status| status == InputStatus::Changed);
    if !changed.is_empty() {
        changed.extend(requirement_gaps(target));
        return (Alignment::Changed, changed);
    }
    let gaps = requirement_gaps(target);
    if !gaps.is_empty() {
        return (Alignment::Unknown, gaps);
    }
    scope_alignment(target)
}

fn requirement_gaps(target: &ComparedTarget) -> Vec<Reason> {
    if !target.requirements_declared || target.inputs.is_empty() {
        return vec![Reason::new(ReasonCode::InputMissing, &target.target_id)
            .with_inputs(vec!["requirement-manifest".to_owned()])];
    }
    input_reasons(target, |status| {
        !matches!(status, InputStatus::Matched | InputStatus::Changed)
    })
}

fn input_reasons(target: &ComparedTarget, select: impl Fn(InputStatus) -> bool) -> Vec<Reason> {
    target
        .inputs
        .iter()
        .filter(|input| select(input.status))
        .map(|input| input_reason(&target.target_id, input))
        .collect()
}

fn input_reason(target_id: &str, input: &InputComparison) -> Reason {
    let code = match input.status {
        InputStatus::Changed => ReasonCode::SourceChanged,
        InputStatus::Excluded => ReasonCode::InputExcluded,
        _ => ReasonCode::InputMissing,
    };
    Reason::new(code, target_id).with_inputs(vec![input.input.clone()])
}

fn scope_alignment(target: &ComparedTarget) -> (Alignment, Vec<Reason>) {
    match target.dirty {
        None => (
            Alignment::Unknown,
            vec![Reason::new(
                ReasonCode::DirtyStateUnknown,
                &target.target_id,
            )],
        ),
        Some(true) => dirty_alignment(target),
        Some(false) => clean_alignment(target),
    }
}

fn dirty_alignment(target: &ComparedTarget) -> (Alignment, Vec<Reason>) {
    let mut reasons = vec![Reason::new(ReasonCode::DirtyTarget, &target.target_id)];
    if needs_scope_confirmation(target) {
        reasons.push(Reason::new(
            ReasonCode::ScopeConfirmation,
            &target.target_id,
        ));
    }
    (Alignment::ConfirmScope, reasons)
}

fn clean_alignment(target: &ComparedTarget) -> (Alignment, Vec<Reason>) {
    if needs_scope_confirmation(target) {
        return (
            Alignment::ConfirmScope,
            vec![Reason::new(
                ReasonCode::ScopeConfirmation,
                &target.target_id,
            )],
        );
    }
    let matched = target.inputs.iter().map(|input| input.input.clone());
    (
        Alignment::ExactInDeclaredScope,
        vec![Reason::new(ReasonCode::MatchingInputs, &target.target_id)
            .with_inputs(matched.collect())],
    )
}

fn needs_scope_confirmation(target: &ComparedTarget) -> bool {
    target.undeclared_change || target.context_caution
}
