//! Pure review-case assessment policy (`kuzushi.case-policy/1`).
//!
//! API contract (stable public surface, re-exported as
//! `kuzushi_core::findings::assess_case`):
//!
//! ```text
//! pub fn assess_case(facts: &CaseFacts, policy: &CasePolicy) -> Assessment
//! pub fn compare_named_snapshots(
//!     target_id: &str, dirty: Option<bool>, required: &[String],
//!     reviewed: &BTreeMap<String, String>, target: &BTreeMap<String, String>,
//! ) -> TargetComparison
//!
//! CaseFacts  { decision: Option<DecisionFact>, recordedSource: RecordedSourceStatus,
//!              target: TargetComparison, checkout: TargetComparison,
//!              question: Option<PropertyQuestion>, evidence: Vec<EvidenceNode> }
//! DecisionFact { id, verdict, eventHash, conflict, reviewedCapture }
//! TargetComparison = not_requested | unbound { targetId } | compared(ComparedTarget)
//! ComparedTarget { targetId, dirty, requirementsDeclared, inputs: [InputComparison],
//!                  undeclaredChange, contextCaution }
//! InputComparison { input, status: matched|changed|missing|excluded|unstable|incomparable }
//! PropertyQuestion { id, expectedCount }
//! EvidenceNode { id, kind: measurement|interpretation|locator, question,
//!                boundTo, measuredCount, parents }
//!
//! Assessment { policy, recordedSource, alignment, checkout, support, need,
//!              headline, reasons: [Reason], evidence: EvidenceSummary }
//! Alignment  = unchecked | exact_in_declared_scope | changed | confirm_scope | unknown
//! Support    = unassessed | unsupported | indeterminate | supported | contradicted | contested
//! ReviewNeed = no_new_blocker | required | unresolved
//! Reason     { code: SCREAMING_SNAKE ReasonCode, subject, inputs, evidence, next: NextAction }
//! EvidenceSummary { deliveries, uniqueObservations, qualified, primaryRoots: Option<usize> }
//! ```
//!
//! The function reads no filesystem, database, clock, network, model or
//! process. It never transfers a historical decision: `no_new_blocker` covers
//! only the named question and never means "safe". Deferred, unreviewed and
//! missing observations are never favorable. Qualification of an observation
//! is computed from its structure (kind, question, binding), never trusted
//! from a supplied flag.
mod alignment;
mod ancestry;
mod model;
mod need;
mod reasons;
mod support;

pub use alignment::compare_named_snapshots;
pub use model::*;
pub use reasons::{NextAction, Reason, ReasonCode};

/// Evaluate frozen case facts under one policy version. Deterministic: input
/// order of evidence, inputs and reasons never changes the result.
pub fn assess_case(facts: &CaseFacts, policy: &CasePolicy) -> Assessment {
    let (alignment, mut reasons) = alignment::classify_target(&facts.target);
    let (checkout, checkout_reasons) = alignment::classify_checkout(&facts.checkout);
    let support = support::classify_support(
        facts.question.as_ref(),
        match &facts.target {
            TargetComparison::Compared(t) => Some(t.target_id.as_str()),
            _ => None,
        },
        &facts.evidence,
        policy,
    );
    let (decision_need, decision_reasons) =
        need::decision_need(facts.decision.as_ref(), facts.recorded_source);
    reasons.extend(checkout_reasons);
    reasons.extend(support.reasons);
    reasons.extend(decision_reasons);
    let need = decision_need
        .max(need::target_need(alignment, support.support))
        .max(need::checkout_need(checkout));
    let reasons = reasons::order_reasons(reasons);
    Assessment {
        policy: policy.version.clone(),
        recorded_source: facts.recorded_source,
        alignment,
        checkout,
        support: support.support,
        need,
        headline: reasons.first().map(|reason| reason.code),
        reasons,
        evidence: support.summary,
    }
}

#[cfg(test)]
mod tests;
