//! Named-property support from qualified, independently bound measurements.
//!
//! ```text
//! no subject assessed                    -> unassessed
//! qualified support and contrary         -> contested
//! qualified contrary                     -> contradicted
//! necessary observation missing          -> indeterminate
//! complete support for requested scope   -> supported
//! ```
use super::ancestry::AncestryWalk;
use super::model::{
    CasePolicy, EvidenceKind, EvidenceNode, EvidenceSummary, PropertyQuestion, Support,
};
use super::reasons::{Reason, ReasonCode};
use std::collections::{BTreeMap, BTreeSet};

pub(super) struct SupportResult {
    pub support: Support,
    pub reasons: Vec<Reason>,
    pub summary: EvidenceSummary,
}

pub(super) fn classify_support(
    question: Option<&PropertyQuestion>,
    target_id: Option<&str>,
    evidence: &[EvidenceNode],
    policy: &CasePolicy,
) -> SupportResult {
    let (unique, invalid) = unique_records(evidence);
    let mut summary = EvidenceSummary {
        deliveries: evidence.len(),
        unique_observations: unique.len(),
        ..EvidenceSummary::default()
    };
    let Some(question) = question else {
        return unassessed(summary);
    };
    let qualified = unique
        .iter()
        .copied()
        .filter(|node| qualifies(node, question, target_id))
        .collect::<Vec<_>>();
    summary.qualified = qualified.len();
    let (mut support, mut reasons) = decide(question, &qualified);
    if !invalid.is_empty() {
        reasons.push(Reason::new(ReasonCode::IntegrityFailed, &question.id).with_evidence(invalid));
        if support == Support::Supported {
            support = Support::Indeterminate;
        }
    }
    let (roots, lineage) = lineage_reasons(&unique, &qualified, policy, &question.id);
    summary.primary_roots = roots;
    reasons.extend(lineage);
    SupportResult {
        support,
        reasons,
        summary,
    }
}

fn unassessed(summary: EvidenceSummary) -> SupportResult {
    SupportResult {
        support: Support::Unassessed,
        reasons: Vec::new(),
        summary,
    }
}

/// An identical delivery is idempotent. Quarantine every conflicting
/// copy of an ID, independent of input order, including as a lineage parent.
fn unique_records(evidence: &[EvidenceNode]) -> (Vec<&EvidenceNode>, Vec<String>) {
    let mut nodes = BTreeMap::new();
    let mut invalid = BTreeSet::new();
    for node in evidence {
        if node.id.trim().is_empty()
            || nodes
                .insert(node.id.as_str(), node)
                .is_some_and(|old| old != node)
        {
            invalid.insert(node.id.clone());
        }
    }
    for id in &invalid {
        nodes.remove(id.as_str());
    }
    (nodes.into_values().collect(), invalid.into_iter().collect())
}

/// Structural qualification only: a measurement of this exact question,
/// bound to the compared target, with a measured value.
fn qualifies(node: &EvidenceNode, question: &PropertyQuestion, target_id: Option<&str>) -> bool {
    node.kind == EvidenceKind::Measurement
        && node.question.as_deref() == Some(question.id.as_str())
        && !question.id.trim().is_empty()
        && target_id.is_some_and(|id| !id.trim().is_empty())
        && node.bound_to.as_deref() == target_id
        && node.measured_count.is_some()
}

fn decide(question: &PropertyQuestion, qualified: &[&EvidenceNode]) -> (Support, Vec<Reason>) {
    let (supporting, contrary): (Vec<&EvidenceNode>, Vec<&EvidenceNode>) = qualified
        .iter()
        .copied()
        .partition(|node| node.measured_count == Some(question.expected_count));
    match (supporting.is_empty(), contrary.is_empty()) {
        (false, false) => contested(question, &supporting, &contrary),
        (true, false) => (
            Support::Contradicted,
            vec![Reason::new(ReasonCode::ContraryObservation, &question.id)
                .with_evidence(ids(&contrary))],
        ),
        (true, true) => (
            Support::Indeterminate,
            vec![Reason::new(ReasonCode::ObservationMissing, &question.id)],
        ),
        (false, true) => (Support::Supported, Vec::new()),
    }
}

fn contested(
    question: &PropertyQuestion,
    supporting: &[&EvidenceNode],
    contrary: &[&EvidenceNode],
) -> (Support, Vec<Reason>) {
    let mut all = ids(supporting);
    all.extend(ids(contrary));
    (
        Support::Contested,
        vec![Reason::new(ReasonCode::ConflictingEvidence, &question.id).with_evidence(all)],
    )
}

fn ids(nodes: &[&EvidenceNode]) -> Vec<String> {
    nodes.iter().map(|node| node.id.clone()).collect()
}

/// Primary roots across qualified measurements. Unknown ancestry yields
/// `None`; qualified records sharing a root are disclosed as common origin.
fn lineage_reasons(
    unique: &[&EvidenceNode],
    qualified: &[&EvidenceNode],
    policy: &CasePolicy,
    subject: &str,
) -> (Option<usize>, Vec<Reason>) {
    let mut walk = AncestryWalk::new(unique, policy);
    let mut roots = BTreeSet::new();
    let mut unknown = Vec::new();
    let mut shared = false;
    for node in qualified {
        match walk.roots_of(&node.id) {
            Ok(found) => {
                shared |= !roots.is_disjoint(&found);
                roots.extend(found);
            }
            Err(_) => unknown.push(node.id.clone()),
        }
    }
    if !unknown.is_empty() {
        return (
            None,
            vec![Reason::new(ReasonCode::AncestryUnknown, subject).with_evidence(unknown)],
        );
    }
    (Some(roots.len()), common_origin(qualified, shared, subject))
}

fn common_origin(qualified: &[&EvidenceNode], shared: bool, subject: &str) -> Vec<Reason> {
    if !shared {
        return Vec::new();
    }
    vec![Reason::new(ReasonCode::CommonOrigin, subject).with_evidence(ids(qualified))]
}
