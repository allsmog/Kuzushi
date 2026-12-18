//! Shared origin and derived assertions (KZ-22).
//!
//! Every delivery keeps its own record, but identity comes from the
//! underlying occurrence `(producer, invocation, output digest, ordinal)`,
//! digested in domain `kuzushi.occurrence/1`. A repeated export of one
//! emission is one occurrence with two deliveries. A model summary is a
//! derived assertion whose parents are the occurrences it summarizes, so it
//! adds no independent root. The trace emits one `EvidenceNode` per
//! delivery for `assess_case`, which collapses identical deliveries,
//! quarantines conflicting copies and counts primary roots.
use super::digest::{domain_digest, CanonicalError, DigestRef};
use crate::findings::assess_case::{EvidenceKind, EvidenceNode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const OCCURRENCE_DOMAIN: &str = "kuzushi.occurrence/1";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OccurrenceKey {
    /// Producer namespace, such as `scanner.example`.
    pub producer: String,
    pub invocation: String,
    pub output: DigestRef,
    pub ordinal: u64,
}

impl OccurrenceKey {
    /// Stable evidence id for this occurrence.
    pub fn evidence_id(&self) -> Result<String, CanonicalError> {
        Ok(format!(
            "occ:{}",
            domain_digest(OCCURRENCE_DOMAIN, self)?.value
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Assertion {
    /// A measured count for one question, bound to one basis when known.
    Measurement {
        question: String,
        #[serde(rename = "boundTo")]
        bound_to: Option<String>,
        #[serde(rename = "measuredCount")]
        measured_count: u64,
    },
    /// An explanation of other records. Adds no measurement.
    Interpretation { question: Option<String> },
    /// A source link. Adds no measurement.
    Locator { question: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LineageRecord {
    /// Delivery record id, preserved for display.
    pub delivery: String,
    pub occurrence: OccurrenceKey,
    pub assertion: Assertion,
    /// Occurrences this record was derived from. Provenance only.
    pub derived_from: Vec<OccurrenceKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OccurrenceDeliveries {
    pub occurrence: String,
    pub deliveries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LineageTrace {
    /// One node per delivery, in delivery-id order.
    pub nodes: Vec<EvidenceNode>,
    pub occurrences: Vec<OccurrenceDeliveries>,
}

/// Build evidence nodes from delivery records. Input order never changes
/// the result.
pub fn trace_lineage(records: &[LineageRecord]) -> Result<LineageTrace, CanonicalError> {
    let mut sorted = records.iter().collect::<Vec<_>>();
    sorted.sort_by(|left, right| left.delivery.cmp(&right.delivery));
    let mut nodes = Vec::with_capacity(sorted.len());
    let mut occurrences = BTreeMap::<String, Vec<String>>::new();
    for record in sorted {
        let node = evidence_node(record)?;
        occurrences
            .entry(node.id.clone())
            .or_default()
            .push(record.delivery.clone());
        nodes.push(node);
    }
    Ok(LineageTrace {
        nodes,
        occurrences: occurrences
            .into_iter()
            .map(|(occurrence, deliveries)| OccurrenceDeliveries {
                occurrence,
                deliveries,
            })
            .collect(),
    })
}

fn evidence_node(record: &LineageRecord) -> Result<EvidenceNode, CanonicalError> {
    let mut parents = record
        .derived_from
        .iter()
        .map(OccurrenceKey::evidence_id)
        .collect::<Result<Vec<_>, _>>()?;
    parents.sort();
    parents.dedup();
    let (kind, question, bound_to, measured_count) = assertion_fields(&record.assertion);
    Ok(EvidenceNode {
        id: record.occurrence.evidence_id()?,
        kind,
        question,
        bound_to,
        measured_count,
        parents,
    })
}

fn assertion_fields(
    assertion: &Assertion,
) -> (EvidenceKind, Option<String>, Option<String>, Option<u64>) {
    match assertion {
        Assertion::Measurement {
            question,
            bound_to,
            measured_count,
        } => (
            EvidenceKind::Measurement,
            Some(question.clone()),
            bound_to.clone(),
            Some(*measured_count),
        ),
        Assertion::Interpretation { question } => {
            (EvidenceKind::Interpretation, question.clone(), None, None)
        }
        Assertion::Locator { question } => (EvidenceKind::Locator, question.clone(), None, None),
    }
}
