//! Existing graph nodes mapped to immutable subject references (KZ-21).
//!
//! Each legacy node keeps its original id. A node binds to an immutable
//! subject only with a portable path, a content digest and a valid byte
//! range; the subject digest (domain `kuzushi.subject/1`) covers basis, path,
//! blob, range and kind. Unbound spans and edges with missing endpoints stay
//! inspectable with a named gap, and cannot promote a claim: only bound
//! nodes yield an evidence binding, and only provenance edges become
//! evidence parents, so a missing parent keeps ancestry unknown.
use super::digest::{domain_digest, DigestRef};
use super::manifest::is_portable_locator;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const SUBJECT_DOMAIN: &str = "kuzushi.subject/1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyGraphNode {
    pub legacy_id: String,
    pub kind: String,
    pub path: Option<String>,
    pub blob: Option<DigestRef>,
    pub byte_start: Option<u64>,
    pub byte_end: Option<u64>,
    /// Exact blob length, when recorded. Bounds the range check.
    pub blob_len: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    DerivedFrom,
    MeasuredOn,
    Cites,
    Qualifies,
    Contradicts,
    DuplicateOf,
    Supersedes,
    Requires,
    Navigation,
}

impl EdgeKind {
    /// Only derivation carries provenance into ancestry.
    pub fn is_provenance(self) -> bool {
        self == Self::DerivedFrom
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LegacyGraphEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingGap {
    MissingPath,
    UnsafePath,
    MissingBlob,
    MissingRange,
    InvalidRange,
    DuplicateLegacyId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SubjectBinding {
    Bound { subject: DigestRef },
    Unbound { gap: BindingGap },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImmutableRef {
    pub legacy_id: String,
    pub kind: String,
    pub path: Option<String>,
    pub binding: SubjectBinding,
}

impl ImmutableRef {
    pub fn is_bound(&self) -> bool {
        matches!(self.binding, SubjectBinding::Bound { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EndpointState {
    Bound,
    /// At least one endpoint id has no node.
    MissingEndpoint {
        missing: Vec<String>,
    },
    /// Both endpoints exist but at least one is unbound.
    UnboundEndpoint {
        unbound: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EdgeRef {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub endpoints: EndpointState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphRefMap {
    pub basis: String,
    pub nodes: Vec<ImmutableRef>,
    pub edges: Vec<EdgeRef>,
}

impl GraphRefMap {
    pub fn node(&self, legacy_id: &str) -> Option<&ImmutableRef> {
        self.nodes.iter().find(|node| node.legacy_id == legacy_id)
    }

    /// The basis a node may bind evidence to: the map basis for a bound
    /// node, `None` otherwise. An unbound span cannot qualify a measurement.
    pub fn evidence_binding(&self, legacy_id: &str) -> Option<String> {
        self.node(legacy_id)
            .filter(|node| node.is_bound())
            .map(|_| self.basis.clone())
    }

    /// Provenance parents of a node, including ids with no node, so an
    /// unresolved parent keeps independence unknown downstream.
    pub fn provenance_parents(&self, legacy_id: &str) -> Vec<String> {
        let mut parents = self
            .edges
            .iter()
            .filter(|edge| edge.kind.is_provenance() && edge.from == legacy_id)
            .map(|edge| edge.to.clone())
            .collect::<Vec<_>>();
        parents.sort();
        parents.dedup();
        parents
    }
}

/// Map legacy nodes and edges for one basis. Output order is by legacy id,
/// then edge endpoints and kind.
pub fn map_graph(basis: &str, nodes: &[LegacyGraphNode], edges: &[LegacyGraphEdge]) -> GraphRefMap {
    let duplicates = duplicate_ids(nodes);
    let mut refs = nodes
        .iter()
        .map(|node| immutable_ref(basis, node, duplicates.contains(node.legacy_id.as_str())))
        .collect::<Vec<_>>();
    refs.sort_by(|left, right| {
        (&left.legacy_id, &left.path, &left.kind).cmp(&(&right.legacy_id, &right.path, &right.kind))
    });
    let by_id = refs
        .iter()
        .map(|node| (node.legacy_id.as_str(), node))
        .collect::<BTreeMap<_, _>>();
    let mut edge_refs = edges
        .iter()
        .map(|edge| edge_ref(edge, &by_id))
        .collect::<Vec<_>>();
    edge_refs.sort_by(|left, right| {
        (&left.from, &left.to, left.kind).cmp(&(&right.from, &right.to, right.kind))
    });
    GraphRefMap {
        basis: basis.to_owned(),
        nodes: refs,
        edges: edge_refs,
    }
}

fn duplicate_ids(nodes: &[LegacyGraphNode]) -> BTreeSet<&str> {
    let mut seen = BTreeSet::new();
    nodes
        .iter()
        .map(|node| node.legacy_id.as_str())
        .filter(|id| !seen.insert(*id))
        .collect()
}

fn immutable_ref(basis: &str, node: &LegacyGraphNode, duplicate: bool) -> ImmutableRef {
    let binding = match (duplicate, binding_gap(node)) {
        (true, _) => SubjectBinding::Unbound {
            gap: BindingGap::DuplicateLegacyId,
        },
        (false, Some(gap)) => SubjectBinding::Unbound { gap },
        (false, None) => subject_binding(basis, node),
    };
    ImmutableRef {
        legacy_id: node.legacy_id.clone(),
        kind: node.kind.clone(),
        path: node.path.clone(),
        binding,
    }
}

fn binding_gap(node: &LegacyGraphNode) -> Option<BindingGap> {
    let Some(path) = node.path.as_deref() else {
        return Some(BindingGap::MissingPath);
    };
    let checks = [
        (!is_portable_locator(path), BindingGap::UnsafePath),
        (
            !node.blob.as_ref().is_some_and(DigestRef::is_well_formed),
            BindingGap::MissingBlob,
        ),
        (
            node.byte_start.is_none() || node.byte_end.is_none(),
            BindingGap::MissingRange,
        ),
        (!range_is_valid(node), BindingGap::InvalidRange),
    ];
    checks
        .into_iter()
        .find_map(|(failed, gap)| failed.then_some(gap))
}

/// Start before end, and end within the recorded blob length when known.
fn range_is_valid(node: &LegacyGraphNode) -> bool {
    match (node.byte_start, node.byte_end) {
        (Some(start), Some(end)) => start < end && node.blob_len.is_none_or(|len| end <= len),
        _ => false,
    }
}

/// A digest failure leaves the node unbound rather than inventing a subject.
fn subject_binding(basis: &str, node: &LegacyGraphNode) -> SubjectBinding {
    let core = serde_json::json!({
        "basis": basis,
        "path": node.path,
        "blob": node.blob,
        "byteStart": node.byte_start,
        "byteEnd": node.byte_end,
        "kind": node.kind,
    });
    match domain_digest(SUBJECT_DOMAIN, &core) {
        Ok(subject) => SubjectBinding::Bound { subject },
        Err(_) => SubjectBinding::Unbound {
            gap: BindingGap::InvalidRange,
        },
    }
}

fn edge_ref(edge: &LegacyGraphEdge, nodes: &BTreeMap<&str, &ImmutableRef>) -> EdgeRef {
    let endpoints = [edge.from.as_str(), edge.to.as_str()];
    let missing = endpoints
        .iter()
        .filter(|id| !nodes.contains_key(**id))
        .map(|id| (*id).to_owned())
        .collect::<Vec<_>>();
    let unbound = endpoints
        .iter()
        .filter(|id| nodes.get(**id).is_some_and(|node| !node.is_bound()))
        .map(|id| (*id).to_owned())
        .collect::<Vec<_>>();
    let state = match (missing.is_empty(), unbound.is_empty()) {
        (false, _) => EndpointState::MissingEndpoint { missing },
        (true, false) => EndpointState::UnboundEndpoint { unbound },
        (true, true) => EndpointState::Bound,
    };
    EdgeRef {
        from: edge.from.clone(),
        to: edge.to.clone(),
        kind: edge.kind,
        endpoints: state,
    }
}
