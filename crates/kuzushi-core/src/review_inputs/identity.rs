//! Conservative identity for external observations (KZ-45).
//!
//! Two deliveries are one occurrence only when their complete key matches:
//! repository, engine, rule, path, exact byte range, invocation, output
//! digest and ordinal (domain `kuzushi.external-occurrence/1`). A delivery
//! with any key field missing is its own occurrence. Fingerprints are lookup
//! hints, never identity: a placeholder fingerprint, a rename, a changed
//! ordinal, a multi-engine derivation or an ambiguous range produces an
//! unresolved proposal and never a merge. Only a separate, accepted identity
//! operation may resolve a proposal.
use super::digest::{domain_digest, CanonicalError, DigestRef};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const OCCURRENCE_DOMAIN: &str = "kuzushi.external-occurrence/1";
const DELIVERY_DOMAIN: &str = "kuzushi.external-delivery/1";

/// Pairwise relation detection is quadratic; beyond this many deliveries
/// the comparison stops and the resolution is marked truncated.
pub const MAX_COMPARED_OBSERVATIONS: usize = 512;

const PLACEHOLDERS: &[&str] = &[
    "none",
    "null",
    "nil",
    "n/a",
    "na",
    "unknown",
    "placeholder",
    "todo",
    "tbd",
    "default",
    "fingerprint",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalObservation {
    pub delivery: String,
    pub repository: String,
    pub engine: String,
    pub rule: String,
    /// Native fingerprint, preserved as a lookup hint only.
    pub fingerprint: Option<String>,
    pub path: String,
    pub previous_path: Option<String>,
    pub range: Option<ByteRange>,
    pub ordinal: Option<u64>,
    pub invocation: Option<String>,
    pub output: Option<DigestRef>,
    /// Engine whose rule or result this engine inherited, when declared.
    pub derived_from_engine: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyField {
    Range,
    Ordinal,
    Invocation,
    Output,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationKind {
    PlaceholderFingerprint,
    SharedFingerprint,
    CrossScopeFingerprint,
    PossibleRename,
    OrdinalChanged,
    MultiEngineDerivation,
    AmbiguousRange,
}

/// A proposed relationship between two distinct occurrences. Always
/// unresolved here; it never propagates a dismissal or suppression.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityProposal {
    pub left: String,
    pub right: String,
    pub relation: RelationKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedOccurrence {
    pub id: String,
    pub deliveries: Vec<String>,
    /// Key fields this occurrence lacks. Non-empty means never merged.
    pub missing_key_fields: Vec<KeyField>,
    pub fingerprint_hints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityResolution {
    pub occurrences: Vec<ResolvedOccurrence>,
    pub proposals: Vec<IdentityProposal>,
    pub truncated: bool,
}

/// Empty, a known placeholder word, or one repeated character.
pub fn is_placeholder_fingerprint(value: &str) -> bool {
    let trimmed = value.trim();
    let mut chars = trimmed.chars();
    let first = chars.next();
    first.is_none()
        || chars.all(|character| Some(character) == first)
        || PLACEHOLDERS.contains(&trimmed.to_ascii_lowercase().as_str())
}

/// Group deliveries into occurrences and list unresolved relationships.
pub fn resolve_observation_identity(
    observations: &[ExternalObservation],
) -> Result<IdentityResolution, CanonicalError> {
    let mut sorted = observations.iter().collect::<Vec<_>>();
    sorted.sort_by(|left, right| left.delivery.cmp(&right.delivery));
    let ids = sorted
        .iter()
        .map(|observation| occurrence_id(observation))
        .collect::<Result<Vec<_>, _>>()?;
    let (proposals, truncated) = relation_proposals(&sorted, &ids);
    Ok(IdentityResolution {
        occurrences: group_occurrences(&sorted, &ids),
        proposals,
        truncated,
    })
}

fn missing_key_fields(observation: &ExternalObservation) -> Vec<KeyField> {
    let checks = [
        (observation.range.is_none(), KeyField::Range),
        (observation.ordinal.is_none(), KeyField::Ordinal),
        (
            observation
                .invocation
                .as_deref()
                .is_none_or(|value| value.trim().is_empty()),
            KeyField::Invocation,
        ),
        (
            !observation
                .output
                .as_ref()
                .is_some_and(DigestRef::is_well_formed),
            KeyField::Output,
        ),
    ];
    checks
        .into_iter()
        .filter_map(|(missing, field)| missing.then_some(field))
        .collect()
}

/// Complete keys share an occurrence id; incomplete ones are keyed by the
/// whole delivery so only byte-identical delivery records coincide.
fn occurrence_id(observation: &ExternalObservation) -> Result<String, CanonicalError> {
    if !missing_key_fields(observation).is_empty() {
        let digest = domain_digest(DELIVERY_DOMAIN, observation)?;
        return Ok(format!("unbound:{}", digest.value));
    }
    let key = serde_json::json!({
        "repository": observation.repository,
        "engine": observation.engine,
        "rule": observation.rule,
        "path": observation.path,
        "range": observation.range,
        "ordinal": observation.ordinal,
        "invocation": observation.invocation,
        "output": observation.output,
    });
    Ok(format!(
        "ext:{}",
        domain_digest(OCCURRENCE_DOMAIN, &key)?.value
    ))
}

fn group_occurrences(
    observations: &[&ExternalObservation],
    ids: &[String],
) -> Vec<ResolvedOccurrence> {
    let mut grouped = BTreeMap::<&str, ResolvedOccurrence>::new();
    for (observation, id) in observations.iter().zip(ids) {
        let entry = grouped.entry(id).or_insert_with(|| ResolvedOccurrence {
            id: id.clone(),
            deliveries: Vec::new(),
            missing_key_fields: missing_key_fields(observation),
            fingerprint_hints: Vec::new(),
        });
        entry.deliveries.push(observation.delivery.clone());
        entry
            .fingerprint_hints
            .extend(observation.fingerprint.clone());
    }
    grouped
        .into_values()
        .map(|mut occurrence| {
            occurrence.fingerprint_hints.sort();
            occurrence.fingerprint_hints.dedup();
            occurrence
        })
        .collect()
}

fn relation_proposals(
    observations: &[&ExternalObservation],
    ids: &[String],
) -> (Vec<IdentityProposal>, bool) {
    let limit = observations.len().min(MAX_COMPARED_OBSERVATIONS);
    let compared = || observations.iter().copied().zip(ids).take(limit);
    let mut found = BTreeSet::new();
    for (index, left) in compared().enumerate() {
        for right in compared().skip(index + 1) {
            found.extend(pair_proposals(left, right));
        }
    }
    (found.into_iter().collect(), observations.len() > limit)
}

type Detector = fn(&ExternalObservation, &ExternalObservation) -> bool;

const DETECTORS: [(RelationKind, Detector); 7] = [
    (RelationKind::PlaceholderFingerprint, placeholder_pair),
    (RelationKind::SharedFingerprint, shared_fingerprint),
    (RelationKind::CrossScopeFingerprint, cross_scope_fingerprint),
    (RelationKind::PossibleRename, possible_rename),
    (RelationKind::OrdinalChanged, ordinal_changed),
    (RelationKind::MultiEngineDerivation, multi_engine),
    (RelationKind::AmbiguousRange, ambiguous_range),
];

fn pair_proposals(
    (left, left_id): (&ExternalObservation, &String),
    (right, right_id): (&ExternalObservation, &String),
) -> Vec<IdentityProposal> {
    if left_id == right_id {
        return Vec::new();
    }
    let (first, second) = (left_id.min(right_id), left_id.max(right_id));
    DETECTORS
        .iter()
        .filter(|(_, detect)| detect(left, right) || detect(right, left))
        .map(|(relation, _)| IdentityProposal {
            left: first.clone(),
            right: second.clone(),
            relation: *relation,
        })
        .collect()
}

fn same_scope(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    left.repository == right.repository && left.engine == right.engine && left.rule == right.rule
}

fn real_fingerprint(observation: &ExternalObservation) -> Option<&str> {
    observation
        .fingerprint
        .as_deref()
        .filter(|value| !is_placeholder_fingerprint(value))
}

fn placeholder_pair(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    left.fingerprint.is_some()
        && left.fingerprint == right.fingerprint
        && left
            .fingerprint
            .as_deref()
            .is_some_and(is_placeholder_fingerprint)
}

fn same_real_fingerprint(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    real_fingerprint(left).is_some() && real_fingerprint(left) == real_fingerprint(right)
}

fn shared_fingerprint(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    same_real_fingerprint(left, right) && same_scope(left, right)
}

fn cross_scope_fingerprint(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    same_real_fingerprint(left, right) && !same_scope(left, right)
}

fn possible_rename(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    left.path != right.path && left.previous_path.as_deref() == Some(right.path.as_str())
}

fn ordinal_changed(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    same_scope(left, right)
        && left.path == right.path
        && left.range == right.range
        && left.ordinal.is_some()
        && right.ordinal.is_some()
        && left.ordinal != right.ordinal
}

fn multi_engine(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    left.engine != right.engine
        && left.derived_from_engine.as_deref() == Some(right.engine.as_str())
}

/// A missing range, or overlapping ranges that are not identical.
fn ambiguous_range(left: &ExternalObservation, right: &ExternalObservation) -> bool {
    let same_place =
        left.repository == right.repository && left.path == right.path && left.rule == right.rule;
    same_place
        && match (left.range, right.range) {
            (Some(a), Some(b)) => a != b && a.start < b.end && b.start < a.end,
            _ => true,
        }
}
