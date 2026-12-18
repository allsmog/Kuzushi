//! Reproducible input manifest (KZ-20).
//!
//! A manifest records, for one named basis, the inclusion policy, context
//! version and every declared input with its role, logical locator, native
//! digest and version. Missing values stay visible as `Recorded` states; a
//! missing capture is never reconstructed from a checkout. Comparison emits
//! the existing `TargetComparison` so `assess_case` owns alignment policy.
use super::digest::{domain_digest, CanonicalError, DigestRef};
use crate::findings::assess_case::{
    ComparedTarget, InputComparison, InputStatus, TargetComparison,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const INPUT_MANIFEST_SCHEMA: &str = "kuzushi.input-manifest/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputRole {
    Source,
    Helper,
    Generated,
    Config,
    Rule,
    Tool,
    Context,
    Dependency,
    Assumption,
}

impl InputRole {
    /// Roles whose identity includes a version beside the content digest.
    pub fn expects_version(self) -> bool {
        matches!(
            self,
            Self::Rule | Self::Tool | Self::Context | Self::Dependency
        )
    }
}

/// A recorded value or the named reason it is absent. `Absent` is a positive
/// receipt: a complete permitted read checked and found no such input.
/// `Excluded` means the inclusion policy kept the input out of the read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Recorded<T> {
    Present(T),
    Absent,
    NotRecorded,
    Missing,
    Withheld,
    Excluded,
}

impl<T> Recorded<T> {
    pub fn present(&self) -> Option<&T> {
        match self {
            Self::Present(value) => Some(value),
            _ => None,
        }
    }

    /// A value or an absence receipt was captured.
    pub fn is_recorded(&self) -> bool {
        matches!(self, Self::Present(_) | Self::Absent)
    }

    /// Wire token of the state, for gap reporting.
    pub fn state(&self) -> &'static str {
        match self {
            Self::Present(_) => "present",
            Self::Absent => "absent",
            Self::NotRecorded => "not_recorded",
            Self::Missing => "missing",
            Self::Withheld => "withheld",
            Self::Excluded => "excluded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestEntry {
    /// Stable logical input key, such as a normalized path or `rule:<id>`.
    pub key: String,
    pub role: InputRole,
    /// Normalized logical path below the basis root, when the input is a file.
    pub locator: Option<String>,
    pub digest: Recorded<DigestRef>,
    pub version: Recorded<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InputManifest {
    pub schema: String,
    /// Named basis this manifest describes, such as a snapshot identifier.
    pub basis: String,
    pub inclusion_policy: Recorded<String>,
    pub context_version: Recorded<String>,
    /// `None` when dirty state was not recorded; never assumed clean.
    pub dirty: Option<bool>,
    pub entries: Vec<ManifestEntry>,
}

impl InputManifest {
    pub fn entry(&self, key: &str) -> Option<&ManifestEntry> {
        self.entries.iter().find(|entry| entry.key == key)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "issue", content = "key", rename_all = "snake_case")]
pub enum ManifestIssue {
    UnsupportedSchema(String),
    EmptyBasis,
    EmptyKey,
    DuplicateKey(String),
    UnsafeLocator(String),
    MalformedDigest(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestField {
    InclusionPolicy,
    ContextVersion,
    Dirty,
    Digest,
    Version,
}

/// One value the manifest does not carry. `subject` is the entry key, or
/// `manifest` for manifest-level fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestGap {
    pub subject: String,
    pub field: ManifestField,
    pub state: &'static str,
}

/// Structural issues in stable order. An empty list does not vouch for the
/// recorded values; it only says the manifest is well formed.
pub fn validate_manifest(manifest: &InputManifest) -> Vec<ManifestIssue> {
    let mut issues = BTreeSet::new();
    if manifest.schema != INPUT_MANIFEST_SCHEMA {
        issues.insert(ManifestIssue::UnsupportedSchema(manifest.schema.clone()));
    }
    if manifest.basis.trim().is_empty() {
        issues.insert(ManifestIssue::EmptyBasis);
    }
    let mut seen = BTreeSet::new();
    for entry in &manifest.entries {
        issues.extend(entry_issues(entry, seen.insert(entry.key.as_str())));
    }
    issues.into_iter().collect()
}

fn entry_issues(entry: &ManifestEntry, first: bool) -> Vec<ManifestIssue> {
    let key = entry.key.clone();
    let checks = [
        (entry.key.trim().is_empty(), ManifestIssue::EmptyKey),
        (!first, ManifestIssue::DuplicateKey(key.clone())),
        (
            entry
                .locator
                .as_deref()
                .is_some_and(|path| !is_portable_locator(path)),
            ManifestIssue::UnsafeLocator(key.clone()),
        ),
        (
            entry
                .digest
                .present()
                .is_some_and(|digest| !digest.is_well_formed()),
            ManifestIssue::MalformedDigest(key),
        ),
    ];
    checks
        .into_iter()
        .filter_map(|(failed, issue)| failed.then_some(issue))
        .collect()
}

/// Relative, forward-slash, no empty, `.` or `..` segment, and no NUL,
/// backslash or colon (which would admit drive letters and stream names).
pub(super) fn is_portable_locator(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\\', '\0', ':'])
        && path
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
}

/// Every value the manifest leaves absent. Versions are reported only for
/// roles that expect one.
pub fn manifest_gaps(manifest: &InputManifest) -> Vec<ManifestGap> {
    let mut gaps = vec![
        gap(
            "manifest",
            ManifestField::InclusionPolicy,
            &manifest.inclusion_policy,
        ),
        gap(
            "manifest",
            ManifestField::ContextVersion,
            &manifest.context_version,
        ),
        manifest.dirty.is_none().then(|| ManifestGap {
            subject: "manifest".to_owned(),
            field: ManifestField::Dirty,
            state: "not_recorded",
        }),
    ];
    for entry in &manifest.entries {
        gaps.push(gap(&entry.key, ManifestField::Digest, &entry.digest));
        gaps.push(
            gap(&entry.key, ManifestField::Version, &entry.version)
                .filter(|_| entry.role.expects_version()),
        );
    }
    let mut gaps = gaps.into_iter().flatten().collect::<Vec<_>>();
    gaps.sort();
    gaps
}

fn gap<T>(subject: &str, field: ManifestField, value: &Recorded<T>) -> Option<ManifestGap> {
    (!value.is_recorded()).then(|| ManifestGap {
        subject: subject.to_owned(),
        field,
        state: value.state(),
    })
}

/// Order-independent digest in domain `kuzushi.input-manifest/1`. Entries
/// are sorted by key, so reordering a manifest never changes its identity.
pub fn manifest_digest(manifest: &InputManifest) -> Result<DigestRef, CanonicalError> {
    let mut canonical = manifest.clone();
    canonical
        .entries
        .sort_by(|left, right| left.key.cmp(&right.key));
    domain_digest(INPUT_MANIFEST_SCHEMA, &canonical)
}

/// Compare a reviewed manifest with a target manifest over the declared
/// required keys. Missing or withheld captures stay unresolved; differing
/// digest domains are incomparable, never equal.
pub fn compare_manifests(
    reviewed: &InputManifest,
    target: &InputManifest,
    required: &[String],
) -> TargetComparison {
    let required = required.iter().cloned().collect::<BTreeSet<_>>();
    let before = entries_by_key(reviewed);
    let after = entries_by_key(target);
    TargetComparison::Compared(ComparedTarget {
        target_id: target.basis.clone(),
        dirty: combined_dirty(reviewed.dirty, target.dirty),
        requirements_declared: !required.is_empty(),
        inputs: required
            .iter()
            .map(|key| InputComparison {
                input: key.clone(),
                status: compare_entry(before.get(key.as_str()), after.get(key.as_str())),
            })
            .collect(),
        undeclared_change: undeclared_change(&required, &before, &after),
        context_caution: reviewed.inclusion_policy != target.inclusion_policy
            || reviewed.context_version != target.context_version
            || reviewed.inclusion_policy.present().is_none()
            || reviewed.context_version.present().is_none(),
    })
}

/// Duplicate keys make an entry ambiguous; it is dropped so it compares as
/// missing instead of choosing one copy.
fn entries_by_key(manifest: &InputManifest) -> BTreeMap<&str, &ManifestEntry> {
    let mut counts = BTreeMap::<&str, usize>::new();
    for entry in &manifest.entries {
        *counts.entry(entry.key.as_str()).or_default() += 1;
    }
    manifest
        .entries
        .iter()
        .filter(|entry| counts.get(entry.key.as_str()) == Some(&1))
        .map(|entry| (entry.key.as_str(), entry))
        .collect()
}

fn combined_dirty(reviewed: Option<bool>, target: Option<bool>) -> Option<bool> {
    Some(reviewed? || target?)
}

fn undeclared_change(
    required: &BTreeSet<String>,
    before: &BTreeMap<&str, &ManifestEntry>,
    after: &BTreeMap<&str, &ManifestEntry>,
) -> bool {
    before
        .keys()
        .chain(after.keys())
        .filter(|key| !required.contains(**key))
        .any(|key| before.get(key) != after.get(key))
}

fn compare_entry(before: Option<&&ManifestEntry>, after: Option<&&ManifestEntry>) -> InputStatus {
    match (before, after) {
        (Some(before), Some(after)) if before.role == after.role => compare_present(before, after),
        (Some(_), Some(_)) => InputStatus::Incomparable,
        _ => InputStatus::Missing,
    }
}

fn compare_present(before: &ManifestEntry, after: &ManifestEntry) -> InputStatus {
    match (&before.digest, &after.digest) {
        (Recorded::Present(left), Recorded::Present(right)) => {
            compare_digests(left, right, before, after)
        }
        (Recorded::Absent, Recorded::Absent) => InputStatus::Matched,
        (Recorded::Absent, Recorded::Present(_)) | (Recorded::Present(_), Recorded::Absent) => {
            InputStatus::Changed
        }
        (Recorded::Excluded, Recorded::Excluded) => InputStatus::Excluded,
        (Recorded::Withheld, _) | (_, Recorded::Withheld) => InputStatus::Incomparable,
        _ => InputStatus::Missing,
    }
}

fn compare_digests(
    left: &DigestRef,
    right: &DigestRef,
    before: &ManifestEntry,
    after: &ManifestEntry,
) -> InputStatus {
    match (left.comparable_with(right), left.value == right.value) {
        (false, _) => InputStatus::Incomparable,
        (true, false) => InputStatus::Changed,
        (true, true) => compare_versions(before, after),
    }
}

/// A versioned role matches only when both versions are recorded and equal.
fn compare_versions(before: &ManifestEntry, after: &ManifestEntry) -> InputStatus {
    if !before.role.expects_version() {
        return InputStatus::Matched;
    }
    match (before.version.present(), after.version.present()) {
        (Some(left), Some(right)) if left == right => InputStatus::Matched,
        (Some(_), Some(_)) => InputStatus::Changed,
        _ => InputStatus::Missing,
    }
}

/// Additions, removals and metadata edits count even if the caller omitted
/// them from changedInputs. A new basis label alone does not change a file.
pub fn changed_manifest_keys(base: &InputManifest, head: &InputManifest) -> Vec<String> {
    let entries = |m: &InputManifest| {
        m.entries
            .iter()
            .map(|e| (e.key.clone(), e.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let before = entries(base);
    let after = entries(head);
    before
        .keys()
        .chain(after.keys())
        .filter(|k| before.get(*k) != after.get(*k))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}
