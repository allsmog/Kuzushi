//! Offline CI comparison artifact (`kuzushi.review-comparison/1`).
//!
//! Consumes two pinned, locally supplied manifests and emits independent
//! lists: changed, failed, inconclusive, withheld, incomparable and
//! observation gaps, plus the cases whose digests are identical. Cases are
//! indexed by accepted identity (`caseId`) within one workspace; policy and
//! comparison scope must match before a change is reported. A case missing
//! from head is an observation gap, never a fix. Nothing here gates a build.
use super::classify::{
    changed_signal, failed_signal, inconclusive_signal, withheld_signal, Signal,
};
use super::digest::{comparison_digest, COMPARISON_DOMAIN};
use super::manifest::{Manifest, ManifestCase};
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const COMPARISON_SCHEMA: &str = COMPARISON_DOMAIN;

const SEMANTICS: &str = "Local comparison of two supplied assessment manifests. \
Lists are independent; a case may appear in several. A case missing from head \
is an observation gap, never a fix. This artifact is not a pass or fail gate.";

#[derive(Debug, Default)]
struct Lists {
    identical: Vec<String>,
    changed: Vec<Value>,
    failed: Vec<Value>,
    inconclusive: Vec<Value>,
    withheld: Vec<Value>,
    incomparable: Vec<Value>,
    observation_gaps: Vec<Value>,
}

pub(super) fn compare_manifests(base: &Manifest, head: &Manifest) -> Result<Value> {
    let mut lists = Lists::default();
    let base_index: BTreeMap<&str, &ManifestCase> = base
        .cases
        .iter()
        .map(|case| (case.case_id.as_str(), case))
        .collect();
    let same_workspace = base.document["workspace"] == head.document["workspace"];
    for case in &head.cases {
        let paired = base_index.get(case.case_id.as_str()).copied();
        record_head_state(&mut lists, paired, case);
        record_pair(&mut lists, same_workspace, paired, case);
    }
    record_base_only(&mut lists, base, head);
    build_artifact(base, head, lists)
}

/// Head-intrinsic lists: what the later output says on its own.
fn record_head_state(lists: &mut Lists, base: Option<&ManifestCase>, head: &ManifestCase) {
    let mut failed = failed_signal(&head.case);
    failed.push_if(!head.digest_reproduced(), "HEAD_DIGEST_MISMATCH");
    failed.push_if(
        base.is_some_and(|base| !base.digest_reproduced()),
        "BASE_DIGEST_MISMATCH",
    );
    push(&mut lists.failed, base, Some(head), failed);
    let inconclusive = inconclusive_signal(&head.case);
    push(&mut lists.inconclusive, base, Some(head), inconclusive);
    push(
        &mut lists.withheld,
        base,
        Some(head),
        withheld_signal(&head.case),
    );
}

fn record_pair(
    lists: &mut Lists,
    same_workspace: bool,
    base: Option<&ManifestCase>,
    head: &ManifestCase,
) {
    let Some(base) = base else {
        let missing = Signal::code("NO_BASE_CASE");
        return push(&mut lists.incomparable, None, Some(head), missing);
    };
    let blockers = incompatibility(same_workspace, base, head);
    if !blockers.is_empty() {
        return push(&mut lists.incomparable, Some(base), Some(head), blockers);
    }
    if base.reproduced_digest == head.reproduced_digest {
        lists.identical.push(head.case_id.clone());
    }
    let changed = changed_signal(base, head);
    push(&mut lists.changed, Some(base), Some(head), changed);
}

/// Reasons a pair cannot be compared. Never merged across workspaces.
fn incompatibility(same_workspace: bool, base: &ManifestCase, head: &ManifestCase) -> Signal {
    let mut signal = Signal::default();
    signal.push_if(!same_workspace, "WORKSPACE_MISMATCH");
    signal.push_if(base.case["policy"] != head.case["policy"], "POLICY_CHANGED");
    signal.push_if(
        base.case["comparison"]["mode"] != head.case["comparison"]["mode"],
        "SCOPE_CHANGED",
    );
    signal.push_if(!base.digest_reproduced(), "BASE_DIGEST_MISMATCH");
    signal.push_if(!head.digest_reproduced(), "HEAD_DIGEST_MISMATCH");
    signal
}

/// Base cases with no head partner: an observation gap, never a fix.
fn record_base_only(lists: &mut Lists, base: &Manifest, head: &Manifest) {
    let head_ids: BTreeSet<&str> = head
        .cases
        .iter()
        .map(|case| case.case_id.as_str())
        .collect();
    for case in base
        .cases
        .iter()
        .filter(|case| !head_ids.contains(case.case_id.as_str()))
    {
        let gap = Signal::code("MISSING_FROM_HEAD");
        push(&mut lists.observation_gaps, Some(case), None, gap);
        if !case.digest_reproduced() {
            let mismatch = Signal::code("BASE_DIGEST_MISMATCH");
            push(&mut lists.failed, Some(case), None, mismatch);
        }
    }
}

fn push(
    list: &mut Vec<Value>,
    base: Option<&ManifestCase>,
    head: Option<&ManifestCase>,
    signal: Signal,
) {
    let Some(subject) = head.or(base) else {
        return;
    };
    if signal.is_empty() {
        return;
    }
    let signal = signal.normalized();
    list.push(json!({
        "caseId": subject.case_id,
        "ruleId": subject.case["subject"]["ruleId"],
        "fingerprint": subject.case["subject"]["fingerprint"],
        "baseDigest": base.map(|case| &case.reproduced_digest),
        "headDigest": head.map(|case| &case.reproduced_digest),
        "codes": signal.codes,
        "inputs": signal.inputs,
    }));
}

fn build_artifact(base: &Manifest, head: &Manifest, mut lists: Lists) -> Result<Value> {
    lists.sort();
    let mut artifact = json!({
        "schema": COMPARISON_SCHEMA,
        "semantics": SEMANTICS,
        "base": manifest_reference(base),
        "head": manifest_reference(head),
        "summary": lists.summary(),
        "identical": lists.identical,
        "changed": lists.changed,
        "failed": lists.failed,
        "inconclusive": lists.inconclusive,
        "withheld": lists.withheld,
        "incomparable": lists.incomparable,
        "observationGaps": lists.observation_gaps,
        "unanswered": unanswered(base, head),
    });
    artifact["digest"] = Value::String(comparison_digest(&artifact)?);
    Ok(artifact)
}

/// Exact identifiers for each side: raw bytes, the sealed document digest,
/// workspace, policy and population.
fn manifest_reference(manifest: &Manifest) -> Value {
    let document = &manifest.document;
    json!({
        "format": manifest.format,
        "bytesSha256": manifest.bytes_sha256,
        "documentDigest": document["digest"],
        "workspace": document["workspace"],
        "policy": document["policy"],
        "status": document["status"],
        "caseCount": manifest.cases.len(),
    })
}

/// Requests that produced no case on either side stay visible by name.
fn unanswered(base: &Manifest, head: &Manifest) -> Vec<Value> {
    let mut entries = Vec::new();
    for (side, manifest) in [("base", base), ("head", head)] {
        let listed = manifest.document["unanswered"].as_array();
        entries.extend(listed.into_iter().flatten().map(|entry| {
            json!({
                "side": side,
                "reference": entry["reference"],
                "status": entry["status"],
                "code": entry["code"],
            })
        }));
    }
    entries
}

impl Lists {
    fn sort(&mut self) {
        self.identical.sort();
        for list in [
            &mut self.changed,
            &mut self.failed,
            &mut self.inconclusive,
            &mut self.withheld,
            &mut self.incomparable,
            &mut self.observation_gaps,
        ] {
            list.sort_by(|left, right| left["caseId"].as_str().cmp(&right["caseId"].as_str()));
        }
    }

    fn summary(&self) -> Value {
        json!({
            "identical": self.identical.len(),
            "changed": self.changed.len(),
            "failed": self.failed.len(),
            "inconclusive": self.inconclusive.len(),
            "withheld": self.withheld.len(),
            "incomparable": self.incomparable.len(),
            "observationGaps": self.observation_gaps.len(),
        })
    }
}
