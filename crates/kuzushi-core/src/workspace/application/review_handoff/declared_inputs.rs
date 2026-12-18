//! Inspect supplied input declarations. No locator from the document is opened.
use super::{parse_strict_json, verify::read_bounded};
use crate::findings::assess_case::CasePolicy;
use crate::review_inputs::{
    assess_question, manifest_digest, manifest_gaps, validate_manifest, DependencyIndex,
    InputDerivation, InputManifest, QuestionContext, ReverseLimits, ReviewQuestion,
};
use anyhow::{ensure, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Declarations {
    format: String,
    reviewed: InputManifest,
    target: InputManifest,
    questions: Vec<ReviewQuestion>,
    derivations: Vec<InputDerivation>,
    changed_inputs: Vec<String>,
}

/// Use the same final-link and regular-file protections for every offline adapter.
pub fn read_review_document(path: &Path) -> Result<Vec<u8>> {
    read_bounded(path, 512 * 1024)
        .map_err(|_| anyhow::anyhow!("Expected a local review file up to 512 KiB"))
}

pub fn assess_declared_inputs(path: &Path) -> Result<Value> {
    let bytes = read_review_document(path)?;
    let value = parse_strict_json(&bytes, 16)?;
    let d: Declarations = serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("Invalid review declarations"))?;
    ensure!(
        d.format == "kuzushi.review-inputs/1",
        "Unsupported input declaration version"
    );
    for manifest in [&d.reviewed, &d.target] {
        ensure!(
            manifest.entries.len() <= 1024 && validate_manifest(manifest).is_empty(),
            "Invalid or oversized input manifest"
        );
    }
    let mut ids = BTreeSet::new();
    ensure!(
        !d.questions.is_empty()
            && d.questions.len() <= 128
            && d.derivations.len() <= 512
            && d.changed_inputs.len() <= 128
            && d.changed_inputs
                .iter()
                .all(|s| !s.trim().is_empty() && s.len() <= 512)
            && d.derivations
                .iter()
                .all(|edge| [edge.from.as_str(), edge.to.as_str()]
                    .iter()
                    .all(|s| !s.trim().is_empty() && s.len() <= 512))
            && d.questions.iter().all(|q| !q.id.trim().is_empty()
                && q.id.len() <= 128
                && ids.insert(&q.id)
                && q.requirements
                    .iter()
                    .flatten()
                    .all(|req| !req.input.trim().is_empty() && req.input.len() <= 512)),
        "Invalid, duplicate or oversized question, edge or input set"
    );
    let index = DependencyIndex::new(&d.questions, &d.derivations);
    let reverse = index.reverse_view(
        &d.changed_inputs,
        ReverseLimits {
            max_depth: 16,
            max_inputs: 256,
        },
    );
    let observed = crate::review_inputs::changed_manifest_keys(&d.reviewed, &d.target);
    let seeds = observed
        .iter()
        .chain(&d.changed_inputs)
        .cloned()
        .collect::<BTreeSet<_>>();
    let combined = index.reverse_view(&seeds.into_iter().collect::<Vec<_>>(), reverse.limits);
    let scope_changed = d.reviewed.context_version != d.target.context_version
        || d.reviewed.inclusion_policy != d.target.inclusion_policy
        || d.reviewed.dirty != d.target.dirty;
    let incomplete = scope_changed
        || combined.truncated
        || !combined.unknown_inputs.is_empty()
        || !combined.undeclared_questions.is_empty()
        || !manifest_gaps(&d.reviewed).is_empty()
        || !manifest_gaps(&d.target).is_empty()
        || d.target.dirty != Some(false);
    // When scope is uncertain every question needs inspection. Never infer a verdict.
    let inspect = if incomplete {
        ids.into_iter().cloned().collect::<Vec<_>>()
    } else {
        combined
            .affected
            .iter()
            .map(|q| q.question.clone())
            .collect()
    };
    let assessments = d
        .questions
        .iter()
        .map(|q| {
            assess_question(
                q,
                QuestionContext {
                    reviewed: Some(&d.reviewed),
                    target: Some(&d.target),
                    property: None,
                    evidence: &[],
                },
                &CasePolicy::v1(),
            )
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "format":"kuzushi.declared-comparison/1",
        "basis":"supplied declarations only", "changedInputSource":"caller", "checkout":"unchecked",
        "decisionChanged":false, "reviewedDigest":manifest_digest(&d.reviewed)?,"targetDigest":manifest_digest(&d.target)?,
        "reviewedGaps":manifest_gaps(&d.reviewed),"targetGaps":manifest_gaps(&d.target),
        "questions":assessments,"affectedByDeclaredChanges":reverse,
        "manifestChanges":observed, "affectedByAllChanges":combined,
        "invalidation":{"inspect":inspect,"scopeChanged":scope_changed,
            "incomplete":incomplete,"transfersApproval":false}
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn review_inputs_derive_manifest_changes_and_hold_unknown_scope() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut v: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/examples/review-inputs.json"
        )))
        .unwrap();
        v["changedInputs"] = json!([]);
        let read = |v: &Value| {
            std::fs::write(file.path(), v.to_string()).unwrap();
            assess_declared_inputs(file.path()).unwrap()
        };
        let report = read(&v);
        assert_eq!(report["manifestChanges"], json!(["src/helper.rs"]));
        assert_eq!(report["invalidation"]["inspect"], json!(["Q-1"]));
        assert_eq!(report["invalidation"]["incomplete"], false);
        v["target"]["entries"] = v["reviewed"]["entries"].clone();
        assert_eq!(read(&v)["invalidation"]["inspect"], json!([]));
        v["changedInputs"] = json!(["missing.cfg"]);
        let report = read(&v);
        assert_eq!(report["invalidation"]["incomplete"], true);
        assert_eq!(report["invalidation"]["inspect"], json!(["Q-1"]));
        assert_eq!(report["invalidation"]["transfersApproval"], false);
        v["changedInputs"] = json!([]);
        v["target"]["contextVersion"]["value"] = json!("2");
        assert_eq!(read(&v)["invalidation"]["scopeChanged"], true);
        v["target"]["entries"] = json!([]);
        assert_eq!(read(&v)["manifestChanges"], json!(["src/helper.rs"]));
    }

    #[test]
    fn review_inputs_require_unique_questions_and_keep_scope_visible() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let manifest = json!({"schema":"kuzushi.input-manifest/1","basis":"r17","dirty":false,
            "inclusionPolicy":{"state":"present","value":"source-v1"},
            "contextVersion":{"state":"present","value":"r1"},"entries":[]});
        let q = json!({"id":"Q","objective":"Check count","requirements":null});
        let mut v = json!({"format":"kuzushi.review-inputs/1","reviewed":manifest,"target":manifest,
            "questions":[q],"changedInputs":["unbound"],"derivations":[]});
        std::fs::write(file.path(), v.to_string()).unwrap();
        let data = assess_declared_inputs(file.path()).unwrap();
        assert_eq!(data["checkout"], "unchecked");
        assert_eq!(data["questions"][0]["declared"], false);
        v["questions"] = json!([q, q]);
        std::fs::write(file.path(), v.to_string()).unwrap();
        assert!(assess_declared_inputs(file.path()).is_err());
    }
}
