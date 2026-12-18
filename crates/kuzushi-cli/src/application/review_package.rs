//! Offline case handoff. A second invocation recomputes the full package and
//! checks the operator's preview digest before creating a destination.
use anyhow::{bail, ensure, Result};
use kuzushi_core::workspace::review_case::{
    explain_review_case, present_review_case, ReviewCaseQuery, ReviewCaseResponse, ReviewCaseV1,
};
use kuzushi_core::workspace::review_handoff::*;
use kuzushi_core::WorkspaceTarget;
use std::path::Path;

fn recorded_input(case: &ReviewCaseV1, next: &str) -> Result<HandoffCaseInput> {
    let Some(decision) = case.decision.present() else {
        bail!("A handoff requires a recorded decision. Inspect the case first.");
    };
    let mut bases = Vec::new();
    let mut missing = vec!["No source, raw logs or proof artifacts included".to_string()];
    let mut observations = Vec::new();
    for (role, basis) in [
        ("observed", case.observed.present()),
        ("later-observation", case.later_observation.present()),
    ] {
        if let Some(fact) = basis {
            // Snapshot identifiers have their own domain, distinct from tree SHA-256.
            let hex = fact
                .snapshot_hash
                .strip_prefix("snapshot_")
                .unwrap_or(&fact.snapshot_hash);
            let label = if hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                format!("snapshot:{}", fact.snapshot_hash)
            } else {
                missing.push(format!("{role} snapshot digest unavailable"));
                format!("{role} snapshot unavailable")
            };
            bases.push(SourceBasisInput {
                role: role.into(),
                label,
                tree_sha256: None,
            });
            observations.push(ObservationInput {
                id: role.into(),
                summary: format!("Recorded {role} for {}", case.subject.rule_id),
                evidence: None,
                supports: Vec::new(),
            });
        } else if role == "observed" {
            missing.push("No recorded observation basis available".into());
        }
    }
    if let Some(review) = case.reviewed.present() {
        let hash = &review.tree_hash;
        let valid = hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit());
        bases.push(SourceBasisInput {
            role: "reviewed".into(),
            label: "recorded review capture".into(),
            tree_sha256: valid.then(|| hash.to_ascii_lowercase()),
        });
    } else {
        missing.push("Review capture unavailable".into());
    }
    Ok(HandoffCaseInput {
        case_label: format!("case-{}", case.token.digest),
        question: format!(
            "Does the historical decision still apply to {}?",
            case.subject.rule_id
        ),
        scope: "Recorded history only. Checkout applicability was not assessed.".into(),
        decision: RecordedDecisionInput {
            id: decision
                .decision_id
                .map(|n| format!("decision-{n}"))
                .unwrap_or_else(|| "historical".into()),
            verdict: decision.verdict.as_str().into(),
            basis_label: decision.origin.into(),
            rationale: Some(decision.rationale.clone()),
        },
        source_bases: bases,
        change_explanation: case.legacy.conflict.clone(),
        observations,
        reason_codes: case
            .assessment
            .reasons
            .iter()
            .map(|r| r.code.as_str().to_string())
            .collect(),
        unresolved_questions: vec![next.into()],
        missing_support: missing,
    })
}

pub(super) fn handoff(
    workspace: &WorkspaceTarget,
    reference: &str,
    preview_only: bool,
    out: Option<&Path>,
    accept: Option<&str>,
) -> Result<()> {
    ensure!(
        matches!(
            (preview_only, out, accept),
            (true, None, None) | (false, Some(_), Some(_))
        ),
        "Use --preview first, then --out DIR --accept-digest SHA256"
    );
    let query = ReviewCaseQuery::recorded(reference);
    let response = explain_review_case(workspace, &query)?;
    let presentation = present_review_case(&response);
    let ReviewCaseResponse::Case(case) = response else {
        bail!("Cannot prepare this case ({})", presentation.status);
    };
    let context = LocalRedactionContext {
        local_usernames: ["USER", "USERNAME", "LOGNAME"]
            .iter()
            .filter_map(|k| std::env::var(k).ok())
            .filter(|s| !s.is_empty())
            .collect(),
        absolute_roots: vec![workspace.root().to_string_lossy().into_owned()],
    };
    let input = recorded_input(&case, presentation.next)?;
    let preview = preview_disclosure(&input, &DisclosureProfile::default(), &context);
    let envelope = HandoffEnvelopeInput {
        workspace_pseudonym: format!("ws-{}", case.token.workspace),
        view_schema: case.schema.into(),
        policy_version: case.assessment.policy.clone(),
        revision_bindings: vec![RevisionBinding {
            role: "recorded-read".into(),
            revision: case.token.digest.clone(),
        }],
        time_basis: format!(
            "projection generation {} applied sequence {}",
            case.token.generation, case.token.applied_seq
        ),
    };
    // Staging is in memory. The manifest digest covers the disclosure, omitted
    // items, revision, policy and every file shown to the operator.
    let staged = build_review_bundle(
        &preview,
        &envelope,
        &PreviewAcknowledgement {
            preview_sha256: preview.preview_sha256(),
        },
    )?;
    if let Some(destination) = out {
        ensure!(
            accept == Some(staged.manifest_sha256.as_str()),
            "Preview changed or digest does not match. Run --preview again."
        );
        install_bundle_directory(&staged, destination, &[workspace.root().to_owned()])?;
    } else {
        for file in &staged.files {
            println!("{}\n{}", file.path, std::str::from_utf8(&file.bytes)?);
        }
    }
    println!("Manifest SHA256 {}", staged.manifest_sha256);
    Ok(())
}

pub(super) fn verify(path: &Path, expected: Option<&str>) -> Result<()> {
    let report = verify_bundle_directory(path, expected, &VerificationLimits::default());
    for line in report.status_lines() {
        println!("{}", inert_text(&line));
    }
    ensure!(
        report.is_valid()
            && (expected.is_none() || report.origin == OriginStatus::TrustedDigestMatched),
        "Bundle verification failed"
    );
    Ok(())
}
