//! Strict, shared document boundary for preview and operator confirmation.
use crate::storage_v3::review_annotation as notes;
use crate::{workspace::review_handoff, WorkspaceTarget};
use anyhow::{ensure, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::Path;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Draft {
    request_id: String,
    actor: String,
    kind: String,
    body: String,
    subject_fp: String,
    #[serde(default)]
    related_fps: Vec<String>,
}

fn document(file: &Path) -> Result<Value> {
    let bytes = review_handoff::read_review_document(file)
        .map_err(|_| anyhow::anyhow!("Cannot read annotation document"))?;
    review_handoff::parse_strict_json(&bytes, 8)
        .map_err(|_| anyhow::anyhow!("Invalid annotation JSON"))
}
fn read_draft(file: &Path) -> Result<notes::ReviewAnnotationDraft> {
    let raw = document(file)?;
    let draft: Draft =
        serde_json::from_value(raw).map_err(|_| anyhow::anyhow!("Invalid annotation draft"))?;
    let kind = match draft.kind.as_str() {
        "note" => notes::ReviewAnnotationKind::Note,
        "question" => notes::ReviewAnnotationKind::Question,
        "caveat" => notes::ReviewAnnotationKind::Caveat,
        _ => anyhow::bail!("Unknown annotation kind"),
    };
    ensure!(
        draft.related_fps.len() <= 4,
        "At most four related findings"
    );
    Ok(notes::ReviewAnnotationDraft {
        request_id: draft.request_id,
        actor: draft.actor,
        kind,
        body: draft.body,
        subject_fp: draft.subject_fp,
        related_fps: draft.related_fps,
        attachment: None,
    })
}
/// Return the exact document the reviewer must confirm, without writing a note.
pub fn preview_operator_note(workspace: &WorkspaceTarget, file: &Path) -> Result<Value> {
    let plan = notes::plan_review_annotation(workspace, &read_draft(file)?)?;
    Ok(
        json!({"format":"kuzushi.annotation-plan/1","basis":plan.basis_seq,
        "pins":pin_values(&plan.pins),
        "unavailable":plan.unpinnable.iter().map(|p|json!({"subject":p.stable_fp,"reason":p.reason})).collect::<Vec<_>>(),
        "draftProblem":plan.draft_problem,"previewDigest":plan.confirmation_code,
        "writeBlockers":plan.write_blockers,"saved":false,"decisionChanged":false}),
    )
}

/// Apply the exact preview the operator saw. Replanning here would silently
/// move pins and break idempotent retries after a successful write.
#[cfg(feature = "review-annotation-writes")]
pub fn submit_operator_note(
    target: &WorkspaceTarget,
    draft_path: &Path,
    plan_path: &Path,
    confirm: &str,
) -> Result<Value> {
    use notes::{PinnedFinding, ReviewAnnotationConfirmation, ReviewAnnotationResult};
    let draft = read_draft(draft_path)?;
    let plan = document(plan_path)?;
    let invalid =
        || anyhow::anyhow!("Expected an unblocked, explicitly confirmed annotation preview");
    let basis_seq = plan["basis"].as_u64().ok_or_else(invalid)?;
    let rows = plan["pins"].as_array().ok_or_else(invalid)?;
    if rows.len() != 1 + draft.related_fps.len()
        || confirm.len() != 64
        || !confirm.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    let mut pins = Vec::new();
    for row in rows {
        let stable_fp = row["subject"].as_str().ok_or_else(invalid)?.to_owned();
        let version_seq = row["version"].as_u64().ok_or_else(invalid)?;
        let observation_hash = match &row["observation"] {
            Value::Null => None,
            Value::String(s) => Some(s.clone()),
            _ => return Err(invalid()),
        };
        pins.push(PinnedFinding {
            stable_fp,
            version_seq,
            observation_hash,
        });
    }
    let expected = json!({"format":"kuzushi.annotation-plan/1","basis":basis_seq,
        "pins":pin_values(&pins),"unavailable":[],"draftProblem":null,"previewDigest":confirm,
        "writeBlockers":[],"saved":false,"decisionChanged":false});
    if plan != expected {
        return Err(invalid());
    }
    let confirmation = ReviewAnnotationConfirmation {
        basis_seq,
        pins,
        confirmation_code: confirm.to_owned(),
    };
    let (receipt, replayed) =
        match notes::append_confirmed_review_annotation(target, &draft, &confirmation).map_err(
            |_| anyhow::anyhow!("Annotation storage error. Check the ledger before retrying"),
        )? {
            ReviewAnnotationResult::Accepted(r) => (r, false),
            ReviewAnnotationResult::Replayed(r) => (r, true),
            ReviewAnnotationResult::Rejected { reason_code, .. } => {
                anyhow::bail!("Annotation rejected: {reason_code}")
            }
        };
    Ok(
        json!({"format":"kuzushi.annotation-receipt/1","saved":true,"replayed":replayed,
        "sequence":receipt.committed_seq,"eventHash":receipt.event_hash,"decisionChanged":false}),
    )
}

fn pin_values(pins: &[notes::PinnedFinding]) -> Vec<Value> {
    pins.iter().map(|p|json!({"subject":p.stable_fp,"version":p.version_seq,"observation":p.observation_hash})).collect()
}

#[cfg(all(test, feature = "review-annotation-writes"))]
mod tests {
    use super::*;
    use notes::test_support::{Fixture, SUBJECT_FP};
    use std::fs;

    #[test]
    fn only_the_exact_plan_and_draft_can_be_replayed() {
        let fx = Fixture::new();
        fx.observe(SUBJECT_FP, "obs3_first");
        let temp = tempfile::tempdir().unwrap();
        let draft = temp.path().join("draft.json");
        let path = temp.path().join("plan.json");
        let body = "private draft sentinel";
        let input = json!({"requestId":"request-012","kind":"note","actor":"reviewer-1","subjectFp":SUBJECT_FP,"body":body});
        fs::write(&draft, input.to_string()).unwrap();
        let plan = preview_operator_note(&fx.target(), &draft).unwrap();
        assert!(!plan.to_string().contains(body));
        let digest = plan["previewDigest"].as_str().unwrap();
        let apply = || submit_operator_note(&fx.target(), &draft, &path, digest);
        for key in [
            "format",
            "pins",
            "saved",
            "decisionChanged",
            "basis",
            "unavailable",
            "draftProblem",
            "writeBlockers",
            "previewDigest",
            "unrecognized",
        ] {
            let mut bad = plan.clone();
            bad[key] = json!("unexpected");
            fs::write(&path, bad.to_string()).unwrap();
            assert!(apply().is_err(), "{key}");
        }
        fs::write(
            &path,
            format!(r#"{{"saved":false,{}"#, &plan.to_string()[1..]),
        )
        .unwrap();
        assert!(apply().is_err());
        fs::write(&path, plan.to_string()).unwrap();
        assert!(submit_operator_note(&Fixture::new().target(), &draft, &path, digest).is_err());
        assert!(submit_operator_note(&fx.target(), &draft, &path, &"0".repeat(64)).is_err());
        for key in ["actor", "body", "requestId", "subjectFp", "kind"] {
            let mut bad = input.clone();
            bad[key] = json!("question");
            fs::write(&draft, bad.to_string()).unwrap();
            assert!(!apply().unwrap_err().to_string().contains(body));
        }
        assert_eq!(fx.logged_annotations(), 0);
        fs::write(&draft, input.to_string()).unwrap();
        let first = apply().unwrap();
        assert_eq!(first["replayed"], false);
        assert!(!first.to_string().contains(body));
        let retry = apply().unwrap();
        assert_eq!(retry["replayed"], true);
        assert_eq!(first["sequence"], retry["sequence"]);
        assert_eq!(first["eventHash"], retry["eventHash"]);
        assert_eq!(fx.logged_annotations(), 1);
        let mut second = input;
        second["requestId"] = json!("request-013");
        fs::write(&draft, second.to_string()).unwrap();
        let stale = preview_operator_note(&fx.target(), &draft).unwrap();
        fs::write(&path, stale.to_string()).unwrap();
        fx.observe(SUBJECT_FP, "obs3_second");
        assert!(submit_operator_note(
            &fx.target(),
            &draft,
            &path,
            stale["previewDigest"].as_str().unwrap()
        )
        .is_err());
        assert_eq!(fx.logged_annotations(), 1);
    }
}
