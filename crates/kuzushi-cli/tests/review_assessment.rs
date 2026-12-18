//! KZ-16 compatibility: the assessment section is opt-in. Default
//! `review explain` and `export` outputs keep their schema, filters and the
//! legacy SARIF checkout property. Disposable v3 data only.
use kuzushi_core::findings::{DismissReason, ReviewDecision, ReviewDecisionVerdict, TriageAuthor};
use kuzushi_core::{Finding, FindingStore, Severity, WorkspaceTarget};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn cli(path: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kuzushi"))
        .current_dir(path)
        .env("KUZUSHI_DISABLE_OPERATOR_PERSISTENCE", "1")
        .args(args)
        .arg("--target")
        .arg(path)
        .output()
        .unwrap()
}

fn ok(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}: {}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// A rejected finding in r17 that reappears in r18, plus one unreviewed finding.
fn fixture(root: &Path) -> String {
    let workspace = WorkspaceTarget::new(root).unwrap();
    let store = FindingStore::open(workspace.findings_db_path()).unwrap();
    store.record_run_started("r17", root, "completed").unwrap();
    let finding = Finding::new_tool(
        "fixture",
        "empty.selection",
        "src/export.rs",
        42,
        None,
        Severity::High,
        "Check empty selection",
    );
    let id = store.insert_finding("r17", &finding).unwrap();
    store
        .append_user_review_decision(
            id,
            &ReviewDecision {
                verdict: ReviewDecisionVerdict::RejectedFalsePositive,
                author: TriageAuthor::Human,
                confidence: 1.0,
                rationale: "Synthetic fixture rationale".into(),
                dismiss_reason: Some(DismissReason::FalsePositive),
                actor: Some("reviewer".into()),
            },
        )
        .unwrap();
    let pending = Finding::new_tool(
        "fixture",
        "pending",
        "src/other.rs",
        8,
        None,
        Severity::Low,
        "Unreviewed",
    );
    store.insert_finding("r17", &pending).unwrap();
    store.record_run_started("r18", root, "completed").unwrap();
    store.insert_finding("r18", &finding).unwrap();
    finding.fingerprint
}

#[test]
fn review_assessment_default_explain_json_keeps_the_case_envelope() {
    let temp = tempfile::tempdir().unwrap();
    let id = fixture(temp.path());
    let text = ok(cli(temp.path(), &["review", "explain", &id, "--json"]));
    let envelope: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(envelope["schema"], "kuzushi.review-case/1");
    assert_eq!(envelope["status"], "case");
    for opt_in in ["cases", "population", "caseDigest", "blockers"] {
        assert!(
            envelope.get(opt_in).is_none(),
            "{opt_in} leaked into the default"
        );
    }
    assert!(!text.contains("kuzushi.review-assessment"));
}

#[test]
fn review_assessment_default_exports_keep_filters_and_legacy_sarif_property() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fixture(root);
    for (selection, expected) in [
        ("all", vec!["empty.selection", "pending"]),
        ("open", vec!["empty.selection", "pending"]),
    ] {
        let path = root.join(format!("{selection}.sarif"));
        let out = path.to_str().unwrap();
        let args = [
            "export",
            "--completeness",
            selection,
            "--format",
            "sarif",
            "--out",
            out,
        ];
        ok(cli(root, &args));
        let text = fs::read_to_string(&path).unwrap();
        let document: Value = serde_json::from_str(&text).unwrap();
        let results = document["runs"][0]["results"].as_array().unwrap();
        let rules: Vec<_> = results
            .iter()
            .map(|r| r["ruleId"].as_str().unwrap())
            .collect();
        assert_eq!(rules, expected, "{selection}");
        for result in results {
            let properties = &result["properties"];
            assert_eq!(
                properties["kuzushiCurrentCheckoutApplicability"],
                "not_assessed"
            );
            assert!(properties.get("kuzushiReviewCaseV1").is_none());
        }
        assert!(!text.contains("kuzushi.review-assessment"));
    }
}
