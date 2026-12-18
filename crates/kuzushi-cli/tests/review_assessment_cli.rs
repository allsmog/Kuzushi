//! KZ-16 and KZ-46 through the installed binary: `review explain
//! --assessment <json|sarif>` and `review compare-assessments`.
//! Requires the `ReviewCommand` parser wiring for both flags.
//! Disposable v3 data only; nothing is published.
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
    store.record_run_started("r18", root, "completed").unwrap();
    store.insert_finding("r18", &finding).unwrap();
    finding.fingerprint
}

fn assessment(root: &Path, id: &str, format: &str) -> (String, Value) {
    let args = [
        "review",
        "explain",
        id,
        "--snapshot",
        "r18",
        "--assessment",
        format,
    ];
    let text = ok(cli(root, &args));
    let value = serde_json::from_str(&text).unwrap();
    (text, value)
}

#[test]
fn review_assessment_cli_json_and_sarif_carry_one_case_section() {
    let temp = tempfile::tempdir().unwrap();
    let id = fixture(temp.path());
    let (_, document) = assessment(temp.path(), &id, "json");
    let (_, sarif) = assessment(temp.path(), &id, "sarif");
    assert_eq!(document["schema"], "kuzushi.review-assessment/1");
    assert_eq!(document["status"], "case");
    let section = &document["cases"][0];
    assert_eq!(section["checkout"]["state"], "unchecked");
    assert_eq!(section["disposition"]["verdict"], "rejected_false_positive");
    assert!(section["caseDigest"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    let result = &sarif["runs"][0]["results"][0];
    assert_eq!(&result["properties"]["kuzushiReviewCaseV1"], section);
    assert_eq!(
        result["properties"]["kuzushiCurrentCheckoutApplicability"],
        "not_assessed"
    );
    let explain: Value =
        serde_json::from_str(&ok(cli(temp.path(), &["review", "explain", &id, "--json"]))).unwrap();
    assert_eq!(
        explain["schema"], "kuzushi.review-case/1",
        "default unchanged"
    );
}

#[test]
fn review_assessment_cli_rejects_two_output_modes_and_reports_missing_cases() {
    let temp = tempfile::tempdir().unwrap();
    let id = fixture(temp.path());
    let both = cli(
        temp.path(),
        &["review", "explain", &id, "--assessment", "json", "--json"],
    );
    assert!(!both.status.success());
    let missing = cli(
        temp.path(),
        &["review", "explain", "F-9999", "--assessment", "json"],
    );
    assert_eq!(missing.status.code(), Some(2));
    let document: Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(document["status"], "not_found");
    assert_eq!(document["population"]["unanswered"], 1);
}

#[test]
fn review_assessment_cli_compares_local_manifests_offline() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("work");
    fs::create_dir(&root).unwrap();
    let id = fixture(&root);
    let (json_text, document) = assessment(&root, &id, "json");
    let (sarif_text, _) = assessment(&root, &id, "sarif");
    let base = temp.path().join("base.json");
    let head = temp.path().join("head.sarif");
    let out = temp.path().join("comparison.json");
    fs::write(&base, json_text).unwrap();
    fs::write(&head, sarif_text).unwrap();
    let paths = [&base, &head, &out].map(|path| path.to_str().unwrap().to_owned());
    let [base_arg, head_arg, out_arg] = [&paths[0], &paths[1], &paths[2]].map(String::as_str);
    let args = [
        "review",
        "compare-assessments",
        base_arg,
        head_arg,
        "--out",
        out_arg,
    ];
    let stdout = ok(cli(&root, &args));
    assert!(stdout.starts_with("Comparison digest sha256:"), "{stdout}");
    let artifact: Value = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
    assert_eq!(artifact["schema"], "kuzushi.review-comparison/1");
    assert_eq!(
        artifact["identical"],
        serde_json::json!([document["cases"][0]["caseId"]])
    );
    assert_eq!(
        artifact["base"]["documentDigest"],
        artifact["head"]["documentDigest"]
    );
    assert_eq!(artifact["observationGaps"], serde_json::json!([]));
    assert!(!cli(&root, &args).status.success(), "never overwrites");

    let compare = ["review", "compare-assessments", base_arg, head_arg];
    let mut edited = document.clone();
    edited["status"] = Value::from("edited");
    fs::write(&head, serde_json::to_vec(&edited).unwrap()).unwrap();
    assert_eq!(cli(&root, &compare).status.code(), Some(4), "integrity");
    fs::write(
        &head,
        r#"{"schema":"kuzushi.review-assessment/1","a":1,"a":2}"#,
    )
    .unwrap();
    assert_eq!(cli(&root, &compare).status.code(), Some(2), "invalid input");
}
