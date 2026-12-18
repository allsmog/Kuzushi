//! Consumer-level compatibility controls for historical review. Work on disposable
//! v3 data only. Exports deliberately run separately from read-only checks.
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
#[path = "support/recorded_case.rs"]
mod recorded_case;
use recorded_case::fixture;

#[test]
fn review_contract_legacy_membership_and_checkout_disclosure() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fixture(root);
    for (selection, expected) in [
        ("all", vec!["empty.selection", "later", "pending"]),
        ("complete", vec!["later"]),
        ("open", vec!["empty.selection", "pending"]),
    ] {
        for format in ["json", "sarif"] {
            let path = root.join(format!("{selection}.{format}"));

            ok(cli(
                root,
                &[
                    "export",
                    "--completeness",
                    selection,
                    "--format",
                    format,
                    "--out",
                    path.to_str().unwrap(),
                ],
            ));
            let doc: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            let rows = if format == "json" {
                &doc["findings"]
            } else {
                &doc["runs"][0]["results"]
            }
            .as_array()
            .unwrap();
            let rules: Vec<_> = rows.iter().map(|r| r["ruleId"].as_str().unwrap()).collect();
            assert_eq!(rules, expected, "{format} {selection}");
            for r in rows {
                if format == "sarif" {
                    assert_eq!(
                        r["properties"]["kuzushiCurrentCheckoutApplicability"],
                        "not_assessed"
                    );
                } else if r["ruleId"] == "empty.selection" {
                    assert_eq!(r["reviewDecisionConflict"], "reappeared_after_rejection");
                    assert_eq!(r["reviewDecisionBasis"]["runId"], "r17");
                    assert_eq!(r["reviewDecisionBasis"]["laterObservation"]["runId"], "r18");
                }
            }
        }
    }
}

#[test]
fn review_contract_absence_is_visible_without_initializing_storage() {
    let temp = tempfile::tempdir().unwrap();
    let output = cli(temp.path(), &["review", "explain", "F-04", "--json"]);
    assert_eq!(output.status.code(), Some(2));
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["status"], "no_recorded_investigation");
    assert!(!temp.path().join(".kuzushi").exists());
}

#[test]
fn review_contract_replays_recorded_history_and_handoff_without_checkout_access() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("work");
    fs::create_dir(&root).unwrap();
    let id = fixture(&root);
    let explain = || -> Value {
        serde_json::from_str(&ok(cli(&root, &["review", "explain", &id, "--json"]))).unwrap()
    };
    let before = explain();
    assert_eq!(before["status"], "case");
    assert_eq!(before["legacy"]["conflict"], "reappeared_after_rejection");
    assert_eq!(before["checkout"]["touched"], false);
    assert_eq!(before["decision"]["state"], "present");
    assert_ne!(before["assessment"]["recordedSource"], "no_decision");
    assert_eq!(before["assessment"]["headline"], "DECISION_CONFLICT");
    let checkout: Value = serde_json::from_str(&ok(cli(
        &root,
        &["review", "explain", &id, "--check-checkout", "--json"],
    )))
    .unwrap();
    assert_eq!(
        checkout["target"]["comparison"],
        checkout["checkout"]["comparison"]
    );
    assert!(!checkout.to_string().contains("NO_TARGET_REQUESTED"));
    let named: Value = serde_json::from_str(&ok(cli(
        &root,
        &["review", "explain", &id, "--snapshot", "r18", "--json"],
    )))
    .unwrap();
    assert_eq!(
        named["target"]["namedRun"]["snapshotHash"],
        before["laterObservation"]["value"]["snapshotHash"]
    );
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/export.rs"), "different checkout").unwrap();
    assert_eq!(before, explain());
    let preview = ok(cli(&root, &["review", "handoff", &id, "--preview"]));
    assert!(!preview.contains("O-17 recorded zero data rows"));
    assert!(!preview.contains(root.to_str().unwrap()));
    assert!(preview.contains(
        before["laterObservation"]["value"]["snapshotHash"]
            .as_str()
            .unwrap()
    ));
    let digest = preview
        .lines()
        .last()
        .unwrap()
        .strip_prefix("Manifest SHA256 ")
        .unwrap();
    let out = temp.path().join("package");
    let install = |sha: &str| {
        cli(
            &root,
            &[
                "review",
                "handoff",
                &id,
                "--out",
                out.to_str().unwrap(),
                "--accept-digest",
                sha,
            ],
        )
    };
    assert!(!install(&"e".repeat(64)).status.success());
    assert!(!out.exists());
    ok(install(digest));
    assert!(!install(digest).status.success());
    let verify = || {
        cli(
            &root,
            &[
                "review",
                "verify-bundle",
                out.to_str().unwrap(),
                "--expected-digest",
                digest,
            ],
        )
    };
    ok(verify());
    fs::write(out.join("REVIEW.md"), "tamper").unwrap();
    assert!(!verify().status.success());
}
