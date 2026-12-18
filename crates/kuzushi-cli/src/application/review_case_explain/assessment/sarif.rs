//! SARIF 2.1.0 projection of an assessment document, and its inverse.
//!
//! Each case becomes one result whose `properties.kuzushiReviewCaseV1` is the
//! exact JSON case section. The run property `kuzushiReviewAssessment` holds
//! the rest of the document (including its digest), so the JSON document can
//! be rebuilt from SARIF and both reproduce the same digests. Unanswered
//! requests have no result and stay in that run-level property.
//!
//! Precedence for new clients: read `kuzushiReviewCaseV1.checkout` for the
//! checkout state. The legacy `kuzushiCurrentCheckoutApplicability` keeps
//! its recorded value and never implies a current check. No `suppressions`
//! are emitted, because this log performs no suppression check.
use super::digest::without_keys;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const INFORMATION_URI: &str = "https://github.com/allsmog/Kuzushi";
const WORKSPACE_ROOT_BASE_ID: &str = "WORKSPACE_ROOT";
pub(super) const CASE_PROPERTY: &str = "kuzushiReviewCaseV1";
pub(super) const RUN_PROPERTY: &str = "kuzushiReviewAssessment";
pub(super) const LEGACY_CHECKOUT_PROPERTY: &str = "kuzushiCurrentCheckoutApplicability";

pub(super) fn sarif_log(document: &Value) -> Value {
    let cases = document["cases"].as_array().map_or(&[][..], Vec::as_slice);
    let mut base_ids = Map::new();
    base_ids.insert(
        WORKSPACE_ROOT_BASE_ID.to_owned(),
        json!({ "description": { "text": "Workspace root; the local path is withheld." } }),
    );
    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": { "driver": {
                "name": "Kuzushi",
                "informationUri": INFORMATION_URI,
                "rules": rules(cases),
            }},
            "originalUriBaseIds": base_ids,
            "results": cases.iter().map(case_result).collect::<Vec<_>>(),
            "properties": single_property(RUN_PROPERTY, without_keys(document, &["cases"])),
        }],
    })
}

fn rules(cases: &[Value]) -> Vec<Value> {
    let ids: BTreeSet<&str> = cases
        .iter()
        .filter_map(|case| case["subject"]["ruleId"].as_str())
        .collect();
    ids.into_iter().map(|id| json!({ "id": id })).collect()
}

fn case_result(case: &Value) -> Value {
    let mut properties = single_property(CASE_PROPERTY, case.clone());
    properties[LEGACY_CHECKOUT_PROPERTY] = case["legacy"]["sarifCheckoutApplicability"].clone();
    let mut result = json!({
        "ruleId": case["subject"]["ruleId"],
        "kind": result_kind(case),
        "level": "none",
        "message": { "text": message_text(case) },
        "fingerprints": { "kuzushi/v1": case["subject"]["fingerprint"] },
        "properties": properties,
    });
    if let Some(location) = physical_location(&case["subject"]) {
        result["locations"] = json!([{ "physicalLocation": location }]);
    }
    result
}

fn single_property(key: &str, value: Value) -> Value {
    let mut map = Map::new();
    map.insert(key.to_owned(), value);
    Value::Object(map)
}

/// `review` asks a person to look. Nothing here asserts pass or fail, and
/// SARIF requires `level: none` for every non-`fail` kind.
fn result_kind(case: &Value) -> &'static str {
    if case["assessment"]["need"] == "no_new_blocker" {
        "informational"
    } else {
        "review"
    }
}

pub(super) fn message_text(case: &Value) -> String {
    format!(
        "Review need {}; headline {}; checkout {}; {} blocker(s).",
        token(&case["assessment"]["need"]),
        token(&case["assessment"]["headline"]),
        token(&case["checkout"]["state"]),
        case["blockers"].as_array().map_or(0, Vec::len)
    )
}

fn token(value: &Value) -> &str {
    value.as_str().unwrap_or("none")
}

fn physical_location(subject: &Value) -> Option<Value> {
    let path = subject["filePath"]
        .as_str()
        .filter(|path| is_plain_relative(path))?;
    let mut location = json!({
        "artifactLocation": { "uri": path, "uriBaseId": WORKSPACE_ROOT_BASE_ID },
    });
    if let Some(line) = subject["startLine"].as_u64().filter(|line| *line > 0) {
        location["region"] = json!({ "startLine": line });
    }
    Some(location)
}

/// Only paths that are already valid relative URI references get a
/// location; anything else stays at result granularity rather than
/// re-implementing the core URI encoder.
fn is_plain_relative(path: &str) -> bool {
    let safe = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte);
    !path.is_empty()
        && path.bytes().all(safe)
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "..")
}

/// Rebuild the assessment document carried by a SARIF log.
pub(super) fn document_from_sarif(log: &Value) -> Result<Value, String> {
    let run = single_run(log)?;
    let mut document = run["properties"][RUN_PROPERTY].clone();
    if !document.is_object() {
        return Err(format!("SARIF run has no {RUN_PROPERTY} property"));
    }
    let results = run["results"]
        .as_array()
        .ok_or("SARIF run has no results array")?;
    let cases: Vec<Value> = results
        .iter()
        .map(|result| result["properties"][CASE_PROPERTY].clone())
        .collect();
    if cases.iter().any(|case| !case.is_object()) {
        return Err(format!("a SARIF result has no {CASE_PROPERTY} property"));
    }
    document["cases"] = Value::Array(cases);
    Ok(document)
}

fn single_run(log: &Value) -> Result<&Value, String> {
    if log["version"] != SARIF_VERSION {
        return Err(format!(
            "unsupported SARIF version; expected {SARIF_VERSION}"
        ));
    }
    match log["runs"].as_array().map(Vec::as_slice) {
        Some([run]) => Ok(run),
        _ => Err("expected exactly one SARIF run".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_plain_relative_paths_are_located() {
        assert!(is_plain_relative("src/export.rs"));
        assert!(!is_plain_relative("src/../etc/passwd"));
        assert!(!is_plain_relative("/abs/path.rs"));
        assert!(!is_plain_relative("src/with space.rs"));
        assert!(!is_plain_relative(""));
        let subject = json!({"filePath": "src/a.rs", "startLine": 0});
        let location = physical_location(&subject).unwrap();
        assert!(location.get("region").is_none(), "line 0 is never forged");
    }

    #[test]
    fn malformed_logs_are_rejected_by_name() {
        let two_runs = json!({"version": "2.1.0", "runs": [{}, {}]});
        assert!(document_from_sarif(&two_runs)
            .unwrap_err()
            .contains("one SARIF run"));
        let old = json!({"version": "2.0.0", "runs": [{}]});
        assert!(document_from_sarif(&old).unwrap_err().contains("version"));
        let bare = json!({"version": "2.1.0", "runs": [{"results": []}]});
        assert!(document_from_sarif(&bare)
            .unwrap_err()
            .contains(RUN_PROPERTY));
    }
}
