//! Domain-separated digests over canonical JSON:
//! `sha256:` + hex of `UTF8(domain) || 0x00 || canonical(value)`.
//!
//! The canonical form sorts object keys at every depth and is compact. Every
//! key this module emits is ASCII and manifests are restricted to safe
//! integers, so the bytes agree with RFC 8785 for the values produced here.
use anyhow::Result;
use kuzushi_core::review_yield::domain::canonical_json_bytes;
use kuzushi_core::workspace::review_handoff::sha256_hex;
use serde_json::{Number, Value};

pub(super) const CASE_DOMAIN: &str = "kuzushi.review-assessment-case/1";
pub(super) const DOCUMENT_DOMAIN: &str = "kuzushi.review-assessment/1";
pub(super) const COMPARISON_DOMAIN: &str = "kuzushi.review-comparison/1";

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub(super) fn domain_digest(domain: &str, value: &Value) -> Result<String> {
    let mut bytes = Vec::from(domain.as_bytes());
    bytes.push(0);
    bytes.extend(canonical_json_bytes(value)?);
    Ok(format!("sha256:{}", sha256_hex(&bytes)))
}

/// A copy of `value` with the named top-level keys removed.
pub(super) fn without_keys(value: &Value, keys: &[&str]) -> Value {
    let mut copy = value.clone();
    if let Some(object) = copy.as_object_mut() {
        for key in keys {
            object.remove(*key);
        }
    }
    copy
}

/// The case core excludes the read position, which unrelated writes move,
/// and the display alias. Everything that changes the case's meaning stays.
pub(super) fn case_digest(case: &Value) -> Result<String> {
    let mut core = without_keys(case, &["caseDigest", "readPosition"]);
    if let Some(subject) = core.get_mut("subject").and_then(Value::as_object_mut) {
        subject.remove("alias");
    }
    domain_digest(CASE_DOMAIN, &core)
}

pub(super) fn document_digest(document: &Value) -> Result<String> {
    domain_digest(DOCUMENT_DOMAIN, &without_keys(document, &["digest"]))
}

pub(super) fn comparison_digest(artifact: &Value) -> Result<String> {
    domain_digest(COMPARISON_DOMAIN, &without_keys(artifact, &["digest"]))
}

/// True when every number is an integer within +/- (2^53 - 1). Wide
/// counters are emitted as decimal strings, so this never rejects our own output.
pub(super) fn has_only_safe_integers(value: &Value) -> bool {
    match value {
        Value::Number(number) => is_safe_integer(number),
        Value::Array(items) => items.iter().all(has_only_safe_integers),
        Value::Object(entries) => entries.values().all(has_only_safe_integers),
        _ => true,
    }
}

fn is_safe_integer(number: &Number) -> bool {
    number
        .as_u64()
        .is_some_and(|value| value <= MAX_SAFE_INTEGER)
        || number
            .as_i64()
            .is_some_and(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn digest_is_independent_of_key_order_and_separated_by_domain() {
        let left = json!({"a": 1, "b": {"y": "2", "x": [3]}});
        let right: Value = serde_json::from_str(r#"{"b":{"x":[3],"y":"2"},"a":1}"#).unwrap();
        assert_eq!(
            domain_digest(CASE_DOMAIN, &left).unwrap(),
            domain_digest(CASE_DOMAIN, &right).unwrap()
        );
        assert_ne!(
            domain_digest(CASE_DOMAIN, &left).unwrap(),
            domain_digest(DOCUMENT_DOMAIN, &left).unwrap()
        );
        assert!(domain_digest(CASE_DOMAIN, &left)
            .unwrap()
            .starts_with("sha256:"));
    }

    #[test]
    fn case_digest_ignores_read_position_and_alias_only() {
        let case = json!({
            "caseId": "c1",
            "subject": {"alias": "F-0001", "ruleId": "r"},
            "readPosition": {"appliedSeq": "4"},
            "caseDigest": "sha256:old",
        });
        let mut moved = case.clone();
        moved["readPosition"]["appliedSeq"] = json!("9");
        moved["subject"]["alias"] = json!("F-0002");
        moved["caseDigest"] = json!("sha256:other");
        assert_eq!(case_digest(&case).unwrap(), case_digest(&moved).unwrap());
        moved["subject"]["ruleId"] = json!("changed");
        assert_ne!(case_digest(&case).unwrap(), case_digest(&moved).unwrap());
    }

    #[test]
    fn only_safe_integers_are_accepted() {
        assert!(has_only_safe_integers(
            &json!({"a": [1, -2, 9007199254740991_u64]})
        ));
        assert!(!has_only_safe_integers(&json!({"a": 9007199254740992_u64})));
        assert!(!has_only_safe_integers(&json!([1.5])));
    }
}
