//! Task 39: native digest domains for pinned FVA evidence.
//!
//! The same proof text has different digests depending on the domain: raw
//! UTF-8 file bytes, the JSON string encoding of that text, or an FVA attempt
//! envelope. Every digest carries its domain label, and a value that only
//! matches a different domain is reported as domain confusion, never as a
//! match.

use serde::Serialize;
use serde_json::Value;

use super::digest::{is_sha256_hex, parse_sha256_reference, sha256_hex};
use super::strict_json::{parse_strict_json, MAX_JSON_DEPTH};

/// Labelled digest domains understood by this reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NativeDigestDomain {
    /// SHA-256 of exact file bytes.
    RawBytes,
    /// SHA-256 of UTF-8 text bytes; input must be valid UTF-8.
    Utf8Text,
    /// SHA-256 of the JSON string encoding (with quotes) of UTF-8 text.
    JsonStringEncoding,
    /// SHA-256 of the canonical FVA attempt envelope at the pinned version.
    FvaAttemptEnvelopeV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DomainDigest {
    pub domain: NativeDigestDomain,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainDigestError {
    #[error("bytes are not valid UTF-8 for a text domain")]
    NotUtf8,
    #[error("bytes are not a valid FVA attempt envelope: {0}")]
    NotAnEnvelope(String),
}

/// Compute the digest of `bytes` in one named domain.
pub fn digest_in_domain(
    domain: NativeDigestDomain,
    bytes: &[u8],
) -> Result<DomainDigest, DomainDigestError> {
    let sha256 = match domain {
        NativeDigestDomain::RawBytes => sha256_hex(bytes),
        NativeDigestDomain::Utf8Text => sha256_hex(utf8(bytes)?.as_bytes()),
        NativeDigestDomain::JsonStringEncoding => sha256_hex(&json_string_bytes(utf8(bytes)?)),
        NativeDigestDomain::FvaAttemptEnvelopeV1 => {
            let (envelope, _) = parse_attempt_envelope(bytes)?;
            sha256_hex(&envelope.canonical_bytes())
        }
    };
    Ok(DomainDigest { domain, sha256 })
}

fn utf8(bytes: &[u8]) -> Result<&str, DomainDigestError> {
    std::str::from_utf8(bytes).map_err(|_| DomainDigestError::NotUtf8)
}

/// JSON string encoding as produced by `JSON.stringify` for a string value:
/// short escapes for `\b \f \n \r \t`, `\u00XX` with lowercase hex for other
/// controls, no escaping of `/` or non-ASCII.
pub fn json_string_bytes(text: &str) -> Vec<u8> {
    serde_json::to_vec(text).unwrap_or_default()
}

/// Outcome of comparing a producer-reported digest with local bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum DigestComparison {
    Match,
    Mismatch {
        computed: String,
    },
    /// The value matches these bytes only under a different domain.
    DomainConfusion {
        claimed: NativeDigestDomain,
        matched: NativeDigestDomain,
    },
    MalformedReported,
    BytesNotInDomain,
}

const TEXT_DOMAINS: [NativeDigestDomain; 3] = [
    NativeDigestDomain::RawBytes,
    NativeDigestDomain::Utf8Text,
    NativeDigestDomain::JsonStringEncoding,
];

/// Compare `reported` with `bytes` under `claimed`. Other text domains are
/// consulted only to label confusion; they never produce `Match`.
pub fn compare_reported_digest(
    reported: &str,
    claimed: NativeDigestDomain,
    bytes: &[u8],
) -> DigestComparison {
    let Some(reported) = parse_sha256_reference(reported) else {
        return DigestComparison::MalformedReported;
    };
    let Ok(computed) = digest_in_domain(claimed, bytes) else {
        return DigestComparison::BytesNotInDomain;
    };
    if computed.sha256 == reported {
        return DigestComparison::Match;
    }
    let confused = TEXT_DOMAINS
        .into_iter()
        .filter(|domain| !same_digest_family(*domain, claimed))
        .find(|domain| {
            digest_in_domain(*domain, bytes).is_ok_and(|digest| digest.sha256 == reported)
        });
    match confused {
        Some(matched) => DigestComparison::DomainConfusion { claimed, matched },
        None => DigestComparison::Mismatch {
            computed: computed.sha256,
        },
    }
}

/// Raw bytes and UTF-8 text hash identical bytes, so they are one family.
fn same_digest_family(left: NativeDigestDomain, right: NativeDigestDomain) -> bool {
    let raw_family = |domain: NativeDigestDomain| {
        matches!(
            domain,
            NativeDigestDomain::RawBytes | NativeDigestDomain::Utf8Text
        )
    };
    left == right || (raw_family(left) && raw_family(right))
}

/// FVA attempt envelope fields hashed by the pinned native version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FvaAttemptEnvelope {
    pub exit_code: Option<i64>,
    pub source: String,
    pub stderr: String,
    pub stdout: String,
    pub timed_out: bool,
}

impl FvaAttemptEnvelope {
    /// Fields in the order `exitCode, source, stderr, stdout, timedOut` with
    /// no whitespace outside strings. Valid for the pinned native version only.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let exit_code = self
            .exit_code
            .map_or_else(|| "null".to_string(), |code| code.to_string());
        let mut bytes = format!("{{\"exitCode\":{exit_code},\"source\":").into_bytes();
        bytes.extend(json_string_bytes(&self.source));
        bytes.extend_from_slice(b",\"stderr\":");
        bytes.extend(json_string_bytes(&self.stderr));
        bytes.extend_from_slice(b",\"stdout\":");
        bytes.extend(json_string_bytes(&self.stdout));
        bytes.extend(format!(",\"timedOut\":{}}}", self.timed_out).into_bytes());
        bytes
    }

    /// Native identifier computed from the canonical envelope.
    pub fn native_id(&self) -> String {
        format!("ev_{}", sha256_hex(&self.canonical_bytes()))
    }
}

const ENVELOPE_FIELDS: [&str; 5] = ["exitCode", "source", "stderr", "stdout", "timedOut"];

/// Parse an attempt object strictly. Fields outside the hashed five are
/// returned by name so a caller can preserve them without hashing them.
pub fn parse_attempt_envelope(
    bytes: &[u8],
) -> Result<(FvaAttemptEnvelope, Vec<String>), DomainDigestError> {
    let value = parse_strict_json(bytes, MAX_JSON_DEPTH)
        .map_err(|error| DomainDigestError::NotAnEnvelope(error.0))?;
    attempt_envelope_from_value(&value)
}

pub fn attempt_envelope_from_value(
    value: &Value,
) -> Result<(FvaAttemptEnvelope, Vec<String>), DomainDigestError> {
    let object = value
        .as_object()
        .ok_or_else(|| DomainDigestError::NotAnEnvelope("not an object".into()))?;
    let envelope = FvaAttemptEnvelope {
        exit_code: exit_code_field(object.get("exitCode"))?,
        source: string_field(object, "source")?,
        stderr: string_field(object, "stderr")?,
        stdout: string_field(object, "stdout")?,
        timed_out: object
            .get("timedOut")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                DomainDigestError::NotAnEnvelope("`timedOut` must be a boolean".into())
            })?,
    };
    let extra = object
        .keys()
        .filter(|key| !ENVELOPE_FIELDS.contains(&key.as_str()))
        .cloned()
        .collect();
    Ok((envelope, extra))
}

fn exit_code_field(value: Option<&Value>) -> Result<Option<i64>, DomainDigestError> {
    match value {
        Some(Value::Null) => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or_else(|| {
            DomainDigestError::NotAnEnvelope("`exitCode` must be an integer or null".into())
        }),
        None => Err(DomainDigestError::NotAnEnvelope(
            "missing `exitCode`".into(),
        )),
    }
}

fn string_field(
    object: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<String, DomainDigestError> {
    object
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| DomainDigestError::NotAnEnvelope(format!("`{name}` must be a string")))
}

/// Result of checking a native `ev_<hex>` identifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum AttemptIdCheck {
    Match,
    Mismatch { computed: String },
    MissingPrefix,
    Malformed,
}

pub fn check_attempt_native_id(envelope: &FvaAttemptEnvelope, native_id: &str) -> AttemptIdCheck {
    let Some(hex) = native_id.strip_prefix("ev_") else {
        return AttemptIdCheck::MissingPrefix;
    };
    if !is_sha256_hex(hex) {
        return AttemptIdCheck::Malformed;
    }
    let computed = sha256_hex(&envelope.canonical_bytes());
    if computed == hex {
        AttemptIdCheck::Match
    } else {
        AttemptIdCheck::Mismatch { computed }
    }
}

/// One supplied spelling of the statement digest, kept with its field name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatementDigestAlias {
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum StatementAliasCheck {
    AllAgree {
        count: usize,
        sha256: String,
    },
    NoAliasSupplied {
        sha256: String,
    },
    /// At least one alias disagrees with the exact statement bytes.
    Disagree {
        fields: Vec<String>,
    },
    Malformed {
        fields: Vec<String>,
    },
}

/// Every supplied alias must equal SHA-256 of the exact statement bytes,
/// including trailing whitespace. Checked here regardless of FVA's own guard.
pub fn check_statement_aliases(
    statement: &[u8],
    aliases: &[StatementDigestAlias],
) -> StatementAliasCheck {
    let sha256 = sha256_hex(statement);
    let malformed: Vec<String> = aliases
        .iter()
        .filter(|alias| parse_sha256_reference(&alias.value).is_none())
        .map(|alias| alias.field.clone())
        .collect();
    if !malformed.is_empty() {
        return StatementAliasCheck::Malformed { fields: malformed };
    }
    let disagreeing: Vec<String> = aliases
        .iter()
        .filter(|alias| parse_sha256_reference(&alias.value).as_deref() != Some(sha256.as_str()))
        .map(|alias| alias.field.clone())
        .collect();
    match (aliases.is_empty(), disagreeing.is_empty()) {
        (true, _) => StatementAliasCheck::NoAliasSupplied { sha256 },
        (false, true) => StatementAliasCheck::AllAgree {
            count: aliases.len(),
            sha256,
        },
        (false, false) => StatementAliasCheck::Disagree {
            fields: disagreeing,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROOF: &str = "theorem demo : True := by\n  trivial\n";

    #[test]
    fn raw_and_json_string_domains_stay_distinct_and_labelled() {
        let raw = digest_in_domain(NativeDigestDomain::RawBytes, PROOF.as_bytes()).unwrap();
        let json =
            digest_in_domain(NativeDigestDomain::JsonStringEncoding, PROOF.as_bytes()).unwrap();
        assert_ne!(raw.sha256, json.sha256);
        assert_eq!(raw.domain, NativeDigestDomain::RawBytes);
        assert_eq!(json.domain, NativeDigestDomain::JsonStringEncoding);
        let encoded = "\"theorem demo : True := by\\n  trivial\\n\"";
        assert_eq!(json.sha256, sha256_hex(encoded.as_bytes()));
    }

    #[test]
    fn json_string_encoding_matches_javascript_escaping() {
        let text = "a\"b\\c/d\u{8}\u{c}\n\r\t\u{1}\u{1f}\u{e9}";
        let expected = r#""a\"b\\c/d\b\f\n\r\t\u0001\u001fé""#;
        assert_eq!(
            String::from_utf8(json_string_bytes(text)).unwrap(),
            expected
        );
    }

    #[test]
    fn comparing_json_digest_against_raw_bytes_reports_domain_confusion() {
        let json =
            digest_in_domain(NativeDigestDomain::JsonStringEncoding, PROOF.as_bytes()).unwrap();
        assert_eq!(
            compare_reported_digest(
                &json.sha256,
                NativeDigestDomain::JsonStringEncoding,
                PROOF.as_bytes()
            ),
            DigestComparison::Match
        );
        assert_eq!(
            compare_reported_digest(&json.sha256, NativeDigestDomain::RawBytes, PROOF.as_bytes()),
            DigestComparison::DomainConfusion {
                claimed: NativeDigestDomain::RawBytes,
                matched: NativeDigestDomain::JsonStringEncoding,
            }
        );
        assert!(matches!(
            compare_reported_digest(
                &"1".repeat(64),
                NativeDigestDomain::RawBytes,
                PROOF.as_bytes()
            ),
            DigestComparison::Mismatch { .. }
        ));
        assert_eq!(
            compare_reported_digest(
                "not-a-digest",
                NativeDigestDomain::RawBytes,
                PROOF.as_bytes()
            ),
            DigestComparison::MalformedReported
        );
        assert_eq!(
            compare_reported_digest(&"1".repeat(64), NativeDigestDomain::Utf8Text, &[0xff, 0xfe]),
            DigestComparison::BytesNotInDomain
        );
    }

    fn envelope() -> FvaAttemptEnvelope {
        FvaAttemptEnvelope {
            exit_code: Some(0),
            source: PROOF.into(),
            stderr: String::new(),
            stdout: "ok\n".into(),
            timed_out: false,
        }
    }

    #[test]
    fn attempt_envelope_canonical_form_is_ordered_and_compact() {
        let expected = "{\"exitCode\":0,\"source\":\"theorem demo : True := by\\n  trivial\\n\",\"stderr\":\"\",\"stdout\":\"ok\\n\",\"timedOut\":false}";
        assert_eq!(
            String::from_utf8(envelope().canonical_bytes()).unwrap(),
            expected
        );
        let timed_out = FvaAttemptEnvelope {
            exit_code: None,
            timed_out: true,
            ..envelope()
        };
        assert!(String::from_utf8(timed_out.canonical_bytes())
            .unwrap()
            .starts_with("{\"exitCode\":null,"));
        assert!(String::from_utf8(timed_out.canonical_bytes())
            .unwrap()
            .ends_with(",\"timedOut\":true}"));
    }

    #[test]
    fn native_ids_compare_without_prefix_and_reorderings_hash_the_same() {
        let id = envelope().native_id();
        assert_eq!(
            check_attempt_native_id(&envelope(), &id),
            AttemptIdCheck::Match
        );
        assert_eq!(
            check_attempt_native_id(&envelope(), &id[3..]),
            AttemptIdCheck::MissingPrefix
        );
        assert_eq!(
            check_attempt_native_id(&envelope(), "ev_xyz"),
            AttemptIdCheck::Malformed
        );
        let reordered = br#"{ "timedOut": false, "stdout": "ok\n", "stderr": "", "source": "theorem demo : True := by\n  trivial\n", "exitCode": 0, "id": "kept" }"#;
        let (parsed, extra) = parse_attempt_envelope(reordered).unwrap();
        assert_eq!(parsed, envelope());
        assert_eq!(extra, vec!["id".to_string()]);
        assert_eq!(parsed.native_id(), id);
        let changed = FvaAttemptEnvelope {
            stdout: "ok".into(),
            ..envelope()
        };
        assert!(matches!(
            check_attempt_native_id(&changed, &id),
            AttemptIdCheck::Mismatch { .. }
        ));
    }

    #[test]
    fn malformed_envelopes_are_rejected() {
        assert!(
            parse_attempt_envelope(br#"{"exitCode":0,"source":"x","stderr":"","stdout":""}"#)
                .is_err()
        );
        assert!(parse_attempt_envelope(
            br#"{"exitCode":"0","source":"x","stderr":"","stdout":"","timedOut":false}"#
        )
        .is_err());
        assert!(parse_attempt_envelope(
            br#"{"exitCode":0,"exitCode":1,"source":"x","stderr":"","stdout":"","timedOut":false}"#
        )
        .is_err());
    }

    #[test]
    fn statement_aliases_must_all_match_exact_bytes_including_trailing_space() {
        let statement = b"theorem at_most_once (t : Trace) : successes t \xe2\x89\xa4 1 ";
        let exact = sha256_hex(statement);
        let trimmed = sha256_hex(&statement[..statement.len() - 1]);
        assert_ne!(exact, trimmed);
        let aliases = vec![
            StatementDigestAlias {
                field: "statementHash".into(),
                value: exact.clone(),
            },
            StatementDigestAlias {
                field: "statement_sha256".into(),
                value: format!("sha256:{exact}"),
            },
        ];
        assert_eq!(
            check_statement_aliases(statement, &aliases),
            StatementAliasCheck::AllAgree {
                count: 2,
                sha256: exact.clone()
            }
        );
        let conflicting = vec![
            aliases[0].clone(),
            StatementDigestAlias {
                field: "statementDigest".into(),
                value: trimmed,
            },
        ];
        assert_eq!(
            check_statement_aliases(statement, &conflicting),
            StatementAliasCheck::Disagree {
                fields: vec!["statementDigest".into()]
            }
        );
        assert_eq!(
            check_statement_aliases(statement, &[]),
            StatementAliasCheck::NoAliasSupplied { sha256: exact }
        );
        let malformed = vec![StatementDigestAlias {
            field: "statementHash".into(),
            value: "abc".into(),
        }];
        assert_eq!(
            check_statement_aliases(statement, &malformed),
            StatementAliasCheck::Malformed {
                fields: vec!["statementHash".into()]
            }
        );
    }
}
