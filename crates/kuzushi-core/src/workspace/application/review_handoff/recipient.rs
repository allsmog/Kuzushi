//! Standalone diagnostic and recipient data. Neither pathway owns a workspace handle.
use super::{
    parse_strict_json, sha256_hex, verify::read_bounded, verify_bundle_directory, BundleManifest,
    VerificationLimits, MAX_JSON_DEPTH,
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

const MIR_FIXTURE: &str = "c4556199fec7df668fe0274bea4cc0f81365c43e606d9af0d043cf84cd2ecbd8";

/// Only the single assessed v3 example is recognized. Its source bytes are
/// pinned independently of the self-reported capture and toolchain hashes.
pub fn anneal_diagnostic(path: &Path) -> Result<serde_json::Value> {
    let bytes = read_bounded(path, 64 * 1024)
        .map_err(|_| anyhow::anyhow!("Expected a small regular receipt"))?;
    ensure!(
        sha256_hex(&bytes) == MIR_FIXTURE,
        "Unsupported Anneal receipt. No inference made."
    );
    let receipt = parse_strict_json(&bytes, MAX_JSON_DEPTH)?;
    ensure!(
        receipt["schema_version"] == 3 && receipt["scope"]["kind"] == "selected_unit",
        "Unsupported scope"
    );
    Ok(serde_json::json!({
        "format":"kuzushi.anneal-diagnostic/1", "disposition":"hold", "filingEligible":false,
        "fixtureSha256":MIR_FIXTURE, "scope":"selected MIR unit only",
        "producerClaim":receipt["status"], "selected":receipt["selected"], "target":receipt["configuration"]["target"],
        "assumptions":receipt["assumptions"], "compilerVersion":null,
        "limits":["Compiler version unavailable", "Fixture contains placeholder digests",
                  "No independently replayed artifacts", "No source, whole crate, binary or deployment guarantee"],
        "replayed":false, "implementation":"unassessed"
    }))
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Position {
    Agree,
    Disagree,
    InsufficientEvidence,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Concern {
    SourceBasis,
    Scope,
    Evidence,
    Rationale,
    Reproduction,
    Other,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Response {
    format: String,
    manifest_sha256: String,
    case_sha256: String,
    actor: String,
    position: Position,
    reasons: Vec<Concern>,
}

fn decode_response(bytes: &[u8], manifest_sha256: &str, case_sha256: &str) -> Result<Response> {
    let value = parse_strict_json(bytes, 4)?;
    let r: Response = serde_json::from_value(value)
        .map_err(|_| anyhow::anyhow!("Unsupported response fields"))?;
    ensure!(
        r.format == "kuzushi.review-response/1"
            && r.manifest_sha256 == manifest_sha256
            && r.case_sha256 == case_sha256,
        "Wrong response version, bundle or case"
    );
    ensure!(
        (1..=64).contains(&r.actor.len())
            && r.actor
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
        "Expected a short pseudonymous actor ID"
    );
    ensure!(
        r.reasons.len() <= 6
            && r.reasons
                .iter()
                .enumerate()
                .all(|(i, x)| !r.reasons[..i].contains(x)),
        "Duplicate concerns"
    );
    ensure!(
        (r.position == Position::Agree) == r.reasons.is_empty(),
        "Give reasons only for unresolved questions and disagreements"
    );
    Ok(r)
}

/// A response is self-asserted, even with a trusted bundle digest.
pub fn preview_recipient_response(
    directory: &Path,
    response: &Path,
    expected: &str,
) -> Result<serde_json::Value> {
    let report = verify_bundle_directory(directory, Some(expected), &VerificationLimits::default());
    ensure!(
        report.is_valid() && report.origin == super::OriginStatus::TrustedDigestMatched,
        "A verified bundle and a separate matching digest are required"
    );
    let bytes = read_bounded(&directory.join("manifest.json"), 1024 * 1024)
        .map_err(|_| anyhow::anyhow!("Unreadable manifest"))?;
    let digest = sha256_hex(&bytes);
    ensure!(
        report.manifest_sha256.as_deref() == Some(digest.as_str()),
        "Manifest changed during preview"
    );
    let manifest: BundleManifest = serde_json::from_slice(&bytes)?;
    let input = read_bounded(response, 8192)
        .map_err(|_| anyhow::anyhow!("Expected a regular response file up to 8192 bytes"))?;
    let data = decode_response(&input, &digest, &manifest.case_core.digest)?;
    Ok(serde_json::json!({
        "previewOnly":true, "actorTrust":"unverified", "decisionChanged":false, "response":data,
        "responseSha256":sha256_hex(&input)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_response_does_not_accept_substitution_or_invent_actor_authority() {
        let mut r = serde_json::json!({"format":"kuzushi.review-response/1","manifestSha256":"m",
         "caseSha256":"c","actor":"second_2","position":"disagree","reasons":["scope"]});
        let good = serde_json::to_vec(&r).unwrap();
        assert_eq!(
            decode_response(&good, "m", "c").unwrap().position,
            Position::Disagree
        );
        assert!(decode_response(&good, "m", "x").is_err());
        assert!(decode_response(&good, "x", "c").is_err());
        for (field, value) in [
            ("actor", serde_json::json!("bad\nactor")),
            ("actorTrust", serde_json::json!("verified")),
            ("reasons", serde_json::json!([])),
            ("reasons", serde_json::json!(["scope", "scope"])),
            ("position", serde_json::json!("agree")),
        ] {
            let mut bad = r.clone();
            bad[field] = value;
            assert!(decode_response(&serde_json::to_vec(&bad).unwrap(), "m", "c").is_err());
        }
        r["position"] = "agree".into();
        r["reasons"] = serde_json::json!([]);
        assert!(decode_response(&serde_json::to_vec(&r).unwrap(), "m", "c").is_ok());
    }
}
