//! Data only. Never follow a path inside a request or execute a verifier.
use anyhow::{ensure, Result};
use kuzushi_core::workspace::review_handoff::{
    is_sha256_hex, parse_strict_json, read_review_document, sha256_hex,
};
use serde_json::{json, Value};
use std::path::Path;

fn read(path: &Path) -> Result<(Value, String)> {
    let raw = read_review_document(path)?;
    Ok((parse_strict_json(&raw, 24)?, sha256_hex(&raw)))
}
fn request(doc: &Value, id: &str) -> Result<Value> {
    ensure!(
        (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
        "Invalid question ID"
    );
    let contract = &doc["contract"];
    ensure!(
        doc["version"] == "fva.review.cli/1"
            && doc["command"] == "compare"
            && doc["head"]["origin"] == "local"
            && doc["unresolved"] == json!([])
            && contract["scope"] == "model"
            && contract["coverage"] == "finite-exhaustive"
            && contract["propertyId"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= 256)
            && contract["contractSha256"]
                .as_str()
                .is_some_and(is_sha256_hex)
            && contract["contractSha256"] == doc["base"]["contractSha256"]
            && doc["headRequestSha256"].as_str().is_some_and(is_sha256_hex),
        "Expected a local, fully resolved FVA model comparison"
    );
    Ok(json!({"format":"kuzushi.fva-request/1","questionId":id,
        "contractSha256":contract["contractSha256"],"propertyId":contract["propertyId"],
        "requestSha256":doc["headRequestSha256"]}))
}

pub(super) fn prepare(comparison: &Path, id: &str) -> Result<Value> {
    request(&read(comparison)?.0, id)
}

pub(super) fn assess(original: &Path, response: &Path, current: &Path) -> Result<Value> {
    let (q, digest) = read(original)?;
    let (answer, report_digest) = read(response)?;
    let (fresh, _) = read(current)?;
    let id = q["questionId"].as_str().unwrap_or_default();
    let now = request(&fresh, id)?;
    ensure!(
        q["format"] == "kuzushi.fva-request/1"
            && q["contractSha256"].as_str().is_some_and(is_sha256_hex)
            && q["requestSha256"].as_str().is_some_and(is_sha256_hex)
            && q["propertyId"].is_string()
            && answer["format"] == "fva.kuzushi-response/1"
            && answer["request"] == q
            && answer["requestFileSha256"] == digest
            && answer["receiptSha256"].as_str().is_some_and(is_sha256_hex)
            && answer["scope"] == "model"
            && answer["coverage"] == "finite-exhaustive"
            && answer["post"].is_string()
            && answer["gaps"].is_array()
            && answer["assumptions"].is_array()
            && answer["exclusions"].is_array(),
        "Malformed or mismatched FVA response"
    );
    let result = answer["result"].as_str().unwrap_or_default();
    ensure!(
        match result {
            "established" => answer["basis"] == "exhaustion" && answer["trace"].is_null(),
            "refuted" =>
                answer["basis"] == "counterexample"
                    && answer["trace"]["version"] == "fva.review.trace/1",
            "inconclusive" | "unsupported" => true,
            _ => false,
        },
        "Unsupported model result or basis"
    );
    let same = now == q;
    if same {
        for field in ["post", "assumptions", "exclusions"] {
            ensure!(
                answer[field] == fresh["contract"][field],
                "Response disagrees with the selected contract"
            );
        }
    }
    Ok(json!({"format":"kuzushi.fva-observation/1","questionId":id,
        "alignment":if same {"matches_supplied_comparison"} else {"stale"},
        "next":if same {"review_model_and_correspondence"} else {"request_again"},
        "request":q,"current":now,"responseSha256":report_digest,
        "externalClaim":{"result":result,"basis":answer["basis"],"trace":answer["trace"],
          "scope":"model","post":answer["post"],"receiptSha256":answer["receiptSha256"],
          "assumptions":answer["assumptions"],"exclusions":answer["exclusions"],"gaps":answer["gaps"]},
        "origin":"unverified","checkout":"unchecked","replayed":false,"implementation":"unassessed",
        "decisionChanged":false,"filingEligible":false}))
}
