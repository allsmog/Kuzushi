//! Data-only adapter for the pinned guided-demo archive. Filenames are fixed
//! here. Nothing in a receipt can supply another path or select an executable.
use anyhow::{ensure, Context, Result};
use kuzushi_core::workspace::review_handoff::*;
use serde_json::Value;
use std::{fs, io::Read, path::Path};

const RUN: &str =
    "examples/security/runs/2026-11-25T17-51-49-617Z-guided-demo/token_authorization_at_most_once";
const LIMIT: u64 = 4 * 1024 * 1024;

fn read(root: &Path, rel: &str) -> Result<Vec<u8>> {
    let mut path = root.to_owned();
    for part in Path::new(rel).components() {
        path.push(part);
        ensure!(
            !fs::symlink_metadata(&path)?.is_symlink(),
            "Link in pinned archive"
        );
    }
    let meta = fs::metadata(&path)?;
    ensure!(
        meta.is_file() && meta.len() <= LIMIT,
        "Expected a small regular file"
    );
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == meta.len(),
        "Archive changed while reading"
    );
    Ok(bytes)
}

fn attempt(root: &Path, name: &str, summary: &Value) -> Result<(AttemptArtifact, Vec<u8>)> {
    let source = read(root, &format!("{RUN}/attempts/{name}.lean"))?;
    let metadata = read(root, &format!("{RUN}/attempts/{name}.json"))?;
    let mut row = parse_strict_json(&metadata, MAX_JSON_DEPTH)?;
    ensure!(&row == summary, "Attempt file disagrees with the summary");
    ensure!(
        row["sourceHash"] == ATOMIC_TOKEN_PROOF_JSON.sha256,
        "Changed attempt source hash"
    );
    row["source"] = Value::String(String::from_utf8(source.clone())?);
    let (envelope, _) = attempt_envelope_from_value(&row)?;
    Ok((
        AttemptArtifact {
            envelope_json: envelope.canonical_bytes(),
            native_id: row["evidenceId"]
                .as_str()
                .context("Missing evidence ID")?
                .to_owned(),
        },
        source,
    ))
}

pub(super) fn inspect(root: &Path, json: bool) -> Result<()> {
    let root = root.canonicalize()?;
    let raw = read(&root, &format!("{RUN}/result.json"))?;
    let result = parse_strict_json(&raw, MAX_JSON_DEPTH)?;
    ensure!(
        result["id"] == ATOMIC_TOKEN_SELECTED_TASK && result["engineVersion"] == "fva-search-v2",
        "Unsupported FVA archive"
    );
    let model = read(&root, "FormalVerify/Examples/TokenModel.lean")?;
    let proof = read(&root, &format!("{RUN}/{ATOMIC_TOKEN_SELECTED_TASK}.lean"))?;
    let theorem = std::str::from_utf8(&proof)?
        .split_once("\n\ntheorem ")
        .context("Missing theorem")?
        .1;
    let statement = format!(
        "theorem {}",
        theorem
            .split_once(" := by\n")
            .context("Missing proof body")?
            .0
    );
    let attempts = result["attempts"].as_array().context("Missing attempts")?;
    let [.., last, recheck] = attempts.as_slice() else {
        anyhow::bail!("Missing final checks")
    };
    ensure!(
        last["kind"] == "final" && recheck["kind"] == "recheck",
        "Unexpected attempt order"
    );
    let (final_attempt, final_file) = attempt(&root, "0006-final", last)?;
    let (recheck_attempt, recheck_file) = attempt(&root, "0007-recheck", recheck)?;
    let mut aliases = Vec::new();
    for field in [
        "/statementHash",
        "/provenance/statementSha256",
        "/verification/statementHash",
        "/statementSha256",
        "/provenance/statementHash",
    ] {
        if let Some(value) = result.pointer(field) {
            aliases.push(StatementDigestAlias {
                field: field.into(),
                value: value.as_str().context("Invalid statement digest")?.into(),
            });
        }
    }
    ensure!(
        result["verification"]["sourceHash"] == ATOMIC_TOKEN_PROOF_RAW.sha256
            && result["provenance"]["trustedModelSha256"] == ATOMIC_TOKEN_MODEL.sha256,
        "Expected the pinned raw proof and model digests"
    );
    let report = read_atomic_token_example(&AtomicTokenArtifacts {
        model: Some(model),
        statement: Some(statement.into_bytes()),
        generated_proof: Some(proof),
        final_proof_file: Some(final_file),
        recheck_proof_file: Some(recheck_file),
        final_attempt: Some(final_attempt),
        recheck_attempt: Some(recheck_attempt),
        reported_source_hash: last["sourceHash"].as_str().map(str::to_owned),
        statement_aliases: aliases,
        native_status: result["status"].as_str().map(str::to_owned),
        receipt_target: None,
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for line in report.lines() {
            println!("{}", inert_text(&line));
        }
    }
    ensure!(
        report.subject_byte_status() == SubjectByteStatus::Verified,
        "Pinned example bytes differ"
    );
    Ok(())
}
