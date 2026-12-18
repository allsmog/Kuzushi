//! Opt-in review assessment output and the offline CI comparison artifact
//! (register KZ-16, KZ-17 and KZ-46).
//!
//! - `kuzushi.review-assessment/1`: rendered from the same immutable
//!   `ReviewCaseV1` that `review explain` shows. JSON and SARIF embed one
//!   identical case section with source basis, blockers, reasons, historical
//!   disposition, explicit checkout state and a reproducible case digest.
//! - `kuzushi.review-comparison/1`: compares two locally supplied manifests
//!   (JSON or SARIF) and keeps changed, failed, inconclusive, withheld,
//!   incomparable and missing cases in independent lists.
//!
//! Default `review explain` and `export` outputs are untouched. Nothing here
//! reads the checkout, writes workspace state, runs a tool or uses a network.
mod classify;
mod compare;
mod digest;
mod document;
mod manifest;
mod sarif;
mod section;

#[cfg(test)]
mod compare_tests;
#[cfg(test)]
mod parity_tests;
#[cfg(test)]
mod test_support;

use super::EXIT_REVIEW_UNAVAILABLE;
use crate::application::run_exit::RunCommandExit;
use anyhow::{Context, Result};
use kuzushi_core::workspace::review_case::ReviewCaseResponse;
use manifest::{read_manifest, Manifest, ManifestError, MAX_MANIFEST_BYTES};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

/// A manifest whose sealed digest does not reproduce.
pub(crate) const EXIT_REVIEW_INTEGRITY: i32 = 4;

/// Opt-in assessment rendering for `review explain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum ReviewAssessmentFormat {
    /// One `kuzushi.review-assessment/1` JSON document.
    Json,
    /// A SARIF 2.1.0 log; each case under `result.properties.kuzushiReviewCaseV1`.
    Sarif,
}

/// Render one response as an assessment document in the chosen format.
pub(crate) fn render_assessment(
    reference: &str,
    policy: &str,
    response: &ReviewCaseResponse,
    format: ReviewAssessmentFormat,
) -> Result<String> {
    let document = document::assessment_document(reference, policy, response)?;
    let rendered = match format {
        ReviewAssessmentFormat::Json => document,
        ReviewAssessmentFormat::Sarif => sarif::sarif_log(&document),
    };
    Ok(serde_json::to_string_pretty(&rendered)?)
}

/// Compare two local manifests and print the artifact, or write it to a new
/// file and print its digest. Exit 0 means the artifact was produced; the
/// lists inside are data, not a gate.
pub(crate) fn compare_assessment_command(
    base: &Path,
    head: &Path,
    out: Option<&Path>,
) -> Result<()> {
    let artifact = compare_assessment_files(base, head)?;
    let text = format!("{}\n", serde_json::to_string_pretty(&artifact)?);
    let Some(out) = out else {
        print!("{text}");
        return Ok(());
    };
    write_new_file(out, text.as_bytes())?;
    let digest = artifact["digest"].as_str().unwrap_or_default();
    println!("Comparison digest {digest}");
    Ok(())
}

pub(crate) fn compare_assessment_files(base: &Path, head: &Path) -> Result<Value> {
    let base = load_manifest(base, "base")?;
    let head = load_manifest(head, "head")?;
    compare::compare_manifests(&base, &head)
}

fn load_manifest(path: &Path, side: &str) -> Result<Manifest> {
    let bytes = read_bounded(path).map_err(|error| {
        let message = format!("{side} manifest unreadable: {error}");
        RunCommandExit::new(EXIT_REVIEW_UNAVAILABLE, message)
    })?;
    read_manifest(&bytes).map_err(|error| manifest_exit(side, error).into())
}

fn manifest_exit(side: &str, error: ManifestError) -> RunCommandExit {
    let (code, message) = match error {
        ManifestError::Invalid(detail) => (EXIT_REVIEW_UNAVAILABLE, format!("invalid: {detail}")),
        ManifestError::Integrity(detail) => (EXIT_REVIEW_INTEGRITY, format!("integrity: {detail}")),
    };
    RunCommandExit::new(code, format!("{side} manifest {message}"))
}

/// Read a regular file up to the ceiling. The declared length is not trusted.
fn read_bounded(path: &Path) -> std::io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(std::io::Error::other("exceeds the 16 MiB manifest ceiling"));
    }
    Ok(bytes)
}

/// Never replaces an existing file.
fn write_new_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| {
            format!(
                "refusing to write {}: it exists or is unwritable",
                path.display()
            )
        })?;
    file.write_all(bytes)
        .with_context(|| format!("could not write {}", path.display()))
}
