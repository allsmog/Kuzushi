//! Strict parsing for the two accepted board documents.
//!
//! `kuzushi.review-inputs/1` is the existing declarations document read by
//! `kuzushi review assess-inputs`. `kuzushi.review-board/1` adds optional,
//! already recorded facts: in-scope components, a frozen coverage plan with
//! attempts, usage receipts and per-question review records. Nothing in the
//! document is opened, fetched or executed; locators are display strings.
use anyhow::{bail, ensure, Context, Result};
use kuzushi_core::findings::ReviewDecisionVerdict;
use kuzushi_core::review_inputs::{
    validate_manifest, CellAttempt, CoveragePlan, InputDerivation, InputManifest, ReviewQuestion,
    UsageReceipt,
};
use serde::Deserialize;
use std::collections::BTreeSet;

pub const REVIEW_INPUTS_FORMAT: &str = "kuzushi.review-inputs/1";
pub const REVIEW_BOARD_FORMAT: &str = "kuzushi.review-board/1";

/// Same byte ceiling as `assess_declared_inputs`.
pub const MAX_DOCUMENT_BYTES: usize = 512 * 1024;
const MAX_TEXT: usize = 512;
const MAX_QUESTIONS: usize = 128;
const MAX_DERIVATIONS: usize = 512;
const MAX_CHANGED: usize = 128;
const MAX_MANIFEST_ENTRIES: usize = 1024;
const MAX_COMPONENTS: usize = 512;
const MAX_CELLS: usize = 4096;
const MAX_ATTEMPTS: usize = 16384;
const MAX_RECEIPTS: usize = 4096;

/// One recorded human review state for a question. Never inferred.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviewRecord {
    pub question: String,
    pub assigned: bool,
    pub decision: Option<ReviewDecisionVerdict>,
    /// Count of evidence records attached to the question.
    pub evidence: usize,
}

/// Parsed board input. Optional sections are `None` when not supplied so
/// the view can say "not supplied" instead of showing a zero.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BoardDocument {
    pub format: String,
    pub reviewed: InputManifest,
    pub target: InputManifest,
    pub questions: Vec<ReviewQuestion>,
    pub derivations: Vec<InputDerivation>,
    pub changed_inputs: Vec<String>,
    #[serde(default)]
    pub components_in_scope: Option<Vec<String>>,
    #[serde(default)]
    pub coverage_plan: Option<CoveragePlan>,
    #[serde(default)]
    pub attempts: Option<Vec<CellAttempt>>,
    #[serde(default)]
    pub receipts: Option<Vec<UsageReceipt>>,
    #[serde(default)]
    pub reviews: Option<Vec<ReviewRecord>>,
}

impl BoardDocument {
    fn has_board_sections(&self) -> bool {
        self.components_in_scope.is_some()
            || self.coverage_plan.is_some()
            || self.attempts.is_some()
            || self.receipts.is_some()
            || self.reviews.is_some()
    }
}

/// Parse and bound-check a board document. Errors never echo document text.
pub fn parse_document(bytes: &[u8]) -> Result<BoardDocument> {
    ensure!(
        bytes.len() <= MAX_DOCUMENT_BYTES,
        "Expected a review board document up to 512 KiB"
    );
    let document: BoardDocument = serde_json::from_slice(bytes).map_err(|error| {
        anyhow::anyhow!("Invalid review board document: {}", error.classify_label())
    })?;
    match document.format.as_str() {
        REVIEW_INPUTS_FORMAT => ensure!(
            !document.has_board_sections(),
            "Coverage, spending and review sections require format {REVIEW_BOARD_FORMAT}"
        ),
        REVIEW_BOARD_FORMAT => {}
        _ => bail!("Unsupported review board format"),
    }
    validate_declarations(&document)?;
    validate_board_sections(&document)?;
    Ok(document)
}

trait ClassifyLabel {
    fn classify_label(&self) -> String;
}

impl ClassifyLabel for serde_json::Error {
    /// Category and position only; the message could quote document text.
    fn classify_label(&self) -> String {
        let category = match self.classify() {
            serde_json::error::Category::Io => "read error",
            serde_json::error::Category::Syntax => "syntax error",
            serde_json::error::Category::Data => "unexpected field or value",
            serde_json::error::Category::Eof => "unexpected end of input",
        };
        format!(
            "{category} at line {} column {}",
            self.line(),
            self.column()
        )
    }
}

fn bounded_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= MAX_TEXT
}

/// Mirrors the bounds enforced by `assess_declared_inputs`.
fn validate_declarations(document: &BoardDocument) -> Result<()> {
    for manifest in [&document.reviewed, &document.target] {
        ensure!(
            manifest.entries.len() <= MAX_MANIFEST_ENTRIES
                && validate_manifest(manifest).is_empty(),
            "Invalid or oversized input manifest"
        );
    }
    let mut ids = BTreeSet::new();
    let questions_ok = !document.questions.is_empty()
        && document.questions.len() <= MAX_QUESTIONS
        && document.questions.iter().all(|question| {
            !question.id.trim().is_empty()
                && question.id.len() <= 128
                && ids.insert(question.id.as_str())
                && question
                    .requirements
                    .iter()
                    .flatten()
                    .all(|requirement| bounded_text(&requirement.input))
        });
    ensure!(
        questions_ok
            && document.derivations.len() <= MAX_DERIVATIONS
            && document.changed_inputs.len() <= MAX_CHANGED
            && document
                .changed_inputs
                .iter()
                .all(|input| bounded_text(input))
            && document
                .derivations
                .iter()
                .all(|edge| bounded_text(&edge.from) && bounded_text(&edge.to)),
        "Invalid, duplicate or oversized question, edge or input set"
    );
    Ok(())
}

fn validate_board_sections(document: &BoardDocument) -> Result<()> {
    if let Some(components) = &document.components_in_scope {
        ensure!(
            components.len() <= MAX_COMPONENTS && components.iter().all(|c| bounded_text(c)),
            "Invalid or oversized component scope"
        );
    }
    if let Some(plan) = &document.coverage_plan {
        ensure!(
            bounded_text(&plan.id) && plan.cells.len() <= MAX_CELLS,
            "Invalid or oversized coverage plan"
        );
    }
    let attempts = document.attempts.as_deref().unwrap_or_default();
    // Attempts without a plan are allowed: coverage stays "plan missing".
    ensure!(attempts.len() <= MAX_ATTEMPTS, "Too many coverage attempts");
    let receipts = document.receipts.as_deref().unwrap_or_default();
    ensure!(receipts.len() <= MAX_RECEIPTS, "Too many usage receipts");
    if let Some(reviews) = &document.reviews {
        let known = document
            .questions
            .iter()
            .map(|question| question.id.as_str())
            .collect::<BTreeSet<_>>();
        let mut seen = BTreeSet::new();
        let valid = reviews.iter().all(|review| {
            known.contains(review.question.as_str()) && seen.insert(review.question.as_str())
        });
        ensure!(
            valid,
            "Review records must name each declared question at most once"
        );
    }
    Ok(())
}

/// Parse a board document, adding a stable context line for the caller.
pub fn load(bytes: &[u8]) -> Result<BoardDocument> {
    parse_document(bytes).context("Could not open the review board")
}
