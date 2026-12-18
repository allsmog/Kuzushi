//! Session-local decision draft and its preview token. Nothing here
//! writes: there is no save path in this module, and a preview is only a
//! frozen comparison of the draft against the case it was built from.

use crate::ui_view_models::review_case::ReviewCaseModel;
use kuzushi_core::findings::ReviewDecisionVerdict;
use std::hash::{Hash, Hasher};
use unicode_segmentation::UnicodeSegmentation;

/// Verdicts a draft may propose, in Tab order.
const DRAFT_VERDICTS: [ReviewDecisionVerdict; 6] = [
    ReviewDecisionVerdict::NeedsReview,
    ReviewDecisionVerdict::Confirmed,
    ReviewDecisionVerdict::RejectedFalsePositive,
    ReviewDecisionVerdict::Deferred,
    ReviewDecisionVerdict::AcceptedRisk,
    ReviewDecisionVerdict::ToFix,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DecisionDraft {
    pub(crate) case_id: String,
    pub(crate) display_id: String,
    pub(crate) verdict: ReviewDecisionVerdict,
    pub(crate) reason: String,
    /// Byte offset, always on a grapheme boundary.
    pub(crate) cursor: usize,
    /// The verdict in force when the draft began, verbatim.
    pub(crate) original_decision: Option<String>,
}

impl DecisionDraft {
    pub(crate) fn for_case(case: &ReviewCaseModel) -> Self {
        Self {
            case_id: case.stable_id.clone(),
            display_id: case.display_id.clone(),
            verdict: DRAFT_VERDICTS[0],
            reason: String::new(),
            cursor: 0,
            original_decision: case.prior.present().map(|prior| prior.verdict.clone()),
        }
    }

    pub(crate) fn cycle_verdict(&mut self) {
        let position = DRAFT_VERDICTS
            .iter()
            .position(|verdict| *verdict == self.verdict)
            .unwrap_or(0);
        self.verdict = DRAFT_VERDICTS[(position + 1) % DRAFT_VERDICTS.len()];
    }

    pub(crate) fn has_reason(&self) -> bool {
        !self.reason.trim().is_empty()
    }

    /// Insert text at the cursor. Carriage returns are normalized so a
    /// pasted Windows newline never becomes a stray control character.
    pub(crate) fn insert(&mut self, text: &str) {
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        self.reason.insert_str(self.cursor, &normalized);
        self.cursor += normalized.len();
    }

    pub(crate) fn backspace(&mut self) {
        let Some(start) = previous_boundary(&self.reason, self.cursor) else {
            return;
        };
        self.reason.replace_range(start..self.cursor, "");
        self.cursor = start;
    }

    pub(crate) fn move_left(&mut self) {
        if let Some(start) = previous_boundary(&self.reason, self.cursor) {
            self.cursor = start;
        }
    }

    pub(crate) fn move_right(&mut self) {
        if let Some(end) = next_boundary(&self.reason, self.cursor) {
            self.cursor = end;
        }
    }
}

fn previous_boundary(text: &str, cursor: usize) -> Option<usize> {
    text.get(..cursor)?
        .grapheme_indices(true)
        .next_back()
        .map(|(index, _)| index)
}

fn next_boundary(text: &str, cursor: usize) -> Option<usize> {
    text.get(cursor..)?
        .graphemes(true)
        .next()
        .map(|grapheme| cursor + grapheme.len())
}

/// A frozen preview. It is valid only while the case it was built from is
/// unchanged; any change to recorded evidence invalidates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreviewToken {
    pub(crate) case_id: String,
    pub(crate) verdict: ReviewDecisionVerdict,
    pub(crate) reason: String,
    pub(crate) case_signature: u64,
    /// Newer recorded evidence for this case arrived in the background and
    /// is not shown yet. The preview stays on screen, labeled stale, until
    /// the operator refreshes, edits or cancels.
    pub(crate) stale: bool,
}

impl PreviewToken {
    pub(crate) fn freeze(draft: &DecisionDraft, case: &ReviewCaseModel) -> Self {
        Self {
            case_id: draft.case_id.clone(),
            verdict: draft.verdict,
            reason: draft.reason.clone(),
            case_signature: case_signature(case),
            stale: false,
        }
    }

    pub(crate) fn still_matches(&self, case: Option<&ReviewCaseModel>) -> bool {
        case.is_some_and(|case| case_signature(case) == self.case_signature)
    }
}

/// Deterministic within one process, which is the lifetime of a preview.
pub(crate) fn case_signature(case: &ReviewCaseModel) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    case.hash(&mut hasher);
    hasher.finish()
}
