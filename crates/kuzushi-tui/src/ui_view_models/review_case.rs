//! Recorded review case: the presentation input for the keyboard Review
//! workflow (queue, detail, reader, draft preview).
//!
//! Every field is either a recorded fact or an explicit, named gap. The
//! workflow never fills a gap with a guess: a missing rationale, basis or
//! next action renders its reason instead of look-alike content. The
//! checkout is always unchecked here because a recorded view reads no
//! working-tree bytes.
//!
//! All extra data enters through one isolated adapter
//! (`adapter::review_case_from_recorded_detail`). Core wiring for the
//! proposed `ReviewCaseV1` read model replaces that single function.

/// `recorded_review_cases(app)` and `review_case_from_recorded_detail`.
pub(crate) mod adapter;
/// How an interrupted or unreadable run is explained without spending.
pub(crate) mod run_recovery;

/// A recorded value, or the reason it is not available in this view.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Recorded<T> {
    Present(T),
    Unavailable(&'static str),
}

impl<T> Recorded<T> {
    pub(crate) fn present(&self) -> Option<&T> {
        match self {
            Recorded::Present(value) => Some(value),
            Recorded::Unavailable(_) => None,
        }
    }
}

/// Whether any bytes of the operator's working tree were compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum CheckoutState {
    /// Recorded views never read the checkout.
    #[default]
    Unchecked,
}

impl CheckoutState {
    pub(crate) fn label(self) -> &'static str {
        match self {
            CheckoutState::Unchecked => "Checkout unchecked",
        }
    }

    /// Why no checkout comparison is offered from this view.
    pub(crate) fn explanation(self) -> &'static str {
        match self {
            CheckoutState::Unchecked => {
                "No working-tree bytes were read. Comparison is not available in the recorded view."
            }
        }
    }
}

/// The decision recorded before this view, kept verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PriorDecision {
    pub(crate) verdict: String,
    pub(crate) author: String,
    pub(crate) recorded_at: String,
    pub(crate) rationale: String,
}

/// The recorded source basis behind the prior decision.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct SourceBasis {
    pub(crate) notice: String,
    pub(crate) warning: bool,
    pub(crate) rows: Vec<String>,
}

/// One recorded evidence row, numbered by its recorded order.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CaseEvidence {
    pub(crate) ordinal: usize,
    pub(crate) origin: String,
    pub(crate) header: String,
    pub(crate) body: Vec<String>,
    pub(crate) capture: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ReviewCaseModel {
    /// Stable identity used for selection; never a list position.
    pub(crate) stable_id: String,
    /// Operator-facing alias such as `F-0004`.
    pub(crate) display_id: String,
    pub(crate) title: String,
    pub(crate) location: String,
    pub(crate) revision: Recorded<String>,
    pub(crate) outcome: String,
    pub(crate) blocker: Option<String>,
    pub(crate) prior: Recorded<PriorDecision>,
    pub(crate) basis: Recorded<SourceBasis>,
    pub(crate) evidence: Vec<CaseEvidence>,
    pub(crate) limits: Vec<String>,
    pub(crate) next_action: Recorded<String>,
    pub(crate) checkout: CheckoutState,
}

/// One inspectable section of a case, opened in the reader by Enter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReaderItem {
    pub(crate) label: String,
    pub(crate) lines: Vec<String>,
}

impl ReviewCaseModel {
    /// Case-insensitive match over the fields shown in the queue row.
    pub(crate) fn matches_filter(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return true;
        }
        [&self.display_id, &self.title, &self.location, &self.outcome]
            .iter()
            .any(|field| field.to_lowercase().contains(&query))
    }

    /// Inspectable sections in reading order: decision, source basis,
    /// each evidence row, then limits. Missing sections stay present and
    /// state their reason, so the reader never opens a substitute.
    pub(crate) fn reader_items(&self) -> Vec<ReaderItem> {
        let mut items = vec![self.prior_item(), self.basis_item()];
        items.extend(self.evidence.iter().map(evidence_item));
        items.push(self.limits_item());
        items
    }

    fn prior_item(&self) -> ReaderItem {
        let lines = match &self.prior {
            Recorded::Present(prior) => vec![
                format!("Verdict    {}", prior.verdict),
                format!("Author     {}", prior.author),
                format!("Recorded   {}", prior.recorded_at),
                format!("Rationale  {}", prior.rationale),
            ],
            Recorded::Unavailable(reason) => vec![format!("Unavailable: {reason}")],
        };
        ReaderItem {
            label: "Prior decision".into(),
            lines,
        }
    }

    fn basis_item(&self) -> ReaderItem {
        let lines = match &self.basis {
            Recorded::Present(basis) => std::iter::once(basis.notice.clone())
                .chain(basis.rows.iter().cloned())
                .collect(),
            Recorded::Unavailable(reason) => vec![format!("Unavailable: {reason}")],
        };
        ReaderItem {
            label: "Decision source".into(),
            lines,
        }
    }

    fn limits_item(&self) -> ReaderItem {
        let mut lines = self.limits.clone();
        lines.push(self.checkout.explanation().to_string());
        ReaderItem {
            label: "Limits".into(),
            lines,
        }
    }
}

fn evidence_item(evidence: &CaseEvidence) -> ReaderItem {
    let mut lines = vec![format!("Origin   {}", evidence.origin)];
    if let Some(capture) = &evidence.capture {
        lines.push(format!("Capture  {capture}"));
    }
    lines.extend(evidence.body.iter().cloned());
    ReaderItem {
        label: format!("Evidence #{} {}", evidence.ordinal, evidence.header),
        lines,
    }
}

#[cfg(test)]
#[path = "review_case/tests/fixtures.rs"]
pub(crate) mod tests_support;

#[cfg(test)]
#[path = "review_case/tests.rs"]
mod tests;
