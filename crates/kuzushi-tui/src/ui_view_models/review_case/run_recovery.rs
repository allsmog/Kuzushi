//! Interrupted work as the recorded Review overlay explains it.
//!
//! When the newest recorded run for the workspace did not finish, the
//! overlay names how it ended, the last position that is still reliable,
//! and the one next action that is safe. Every statement comes from the
//! run record; nothing here starts, resumes or retries a run, so reading
//! it spends nothing. A finding the run never reached is unknown, never a
//! pass: the text says so explicitly instead of implying a clean result.

/// How the newest recorded run ended when it did not complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RunInterruption {
    Partial,
    Canceled,
    Interrupted,
    Paused,
    Blocked,
    Failed,
    /// The run record could not be read or named no known status.
    Unavailable,
}

impl RunInterruption {
    /// Text label; never conveyed by color alone.
    pub(crate) fn label(self) -> &'static str {
        match self {
            RunInterruption::Partial => "PARTIAL",
            RunInterruption::Canceled => "CANCELED",
            RunInterruption::Interrupted => "INTERRUPTED",
            RunInterruption::Paused => "PAUSED",
            RunInterruption::Blocked => "BLOCKED",
            RunInterruption::Failed => "FAILED",
            RunInterruption::Unavailable => "RUN RECORD UNAVAILABLE",
        }
    }

    /// Map a recorded status. Completed, running and skipped runs need no
    /// recovery explanation and return `None`; an unrecognized status is
    /// unavailable rather than assumed complete.
    pub(crate) fn from_status(status: &str) -> Option<Self> {
        match status.trim().to_ascii_lowercase().as_str() {
            "completed" | "running" | "skipped" => None,
            "partial" => Some(RunInterruption::Partial),
            "canceled" | "cancelled" => Some(RunInterruption::Canceled),
            "interrupted" => Some(RunInterruption::Interrupted),
            "paused" => Some(RunInterruption::Paused),
            "blocked" => Some(RunInterruption::Blocked),
            "failed" => Some(RunInterruption::Failed),
            _ => Some(RunInterruption::Unavailable),
        }
    }
}

/// The recovery explanation for one interrupted or unreadable run.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RunRecovery {
    pub(crate) kind: RunInterruption,
    pub(crate) run_id: Option<String>,
    /// Findings the run recorded before it stopped, when it recorded a count.
    pub(crate) recorded_findings: Option<u64>,
    /// Recorded revision label such as `rev:abc1234`.
    pub(crate) revision: Option<String>,
    /// Why the record is unavailable, when it is.
    pub(crate) reason: Option<String>,
}

/// Stated on every interruption so a gap never reads as a clean result.
pub(crate) const MISSING_IS_UNKNOWN: &str =
    "Findings the run did not reach are unknown, not passed.";

/// The only next step offered: reading what is already recorded.
pub(crate) const SAFE_NEXT_ACTION: &str =
    "Safe next: inspect recorded cases here. Reopening starts no run and spends nothing.";

impl RunRecovery {
    /// Recovery for a recorded run status, or `None` when the run finished
    /// or is still in progress.
    pub(crate) fn from_recorded(
        run_id: &str,
        status: &str,
        recorded_findings: Option<u64>,
        revision: Option<&str>,
    ) -> Option<Self> {
        let kind = RunInterruption::from_status(status)?;
        let reason = (kind == RunInterruption::Unavailable)
            .then(|| format!("unrecognized recorded status '{}'", status.trim()));
        Some(Self {
            kind,
            run_id: non_empty(run_id),
            recorded_findings,
            revision: revision.and_then(non_empty),
            reason,
        })
    }

    /// The run record itself could not be read.
    pub(crate) fn unavailable(run_id: Option<&str>, reason: impl Into<String>) -> Self {
        Self {
            kind: RunInterruption::Unavailable,
            run_id: run_id.and_then(non_empty),
            recorded_findings: None,
            revision: None,
            reason: Some(reason.into()),
        }
    }

    /// `PARTIAL run R-12. Findings the run did not reach are unknown, ...`
    pub(crate) fn headline(&self) -> String {
        let subject = match &self.run_id {
            Some(id) => format!("{} run {id}", self.kind.label()),
            None => format!("{} latest run", self.kind.label()),
        };
        match &self.reason {
            Some(reason) => format!("{subject}: {reason}. {MISSING_IS_UNKNOWN}"),
            None => format!("{subject}. {MISSING_IS_UNKNOWN}"),
        }
    }

    /// The last position the record supports, without extrapolation.
    pub(crate) fn last_reliable(&self) -> String {
        let at = self
            .revision
            .as_deref()
            .map(|revision| format!(" at {revision}"))
            .unwrap_or_default();
        match (self.kind, self.recorded_findings) {
            (RunInterruption::Unavailable, _) => {
                "Last reliable position: only the cases already recorded below.".into()
            }
            (_, Some(1)) => {
                format!("Last reliable position: 1 finding recorded{at} before the run stopped.")
            }
            (_, Some(count)) => format!(
                "Last reliable position: {count} findings recorded{at} before the run stopped."
            ),
            (_, None) => format!(
                "Last reliable position: no finding count was recorded{at}; only cases shown below."
            ),
        }
    }

    /// Head, last reliable position and safe next action, in reading order.
    pub(crate) fn lines(&self) -> [String; 3] {
        [
            self.headline(),
            self.last_reliable(),
            SAFE_NEXT_ACTION.to_string(),
        ]
    }

    /// One-row form for short bodies: label and the safe action survive
    /// clipping because they come first.
    pub(crate) fn compact(&self) -> String {
        let run = self
            .run_id
            .as_deref()
            .map(|id| format!(" {id}"))
            .unwrap_or_default();
        format!(
            "{}{run} · unreached findings unknown · inspect only, nothing spent",
            self.kind.label()
        )
    }
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && value != "-").then(|| value.to_string())
}

#[cfg(test)]
#[path = "run_recovery_tests.rs"]
mod tests;
