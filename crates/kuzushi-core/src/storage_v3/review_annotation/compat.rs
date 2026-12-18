//! Fail-closed eligibility derived from the v3 writer compatibility study.
//!
//! Two separate answers are reported:
//!
//! - `writes_eligible`: the opt-in library pathway may append to this
//!   projection. Any `Blocked` check refuses the write.
//! - `live_surface_ready`: a CLI, shell, or tool surface may expose the
//!   pathway. This stays false while any live-surface blocker is listed.
use crate::storage_v3::require_initialized_schema;
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckStatus {
    Pass,
    /// A real gap with a reader-side mitigation; does not block opt-in writes.
    Mitigated,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompatibilityCheck {
    pub(crate) id: &'static str,
    pub(crate) status: CheckStatus,
    pub(crate) detail: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CompatibilityReport {
    pub(crate) checks: Vec<CompatibilityCheck>,
    pub(crate) live_surface_blockers: Vec<&'static str>,
}

impl CompatibilityReport {
    pub(crate) fn blockers(&self) -> Vec<&'static str> {
        self.checks
            .iter()
            .filter(|check| check.status == CheckStatus::Blocked)
            .map(|check| check.id)
            .collect()
    }

    pub(crate) fn writes_eligible(&self) -> bool {
        self.blockers().is_empty()
    }

    pub(crate) fn live_surface_ready(&self) -> bool {
        self.writes_eligible() && self.live_surface_blockers.is_empty()
    }
}

// Experimental builds only. Keep the release build read-only pending qualification.
#[cfg(not(feature = "review-annotation-writes"))]
const LIVE_SURFACE_BLOCKERS: &[&str] = &["annotation-writes-not-compiled"];
#[cfg(feature = "review-annotation-writes")]
const LIVE_SURFACE_BLOCKERS: &[&str] = &[];

/// Facts established by reading the current writer, projector, and readers.
const STUDY_CHECKS: &[CompatibilityCheck] = &[
    CompatibilityCheck {
        id: "event-kind-pre-exists",
        status: CheckStatus::Pass,
        detail: "records use diagnostic-recorded; a new kind would break closed-enum parsing in older readers",
    },
    CompatibilityCheck {
        id: "opaque-audit-projection",
        status: CheckStatus::Pass,
        detail: "older projectors copy the record into audit_events; existing readers filter by their own subject",
    },
    CompatibilityCheck {
        id: "decision-staleness-unchanged",
        status: CheckStatus::Pass,
        detail: "records carry no top-level stableFp, so pending verdicts are never invalidated by an annotation",
    },
    CompatibilityCheck {
        id: "legacy-subject-namespace-unreserved",
        status: CheckStatus::Mitigated,
        detail: "older writers could reuse the subject unvalidated; readers re-verify digest, version, and request id",
    },
];

/// Live-surface blockers without opening storage. The public append gate uses
/// this so a disabled writer never touches the workspace.
pub(crate) fn live_surface_blockers() -> Vec<&'static str> {
    LIVE_SURFACE_BLOCKERS.to_vec()
}

pub(crate) fn compatibility_report(conn: &Connection) -> Result<CompatibilityReport> {
    let mut checks = STUDY_CHECKS.to_vec();
    checks.push(initialized_schema_check(conn));
    checks.push(projection_schema_check(conn)?);
    Ok(CompatibilityReport {
        checks,
        live_surface_blockers: LIVE_SURFACE_BLOCKERS.to_vec(),
    })
}

fn initialized_schema_check(conn: &Connection) -> CompatibilityCheck {
    CompatibilityCheck {
        id: "findings-reader-version",
        status: pass_or_block(require_initialized_schema(conn).is_ok()),
        detail: "projection must carry the findings reader version this build understands",
    }
}

fn projection_schema_check(conn: &Connection) -> Result<CompatibilityCheck> {
    let version: Option<String> = conn
        .query_row(
            "select value from meta where key = ?1",
            params!["schema_version"],
            |row| row.get(0),
        )
        .optional()
        .context("Could not read projection schema version")?;
    Ok(CompatibilityCheck {
        id: "projection-schema-v3",
        status: pass_or_block(version.as_deref() == Some("3")),
        detail: "projection meta must declare storage schema 3",
    })
}

fn pass_or_block(passed: bool) -> CheckStatus {
    if passed {
        CheckStatus::Pass
    } else {
        CheckStatus::Blocked
    }
}
