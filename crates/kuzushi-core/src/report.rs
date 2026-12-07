//! Kuzushi reporting boundary.
//!
//! Report producers consume persisted findings and run artifacts. They should
//! not run scanners, dispatch tools, or ask an LLM for new evidence.

mod application;
mod artifact_summary;
mod confirmed_sarif;
mod domain;
mod failure_handoff;
pub mod investigation_trail;
mod markdown;
#[cfg(test)]
mod tests;

pub use crate::findings::FindingListReport;
pub use crate::pr_comment::build_pr_comment;
pub use crate::run_artifacts::{load_run_artifacts, load_run_summary, RunArtifactManifest};
pub use application::{
    build_run_report, build_run_report_with_source_filter, build_run_report_with_trail,
};
pub(crate) use confirmed_sarif::export_confirmed_sarif_document;
pub use confirmed_sarif::{export_confirmed_sarif, ConfirmedSarifSelection};
pub use domain::{CanonicalReportArtifact, ReportFailureHandoff, RunReportBuild};
pub use investigation_trail::{
    append_investigation_trail_markdown, build_investigation_trail,
    render_investigation_trail_markdown, InvestigationTrail, InvestigationTrailInput,
    TrailCorrection, TrailDismissalKind, TrailRuledOutEntry, TrailScopeEntry, TrailSection,
};
