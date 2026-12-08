use super::domain::*;
use super::presentation::{FindingListFilter, FindingListReport};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::{Path, PathBuf};

mod contestation_store;
mod finding_store;
pub(crate) mod goal_reads;
pub(crate) mod lesson_reads;
mod open;
pub(crate) use open::validate_lesson_origin;
pub use open::FindingLessonPage;
pub(crate) use open::{CapturedFindingSources, FindingSourceSnapshot};
pub(crate) mod relationship_reads;
pub use open::FindingRelationshipPage;
mod store_rows;

pub use contestation_store::{
    append_contestation, contestations_ledger_path, read_contestations,
    repository_fact_contestations, select_recent_repository_facts, ContestationReadResult,
    CONTESTATIONS_LEDGER_FILE, MAX_REPOSITORY_FACT_CONTESTATIONS,
};
pub use finding_store::FindingStore;
pub(crate) use open::finding_stable_fp;
pub(in crate::findings) use open::CommittedFindingDelta;
pub(in crate::findings) use open::CompletedScanScope;
pub use open::{
    threat_model_document_sha256, FindingAuditEvent, ModelRekeyRequest, ObservationSourceRef,
    ObservedSnapshot, SuppressionLifecycleEvent, ThreatModelVersionRecord,
};
pub(in crate::findings) use store_rows::*;
