use super::*;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AuditDecision {
    Allow,
    Deny,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KwpAuditLogRecord {
    pub ts_ms: u64,
    pub run_id: RunId,
    pub invocation_id: InvocationId,
    pub module_id: ModuleId,
    pub digest: Digest,
    pub event: String,
    pub decision: AuditDecision,
    #[serde(default)]
    pub detail: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    pub hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KwpBusEvent {
    pub ts_ms: u64,
    pub run_id: RunId,
    pub invocation_id: InvocationId,
    pub module_id: ModuleId,
    pub digest: Digest,
    pub topic: String,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KwpAuditIntegrity {
    pub ok: bool,
    pub errors: Vec<KwpAuditIntegrityError>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KwpAuditIntegrityError {
    pub index: usize,
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub(super) struct KwpAuditLogBody {
    pub(super) ts_ms: u64,
    pub(super) run_id: RunId,
    pub(super) invocation_id: InvocationId,
    pub(super) module_id: ModuleId,
    pub(super) digest: Digest,
    pub(super) event: String,
    pub(super) decision: AuditDecision,
    pub(super) detail: Value,
    pub(super) prev: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct KwpAuditAnchor {
    pub(super) record_count: u64,
    pub(super) last_hash: String,
}

impl KwpAuditLogRecord {
    pub(super) fn body_for_hash(&self) -> KwpAuditLogBody {
        KwpAuditLogBody {
            ts_ms: self.ts_ms,
            run_id: self.run_id.clone(),
            invocation_id: self.invocation_id.clone(),
            module_id: self.module_id.clone(),
            digest: self.digest.clone(),
            event: self.event.clone(),
            decision: self.decision,
            detail: self.detail.clone(),
            prev: self.prev.clone(),
        }
    }
}

impl KwpAuditLogBody {
    pub(super) fn into_record(self, hash: String) -> KwpAuditLogRecord {
        KwpAuditLogRecord {
            ts_ms: self.ts_ms,
            run_id: self.run_id,
            invocation_id: self.invocation_id,
            module_id: self.module_id,
            digest: self.digest,
            event: self.event,
            decision: self.decision,
            detail: self.detail,
            prev: self.prev,
            hash,
        }
    }
}

pub fn kwp_audit_log_path(target: impl AsRef<Path>, run_id: &str) -> PathBuf {
    crate::run_artifacts::run_artifact_path(target, run_id, "kwp-audit.jsonl")
}

fn checked_kwp_run_artifact_path(
    target: &Path,
    run_id: &str,
    artifact: &str,
) -> Result<PathBuf, KwpError> {
    crate::run_artifacts::checked_run_artifact_path(target, run_id, artifact).map_err(|error| {
        KwpError::Internal(format!(
            "could not resolve KWP run artifact {artifact}: {error}"
        ))
    })
}

pub(super) fn writable_kwp_run_artifact_path(
    target: &Path,
    run_id: &str,
    artifact: &str,
) -> Result<PathBuf, KwpError> {
    crate::run_artifacts::ensure_run_artifact_parent(target, run_id, artifact).map_err(
        |error| {
            KwpError::Internal(format!(
                "could not prepare KWP run artifact {artifact}: {error}"
            ))
        },
    )?;
    checked_kwp_run_artifact_path(target, run_id, artifact)
}

pub fn kwp_bus_log_path(target: impl AsRef<Path>, run_id: &str) -> PathBuf {
    crate::run_artifacts::run_artifact_path(target, run_id, "kwp-bus.jsonl")
}

pub fn read_kwp_audit_log(
    target: impl AsRef<Path>,
    run_id: &str,
) -> Result<Vec<KwpAuditLogRecord>, KwpError> {
    let target = target.as_ref();
    let path = checked_kwp_run_artifact_path(target, run_id, "kwp-audit.jsonl")?;
    let anchor = checked_kwp_run_artifact_path(target, run_id, KWP_AUDIT_ANCHOR_FILE)?;
    read_anchored_kwp_audit_log(&path, &anchor)
}

pub fn read_kwp_bus_log(
    target: impl AsRef<Path>,
    run_id: &str,
) -> Result<Vec<KwpBusEvent>, KwpError> {
    let target = target.as_ref();
    let path = checked_kwp_run_artifact_path(target, run_id, "kwp-bus.jsonl")?;
    read_bounded_jsonl(&path, BUS_JSONL_LIMITS, MissingFile::Error)
}
