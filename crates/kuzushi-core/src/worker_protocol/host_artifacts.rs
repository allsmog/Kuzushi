use super::*;

pub(super) fn artifacts_from_params(params: &Value) -> Result<Vec<ArtifactRef>, KwpError> {
    let artifacts = params
        .get("artifacts")
        .cloned()
        .ok_or_else(|| KwpError::BadRequest("artifacts omitted".to_string()))?;
    serde_json::from_value(artifacts).map_err(|error| KwpError::BadRequest(error.to_string()))
}

pub(super) fn verify_artifact_refs(
    root: &Path,
    grant: &ArtifactsGrant,
    total_bytes: &mut u64,
    artifacts: Vec<ArtifactRef>,
) -> Result<Vec<ArtifactRef>, KwpError> {
    artifacts
        .into_iter()
        .map(|artifact| verify_artifact_ref(root, grant, total_bytes, artifact))
        .collect()
}

pub(super) fn verify_artifact_ref(
    root: &Path,
    grant: &ArtifactsGrant,
    total_bytes: &mut u64,
    mut artifact: ArtifactRef,
) -> Result<ArtifactRef, KwpError> {
    ensure_artifact_media_type(&artifact)?;
    let path = resolve_read_path(root, &artifact.path)?;
    let bytes = read_artifact_bytes(&path, grant, *total_bytes)?;
    reserve_artifact_bytes(total_bytes, bytes.len() as u64)?;
    let actual = sha256_digest(&bytes).0;
    ensure_artifact_digest_matches(artifact.sha256.as_deref(), &actual)?;
    artifact.sha256 = Some(actual);
    Ok(artifact)
}

fn ensure_artifact_media_type(artifact: &ArtifactRef) -> Result<(), KwpError> {
    if artifact.media_type.trim().is_empty() {
        return Err(KwpError::BadRequest(
            "artifact mediaType omitted".to_string(),
        ));
    }
    Ok(())
}

fn read_artifact_bytes(
    path: &Path,
    grant: &ArtifactsGrant,
    used_bytes: u64,
) -> Result<Vec<u8>, KwpError> {
    let file = open_fs_read_no_follow(&path)
        .map_err(|error| KwpError::denied(format!("artifact.path:{error}")))?;
    let size = file
        .metadata()
        .map_err(|error| KwpError::Internal(error.to_string()))?
        .len();
    ensure_artifact_byte_budget(grant, used_bytes, size)?;
    let read_limit = effective_artifact_byte_limit(grant)
        .saturating_sub(used_bytes)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| KwpError::Internal(error.to_string()))?;
    ensure_artifact_byte_budget(grant, used_bytes, bytes.len() as u64)?;
    Ok(bytes)
}

fn reserve_artifact_bytes(total_bytes: &mut u64, bytes: u64) -> Result<(), KwpError> {
    *total_bytes = total_bytes
        .checked_add(bytes)
        .ok_or_else(|| KwpError::quota("artifacts.bytes"))?;
    Ok(())
}

fn ensure_artifact_digest_matches(declared: Option<&str>, actual: &str) -> Result<(), KwpError> {
    if declared.is_some_and(|declared| declared != actual) {
        return Err(KwpError::denied("artifact.sha256"));
    }
    Ok(())
}

pub(super) fn ensure_artifact_byte_budget(
    grant: &ArtifactsGrant,
    used: u64,
    additional: u64,
) -> Result<(), KwpError> {
    let next = used
        .checked_add(additional)
        .ok_or_else(|| KwpError::quota("artifacts.bytes"))?;
    check_u64(
        Some(next),
        Some(effective_artifact_byte_limit(grant)),
        "artifacts.bytes",
    )
}

fn effective_artifact_byte_limit(grant: &ArtifactsGrant) -> u64 {
    grant
        .max_bytes_per_invocation
        .unwrap_or(KWP_MAX_ARTIFACT_BYTES)
        .min(KWP_MAX_ARTIFACT_BYTES)
}
