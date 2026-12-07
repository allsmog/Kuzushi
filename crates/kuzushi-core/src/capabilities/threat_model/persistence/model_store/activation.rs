use super::*;

const ACTIVATION_LABEL: &str = "Threat-model activation ledger";
const ACTIVATION_BOUNDS: crate::jsonl_ledger::LedgerBounds = crate::jsonl_ledger::LedgerBounds {
    max_record_bytes: MAX_ACTIVATION_LINE_BYTES,
    max_ledger_bytes: MAX_ACTIVATION_LOG_BYTES,
};

pub(super) fn commit_manifest_update(
    root: &Path,
    manifest: ThreatModelManifest,
    active: Option<ThreatModelRef>,
    actor: &str,
    source: ActivationSource,
    discarded_mirror_sha256: Option<String>,
) -> Result<()> {
    commit_manifest_update_with_observed(
        root,
        manifest,
        active,
        actor,
        source,
        discarded_mirror_sha256,
        None,
    )
}

pub(super) fn commit_manifest_update_with_observed(
    root: &Path,
    mut manifest: ThreatModelManifest,
    active: Option<ThreatModelRef>,
    actor: &str,
    source: ActivationSource,
    discarded_mirror_sha256: Option<String>,
    observed_mirror_sha256: Option<&str>,
) -> Result<()> {
    let previous = manifest.active.clone();
    manifest.generation = manifest.generation.saturating_add(1);
    let updates_active = active.is_some();
    if let Some(active) = active {
        manifest.active = Some(active.clone());
        manifest.last_activation = Some(new_activation(
            manifest.generation,
            active,
            previous,
            actor,
            source,
            discarded_mirror_sha256,
        ));
    }
    prepare_active_mirror_commit(root, &manifest, updates_active, observed_mirror_sha256)?;
    write_manifest(root, &manifest)?;
    ensure_activation_audit(root, &manifest)?;
    if updates_active {
        recover_pending_mirror_commit(root, &manifest)
    } else {
        Ok(())
    }
}

fn prepare_active_mirror_commit(
    root: &Path,
    manifest: &ThreatModelManifest,
    updates_active: bool,
    observed_mirror_sha256: Option<&str>,
) -> Result<()> {
    if !updates_active {
        return Ok(());
    }
    match observed_mirror_sha256 {
        Some(observed) => begin_mirror_commit_with_observed(root, manifest, Some(observed)),
        None => begin_mirror_commit(root, manifest),
    }
}

pub(super) fn new_activation(
    generation: u64,
    model_ref: ThreatModelRef,
    previous: Option<ThreatModelRef>,
    actor: &str,
    source: ActivationSource,
    discarded_mirror_sha256: Option<String>,
) -> ThreatModelActivation {
    ThreatModelActivation {
        event_id: format!("tma_{}", Uuid::new_v4().simple()),
        manifest_generation: generation,
        activated_at: now_string(),
        model_ref,
        previous,
        actor: actor.to_string(),
        source,
        discarded_mirror_sha256,
    }
}

pub(super) fn write_manifest(root: &Path, manifest: &ThreatModelManifest) -> Result<()> {
    validate_manifest(root, manifest)?;
    let mut body = serde_json::to_vec_pretty(manifest)?;
    body.push(b'\n');
    crate::fs_atomic::write_atomic_bytes(&threat_model_manifest_path(root), &body)
}

pub(super) fn ensure_activation_audit(root: &Path, manifest: &ThreatModelManifest) -> Result<()> {
    let Some(activation) = &manifest.last_activation else {
        return Ok(());
    };
    let path = threat_model_store_path(root).join(ACTIVATIONS_FILE);
    crate::jsonl_ledger::ensure_regular_ledger(&path, ACTIVATION_LABEL)?;
    crate::jsonl_tail::heal_torn_jsonl_tail_at(&path, MAX_ACTIVATION_LINE_BYTES, ACTIVATION_LABEL)?;
    if activation_log_contains(root, &path, &activation.event_id)? {
        return Ok(());
    }
    append_activation(&path, activation)
}

pub(super) fn activation_log_contains(root: &Path, path: &Path, event_id: &str) -> Result<bool> {
    let body = match crate::bounded_file::read_utf8_text_within(
        root,
        path,
        MAX_ACTIVATION_LOG_BYTES as usize,
    ) {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("Could not read {}", path.display()))
        }
    };
    for (index, line) in body.lines().enumerate() {
        let activation =
            serde_json::from_str::<ThreatModelActivation>(line).with_context(|| {
                format!(
                    "Threat-model activation ledger {} has malformed event {}",
                    path.display(),
                    index + 1
                )
            })?;
        if activation.event_id == event_id {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn append_activation(path: &Path, activation: &ThreatModelActivation) -> Result<()> {
    let mut line = serde_json::to_vec(activation)?;
    line.push(b'\n');
    crate::jsonl_ledger::append_ledger_record(path, &line, ACTIVATION_BOUNDS, ACTIVATION_LABEL)?;
    crate::fs_atomic::sync_parent_dir(path)?;
    Ok(())
}
