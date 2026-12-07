use super::*;

#[cfg(test)]
pub(super) fn append_kwp_audit_log_record(
    path: &Path,
    body: KwpAuditLogBody,
) -> Result<KwpAuditLogRecord, KwpError> {
    let hash = kwp_audit_record_hash(&body)?;
    let record = body.into_record(hash);
    ensure_kwp_audit_parent(path)?;
    ensure_jsonl_append_target(path, "audit.log")?;
    let line = serialize_kwp_audit_record(&record)?;
    let current_records = read_kwp_audit_log_path(path)?.len();
    append_and_sync_kwp_audit_line(path, &line, current_records)?;
    Ok(record)
}

pub(super) fn ensure_kwp_audit_parent(path: &Path) -> Result<(), KwpError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            KwpError::Internal(format!(
                "could not create KWP audit dir {}: {error}",
                parent.display()
            ))
        })?;
    }
    Ok(())
}

pub(super) fn serialize_kwp_audit_record(record: &KwpAuditLogRecord) -> Result<Vec<u8>, KwpError> {
    serialize_bounded_jsonl(record, AUDIT_JSONL_LIMITS)
}

#[cfg(test)]
fn append_and_sync_kwp_audit_line(
    path: &Path,
    line: &[u8],
    current_records: usize,
) -> Result<(), KwpError> {
    let mut file = crate::append_file::open_append_no_follow(path).map_err(|error| {
        KwpError::Internal(format!(
            "could not open KWP audit log {}: {error}",
            path.display()
        ))
    })?;
    let current_bytes = file
        .metadata()
        .map_err(|error| KwpError::Internal(error.to_string()))?
        .len();
    self::jsonl::ensure_jsonl_append_growth(
        current_bytes,
        current_records,
        line.len(),
        AUDIT_JSONL_LIMITS,
    )?;
    self::audit_writer::append_line(&mut file, line).map_err(|error| {
        KwpError::Internal(format!(
            "could not append KWP audit log {}: {error}",
            path.display()
        ))
    })?;
    sync_test_audit_file(path, &file)
}

#[cfg(test)]
fn sync_test_audit_file(path: &Path, file: &fs::File) -> Result<(), KwpError> {
    file.sync_all().map_err(|error| {
        KwpError::Internal(format!(
            "could not sync KWP audit log {}: {error}",
            path.display()
        ))
    })?;
    crate::fs_atomic::sync_parent_dir(path).map_err(|error| {
        KwpError::Internal(format!(
            "could not sync KWP audit dir {}: {error}",
            path.display()
        ))
    })
}

pub(super) fn append_kwp_bus_event(path: &Path, event: KwpBusEvent) -> Result<(), KwpError> {
    append_bounded_bus_event(path, &event)
}

pub(super) fn ensure_jsonl_append_target(path: &Path, label: &str) -> Result<(), KwpError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(KwpError::denied(format!("{label}.symlink")))
        }
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(KwpError::Internal(format!(
            "{label} target is not a file: {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(KwpError::Internal(format!(
            "could not inspect {}: {error}",
            path.display()
        ))),
    }
}

pub(super) fn kwp_audit_record_hash(body: &KwpAuditLogBody) -> Result<String, KwpError> {
    let bytes = serde_json::to_vec(body)
        .map_err(|error| KwpError::Internal(format!("could not hash KWP audit record: {error}")))?;
    Ok(sha256_digest(&bytes).0)
}
