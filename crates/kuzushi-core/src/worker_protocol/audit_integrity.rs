use super::*;

pub fn kwp_audit_log_integrity(
    records: &[KwpAuditLogRecord],
) -> Result<KwpAuditIntegrity, KwpError> {
    let mut errors = Vec::new();
    let mut previous_hash: Option<&str> = None;
    for (index, record) in records.iter().enumerate() {
        verify_kwp_audit_prev(index, record, previous_hash, &mut errors);
        let expected_hash = kwp_audit_record_hash(&record.body_for_hash())?;
        if record.hash != expected_hash {
            errors.push(kwp_audit_integrity_error(
                index,
                "hash",
                Some(expected_hash),
                Some(record.hash.clone()),
                "audit record hash does not match record body",
            ));
        }
        previous_hash = Some(record.hash.as_str());
    }
    Ok(KwpAuditIntegrity {
        ok: errors.is_empty(),
        errors,
    })
}

pub fn read_kwp_audit_log_path(path: &Path) -> Result<Vec<KwpAuditLogRecord>, KwpError> {
    read_bounded_jsonl(path, AUDIT_JSONL_LIMITS, MissingFile::Empty)
}

pub(super) fn read_anchored_kwp_audit_log(
    path: &Path,
    anchor_path: &Path,
) -> Result<Vec<KwpAuditLogRecord>, KwpError> {
    let log_exists = path_exists_without_follow(path)?;
    let anchor_exists = path_exists_without_follow(anchor_path)?;
    match (log_exists, anchor_exists) {
        (false, false) => return Ok(Vec::new()),
        (false, true) => {
            return Err(KwpError::Internal(
                "KWP audit log is missing but its integrity anchor remains".to_string(),
            ))
        }
        (true, false) => {
            return Err(KwpError::Internal(
                "KWP audit integrity anchor is missing".to_string(),
            ))
        }
        (true, true) => {}
    }

    let records = read_kwp_audit_log_path(path)?;
    let integrity = kwp_audit_log_integrity(&records)?;
    if !integrity.ok {
        return Err(KwpError::Internal(
            "KWP audit hash chain failed integrity validation".to_string(),
        ));
    }
    let anchor = read_kwp_audit_anchor(anchor_path)?;
    let expected_count = records.len() as u64;
    let expected_hash = records.last().map(|record| record.hash.as_str());
    if anchor.record_count != expected_count || expected_hash != Some(anchor.last_hash.as_str()) {
        return Err(KwpError::Internal(
            "KWP audit log does not match its integrity anchor".to_string(),
        ));
    }
    Ok(records)
}

pub(super) fn read_kwp_audit_anchor(path: &Path) -> Result<KwpAuditAnchor, KwpError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| {
        KwpError::Internal(format!(
            "could not inspect KWP audit anchor {}: {error}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(KwpError::denied("audit.anchor"));
    }
    if metadata.len() > KWP_MAX_MESSAGE_BYTES as u64 {
        return Err(KwpError::quota("audit.anchor.bytes"));
    }
    let file = open_fs_read_no_follow(path).map_err(|error| {
        KwpError::Internal(format!(
            "could not open KWP audit anchor {}: {error}",
            path.display()
        ))
    })?;
    let mut body = Vec::new();
    file.take(KWP_MAX_MESSAGE_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|error| {
            KwpError::Internal(format!(
                "could not read KWP audit anchor {}: {error}",
                path.display()
            ))
        })?;
    if body.len() > KWP_MAX_MESSAGE_BYTES {
        return Err(KwpError::quota("audit.anchor.bytes"));
    }
    serde_json::from_slice(&body).map_err(|error| {
        KwpError::Internal(format!(
            "could not parse KWP audit anchor {}: {error}",
            path.display()
        ))
    })
}

pub(super) fn write_kwp_audit_anchor(
    path: &Path,
    record_count: usize,
    last_hash: String,
) -> Result<(), KwpError> {
    ensure_jsonl_append_target(path, "audit.anchor")?;
    let bytes = serde_json::to_vec(&KwpAuditAnchor {
        record_count: record_count as u64,
        last_hash,
    })
    .map_err(|error| KwpError::Internal(format!("could not serialize audit anchor: {error}")))?;
    crate::fs_atomic::write_atomic_bytes(path, &bytes).map_err(|error| {
        KwpError::Internal(format!(
            "could not write KWP audit anchor {}: {error}",
            path.display()
        ))
    })
}

pub(super) fn path_exists_without_follow(path: &Path) -> Result<bool, KwpError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(KwpError::denied("audit.symlink")),
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(KwpError::Internal(format!(
            "KWP audit path is not a file: {}",
            path.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(KwpError::Internal(format!(
            "could not inspect KWP audit path {}: {error}",
            path.display()
        ))),
    }
}

fn verify_kwp_audit_prev(
    index: usize,
    record: &KwpAuditLogRecord,
    previous_hash: Option<&str>,
    errors: &mut Vec<KwpAuditIntegrityError>,
) {
    match (index, previous_hash, record.prev.as_deref()) {
        (0, _, None) => {}
        (0, _, Some(actual)) => errors.push(kwp_audit_integrity_error(
            index,
            "prev",
            None,
            Some(actual.to_string()),
            "first audit record must not reference a previous hash",
        )),
        (_, Some(expected), Some(actual)) if expected == actual => {}
        (_, Some(expected), actual) => errors.push(kwp_audit_integrity_error(
            index,
            "prev",
            Some(expected.to_string()),
            actual.map(str::to_string),
            "audit record does not link to the previous record hash",
        )),
        (_, None, actual) => errors.push(kwp_audit_integrity_error(
            index,
            "prev",
            None,
            actual.map(str::to_string),
            "audit record has no previous record to link from",
        )),
    }
}

fn kwp_audit_integrity_error(
    index: usize,
    field: &str,
    expected: Option<String>,
    actual: Option<String>,
    message: &str,
) -> KwpAuditIntegrityError {
    KwpAuditIntegrityError {
        index,
        field: field.to_string(),
        expected,
        actual,
        message: message.to_string(),
    }
}
