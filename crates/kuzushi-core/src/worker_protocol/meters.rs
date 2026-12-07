use super::*;

#[derive(Default)]
pub(super) struct FsAccessMeter {
    bytes_by_scope: BTreeMap<FsScope, u64>,
    files: BTreeSet<(FsScope, String)>,
}

pub(super) fn reserve_fs_access_in_meter(
    meter: &mut FsAccessMeter,
    grant: &FsScopeGrant,
    path: &str,
    bytes: u64,
) -> Result<(), KwpError> {
    let used_bytes = meter.bytes_by_scope.entry(grant.scope).or_default();
    *used_bytes = used_bytes
        .checked_add(bytes)
        .ok_or_else(|| KwpError::quota("fs.bytes"))?;
    check_u64(Some(*used_bytes), grant.max_bytes, "fs.bytes")?;
    reserve_fs_file(&mut meter.files, grant, path)
}

fn reserve_fs_file(
    files: &mut BTreeSet<(FsScope, String)>,
    grant: &FsScopeGrant,
    path: &str,
) -> Result<(), KwpError> {
    files.insert((grant.scope, path.to_string()));
    let used_files = files
        .iter()
        .filter(|(scope, _)| *scope == grant.scope)
        .count() as u64;
    check_u64(Some(used_files), grant.max_files, "fs.files")
}

pub(super) fn remaining_fs_bytes(meter: &FsAccessMeter, grant: &FsScopeGrant) -> u64 {
    let used = meter.bytes_by_scope.get(&grant.scope).copied().unwrap_or(0);
    grant
        .max_bytes
        .map(|max| max.saturating_sub(used))
        .unwrap_or(KWP_MAX_FS_READ_BYTES)
        .min(KWP_MAX_FS_READ_BYTES)
}

#[derive(Default)]
pub(super) struct NetAccessMeter {
    requests: u32,
    bytes: u64,
}

pub(super) fn reserve_net_request_in_meter(
    meter: &mut NetAccessMeter,
    grant: &NetGrant,
    request: &NetFetchRequest,
) -> Result<Option<u64>, KwpError> {
    meter.requests = meter.requests.saturating_add(1);
    check_count(
        meter.requests,
        grant.max_requests_per_invocation,
        "net.requests",
    )?;
    let request_bytes = net_request_body_len(request)?;
    reserve_net_bytes_in_meter(meter, grant, request_bytes)?;
    Ok(remaining_net_bytes(meter, grant))
}

pub(super) fn reserve_net_response_in_meter(
    meter: &mut NetAccessMeter,
    grant: &NetGrant,
    result: &NetFetchResult,
) -> Result<(), KwpError> {
    reserve_net_bytes_in_meter(meter, grant, net_result_body_len(result)?)
}

fn reserve_net_bytes_in_meter(
    meter: &mut NetAccessMeter,
    grant: &NetGrant,
    bytes: u64,
) -> Result<(), KwpError> {
    meter.bytes = meter
        .bytes
        .checked_add(bytes)
        .ok_or_else(|| KwpError::quota("net.bytes"))?;
    check_u64(
        Some(meter.bytes),
        grant.max_bytes_per_invocation,
        "net.bytes",
    )
}

fn remaining_net_bytes(meter: &NetAccessMeter, grant: &NetGrant) -> Option<u64> {
    grant
        .max_bytes_per_invocation
        .map(|max| max.saturating_sub(meter.bytes))
}

pub(super) fn check_count(used: u32, max: Option<u32>, resource: &str) -> Result<(), KwpError> {
    if max.is_some_and(|max| used > max) {
        Err(KwpError::quota(resource))
    } else {
        Ok(())
    }
}

pub(super) fn check_u64(requested: Option<u64>, max: Option<u64>, resource: &str) -> Result<(), KwpError> {
    match (requested, max) {
        (Some(requested), Some(max)) if requested > max => Err(KwpError::quota(resource)),
        _ => Ok(()),
    }
}
