use super::*;

pub(super) fn module_data_root(
    module: &VerifiedModule,
    ctx: &crate::modules::ToolExecutionContext<'_>,
) -> PathBuf {
    let digest = module.digest.0.replace([':', '/', '\\'], "_");
    if let Some(workspace) = ctx.workspace {
        return workspace
            .state_dir()
            .join("kwp")
            .join("modules")
            .join(digest);
    }
    module.module_root.join(".kuzushi").join("kwp").join(digest)
}

pub(super) fn resolve_read_path(root: &Path, path: &str) -> Result<PathBuf, KwpError> {
    validate_relative_path(path).map_err(|_| KwpError::denied("fs.path"))?;
    let root = canonical_or_create_root(root)?;
    let candidate = root.join(path);
    ensure_no_symlink_components(&root, &candidate)?;
    let canonical = fs::canonicalize(&candidate)
        .map_err(|error| KwpError::denied(format!("fs.path:{error}")))?;
    if canonical.starts_with(&root) {
        Ok(canonical)
    } else {
        Err(KwpError::denied("fs.path"))
    }
}

pub(super) fn resolve_write_path(root: &Path, path: &str) -> Result<PathBuf, KwpError> {
    validate_relative_path(path).map_err(|_| KwpError::denied("fs.path"))?;
    let root = canonical_or_create_root(root)?;
    let candidate = root.join(path);
    ensure_no_symlink_components(&root, &candidate)?;
    let parent = candidate
        .parent()
        .ok_or_else(|| KwpError::denied("fs.path"))?;
    fs::create_dir_all(parent).map_err(|error| KwpError::Internal(error.to_string()))?;
    let parent = fs::canonicalize(parent).map_err(|error| KwpError::Internal(error.to_string()))?;
    if parent.starts_with(&root) {
        Ok(candidate)
    } else {
        Err(KwpError::denied("fs.path"))
    }
}

pub(super) fn resolve_remove_path(root: &Path, path: &str) -> Result<PathBuf, KwpError> {
    validate_relative_path(path).map_err(|_| KwpError::denied("fs.path"))?;
    let root = canonical_or_create_root(root)?;
    let candidate = root.join(path);
    ensure_no_symlink_components(&root, &candidate)?;
    let canonical = fs::canonicalize(&candidate)
        .map_err(|error| KwpError::denied(format!("fs.path:{error}")))?;
    if canonical.starts_with(&root) {
        Ok(canonical)
    } else {
        Err(KwpError::denied("fs.path"))
    }
}

pub(super) fn canonical_or_create_root(root: &Path) -> Result<PathBuf, KwpError> {
    fs::create_dir_all(root).map_err(|error| KwpError::Internal(error.to_string()))?;
    fs::canonicalize(root).map_err(|error| KwpError::Internal(error.to_string()))
}

fn ensure_no_symlink_components(root: &Path, candidate: &Path) -> Result<(), KwpError> {
    let relative = candidate
        .strip_prefix(root)
        .map_err(|_| KwpError::denied("fs.path"))?;
    let mut current = root.to_path_buf();
    for component in relative.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(KwpError::denied("fs.path"));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(error) => return Err(KwpError::Internal(error.to_string())),
        }
    }
    Ok(())
}

pub(super) fn fs_list_entry(entry: fs::DirEntry) -> Result<Value, KwpError> {
    let file_type = entry
        .file_type()
        .map_err(|error| KwpError::Internal(error.to_string()))?;
    let metadata = entry
        .metadata()
        .map_err(|error| KwpError::Internal(error.to_string()))?;
    Ok(serde_json::json!({
        "name": entry.file_name().to_string_lossy(),
        "kind": fs_kind(file_type.is_file(), file_type.is_dir()),
        "size": metadata.len(),
        "mtime": metadata_modified_ms(&metadata),
    }))
}

pub(super) fn fs_metadata_json(metadata: &fs::Metadata) -> Value {
    serde_json::json!({
        "kind": fs_kind(metadata.is_file(), metadata.is_dir()),
        "size": metadata.len(),
        "mtime": metadata_modified_ms(metadata),
    })
}

fn fs_kind(is_file: bool, is_dir: bool) -> &'static str {
    if is_file {
        "file"
    } else if is_dir {
        "dir"
    } else {
        "other"
    }
}

fn metadata_modified_ms(metadata: &fs::Metadata) -> u128 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

pub(super) fn fs_list_byte_resource(remaining_grant_bytes: u64) -> &'static str {
    if remaining_grant_bytes < FS_LIST_MAX_BYTES {
        "fs.bytes"
    } else {
        "fs.list.bytes"
    }
}

pub(super) fn read_fs_range(
    path: &Path,
    offset: u64,
    requested: Option<u64>,
    remaining: u64,
) -> Result<FsReadResult, KwpError> {
    if remaining == 0 {
        return Err(KwpError::quota("fs.bytes"));
    }
    let mut file =
        open_fs_read_no_follow(path).map_err(|error| KwpError::Internal(error.to_string()))?;
    let file_len = file
        .metadata()
        .map_err(|error| KwpError::Internal(error.to_string()))?
        .len();
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| KwpError::Internal(error.to_string()))?;
    let limit = requested.unwrap_or(remaining).min(remaining);
    let mut data = Vec::new();
    file.take(limit)
        .read_to_end(&mut data)
        .map_err(|error| KwpError::Internal(error.to_string()))?;
    Ok(FsReadResult {
        eof: offset.saturating_add(data.len() as u64) >= file_len,
        data,
    })
}

#[cfg(unix)]
pub(super) fn open_fs_read_no_follow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
pub(super) fn open_fs_read_no_follow(path: &Path) -> std::io::Result<fs::File> {
    reject_final_symlink(path)?;
    fs::File::open(path)
}

#[cfg(unix)]
pub(super) fn write_fs_file_no_follow(path: &Path, data: &[u8], append: bool) -> Result<(), KwpError> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = fs::OpenOptions::new();
    options
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let mut file = options
        .open(path)
        .map_err(|error| KwpError::denied(format!("fs.path:{error}")))?;
    file.write_all(data)
        .map_err(|error| KwpError::Internal(error.to_string()))
}

#[cfg(not(unix))]
pub(super) fn write_fs_file_no_follow(path: &Path, data: &[u8], append: bool) -> Result<(), KwpError> {
    reject_final_symlink(path).map_err(|error| KwpError::denied(format!("fs.path:{error}")))?;
    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(append)
        .truncate(!append)
        .open(path)
        .map_err(|error| KwpError::Internal(error.to_string()))?;
    file.write_all(data)
        .map_err(|error| KwpError::Internal(error.to_string()))
}

#[cfg(not(unix))]
fn reject_final_symlink(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "path is a symlink",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
