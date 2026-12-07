use super::*;

impl WorkerHostSession<'_> {
    pub(super) fn handle_fs_read(&mut self, params: Value) -> Result<Value, KwpError> {
        let request: WorkerFsReadRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        validate_fs_path(request.scope, &request.path)?;
        let grant =
            authorize_fs_grant(&self.module.grant, request.scope, FsPolicyAction::Read)?.clone();
        let root = self.scope_root(request.scope)?;
        let path = resolve_read_path(&root, &request.path)?;
        let remaining = remaining_fs_bytes(&self.fs_access, &grant);
        let read = read_fs_range(
            &path,
            request.offset.unwrap_or(0),
            request.length,
            remaining,
        )?;
        self.reserve_fs_access(&grant, &request.path, read.data.len() as u64)?;
        Ok(serde_json::json!({
            "dataBase64": BASE64.encode(read.data),
            "eof": read.eof,
        }))
    }

    pub(super) fn handle_fs_write(&mut self, params: Value) -> Result<Value, KwpError> {
        let request: WorkerFsWriteRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        validate_fs_path(request.scope, &request.path)?;
        let grant =
            authorize_fs_grant(&self.module.grant, request.scope, FsPolicyAction::Write)?.clone();
        let root = self.scope_root(request.scope)?;
        let path = resolve_write_path(&root, &request.path)?;
        let data = BASE64
            .decode(request.data_base64.as_bytes())
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        self.reserve_fs_access(&grant, &request.path, data.len() as u64)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| KwpError::Internal(error.to_string()))?;
        }
        write_fs_file_no_follow(&path, &data, request.append.unwrap_or(false))?;
        Ok(serde_json::json!({ "bytesWritten": data.len() }))
    }

    pub(super) fn handle_fs_list(&mut self, params: Value) -> Result<Value, KwpError> {
        let request: WorkerFsPathRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        validate_fs_path(request.scope, &request.path)?;
        let grant =
            authorize_fs_grant(&self.module.grant, request.scope, FsPolicyAction::Read)?.clone();
        self.reserve_fs_access(&grant, &request.path, 0)?;
        let root = self.scope_root(request.scope)?;
        let path = resolve_read_path(&root, &request.path)?;
        let remaining = remaining_fs_bytes(&self.fs_access, &grant);
        let byte_resource = fs_list_byte_resource(remaining);
        let listing = read_bounded_directory(
            &path,
            FS_LIST_MAX_ENTRIES,
            remaining.min(FS_LIST_MAX_BYTES),
            byte_resource,
        )?;
        self.reserve_fs_access(&grant, &request.path, listing.response_bytes)?;
        Ok(serde_json::json!({ "entries": listing.entries }))
    }

    pub(super) fn handle_fs_stat(&mut self, params: Value) -> Result<Value, KwpError> {
        let request: WorkerFsPathRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        validate_fs_path(request.scope, &request.path)?;
        let grant =
            authorize_fs_grant(&self.module.grant, request.scope, FsPolicyAction::Read)?.clone();
        self.reserve_fs_access(&grant, &request.path, 0)?;
        let root = self.scope_root(request.scope)?;
        let path = resolve_read_path(&root, &request.path)?;
        let metadata =
            fs::metadata(&path).map_err(|error| KwpError::Internal(error.to_string()))?;
        Ok(fs_metadata_json(&metadata))
    }

    pub(super) fn handle_fs_remove(&mut self, params: Value) -> Result<Value, KwpError> {
        let request: WorkerFsPathRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        validate_fs_path(request.scope, &request.path)?;
        let grant =
            authorize_fs_grant(&self.module.grant, request.scope, FsPolicyAction::Remove)?.clone();
        self.reserve_fs_access(&grant, &request.path, 0)?;
        let root = self.scope_root(request.scope)?;
        let path = resolve_remove_path(&root, &request.path)?;
        let metadata =
            fs::metadata(&path).map_err(|error| KwpError::Internal(error.to_string()))?;
        if metadata.is_dir() {
            fs::remove_dir(&path).map_err(|error| KwpError::Internal(error.to_string()))?;
        } else {
            fs::remove_file(&path).map_err(|error| KwpError::Internal(error.to_string()))?;
        }
        Ok(serde_json::json!({ "removed": true }))
    }

    fn reserve_fs_access(
        &mut self,
        grant: &FsScopeGrant,
        path: &str,
        bytes: u64,
    ) -> Result<(), KwpError> {
        reserve_fs_access_in_meter(&mut self.fs_access, grant, path, bytes)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerFsReadRequest {
    scope: FsScope,
    path: String,
    offset: Option<u64>,
    length: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerFsWriteRequest {
    scope: FsScope,
    path: String,
    data_base64: String,
    append: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerFsPathRequest {
    scope: FsScope,
    path: String,
}
