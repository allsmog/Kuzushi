use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FuzzRunRequest {
    pub invocation_id: InvocationId,
    pub engine: FuzzEngine,
    pub target: FuzzTarget,
    #[serde(default)]
    pub inputs: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: FuzzLimits,
    #[serde(default)]
    pub sandbox: FuzzSandbox,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FuzzTarget {
    pub language: String,
    pub project_path: String,
    pub harness_path: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FuzzLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_crashes: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FuzzSandbox {
    #[serde(default)]
    pub network: bool,
    #[serde(default = "default_true")]
    pub read_only_source: bool,
}

impl Default for FuzzSandbox {
    fn default() -> Self {
        Self {
            network: false,
            read_only_source: true,
        }
    }
}

fn default_true() -> bool {
    true
}

pub(super) fn validate_fuzz_request_paths(request: &FuzzRunRequest) -> Result<(), KwpError> {
    validate_fuzz_project_path(&request.target.project_path)?;
    validate_relative_path(&request.target.harness_path)
        .map_err(|_| KwpError::denied("fuzz.harnessPath"))?;
    for (key, value) in &request.inputs {
        if is_path_like_fuzz_input(key) {
            validate_relative_path(value).map_err(|_| KwpError::denied("fuzz.inputPath"))?;
        }
    }
    Ok(())
}

pub(super) fn validate_fuzz_project_path(path: &str) -> Result<(), KwpError> {
    if path == "." {
        return Ok(());
    }
    validate_relative_path(path).map_err(|_| KwpError::denied("fuzz.projectPath"))
}

pub(super) fn resolve_fuzz_project_path(root: &Path, path: &str) -> Result<PathBuf, KwpError> {
    if path == "." {
        return canonical_or_create_root(root);
    }
    resolve_read_path(root, path)
}

pub(super) fn validate_fuzz_execution_request(request: &FuzzRunRequest) -> Result<(), KwpError> {
    if request.sandbox.network {
        return Err(KwpError::denied("fuzz.network"));
    }
    if !request.sandbox.read_only_source {
        return Err(KwpError::denied("fuzz.source_write"));
    }
    if request.limits.memory_bytes.is_some() {
        return Err(KwpError::denied("fuzz.memory_limit"));
    }
    Ok(())
}

fn is_path_like_fuzz_input(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.ends_with("path") || key.ends_with("dir") || key.ends_with("directory")
}

pub(super) fn min_optional_u64(left: Option<u64>, right: Option<u64>) -> Option<u64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FuzzRunResult {
    pub status: String,
    #[serde(default)]
    pub artifacts: Vec<ArtifactRef>,
    #[serde(default)]
    pub crashes: Vec<Value>,
}

#[derive(Clone, Debug, Default)]
pub struct HostFuzzExecutor {
    executors: Vec<FuzzExecutorMount>,
    workspace_root: Option<PathBuf>,
}

impl HostFuzzExecutor {
    pub fn from_config(
        config: &crate::config::V2Config,
        workspace: Option<&crate::workspace::WorkspaceTarget>,
    ) -> Self {
        Self {
            executors: config
                .operator
                .fuzz_executors
                .iter()
                .map(FuzzExecutorMount::from_config)
                .collect(),
            workspace_root: workspace.map(|workspace| workspace.root().to_path_buf()),
        }
    }

    pub(super) fn run_blocking_before(
        &self,
        origin: EventOrigin,
        request: FuzzRunRequest,
        worker_deadline: Instant,
        grant_cpu_seconds: Option<u64>,
        cancellation: Option<&crate::scan::ScanCancellation>,
    ) -> Result<FuzzRunResult, KwpError> {
        let mount = self
            .executors
            .iter()
            .find(|executor| executor.engine == request.engine)
            .ok_or_else(|| KwpError::denied("fuzz.executor"))?;
        let workspace_root = self
            .workspace_root
            .as_ref()
            .ok_or_else(|| KwpError::denied("workspace"))?;
        let timeout = broker_timeout_before(
            worker_deadline,
            Duration::from_secs(60),
            &[
                milliseconds(mount.timeout_ms),
                milliseconds(request.limits.deadline_ms),
                seconds(request.limits.cpu_seconds),
                seconds(grant_cpu_seconds),
            ],
        )?;
        mount.run_with_timeout(workspace_root, origin, request, timeout, cancellation)
    }
}

#[derive(Clone, Debug)]
pub(super) struct FuzzExecutorMount {
    pub(super) engine: FuzzEngine,
    pub(super) command: Vec<String>,
    pub(super) timeout_ms: Option<u64>,
}

impl FuzzExecutorMount {
    fn from_config(config: &crate::config::FuzzExecutorConfig) -> Self {
        Self {
            engine: config.engine,
            command: config.command.clone(),
            timeout_ms: config.timeout_ms,
        }
    }

    pub(super) fn run_with_timeout(
        &self,
        workspace_root: &Path,
        origin: EventOrigin,
        request: FuzzRunRequest,
        timeout: Duration,
        cancellation: Option<&crate::scan::ScanCancellation>,
    ) -> Result<FuzzRunResult, KwpError> {
        let payload = fuzz_executor_payload(workspace_root, &origin, &request)?;
        let payload = serialize_fuzz_stdin(&payload)?;
        let process =
            spawn_supervised_fuzz_process(self, workspace_root, &origin, payload, cancellation)?;
        let wait_result = wait_for_fuzz_process(&process, timeout);
        if wait_result.is_err() {
            let _ = reap_fuzz_process(&process.child);
        }
        let (stdout, stderr) = process.finish(wait_result)?;
        let output = String::from_utf8(stdout)
            .map_err(|error| KwpError::Internal(format!("fuzz stdout is not UTF-8: {error}")))?;
        let stderr = escape_child_diagnostic(&stderr);
        parse_fuzz_output(output, stderr)
    }
}
