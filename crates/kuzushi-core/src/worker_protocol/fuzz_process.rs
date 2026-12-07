use super::*;

pub(super) struct SupervisedFuzzProcess {
    pub(super) child: crate::scan::RegisteredChild,
    cancellation: crate::scan::ScanCancellation,
    input: thread::JoinHandle<std::io::Result<()>>,
    stdout: BoundedCapture,
    stderr: BoundedCapture,
}

impl SupervisedFuzzProcess {
    pub(super) fn finish(self, wait_result: Result<(), KwpError>) -> Result<(Vec<u8>, Vec<u8>), KwpError> {
        let input_result = self
            .input
            .join()
            .map_err(|_| KwpError::Internal("fuzz stdin writer panicked".to_string()))?
            .map_err(|error| KwpError::Internal(format!("fuzz stdin write failed: {error}")));
        let stdout_result = self.stdout.finish();
        let stderr_result = self.stderr.finish();
        wait_result?;
        input_result?;
        Ok((stdout_result?, stderr_result?))
    }
}

pub(super) fn spawn_supervised_fuzz_process(
    mount: &FuzzExecutorMount,
    workspace_root: &Path,
    origin: &EventOrigin,
    payload: Vec<u8>,
    cancellation: Option<&crate::scan::ScanCancellation>,
) -> Result<SupervisedFuzzProcess, KwpError> {
    let mut child = spawn_fuzz_process(mount, workspace_root, origin)?;
    let stdin = take_fuzz_stdin(&mut child)?;
    let stdout = take_fuzz_stdout(&mut child)?;
    let stderr = take_fuzz_stderr(&mut child)?;
    let process_group_id = kwp_child_process_group_id(&child);
    let cancellation = cancellation.cloned().unwrap_or_default();
    let child = cancellation
        .register_child(child, process_group_id)
        .map_err(|error| KwpError::Internal(format!("could not supervise fuzz child: {error}")))?;
    let stdout = BoundedCapture::spawn(stdout, FUZZ_STDOUT_LIMIT, "fuzz.stdout.bytes");
    let stderr = BoundedCapture::spawn(stderr, FUZZ_STDERR_LIMIT, "fuzz.stderr.bytes");
    let input = thread::spawn(move || write_fuzz_stdin(stdin, &payload));
    Ok(SupervisedFuzzProcess {
        child,
        cancellation,
        input,
        stdout,
        stderr,
    })
}

pub(super) fn fuzz_executor_payload(
    workspace_root: &Path,
    origin: &EventOrigin,
    request: &FuzzRunRequest,
) -> Result<Value, KwpError> {
    let project_path = resolve_fuzz_project_path(workspace_root, &request.target.project_path)?;
    let harness_path = resolve_read_path(workspace_root, &request.target.harness_path)?;
    Ok(serde_json::json!({
        "origin": origin,
        "workspaceRoot": workspace_root.display().to_string(),
        "projectPath": project_path.display().to_string(),
        "harnessPath": harness_path.display().to_string(),
        "network": request.sandbox.network,
        "request": request,
    }))
}

fn spawn_fuzz_process(
    mount: &FuzzExecutorMount,
    workspace_root: &Path,
    origin: &EventOrigin,
) -> Result<Child, KwpError> {
    let Some((program, args)) = mount.command.split_first() else {
        return Err(KwpError::BadRequest(
            "fuzz executor command omitted".to_string(),
        ));
    };
    let mut command = Command::new(program);
    command.args(args).current_dir(workspace_root);
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    sanitize_fuzz_environment(&mut command, origin);
    configure_kwp_process_group(&mut command);
    command
        .spawn()
        .map_err(|error| KwpError::Internal(format!("could not start fuzz executor: {error}")))
}

fn sanitize_fuzz_environment(command: &mut Command, origin: &EventOrigin) {
    let path = std::env::var_os("PATH");
    let tmpdir = std::env::var_os("TMPDIR");
    command.env_clear();
    if let Some(path) = path {
        command.env("PATH", path);
    }
    if let Some(tmpdir) = tmpdir {
        command.env("TMPDIR", tmpdir);
    }
    command.env("KUZUSHI_KWP_INVOCATION_ID", &origin.invocation_id.0);
    command.env("KUZUSHI_KWP_MODULE_DIGEST", &origin.digest.0);
}

fn take_fuzz_stdin(child: &mut Child) -> Result<std::process::ChildStdin, KwpError> {
    child
        .stdin
        .take()
        .ok_or_else(|| KwpError::Internal("fuzz executor stdin unavailable".to_string()))
}

fn take_fuzz_stdout(child: &mut Child) -> Result<std::process::ChildStdout, KwpError> {
    child
        .stdout
        .take()
        .ok_or_else(|| KwpError::Internal("fuzz executor stdout unavailable".to_string()))
}

fn take_fuzz_stderr(child: &mut Child) -> Result<std::process::ChildStderr, KwpError> {
    child
        .stderr
        .take()
        .ok_or_else(|| KwpError::Internal("fuzz executor stderr unavailable".to_string()))
}

pub(super) fn serialize_fuzz_stdin(payload: &Value) -> Result<Vec<u8>, KwpError> {
    let mut bytes = serde_json::to_vec(payload)
        .map_err(|error| KwpError::Internal(format!("could not serialize fuzz input: {error}")))?;
    bytes.push(b'\n');
    if bytes.len() > KWP_MAX_MESSAGE_BYTES {
        return Err(KwpError::quota("fuzz.stdin.bytes"));
    }
    Ok(bytes)
}

fn write_fuzz_stdin(mut stdin: std::process::ChildStdin, payload: &[u8]) -> std::io::Result<()> {
    stdin.write_all(payload)
}

pub(super) fn wait_for_fuzz_process(
    process: &SupervisedFuzzProcess,
    timeout: Duration,
) -> Result<(), KwpError> {
    let start = Instant::now();
    loop {
        if poll_fuzz_process(process, start, timeout)? {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn poll_fuzz_process(
    process: &SupervisedFuzzProcess,
    started: Instant,
    timeout: Duration,
) -> Result<bool, KwpError> {
    if let Some(error) = fuzz_process_limit(process) {
        reap_fuzz_process(&process.child)?;
        return Err(error);
    }
    if process
        .child
        .try_wait()
        .map_err(|error| KwpError::Internal(error.to_string()))?
        .is_some()
    {
        return Ok(true);
    }
    if started.elapsed() >= timeout {
        reap_fuzz_process(&process.child)?;
        return Err(KwpError::Deadline);
    }
    Ok(false)
}

fn fuzz_process_limit(process: &SupervisedFuzzProcess) -> Option<KwpError> {
    if process.cancellation.is_cancelled() {
        Some(KwpError::NoActiveInvocation)
    } else if process.stdout.overflowed() {
        Some(KwpError::quota("fuzz.stdout.bytes"))
    } else if process.stderr.overflowed() {
        Some(KwpError::quota("fuzz.stderr.bytes"))
    } else {
        None
    }
}

pub(super) fn reap_fuzz_process(child: &crate::scan::RegisteredChild) -> Result<(), KwpError> {
    child
        .kill_and_wait()
        .map_err(|error| KwpError::Internal(error.to_string()))
}

pub(super) fn parse_fuzz_output(stdout: String, stderr: String) -> Result<FuzzRunResult, KwpError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(FuzzRunResult {
            status: "completed".to_string(),
            artifacts: Vec::new(),
            crashes: Vec::new(),
        });
    }
    serde_json::from_str(trimmed)
        .map(normalize_fuzz_status)
        .map_err(|error| {
            KwpError::Internal(format!(
                "fuzz executor returned invalid JSON: {error}; stderr={stderr}"
            ))
        })
}

fn normalize_fuzz_status(mut result: FuzzRunResult) -> FuzzRunResult {
    if result.status.trim().is_empty() {
        result.status = "completed".to_string();
    }
    result
}
