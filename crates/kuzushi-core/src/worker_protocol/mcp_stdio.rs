use super::*;

pub(super) struct McpStdioClient {
    alias: String,
    child: crate::scan::RegisteredChild,
    stdin: std::process::ChildStdin,
    stdout: mpsc::Receiver<Result<Option<Vec<u8>>, KwpError>>,
    stderr: Option<SupervisedStderr>,
    cancellation: crate::scan::ScanCancellation,
    next_id: u64,
    deadline: Instant,
}

struct SupervisedMcpProcess {
    child: crate::scan::RegisteredChild,
    stdin: std::process::ChildStdin,
    stdout: mpsc::Receiver<Result<Option<Vec<u8>>, KwpError>>,
    stderr: Option<SupervisedStderr>,
    cancellation: crate::scan::ScanCancellation,
}

impl McpStdioClient {
    pub(super) fn spawn(
        mount: &StdioMcpMount,
        session: &McpSessionKey,
        timeout: Duration,
        cancellation: Option<&crate::scan::ScanCancellation>,
    ) -> Result<Self, KwpError> {
        let process = spawn_supervised_mcp_process(mount, session, cancellation)?;
        let mut client = Self {
            alias: mount.alias.clone(),
            child: process.child,
            stdin: process.stdin,
            stdout: process.stdout,
            stderr: process.stderr,
            cancellation: process.cancellation,
            next_id: 1,
            deadline: mcp_deadline(timeout),
        };
        client.initialize()?;
        Ok(client)
    }

    fn initialize(&mut self) -> Result<(), KwpError> {
        self.request(
            "initialize",
            serde_json::json!({
                "protocolVersion": "2024-11-05",
                "clientInfo": { "name": "kuzushi-kwp-host", "version": KWP_VERSION },
                "capabilities": {},
            }),
        )
        .map(|_| ())
    }

    pub(super) fn list_tools(&mut self) -> Result<BTreeMap<String, McpToolDescriptor>, KwpError> {
        let result = self.request("tools/list", Value::Object(serde_json::Map::new()))?;
        mcp_tools_from_list_result(&result)
    }

    pub(super) fn call_tool(&mut self, name: &str, arguments: Value) -> Result<McpCallResult, KwpError> {
        let result = self.request(
            "tools/call",
            serde_json::json!({ "name": name, "arguments": arguments }),
        )?;
        mcp_call_result_from_tool_result(result)
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value, KwpError> {
        let id = self.next_id;
        self.next_id += 1;
        write_mcp_rpc(&mut self.stdin, id, method, params)?;
        let response = self.read_response_with_id(id)?;
        mcp_result_from_response(method, response)
    }

    fn read_response_with_id(&mut self, expected_id: u64) -> Result<Value, KwpError> {
        loop {
            let line = self.recv_stdout_line()?;
            let line = std::str::from_utf8(&line)
                .map_err(|error| KwpError::BadRequest(error.to_string()))?;
            if let Some(response) = matching_mcp_response(line, expected_id)? {
                return Ok(response);
            }
        }
    }

    fn recv_stdout_line(&self) -> Result<Vec<u8>, KwpError> {
        loop {
            if self.cancellation.is_cancelled() {
                return Err(KwpError::NoActiveInvocation);
            }
            let remaining = remaining_mcp_time(self.deadline)?;
            match self.stdout.recv_timeout(remaining.min(KWP_CANCEL_POLL)) {
                Ok(Ok(Some(line))) => return Ok(line),
                Ok(Ok(None)) => return Err(self.child_exit_error("closed stdout")),
                Ok(Err(error)) => return Err(error),
                Err(mpsc::RecvTimeoutError::Timeout) if remaining > KWP_CANCEL_POLL => {}
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(KwpError::Deadline),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(self.child_exit_error("stdout reader disconnected"))
                }
            }
        }
    }

    fn child_exit_error(&self, detail: &str) -> KwpError {
        if self.cancellation.is_cancelled() {
            KwpError::NoActiveInvocation
        } else {
            KwpError::Internal(format!("MCP {} {detail}", self.alias))
        }
    }
}

fn spawn_supervised_mcp_process(
    mount: &StdioMcpMount,
    session: &McpSessionKey,
    cancellation: Option<&crate::scan::ScanCancellation>,
) -> Result<SupervisedMcpProcess, KwpError> {
    let (mut child, process_group) = spawn_mcp_process(mount, session)?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| KwpError::Internal("MCP server stdin unavailable".to_string()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| KwpError::Internal("MCP server stdout unavailable".to_string()))?;
    let stderr = supervise_mcp_stderr(&mut child, &mount.alias);
    let cancellation = cancellation.cloned().unwrap_or_default();
    let (child, stderr) = register_mcp_child(child, process_group, &cancellation, stderr)?;
    Ok(SupervisedMcpProcess {
        child,
        stdin,
        stdout: spawn_mcp_stdout_reader(stdout, &mount.alias),
        stderr,
        cancellation,
    })
}

fn register_mcp_child(
    child: Child,
    process_group: crate::scan::PreparedProcessGroup,
    cancellation: &crate::scan::ScanCancellation,
    stderr: Option<SupervisedStderr>,
) -> Result<(crate::scan::RegisteredChild, Option<SupervisedStderr>), KwpError> {
    match cancellation.register_prepared_child(child, process_group) {
        Ok(child) => Ok((child, stderr)),
        Err(error) => {
            let _ = join_supervised_stderr(stderr);
            Err(KwpError::Internal(format!(
                "could not supervise MCP child: {error}"
            )))
        }
    }
}

fn mcp_deadline(timeout: Duration) -> Instant {
    Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(|| Instant::now() + KWP_DEFAULT_MCP_TIMEOUT)
}

impl Drop for McpStdioClient {
    fn drop(&mut self) {
        let _ = write_mcp_rpc(&mut self.stdin, 999_999, "shutdown", Value::Null);
        match self.child.kill_and_wait() {
            Ok(()) => {
                if let Some(stderr) = self.stderr.take() {
                    if let Err(error) = stderr.join() {
                        crate::runtime_diagnostics::record_runtime_diagnostic(
                            format!("kwp:mcp:{}:stderr", self.alias),
                            error.to_string(),
                        );
                    }
                }
            }
            Err(error) => {
                drop(self.stderr.take());
                crate::runtime_diagnostics::record_runtime_diagnostic(
                    format!("kwp:mcp:{}:stderr", self.alias),
                    format!("detached drain after wait failure: {error}"),
                );
            }
        }
    }
}

fn remaining_mcp_time(deadline: Instant) -> Result<Duration, KwpError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(KwpError::Deadline)
}

fn spawn_mcp_stdout_reader(
    stdout: std::process::ChildStdout,
    alias: &str,
) -> mpsc::Receiver<Result<Option<Vec<u8>>, KwpError>> {
    let (sender, receiver) = mpsc::channel();
    let label = format!("MCP {alias} stdout");
    thread::spawn(move || read_mcp_stdout(stdout, &label, sender));
    receiver
}

fn read_mcp_stdout(
    stdout: std::process::ChildStdout,
    label: &str,
    sender: mpsc::Sender<Result<Option<Vec<u8>>, KwpError>>,
) {
    let mut reader = BufReader::new(stdout);
    loop {
        let line = read_bounded_line(&mut reader, label, "mcp.message_bytes");
        let done = !line.as_ref().is_ok_and(|line| line.is_some());
        if sender.send(line).is_err() || done {
            return;
        }
    }
}

fn spawn_mcp_process(
    mount: &StdioMcpMount,
    session: &McpSessionKey,
) -> Result<(Child, crate::scan::PreparedProcessGroup), KwpError> {
    let Some((program, args)) = mount.command.split_first() else {
        return Err(KwpError::BadRequest(
            "MCP mount command omitted".to_string(),
        ));
    };
    let mut command = Command::new(program);
    command.args(args).current_dir(&mount.cwd);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sanitize_mcp_environment(&mut command, session);
    let process_group = crate::scan::PreparedProcessGroup::configure(&mut command)
        .map_err(|error| KwpError::Internal(format!("could not guard MCP process: {error}")))?;
    let child = command.spawn().map_err(|error| {
        KwpError::Internal(format!(
            "could not start MCP alias {}: {error}",
            mount.alias
        ))
    })?;
    Ok((child, process_group))
}

fn sanitize_mcp_environment(command: &mut Command, session: &McpSessionKey) {
    let path = std::env::var_os("PATH");
    let tmpdir = std::env::var_os("TMPDIR");
    command.env_clear();
    if let Some(path) = path {
        command.env("PATH", path);
    }
    if let Some(tmpdir) = tmpdir {
        command.env("TMPDIR", tmpdir);
    }
    command.env("KUZUSHI_MCP_ALIAS", &session.alias);
    command.env("KUZUSHI_MCP_SESSION_ID", mcp_session_id(session));
    command.env("KUZUSHI_KWP_INVOCATION_ID", &session.invocation_id.0);
    command.env("KUZUSHI_KWP_MODULE_DIGEST", &session.module_digest.0);
}

fn mcp_session_id(session: &McpSessionKey) -> String {
    format!(
        "{}:{}:{}",
        session.alias, session.module_digest.0, session.invocation_id.0
    )
    .replace([':', '/', '\\'], "_")
}

fn supervise_mcp_stderr(child: &mut Child, alias: &str) -> Option<SupervisedStderr> {
    child
        .stderr
        .take()
        .map(|stderr| SupervisedStderr::spawn(stderr, format!("[kwp:mcp:{alias}:stderr]")))
}
