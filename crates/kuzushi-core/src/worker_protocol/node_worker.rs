use super::*;

pub struct NodeWorkerRun<'a> {
    pub command: Command,
    pub module: &'a VerifiedModule,
    pub tool_name: &'a str,
    pub input: &'a Value,
    pub context: &'a crate::modules::ToolExecutionContext<'a>,
    pub runtime: Option<&'a dyn crate::runtime::AgentRuntime>,
}

pub fn run_node_worker_tool_blocking(mut run: NodeWorkerRun<'_>) -> Result<Value, KwpError> {
    let context = run.context;
    ensure_tool_execution_active(context)?;
    let (invocation_id, run_id) = worker_invocation_ids(context);
    let audit_writer = worker_audit_writer(context, &run_id)?;
    let cost_ledger = worker_cost_ledger(run.module, context, &run_id)?;
    let mut child = spawn_node_worker(&mut run.command, run.module)?;
    let mut stdin = take_worker_stdin(&mut child)?;
    let stdout = take_worker_stdout(&mut child)?;
    let stderr = supervise_worker_stderr(&mut child, run.module, run.tool_name);
    let process_group_id = kwp_child_process_group_id(&child);
    let cancellation = context.cancellation.cloned().unwrap_or_default();
    let child = match cancellation.register_child(child, process_group_id) {
        Ok(child) => child,
        Err(error) => {
            log_stderr_cleanup_error(stderr);
            return Err(cancellation_error(context, error));
        }
    };
    let mut session = new_worker_host_session(
        run.module,
        run.tool_name,
        context,
        run.runtime,
        invocation_id,
        run_id,
        audit_writer,
        cost_ledger,
    );
    let receiver = spawn_worker_stdout_reader(stdout);
    let result = session
        .record_invocation_start()
        .and_then(|_| initialize_then_call_worker(&receiver, &mut stdin, run, &mut session));
    let audit_result = finalize_worker_invocation(&mut session, &result, context);
    let cleanup_result = finish_worker_stderr(child.kill_and_wait(), stderr);
    audit_result?;
    cleanup_result?;
    result
}

fn worker_invocation_ids(
    context: &crate::modules::ToolExecutionContext<'_>,
) -> (InvocationId, RunId) {
    let invocation_id = InvocationId(format!("kwp-{}", uuid::Uuid::new_v4()));
    let run_id = context
        .run_id()
        .unwrap_or_else(|| format!("run-{}", uuid::Uuid::new_v4()));
    (invocation_id, RunId(run_id))
}

pub(super) fn worker_cost_ledger(
    module: &VerifiedModule,
    context: &crate::modules::ToolExecutionContext<'_>,
    run_id: &RunId,
) -> Result<RunCostLedgerLease, KwpError> {
    let target = context
        .workspace
        .map(|workspace| workspace.root())
        .unwrap_or(module.module_root.as_path());
    RunCostLedgerLease::acquire(target, run_id)
}

pub(super) fn worker_audit_writer(
    context: &crate::modules::ToolExecutionContext<'_>,
    run_id: &RunId,
) -> Result<Option<KwpAuditWriterLease>, KwpError> {
    let Some(target) = context.workspace.map(|workspace| workspace.root()) else {
        return Ok(None);
    };
    let log_path = writable_kwp_run_artifact_path(target, &run_id.0, "kwp-audit.jsonl")?;
    let anchor_path = writable_kwp_run_artifact_path(target, &run_id.0, KWP_AUDIT_ANCHOR_FILE)?;
    KwpAuditWriterLease::acquire(target, &run_id.0, log_path, anchor_path).map(Some)
}

fn finalize_worker_invocation(
    session: &mut WorkerHostSession<'_>,
    result: &Result<Value, KwpError>,
    context: &crate::modules::ToolExecutionContext<'_>,
) -> Result<(), KwpError> {
    let cancel_result = invocation_cancel_reason(result, context)
        .map(|reason| session.record_invocation_cancel(reason))
        .unwrap_or(Ok(()));
    session.settled = true;
    let audit_result = cancel_result.and_then(|_| session.record_invocation_end(result));
    session.audit_writer.take();
    session.cost_ledger.take();
    audit_result
}

pub(super) fn ensure_tool_execution_active(
    context: &crate::modules::ToolExecutionContext<'_>,
) -> Result<(), KwpError> {
    context
        .ensure_active()
        .map_err(|_| KwpError::NoActiveInvocation)
}

pub(super) fn tool_execution_cancelled(context: &crate::modules::ToolExecutionContext<'_>) -> bool {
    context
        .cancellation
        .is_some_and(crate::scan::ScanCancellation::is_cancelled)
}

fn cancellation_error(
    context: &crate::modules::ToolExecutionContext<'_>,
    error: anyhow::Error,
) -> KwpError {
    if tool_execution_cancelled(context) {
        KwpError::NoActiveInvocation
    } else {
        KwpError::Internal(format!("could not supervise KWP worker: {error}"))
    }
}

fn invocation_cancel_reason<'a>(
    result: &Result<Value, KwpError>,
    context: &'a crate::modules::ToolExecutionContext<'_>,
) -> Option<&'a str> {
    if matches!(result, Err(KwpError::Deadline)) {
        return Some("deadline");
    }
    tool_execution_cancelled(context).then_some("operator")
}

fn spawn_node_worker(command: &mut Command, module: &VerifiedModule) -> Result<Child, KwpError> {
    configure_kwp_process_group(command);
    command
        .current_dir(&module.module_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| KwpError::Internal(format!("could not start KWP worker: {error}")))
}

pub(super) fn kwp_child_process_group_id(child: &Child) -> Option<u32> {
    #[cfg(unix)]
    {
        Some(child.id())
    }
    #[cfg(not(unix))]
    {
        let _ = child;
        None
    }
}

pub(super) fn configure_kwp_process_group(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(not(unix))]
    {
        let _ = command;
    }
}

fn take_worker_stdin(child: &mut Child) -> Result<std::process::ChildStdin, KwpError> {
    child
        .stdin
        .take()
        .ok_or_else(|| KwpError::Internal("KWP worker stdin unavailable".to_string()))
}

fn take_worker_stdout(child: &mut Child) -> Result<std::process::ChildStdout, KwpError> {
    child
        .stdout
        .take()
        .ok_or_else(|| KwpError::Internal("KWP worker stdout unavailable".to_string()))
}

fn supervise_worker_stderr(
    child: &mut Child,
    module: &VerifiedModule,
    tool_name: &str,
) -> Option<SupervisedStderr> {
    child.stderr.take().map(|stderr| {
        let prefix = format!(
            "[kwp:{}:{}:{tool_name}:stderr]",
            module.module_id.0, module.digest.0
        );
        SupervisedStderr::spawn(stderr, prefix)
    })
}

pub(super) fn join_supervised_stderr(stderr: Option<SupervisedStderr>) -> Result<(), KwpError> {
    stderr.map(SupervisedStderr::join).unwrap_or(Ok(()))
}

fn log_stderr_cleanup_error(stderr: Option<SupervisedStderr>) {
    if let Err(error) = join_supervised_stderr(stderr) {
        crate::runtime_diagnostics::record_runtime_diagnostic(
            "kwp:stderr",
            format!("cleanup diagnostic: {error}"),
        );
    }
}

pub(super) fn finish_worker_stderr(
    termination: anyhow::Result<()>,
    stderr: Option<SupervisedStderr>,
) -> Result<(), KwpError> {
    match termination {
        Ok(()) => join_supervised_stderr(stderr),
        Err(error) => {
            drop(stderr);
            Err(KwpError::Internal(format!(
                "could not terminate KWP worker before joining stderr: {error}"
            )))
        }
    }
}
