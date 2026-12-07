use super::*;

pub(super) fn spawn_worker_stdout_reader(
    stdout: std::process::ChildStdout,
) -> mpsc::Receiver<Result<Option<RpcMessage>, KwpError>> {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || read_worker_stdout(stdout, sender));
    receiver
}

fn read_worker_stdout(
    stdout: std::process::ChildStdout,
    sender: mpsc::Sender<Result<Option<RpcMessage>, KwpError>>,
) {
    let mut reader = BufReader::new(stdout);
    loop {
        match read_bounded_line(&mut reader, "KWP worker stdout", "rpc.message_bytes") {
            Ok(None) => {
                let _ = sender.send(Ok(None));
                return;
            }
            Ok(Some(line)) => {
                if sender.send(decode_rpc_line(&line).map(Some)).is_err() {
                    return;
                }
            }
            Err(error) => {
                let _ = sender.send(Err(error));
                return;
            }
        }
    }
}

pub(super) fn read_bounded_line(
    reader: &mut impl BufRead,
    label: &str,
    resource: &str,
) -> Result<Option<Vec<u8>>, KwpError> {
    let mut line = Vec::new();
    let read = reader
        .take((KWP_MAX_MESSAGE_BYTES + 1) as u64)
        .read_until(b'\n', &mut line)
        .map_err(|error| KwpError::Internal(format!("could not read {label}: {error}")))?;
    if read == 0 {
        return Ok(None);
    }
    enforce_message_size(line.len(), resource)?;
    Ok(Some(line))
}

pub(super) fn read_next_worker_message(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    deadline: Instant,
    tool_name: &str,
    cancellation: Option<&crate::scan::ScanCancellation>,
) -> Result<RpcMessage, KwpError> {
    loop {
        if cancellation.is_some_and(crate::scan::ScanCancellation::is_cancelled) {
            return Err(KwpError::NoActiveInvocation);
        }
        let remaining = remaining_worker_time(deadline)?;
        let timeout = remaining.min(KWP_CANCEL_POLL);
        match receiver.recv_timeout(timeout) {
            Ok(Ok(Some(message))) => return Ok(message),
            Ok(Ok(None)) => return worker_exit_error(cancellation, tool_name),
            Ok(Err(error)) => return Err(error),
            Err(mpsc::RecvTimeoutError::Timeout) if remaining > KWP_CANCEL_POLL => {}
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(KwpError::Deadline),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return worker_exit_error(cancellation, tool_name)
            }
        }
    }
}

fn worker_exit_error(
    cancellation: Option<&crate::scan::ScanCancellation>,
    tool_name: &str,
) -> Result<RpcMessage, KwpError> {
    if cancellation.is_some_and(crate::scan::ScanCancellation::is_cancelled) {
        return Err(KwpError::NoActiveInvocation);
    }
    Err(KwpError::Internal(format!(
        "KWP worker exited before {tool_name} returned a result"
    )))
}

pub(super) fn remaining_worker_time(deadline: Instant) -> Result<Duration, KwpError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(KwpError::Deadline)
}

pub(super) fn worker_deadline(config: &crate::config::V2Config) -> Instant {
    let timeout_ms = config
        .runtime
        .worker_watchdog_timeout_ms
        .unwrap_or(crate::config::DEFAULT_WORKER_WATCHDOG_TIMEOUT_MS);
    Instant::now()
        .checked_add(Duration::from_millis(timeout_ms))
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(60 * 60))
}

pub(super) fn response_message(id: RpcId, result: Result<Value, KwpError>) -> RpcMessage {
    match result {
        Ok(value) => RpcMessage::response(id, value),
        Err(error) => RpcMessage::error_response(id, error.into()),
    }
}

pub(super) fn ensure_worker_request_authority(
    params: &Value,
    expected_invocation_id: &InvocationId,
    expected_epoch: u64,
) -> Result<(), KwpError> {
    let id = params
        .get("invocationId")
        .or_else(|| params.get("invocation_id"))
        .and_then(Value::as_str)
        .ok_or(KwpError::NoActiveInvocation)?;
    if id != expected_invocation_id.0 {
        return Err(KwpError::NoActiveInvocation);
    }
    let epoch = params
        .get("epoch")
        .or_else(|| params.get("invocationEpoch"))
        .and_then(Value::as_u64)
        .ok_or(KwpError::EpochStale)?;
    if epoch == expected_epoch {
        Ok(())
    } else {
        Err(KwpError::EpochStale)
    }
}
