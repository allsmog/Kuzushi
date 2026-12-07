use super::*;

pub(super) fn drive_worker_until_response(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> Result<Value, KwpError> {
    loop {
        let message =
            next_active_worker_message(receiver, stdin, request_id, session, attach_metrics)?;
        match apply_worker_message(
            message,
            receiver,
            stdin,
            request_id,
            session,
            attach_metrics,
        )? {
            WorkerMessageOutcome::Continue => {}
            WorkerMessageOutcome::Complete(result) => return Ok(result),
        }
    }
}

enum WorkerMessageOutcome {
    Continue,
    Complete(Value),
}

fn next_active_worker_message(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> Result<RpcMessage, KwpError> {
    let message = read_next_worker_message(
        receiver,
        session.deadline,
        session.tool_name,
        session.context.cancellation,
    )
    .map_err(|error| {
        settle_worker_read_error(error, receiver, stdin, request_id, session, attach_metrics)
    })?;
    ensure_worker_invocation_active(receiver, stdin, request_id, session, attach_metrics)?;
    Ok(message)
}

fn settle_worker_read_error(
    error: KwpError,
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> KwpError {
    match error {
        KwpError::Deadline => {
            settle_worker_timeout(receiver, stdin, request_id, session, attach_metrics)
        }
        KwpError::NoActiveInvocation => {
            settle_worker_inactive(receiver, stdin, request_id, session, attach_metrics)
        }
        error => error,
    }
}

fn settle_worker_timeout(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> KwpError {
    if attach_metrics {
        cancel_worker_invocation(stdin, receiver, request_id, session, "deadline");
    }
    KwpError::Deadline
}

fn settle_worker_inactive(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> KwpError {
    if attach_metrics && tool_execution_cancelled(session.context) {
        cancel_worker_invocation(stdin, receiver, request_id, session, "operator");
    }
    KwpError::NoActiveInvocation
}

fn ensure_worker_invocation_active(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> Result<(), KwpError> {
    if !tool_execution_cancelled(session.context) {
        return Ok(());
    }
    if attach_metrics {
        cancel_worker_invocation(stdin, receiver, request_id, session, "operator");
    }
    Err(KwpError::NoActiveInvocation)
}

fn apply_worker_message(
    message: RpcMessage,
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> Result<WorkerMessageOutcome, KwpError> {
    match message {
        RpcMessage::Response { id, result, .. } => handle_worker_success(
            id,
            result,
            receiver,
            stdin,
            request_id,
            session,
            attach_metrics,
        ),
        RpcMessage::ErrorResponse { id, error, .. } => handle_worker_error(
            id,
            error,
            receiver,
            stdin,
            request_id,
            session,
            attach_metrics,
        ),
        RpcMessage::Request {
            id, method, params, ..
        } => {
            let response = session.handle_worker_request(method, params);
            write_rpc_message(stdin, &response_message(id, response))?;
            Ok(WorkerMessageOutcome::Continue)
        }
        RpcMessage::Notification { .. } => Ok(WorkerMessageOutcome::Continue),
    }
}

fn handle_worker_success(
    id: RpcId,
    result: Value,
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> Result<WorkerMessageOutcome, KwpError> {
    if &id != request_id {
        return Ok(WorkerMessageOutcome::Continue);
    }
    ensure_worker_response_timely(receiver, stdin, request_id, session, attach_metrics)?;
    let result = if attach_metrics {
        session.attach_host_metrics(result)?
    } else {
        result
    };
    Ok(WorkerMessageOutcome::Complete(result))
}

fn handle_worker_error(
    id: RpcId,
    error: RpcError,
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> Result<WorkerMessageOutcome, KwpError> {
    if &id != request_id {
        return Ok(WorkerMessageOutcome::Continue);
    }
    ensure_worker_response_timely(receiver, stdin, request_id, session, attach_metrics)?;
    Err(KwpError::Internal(format!(
        "worker error {}: {}",
        error.code, error.message
    )))
}

fn ensure_worker_response_timely(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    attach_metrics: bool,
) -> Result<(), KwpError> {
    session.ensure_before_deadline().map_err(|error| {
        settle_worker_read_error(error, receiver, stdin, request_id, session, attach_metrics)
    })
}

fn cancel_worker_invocation(
    stdin: &mut impl Write,
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
    reason: &str,
) {
    let _ = session.record_invocation_cancel(reason);
    session.settled = true;
    let _ = write_rpc_message(
        stdin,
        &RpcMessage::notification(
            "notifications/cancelled",
            serde_json::json!({
                "invocationId": session.invocation_id.0,
                "reason": reason,
            }),
        ),
    );
    drain_worker_after_settlement(receiver, stdin, request_id, session);
}

fn drain_worker_after_settlement(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    request_id: &RpcId,
    session: &mut WorkerHostSession<'_>,
) {
    let end = Instant::now()
        .checked_add(KWP_CANCEL_GRACE)
        .unwrap_or_else(|| Instant::now() + KWP_CANCEL_GRACE);
    while let Some(remaining) = end.checked_duration_since(Instant::now()) {
        if remaining.is_zero() {
            return;
        }
        match receiver.recv_timeout(remaining) {
            Ok(Ok(Some(RpcMessage::Request {
                id, method, params, ..
            }))) => {
                let response = session.handle_worker_request(method, params);
                let _ = write_rpc_message(stdin, &response_message(id, response));
            }
            Ok(Ok(Some(
                RpcMessage::Response { id, .. } | RpcMessage::ErrorResponse { id, .. },
            ))) if &id == request_id => {
                // The invocation is already host-settled. Drop the worker's
                // late result and keep the broker open briefly so any cleanup
                // calls are denied and audited by the host.
            }
            Ok(Ok(Some(
                RpcMessage::Response { .. }
                | RpcMessage::ErrorResponse { .. }
                | RpcMessage::Notification { .. },
            ))) => {}
            Ok(Ok(None))
            | Ok(Err(_))
            | Err(mpsc::RecvTimeoutError::Timeout | mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}
