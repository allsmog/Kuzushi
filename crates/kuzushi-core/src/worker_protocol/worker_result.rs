use super::*;

pub(super) fn normalized_worker_result_data(result: &mut Value) -> &mut serde_json::Map<String, Value> {
    let object = result
        .as_object_mut()
        .expect("worker result normalization always returns an object");
    let data = object
        .entry("data")
        .or_insert_with(|| Value::Object(serde_json::Map::new()));
    if !data.is_object() {
        *data = Value::Object(serde_json::Map::new());
    }
    data.as_object_mut()
        .expect("normalized worker result data is an object")
}

pub(super) fn worker_session_metrics(
    session: &WorkerHostSession<'_>,
    invocation: cost_ledger::LedgerCostReport,
    run: cost_ledger::LedgerCostReport,
) -> serde_json::Map<String, Value> {
    let mut metrics = worker_cost_metrics(invocation, run);
    metrics.insert(
        "invocationId".to_string(),
        serde_json::json!(session.invocation_id.0),
    );
    metrics.insert("runId".to_string(), serde_json::json!(session.run_id.0));
    metrics.insert(
        "moduleDigest".to_string(),
        serde_json::json!(session.module.digest.0),
    );
    metrics.insert(
        "createdFindings".to_string(),
        serde_json::json!(session.created_findings),
    );
    metrics
}

pub(super) fn normalize_worker_result_envelope(mut result: Value) -> Value {
    sanitize_worker_result_value(&mut result);
    if result.is_object() {
        return result;
    }
    serde_json::json!({
        "ok": true,
        "status": "completed",
        "data": { "result": result },
    })
}

fn worker_cost_metrics(
    invocation: cost_ledger::LedgerCostReport,
    run: cost_ledger::LedgerCostReport,
) -> serde_json::Map<String, Value> {
    let mut metrics = serde_json::Map::new();
    insert_cost_report_metrics(&mut metrics, "runtime", invocation);
    insert_cost_report_metrics(&mut metrics, "run", run);
    metrics
}

fn insert_cost_report_metrics(
    metrics: &mut serde_json::Map<String, Value>,
    prefix: &str,
    report: cost_ledger::LedgerCostReport,
) {
    metrics.insert(
        format!("{prefix}ObservedCostUsd"),
        serde_json::json!(report.observed_usd()),
    );
    metrics.insert(
        format!("{prefix}CostUsdExact"),
        serde_json::json!(report.is_complete()),
    );
    metrics.insert(
        format!("{prefix}UnresolvedReservedUsd"),
        serde_json::json!(report.unresolved_reserved_usd()),
    );
    metrics.insert(
        format!("{prefix}BudgetChargedUsd"),
        serde_json::json!(report.charged_usd()),
    );
    if let Some(exact) = report.exact_usd() {
        metrics.insert(format!("{prefix}CostUsd"), serde_json::json!(exact));
    }
}

pub(super) fn worker_cost_audit_detail(
    tool: &str,
    invocation: cost_ledger::LedgerCostReport,
    run: cost_ledger::LedgerCostReport,
    error: Option<&KwpError>,
) -> Value {
    let mut detail = worker_cost_metrics(invocation, run);
    detail.insert("tool".to_string(), serde_json::json!(tool));
    if let Some(error) = error {
        detail.insert("errorCode".to_string(), serde_json::json!(error.code()));
        detail.insert("error".to_string(), serde_json::json!(error.to_string()));
    }
    Value::Object(detail)
}

pub(super) fn controlled_runtime_error(
    control: &crate::runtime::AgentQueryControl,
    error: anyhow::Error,
) -> KwpError {
    if control.is_expired() {
        KwpError::Deadline
    } else if control.is_cancelled() {
        KwpError::NoActiveInvocation
    } else {
        KwpError::Internal(error.to_string())
    }
}

pub(super) fn sanitize_worker_result_value(value: &mut Value) {
    match value {
        Value::Object(object) => {
            object.retain(|key, _| !is_privileged_worker_result_key(key));
            for value in object.values_mut() {
                sanitize_worker_result_value(value);
            }
        }
        Value::Array(values) => {
            for value in values {
                sanitize_worker_result_value(value);
            }
        }
        _ => {}
    }
}

fn is_privileged_worker_result_key(key: &str) -> bool {
    let normalized = key
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase();
    normalized == "cost"
        || normalized.starts_with("cost")
        || normalized.ends_with("cost")
        || normalized.contains("costusd")
        || matches!(
            normalized.as_str(),
            "artifacts" | "findings" | "kwp" | "kuzushi" | "usage"
        )
}

pub(super) fn broker_audit_event(method: &str) -> String {
    match method {
        METHOD_FS_READ => "fs.read",
        METHOD_FS_WRITE => "fs.write",
        METHOD_FS_LIST => "fs.list",
        METHOD_FS_STAT => "fs.stat",
        METHOD_FS_REMOVE => "fs.remove",
        METHOD_RUNTIME_QUERY => "runtime.query",
        METHOD_ARTIFACTS_RECORD => "artifacts.record",
        METHOD_FINDINGS_CREATE => "findings.create",
        METHOD_MCP_CALL => "mcp.call",
        METHOD_FUZZ_RUN => "fuzz.run",
        METHOD_NET_FETCH => "net.fetch",
        METHOD_BUS_PUBLISH => "bus.publish",
        _ => "worker.request",
    }
    .to_string()
}

pub(super) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
