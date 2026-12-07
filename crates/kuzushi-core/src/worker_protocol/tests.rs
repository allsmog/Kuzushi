use super::*;
use ed25519_dalek::Signer as _;
use serde_json::json;

#[test]
fn worker_findings_reject_canonical_identity_overrides() {
    for field in ["fingerprint", "dedupKey", "sourceSignature"] {
        let mut value = json!({
            "ruleId": "demo.rule",
            "filePath": "src/app.rs",
            "message": "worker finding"
        });
        value
            .as_object_mut()
            .unwrap()
            .insert(field.to_string(), json!("producer-controlled"));

        let error = worker_finding_from_value(value, "dynamic-module").unwrap_err();

        assert_eq!(
            error,
            KwpError::BadRequest(format!(
                "finding.{field} is host-owned; use actorFingerprint for producer identity"
            ))
        );
    }
}

#[test]
fn worker_actor_fingerprint_is_provenance_not_canonical_identity() {
    let finding = worker_finding_from_value(
        json!({
            "ruleId": "demo.rule",
            "filePath": "src/app.rs",
            "message": "worker finding",
            "actorFingerprint": "producer-observation-7"
        }),
        "dynamic-module",
    )
    .unwrap();

    assert_eq!(
        finding.actor_fingerprint.as_deref(),
        Some("producer-observation-7")
    );
    assert!(finding.fingerprint.starts_with("fp3_"));
    assert_ne!(finding.fingerprint, "producer-observation-7");
}

struct FixedCostAgentRuntime {
    cost_usd: f64,
    cost_usd_reported: bool,
    provider_error: bool,
}

impl crate::runtime::AgentRuntime for FixedCostAgentRuntime {
    fn query_blocking(
        &self,
        _request: crate::runtime::AgentQueryRequest,
    ) -> anyhow::Result<crate::runtime::AgentQueryResponse> {
        if self.provider_error {
            anyhow::bail!("provider transport failed after dispatch");
        }
        Ok(crate::runtime::AgentQueryResponse {
            text: "ok".to_string(),
            cost_usd: self.cost_usd,
            cost_usd_reported: self.cost_usd_reported,
            ..crate::runtime::AgentQueryResponse::default()
        })
    }

    fn triage_finding_blocking(
        &self,
        _request: crate::runtime::TriageRequest,
    ) -> anyhow::Result<crate::findings::TriageOutcome> {
        anyhow::bail!("triage is not used by worker cost tests")
    }
}

fn worker_request_params(invocation_id: &InvocationId, mut params: Value) -> Value {
    let object = params.as_object_mut().expect("worker request is an object");
    object.insert("invocationId".to_string(), json!(invocation_id.0));
    object.insert("epoch".to_string(), json!(KWP_WORKER_EPOCH));
    params
}

type DeniedWorkerRequest = (&'static str, Value, KwpError);

fn denied_worker_requests(invocation_id: &InvocationId) -> Vec<DeniedWorkerRequest> {
    let mut requests = denied_fs_worker_requests();
    requests.extend(denied_service_worker_requests(invocation_id));
    requests
        .into_iter()
        .map(|(method, params, error)| {
            (method, worker_request_params(invocation_id, params), error)
        })
        .collect()
}

fn denied_fs_worker_requests() -> Vec<DeniedWorkerRequest> {
    vec![
        (
            METHOD_FS_READ,
            json!({ "scope": "workspace", "path": "src/lib.rs" }),
            KwpError::denied("fs"),
        ),
        (
            METHOD_FS_WRITE,
            json!({ "scope": "workspace", "path": "out", "dataBase64": "" }),
            KwpError::denied("fs.write"),
        ),
        (
            METHOD_FS_LIST,
            json!({ "scope": "workspace", "path": "src" }),
            KwpError::denied("fs"),
        ),
        (
            METHOD_FS_STAT,
            json!({ "scope": "workspace", "path": "src/lib.rs" }),
            KwpError::denied("fs"),
        ),
        (
            METHOD_FS_REMOVE,
            json!({ "scope": "workspace", "path": "out" }),
            KwpError::denied("fs.remove"),
        ),
    ]
}

fn denied_service_worker_requests(invocation_id: &InvocationId) -> Vec<DeniedWorkerRequest> {
    vec![
        (METHOD_RUNTIME_QUERY, json!({}), KwpError::denied("runtime")),
        (
            METHOD_ARTIFACTS_RECORD,
            json!({ "artifacts": [] }),
            KwpError::denied("artifacts.write"),
        ),
        (
            METHOD_FINDINGS_CREATE,
            json!({ "findings": [] }),
            KwpError::denied("findings.create"),
        ),
        (
            METHOD_MCP_CALL,
            denied_mcp_request(invocation_id),
            KwpError::denied("mcp"),
        ),
        (
            METHOD_FUZZ_RUN,
            denied_fuzz_request(invocation_id),
            KwpError::denied("fuzz"),
        ),
        (METHOD_NET_FETCH, json!({}), KwpError::denied("net")),
        (
            METHOD_BUS_PUBLISH,
            json!({ "topic": "events.test" }),
            KwpError::denied("bus.produce"),
        ),
    ]
}

fn denied_mcp_request(invocation_id: &InvocationId) -> Value {
    serde_json::to_value(McpCallRequest {
        invocation_id: invocation_id.clone(),
        alias: "missing".to_string(),
        tool: "call".to_string(),
        arguments: Value::Null,
        limits: McpCallLimits::default(),
    })
    .unwrap()
}

fn denied_fuzz_request(invocation_id: &InvocationId) -> Value {
    serde_json::to_value(FuzzRunRequest {
        invocation_id: invocation_id.clone(),
        engine: FuzzEngine::CargoFuzz,
        target: FuzzTarget {
            language: "rust".to_string(),
            project_path: ".".to_string(),
            harness_path: "fuzz/fuzz_targets/main.rs".to_string(),
        },
        inputs: BTreeMap::new(),
        limits: FuzzLimits::default(),
        sandbox: FuzzSandbox::default(),
    })
    .unwrap()
}

#[test]
fn live_worker_privileged_denials_emit_the_characterized_errors_and_audit_events() {
    let target = tempfile::tempdir().unwrap();
    let workspace = crate::workspace::WorkspaceTarget::new(target.path()).unwrap();
    let config = crate::config::V2Config::default();
    let context = worker_policy_context(&config, &workspace);
    let module = worker_policy_module(target.path());
    let invocation_id = InvocationId("inv-worker-policy".to_string());
    let run_id = RunId("run-worker-policy".to_string());
    let audit_writer = worker_audit_writer(&context, &run_id).unwrap();
    let cost_ledger = worker_cost_ledger(&module, &context, &run_id).unwrap();
    let mut session = new_worker_host_session(
        &module,
        "worker-policy:run",
        &context,
        None,
        invocation_id.clone(),
        run_id.clone(),
        audit_writer,
        cost_ledger,
    );
    session.initializing = false;
    let requests = denied_worker_requests(&invocation_id);
    assert_live_worker_denials(&mut session, &requests);
    assert_worker_denial_audit(target.path(), &run_id, requests);
}

#[test]
fn live_worker_denies_workspace_control_paths_despite_a_read_grant() {
    let target = tempfile::tempdir().unwrap();

    let error = live_control_path_error(target.path(), workspace_read_grant());

    assert_eq!(error, KwpError::denied("fs.control_path"));
}

fn live_control_path_error(target: &Path, grant: Grant) -> KwpError {
    let workspace = crate::workspace::WorkspaceTarget::new(target).unwrap();
    let config = crate::config::V2Config::default();
    let context = worker_policy_context(&config, &workspace);
    let module = worker_policy_module_with_grant(target, grant);
    let invocation_id = InvocationId("inv-policy-parity".to_string());
    let run_id = RunId("run-policy-parity".to_string());
    let cost_ledger = worker_cost_ledger(&module, &context, &run_id).unwrap();
    let mut session = new_worker_host_session(
        &module,
        "worker-policy:run",
        &context,
        None,
        invocation_id.clone(),
        run_id,
        None,
        cost_ledger,
    );
    session.initializing = false;
    session
        .handle_worker_request(
            METHOD_FS_READ.to_string(),
            worker_request_params(
                &invocation_id,
                json!({
                    "scope": "workspace",
                    "path": ".kuzushi/v3/config.toml"
                }),
            ),
        )
        .unwrap_err()
}

fn workspace_read_grant() -> Grant {
    Grant {
        fs: vec![FsScopeGrant {
            scope: FsScope::Workspace,
            mode: FsMode::Ro,
            max_bytes: None,
            max_files: None,
        }],
        ..Grant::default()
    }
}

fn worker_policy_context<'a>(
    config: &'a crate::config::V2Config,
    workspace: &'a crate::workspace::WorkspaceTarget,
) -> crate::modules::ToolExecutionContext<'a> {
    crate::modules::ToolExecutionContext {
        config,
        workspace: Some(workspace),
        findings_store: None,
        trace: None,
        cancellation: None,
        authorization: crate::modules::ExecutionAuthorization::default(),
    }
}

fn worker_policy_module(target: &Path) -> VerifiedModule {
    worker_policy_module_with_grant(target, Grant::default())
}

fn worker_policy_module_with_grant(target: &Path, grant: Grant) -> VerifiedModule {
    VerifiedModule {
        module_id: ModuleId("worker-policy".to_string()),
        digest: Digest("sha256:worker-policy".to_string()),
        descriptor_hash: "sha256:descriptor".to_string(),
        module_root: target.to_path_buf(),
        entry: "worker.mjs".to_string(),
        tier: ExecutorTier::Node,
        grant: Arc::new(grant),
    }
}

fn assert_live_worker_denials(
    session: &mut WorkerHostSession<'_>,
    requests: &[DeniedWorkerRequest],
) {
    for (method, params, expected) in requests {
        assert_eq!(
            session
                .handle_worker_request((*method).to_string(), params.clone())
                .unwrap_err(),
            *expected,
            "unexpected live policy result for {method}"
        );
    }
}

fn assert_worker_denial_audit(target: &Path, run_id: &RunId, requests: Vec<DeniedWorkerRequest>) {
    let records = read_kwp_audit_log(target, &run_id.0).unwrap();
    assert_eq!(records.len(), requests.len());
    for (record, (method, _, expected)) in records.iter().zip(requests) {
        assert_eq!(record.event, broker_audit_event(method));
        assert_eq!(record.decision, AuditDecision::Deny);
        assert_eq!(record.detail["errorCode"], json!(expected.code()));
    }
}

#[test]
fn live_worker_runtime_budget_survives_sequential_session_drop() {
    let fixture = LiveWorkerCostFixture::new("sequential-worker-run", 0.01);

    {
        let invocation = InvocationId("first-worker-invocation".to_string());
        fixture.with_session(invocation.clone(), |session| {
            session
                .handle_worker_request(
                    METHOD_RUNTIME_QUERY.to_string(),
                    worker_runtime_request(&invocation),
                )
                .unwrap();
        });
    }
    let invocation = InvocationId("second-worker-invocation".to_string());
    fixture.with_session(invocation.clone(), |session| {
        assert_eq!(
            session
                .handle_worker_request(
                    METHOD_RUNTIME_QUERY.to_string(),
                    worker_runtime_request(&invocation),
                )
                .unwrap_err(),
            KwpError::RuntimeBudget
        );
    });
}

#[test]
fn unpriced_worker_success_stays_conservatively_charged_after_restart() {
    let fixture = LiveWorkerCostFixture::with_limit_and_cost("unpriced-worker-run", 0.25, 0.0);
    let first = InvocationId("unpriced-first".to_string());
    fixture.with_session(first.clone(), |session| {
        let response = session
            .handle_worker_request(
                METHOD_RUNTIME_QUERY.to_string(),
                worker_runtime_request(&first),
            )
            .unwrap();
        assert!(response.get("costUsd").is_none());
        assert!(response.get("costUsdReported").is_none());
        let output = session.attach_host_metrics(json!({"ok": true})).unwrap();
        assert_incomplete_worker_cost_output(&output, 0.0, 0.25);
    });

    let reopened = RunCostLedgerLease::acquire(fixture.target.path(), &fixture.run_id).unwrap();
    assert_eq!(reopened.run_cost().unwrap(), 0.25);
    drop(reopened);
    let second = InvocationId("unpriced-second".to_string());
    fixture.with_session(second.clone(), |session| {
        assert_eq!(
            session
                .handle_worker_request(
                    METHOD_RUNTIME_QUERY.to_string(),
                    worker_runtime_request(&second),
                )
                .unwrap_err(),
            KwpError::RuntimeBudget
        );
    });
}

#[test]
fn worker_provider_error_and_invalid_cost_retain_conservative_charge() {
    for (label, cost, reported, provider_error) in [
        ("provider-error", 0.0, false, true),
        ("invalid-cost", f64::NAN, true, false),
    ] {
        let fixture = LiveWorkerCostFixture::with_runtime_outcome(
            &format!("worker-{label}"),
            0.25,
            cost,
            reported,
            provider_error,
        );
        let invocation = InvocationId(format!("{label}-invocation"));

        fixture.with_session(invocation.clone(), |session| {
            let result = session.handle_worker_request(
                METHOD_RUNTIME_QUERY.to_string(),
                worker_runtime_request(&invocation),
            );
            assert!(result.is_err());
            let output = session.attach_host_metrics(json!({"ok": false})).unwrap();
            assert_incomplete_worker_cost_output(&output, 0.0, 0.25);
            session.record_invocation_end(&result).unwrap();
        });
        assert_incomplete_worker_cost_audit(fixture.target.path(), &fixture.run_id, 0.0, 0.25);
        let reopened = RunCostLedgerLease::acquire(fixture.target.path(), &fixture.run_id).unwrap();
        assert_eq!(reopened.run_cost().unwrap(), 0.25);
    }
}

#[test]
fn worker_provider_overrun_is_charged_before_budget_denial() {
    let fixture =
        LiveWorkerCostFixture::with_runtime_outcome("worker-overrun", 0.25, 0.5, true, false);
    let invocation = InvocationId("overrun-invocation".to_string());

    fixture.with_session(invocation.clone(), |session| {
        assert_eq!(
            session
                .handle_worker_request(
                    METHOD_RUNTIME_QUERY.to_string(),
                    worker_runtime_request(&invocation),
                )
                .unwrap_err(),
            KwpError::RuntimeBudget
        );
    });
    let reopened = RunCostLedgerLease::acquire(fixture.target.path(), &fixture.run_id).unwrap();
    assert_eq!(reopened.run_cost().unwrap(), 0.5);
}

#[test]
fn worker_reported_zero_is_exact_and_sequential_output_is_invocation_scoped() {
    let zero =
        LiveWorkerCostFixture::with_runtime_outcome("worker-exact-zero", 0.25, 0.0, true, false);
    let zero_invocation = InvocationId("exact-zero".to_string());
    let zero_output = zero.run_and_record_invocation(&zero_invocation);
    assert_worker_cost_output(&zero_output, 0.0);

    let sequential = LiveWorkerCostFixture::with_runtime_outcome(
        "worker-sequential-output",
        0.3,
        0.1,
        true,
        false,
    );
    let first = sequential.run_and_record_invocation(&InvocationId("first".to_string()));
    let second = sequential.run_and_record_invocation(&InvocationId("second".to_string()));

    assert_eq!(first.pointer("/data/costUsd"), Some(&json!(0.1)));
    assert_eq!(second.pointer("/data/costUsd"), Some(&json!(0.1)));
    assert_eq!(second.pointer("/data/kwp/runCostUsd"), Some(&json!(0.2)));
}

#[test]
fn paid_scalar_worker_result_is_normalized_before_cost_attachment() {
    let fixture = LiveWorkerCostFixture::new("worker-scalar-output", 0.25);
    let invocation = InvocationId("scalar-output".to_string());

    let output = fixture.with_session(invocation.clone(), |session| {
        session
            .handle_worker_request(
                METHOD_RUNTIME_QUERY.to_string(),
                worker_runtime_request(&invocation),
            )
            .unwrap();
        session.attach_host_metrics(json!("worker value")).unwrap()
    });

    assert_eq!(output.pointer("/data/result"), Some(&json!("worker value")));
    assert_eq!(output.get("ok"), Some(&json!(true)));
    assert_eq!(output.get("status"), Some(&json!("completed")));
    assert_worker_cost_output(&output, 0.25);
}

#[test]
fn invalid_worker_request_fails_before_cost_reservation() {
    let fixture = LiveWorkerCostFixture::new("worker-invalid-request", 0.25);
    let invocation = InvocationId("invalid-request-invocation".to_string());
    let params = worker_request_params(
        &invocation,
        json!({ "request": { "prompt": "inspect", "maxOutputTokens": 0 } }),
    );

    fixture.with_session(invocation.clone(), |session| {
        assert!(matches!(
            session.handle_worker_request(METHOD_RUNTIME_QUERY.to_string(), params),
            Err(KwpError::QuotaExceeded(_))
        ));
    });
    fixture.with_runtime_session(invocation.clone(), None, |session| {
        assert_eq!(
            session
                .handle_worker_request(
                    METHOD_RUNTIME_QUERY.to_string(),
                    worker_runtime_request(&invocation),
                )
                .unwrap_err(),
            KwpError::denied("runtime.unavailable")
        );
    });
    let ledger = RunCostLedgerLease::acquire(fixture.target.path(), &fixture.run_id).unwrap();
    assert_eq!(ledger.run_cost().unwrap(), 0.0);
}

#[test]
fn worker_cost_receipt_drives_audit_and_run_summary_without_double_counting() {
    let fixture = LiveWorkerCostFixture::new("worker-cost-receipt", 0.25);
    let record = crate::run_artifacts::ToolRunRecord::new(
        fixture.target.path(),
        &fixture.run_id.0,
        "tool",
        "worker-policy:run",
    );
    crate::run_artifacts::try_record_tool_run_started_with_reproducibility(
        record,
        &json!({}),
        None,
        None,
        Vec::new(),
    )
    .unwrap();
    let invocation = InvocationId("receipt-invocation".to_string());
    let output = fixture.run_and_record_invocation(&invocation);

    crate::run_artifacts::try_record_tool_run_complete(record, &output).unwrap();

    assert_worker_cost_output(&output, 0.25);
    assert_worker_cost_audit(fixture.target.path(), &fixture.run_id, 0.25);
    let summary =
        crate::run_artifacts::load_run_summary(fixture.target.path(), &fixture.run_id.0).unwrap();
    assert_eq!(summary.cost_usd, Some(0.25));
    let reopened = RunCostLedgerLease::acquire(fixture.target.path(), &fixture.run_id).unwrap();
    assert_eq!(reopened.run_cost().unwrap(), 0.25);
}

struct LiveWorkerCostFixture {
    target: tempfile::TempDir,
    workspace: crate::workspace::WorkspaceTarget,
    config: crate::config::V2Config,
    module: VerifiedModule,
    runtime: FixedCostAgentRuntime,
    run_id: RunId,
}

impl LiveWorkerCostFixture {
    fn new(run_id: &str, cost_usd: f64) -> Self {
        Self::with_limit_and_cost(run_id, cost_usd, cost_usd)
    }

    fn with_limit_and_cost(run_id: &str, limit: f64, cost_usd: f64) -> Self {
        Self::with_runtime_outcome(run_id, limit, cost_usd, cost_usd != 0.0, false)
    }

    fn with_runtime_outcome(
        run_id: &str,
        limit: f64,
        cost_usd: f64,
        cost_usd_reported: bool,
        provider_error: bool,
    ) -> Self {
        let target = tempfile::tempdir().unwrap();
        let workspace = crate::workspace::WorkspaceTarget::new(target.path()).unwrap();
        let mut config = crate::config::V2Config::default();
        config.model = Some("test:fixed-cost".to_string());
        let module = worker_runtime_module(target.path(), limit);
        Self {
            target,
            workspace,
            config,
            module,
            runtime: FixedCostAgentRuntime {
                cost_usd,
                cost_usd_reported,
                provider_error,
            },
            run_id: RunId(run_id.to_string()),
        }
    }

    fn with_session<T>(
        &self,
        invocation_id: InvocationId,
        operation: impl FnOnce(&mut WorkerHostSession<'_>) -> T,
    ) -> T {
        self.with_runtime_session(invocation_id, Some(&self.runtime), operation)
    }

    fn with_runtime_session<T>(
        &self,
        invocation_id: InvocationId,
        runtime: Option<&dyn crate::runtime::AgentRuntime>,
        operation: impl FnOnce(&mut WorkerHostSession<'_>) -> T,
    ) -> T {
        let context = crate::modules::ToolExecutionContext {
            config: &self.config,
            workspace: Some(&self.workspace),
            findings_store: None,
            trace: None,
            cancellation: None,
            authorization: crate::modules::ExecutionAuthorization::default(),
        };
        let audit_writer = worker_audit_writer(&context, &self.run_id).unwrap();
        let cost_ledger = worker_cost_ledger(&self.module, &context, &self.run_id).unwrap();
        let mut session = new_worker_host_session(
            &self.module,
            "worker-policy:run",
            &context,
            runtime,
            invocation_id,
            self.run_id.clone(),
            audit_writer,
            cost_ledger,
        );
        session.initializing = false;
        operation(&mut session)
    }

    fn run_and_record_invocation(&self, invocation: &InvocationId) -> Value {
        self.with_session(invocation.clone(), |session| {
            session
                .handle_worker_request(
                    METHOD_RUNTIME_QUERY.to_string(),
                    worker_runtime_request(invocation),
                )
                .unwrap();
            let output = session
                .attach_host_metrics(json!({
                    "ok": true,
                    "status": "completed",
                    "costUsd": 999.0,
                    "data": { "costUsd": 999.0 }
                }))
                .unwrap();
            session.record_invocation_end(&Ok(output.clone())).unwrap();
            output
        })
    }
}

fn worker_runtime_module(target: &Path, limit: f64) -> VerifiedModule {
    let mut module = worker_policy_module(target);
    module.grant = runtime_cost_grant(limit);
    module
}

fn runtime_cost_grant(limit: f64) -> Arc<Grant> {
    Arc::new(Grant {
        runtime: Some(RuntimeGrant {
            max_cost_usd_per_invocation: limit,
            max_cost_usd_per_run: limit,
            models: Some(vec!["test:fixed-cost".to_string()]),
        }),
        ..Grant::default()
    })
}

fn worker_runtime_request(invocation: &InvocationId) -> Value {
    worker_request_params(
        invocation,
        json!({ "request": { "prompt": "inspect this" } }),
    )
}

fn assert_worker_cost_output(output: &Value, expected: f64) {
    assert_eq!(output.get("costUsd"), Some(&json!(expected)));
    assert_eq!(output.pointer("/data/costUsd"), Some(&json!(expected)));
    assert_eq!(
        output.pointer("/data/kwp/runtimeCostUsd"),
        Some(&json!(expected))
    );
    assert_eq!(
        output.pointer("/data/kwp/runtimeObservedCostUsd"),
        Some(&json!(expected))
    );
    assert_eq!(
        output.pointer("/data/kwp/runtimeCostUsdExact"),
        Some(&json!(true))
    );
    assert_eq!(
        output.pointer("/data/kwp/runtimeUnresolvedReservedUsd"),
        Some(&json!(0.0))
    );
    assert_eq!(
        output.pointer("/data/kwp/runtimeBudgetChargedUsd"),
        Some(&json!(expected))
    );
    assert_eq!(
        output.pointer("/data/kwp/runCostUsd"),
        Some(&json!(expected))
    );
}

fn assert_incomplete_worker_cost_output(output: &Value, observed: f64, charged: f64) {
    assert!(output.pointer("/data/costUsd").is_none());
    assert_eq!(
        output.pointer("/data/observedCostUsd"),
        Some(&json!(observed))
    );
    assert_eq!(
        output.pointer("/data/providerSpendUnresolved"),
        Some(&json!(true))
    );
    assert_eq!(output.get("observedCostUsd"), Some(&json!(observed)));
    assert_eq!(output.get("providerSpendUnresolved"), Some(&json!(true)));
    assert_eq!(
        output.pointer("/data/kwp/runtimeBudgetChargedUsd"),
        Some(&json!(charged))
    );
    assert!(output.pointer("/data/kwp/runtimeCostUsd").is_none());
}

fn assert_worker_cost_audit(target: &Path, run_id: &RunId, expected: f64) {
    let records = read_kwp_audit_log(target, &run_id.0).unwrap();
    let end = records
        .iter()
        .find(|record| record.event == "invocation.end")
        .unwrap();
    assert_eq!(end.detail["runtimeCostUsd"], json!(expected));
    assert_eq!(end.detail["runCostUsd"], json!(expected));
    assert_eq!(end.detail["runtimeObservedCostUsd"], json!(expected));
    assert_eq!(end.detail["runtimeCostUsdExact"], json!(true));
    assert_eq!(end.detail["runtimeUnresolvedReservedUsd"], json!(0.0));
    assert_eq!(end.detail["runtimeBudgetChargedUsd"], json!(expected));
    assert_eq!(end.detail["runObservedCostUsd"], json!(expected));
    assert_eq!(end.detail["runCostUsdExact"], json!(true));
    assert_eq!(end.detail["runUnresolvedReservedUsd"], json!(0.0));
    assert_eq!(end.detail["runBudgetChargedUsd"], json!(expected));
}

fn assert_incomplete_worker_cost_audit(target: &Path, run_id: &RunId, observed: f64, charged: f64) {
    let records = read_kwp_audit_log(target, &run_id.0).unwrap();
    let end = records
        .iter()
        .find(|record| record.event == "invocation.end")
        .unwrap();
    assert_eq!(end.detail["runtimeObservedCostUsd"], json!(observed));
    assert_eq!(end.detail["runtimeCostUsdExact"], json!(false));
    assert_eq!(
        end.detail["runtimeUnresolvedReservedUsd"],
        json!(charged - observed)
    );
    assert_eq!(end.detail["runtimeBudgetChargedUsd"], json!(charged));
    assert!(end.detail.get("runtimeCostUsd").is_none());
}

fn mcp_tool(name: &str) -> McpToolDescriptor {
    McpToolDescriptor {
        name: name.to_string(),
        description: name.to_string(),
        input_schema: json!({ "type": "object" }),
        output_schema: None,
    }
}

fn mcp_grant(tools: &[&str]) -> Grant {
    Grant {
        mcp: vec![McpGrant {
            alias: "symcc".to_string(),
            tools: tools.iter().map(|tool| (*tool).to_string()).collect(),
            mode: McpGrantMode::Dedicated,
            max_calls_per_invocation: None,
            max_cpu_seconds_per_invocation: None,
            max_bytes_per_invocation: None,
            max_artifacts_bytes_per_invocation: None,
            workspace: McpWorkspaceMode::ReadWrite,
        }],
        ..Grant::default()
    }
}

fn mcp_request(module: &str, tool: &str) -> McpCallRequest {
    McpCallRequest {
        invocation_id: InvocationId(format!("inv_{module}")),
        alias: "symcc".to_string(),
        tool: tool.to_string(),
        arguments: json!({}),
        limits: McpCallLimits::default(),
    }
}

fn approved_entry() -> LockfileEntry {
    LockfileEntry {
        module_id: ModuleId("agentic-fuzz".to_string()),
        digest: Digest("sha256:abc".to_string()),
        version: "1.0.0".to_string(),
        descriptor_hash: "sha256:descriptor".to_string(),
        grant: Grant::default(),
        signature_chain: Vec::new(),
        revoked: false,
    }
}

fn lockfile_with(entry: LockfileEntry) -> KuzushiLockfile {
    let mut lockfile = KuzushiLockfile::default();
    lockfile.approve(entry).unwrap();
    lockfile
}

#[test]
fn lockfile_round_trips_json_and_validates_digest_keys() {
    let mut lockfile = lockfile_with(approved_entry());
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("kuzushi.lock");

    lockfile.write_json(&path).unwrap();
    let read = KuzushiLockfile::read_json(&path).unwrap();

    assert_eq!(read, lockfile);

    lockfile.modules.get_mut("sha256:abc").unwrap().revoked = true;
    lockfile.write_json(&path).unwrap();
    let replaced = KuzushiLockfile::read_json(&path).unwrap();
    let temp_files = fs::read_dir(temp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
        .collect::<Vec<_>>();

    assert_eq!(replaced, lockfile);
    assert!(temp_files.is_empty(), "atomic write left temp siblings");
}

#[test]
fn lockfile_rejects_digest_key_mismatch() {
    let mut lockfile = KuzushiLockfile::default();
    lockfile
        .modules
        .insert("sha256:wrong".to_string(), approved_entry());

    let error = lockfile
        .write_json(tempfile::NamedTempFile::new().unwrap().path())
        .unwrap_err();

    assert_eq!(
        error,
        TrustError::LockfileDigestKeyMismatch {
            key: "sha256:wrong".to_string(),
            entry_digest: "sha256:abc".to_string(),
        }
    );
}

#[test]
fn grant_rejects_misspelled_capability_fields() {
    let top_level = serde_json::from_value::<Grant>(json!({
        "artifact": { "write": true }
    }))
    .unwrap_err();
    let nested = serde_json::from_value::<Grant>(json!({
        "mcp": [{
            "alias": "symcc",
            "tools": ["compile"],
            "mode": "shared",
            "workspace": "scratch-only",
            "maxCallsPerInvocaton": 1
        }]
    }))
    .unwrap_err();

    assert!(top_level.to_string().contains("artifact"));
    assert!(nested.to_string().contains("maxCallsPerInvocaton"));
}

#[test]
fn grant_and_lockfile_use_schema_facing_json_names() {
    let mut entry = approved_entry();
    entry.grant.exec = Some(vec![ExecGrant {
        bin: "tool".to_string(),
        argv_allow: vec!["--version".to_string()],
    }]);

    let grant = serde_json::to_value(&entry.grant).unwrap();
    let entry = serde_json::to_value(&entry).unwrap();

    assert_eq!(
        grant.pointer("/exec/0/argvAllow"),
        Some(&json!(["--version"]))
    );
    assert_eq!(grant["initCapabilities"], json!("fs-read"));
    assert_eq!(entry["moduleId"], json!("agentic-fuzz"));
    assert_eq!(entry["descriptorHash"], json!("sha256:descriptor"));
    assert!(entry.get("signatureChain").is_some());
}

#[test]
fn default_grant_omits_optional_capabilities_in_json() {
    let value = serde_json::to_value(Grant::default()).unwrap();
    let object = value.as_object().unwrap();

    for field in ["net", "runtime", "findings", "artifacts", "fuzz", "exec"] {
        assert!(
            !object.contains_key(field),
            "unexpected optional field {field}: {value}"
        );
    }
    assert_eq!(
        serde_json::from_value::<Grant>(value).unwrap(),
        Grant::default()
    );
}

#[test]
fn grant_rejects_unsupported_input_write_and_broker_modes() {
    let input_write = Grant {
        fs: vec![FsScopeGrant {
            scope: FsScope::Input,
            mode: FsMode::Rw,
            max_bytes: None,
            max_files: None,
        }],
        ..Grant::default()
    };
    let mut shared_mcp = mcp_grant(&["compile"]);
    shared_mcp.mcp[0].mode = McpGrantMode::Shared;

    assert!(matches!(
        input_write.validate(),
        Err(TrustError::LockfileInvalid(_))
    ));
    assert!(matches!(
        shared_mcp.validate(),
        Err(TrustError::LockfileInvalid(_))
    ));
    assert!(!input_write.allows_fs_write(FsScope::Input));
}

#[test]
fn grant_rejects_non_finite_and_negative_runtime_budgets() {
    for invalid in [f64::NAN, f64::INFINITY, -0.01] {
        let grant = Grant {
            runtime: Some(RuntimeGrant {
                max_cost_usd_per_invocation: invalid,
                max_cost_usd_per_run: 1.0,
                models: None,
            }),
            ..Grant::default()
        };
        assert!(matches!(
            grant.validate(),
            Err(TrustError::LockfileInvalid(_))
        ));
    }
    let invalid_run = Grant {
        runtime: Some(RuntimeGrant {
            max_cost_usd_per_invocation: 1.0,
            max_cost_usd_per_run: f64::NEG_INFINITY,
            models: None,
        }),
        ..Grant::default()
    };
    assert!(matches!(
        invalid_run.validate(),
        Err(TrustError::LockfileInvalid(_))
    ));
}

#[test]
fn configured_signature_verifier_accepts_trusted_ed25519_chain() {
    let mut entry = approved_entry();
    sign_entry(&mut entry);
    let verifier = ConfiguredSignatureVerifier::new(vec![signature_trust_key()]);

    verifier.verify_lockfile_entry(&entry).unwrap();
}

#[test]
fn configured_signature_verifier_rejects_tampered_signature_payload() {
    let mut entry = approved_entry();
    sign_entry(&mut entry);
    entry.descriptor_hash = "sha256:tampered".to_string();
    let verifier = ConfiguredSignatureVerifier::new(vec![signature_trust_key()]);

    let error = verifier.verify_lockfile_entry(&entry).unwrap_err();

    assert_eq!(error, SignatureVerificationError::InvalidSignature);
}

#[test]
fn configured_signature_verifier_rejects_grant_widening_after_signing() {
    let mut entry = approved_entry();
    sign_entry(&mut entry);
    entry.grant.artifacts = Some(ArtifactsGrant {
        write: true,
        max_bytes_per_invocation: Some(1024),
    });
    let verifier = ConfiguredSignatureVerifier::new(vec![signature_trust_key()]);

    let error = verifier.verify_lockfile_entry(&entry).unwrap_err();

    assert_eq!(error, SignatureVerificationError::InvalidSignature);
}

#[test]
fn configured_signature_verifier_requires_trusted_key() {
    let mut entry = approved_entry();
    sign_entry(&mut entry);
    let verifier = ConfiguredSignatureVerifier::default();

    let error = verifier.verify_lockfile_entry(&entry).unwrap_err();

    assert_eq!(error, SignatureVerificationError::MissingTrustedKeys);
}

fn sign_entry(entry: &mut LockfileEntry) {
    let payload = signature_payload_bytes(entry).unwrap();
    let signature = signing_key().sign(&payload);
    entry.signature_chain = vec![format!(
        "ed25519:v1:test-author:{}",
        BASE64.encode(signature.to_bytes())
    )];
}

fn signature_trust_key() -> SignatureTrustKey {
    SignatureTrustKey {
        key_id: "test-author".to_string(),
        algorithm: SignatureAlgorithm::Ed25519,
        public_key: BASE64.encode(signing_key().verifying_key().as_bytes()),
    }
}

fn signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7; 32])
}

#[test]
fn sha256_digest_uses_sha256_prefix() {
    assert_eq!(
        sha256_digest(b"abc"),
        Digest(
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string()
        )
    );
}

#[test]
fn kwp_audit_log_integrity_detects_hash_tampering() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("kwp-audit.jsonl");
    let first = append_kwp_audit_log_record(&path, audit_body(None, "invocation.start")).unwrap();
    append_kwp_audit_log_record(&path, audit_body(Some(first.hash), "fs.write")).unwrap();
    let mut records = read_kwp_audit_log_path(&path).unwrap();

    let clean = kwp_audit_log_integrity(&records).unwrap();
    assert!(clean.ok, "{clean:?}");

    records[1].event = "net.fetch".to_string();
    let tampered = kwp_audit_log_integrity(&records).unwrap();

    assert!(!tampered.ok, "{tampered:?}");
    assert!(tampered.errors.iter().any(|error| error.field == "hash"));
}

#[test]
fn anchored_audit_log_detects_deletion() {
    let tmp = tempfile::tempdir().unwrap();
    let path = writable_kwp_run_artifact_path(tmp.path(), "run-audit", "kwp-audit.jsonl").unwrap();
    let anchor =
        writable_kwp_run_artifact_path(tmp.path(), "run-audit", KWP_AUDIT_ANCHOR_FILE).unwrap();
    let record = append_kwp_audit_log_record(&path, audit_body(None, "invocation.start")).unwrap();
    write_kwp_audit_anchor(&anchor, 1, record.hash).unwrap();

    assert_eq!(
        read_kwp_audit_log(tmp.path(), "run-audit").unwrap().len(),
        1
    );
    fs::remove_file(path).unwrap();
    let error = read_kwp_audit_log(tmp.path(), "run-audit").unwrap_err();

    assert!(matches!(error, KwpError::Internal(message) if message.contains("missing")));
}

#[test]
fn anchored_audit_log_detects_truncation() {
    let tmp = tempfile::tempdir().unwrap();
    let path = writable_kwp_run_artifact_path(tmp.path(), "run-audit", "kwp-audit.jsonl").unwrap();
    let anchor =
        writable_kwp_run_artifact_path(tmp.path(), "run-audit", KWP_AUDIT_ANCHOR_FILE).unwrap();
    let first = append_kwp_audit_log_record(&path, audit_body(None, "invocation.start")).unwrap();
    let second =
        append_kwp_audit_log_record(&path, audit_body(Some(first.hash), "invocation.end")).unwrap();
    write_kwp_audit_anchor(&anchor, 2, second.hash).unwrap();
    let first_line = fs::read_to_string(&path)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_string();
    fs::write(&path, format!("{first_line}\n")).unwrap();

    let error = read_kwp_audit_log(tmp.path(), "run-audit").unwrap_err();

    assert!(matches!(error, KwpError::Internal(message) if message.contains("anchor")));
}

#[cfg(unix)]
#[test]
fn audit_paths_reject_symlinked_run_directories() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let initial =
        writable_kwp_run_artifact_path(tmp.path(), "run-audit", "kwp-audit.jsonl").unwrap();
    let run_dir = initial.parent().unwrap();
    fs::remove_dir(run_dir).unwrap();
    symlink(outside.path(), run_dir).unwrap();

    let error =
        writable_kwp_run_artifact_path(tmp.path(), "run-audit", "kwp-audit.jsonl").unwrap_err();

    assert!(matches!(error, KwpError::Internal(message) if message.contains("symlink")));
}

fn audit_body(prev: Option<String>, event: &str) -> KwpAuditLogBody {
    KwpAuditLogBody {
        ts_ms: 1,
        run_id: RunId("run-audit".to_string()),
        invocation_id: InvocationId("inv-audit".to_string()),
        module_id: ModuleId("audit-module".to_string()),
        digest: Digest("sha256:audit".to_string()),
        event: event.to_string(),
        decision: AuditDecision::Allow,
        detail: Value::Null,
        prev,
    }
}

#[test]
fn kwp_bus_log_appends_host_stamped_events() {
    let tmp = tempfile::tempdir().unwrap();
    let path = kwp_bus_log_path(tmp.path(), "run-bus");

    append_kwp_bus_event(&path, bus_event("topic.allowed", json!({ "ok": true }))).unwrap();

    let events = read_kwp_bus_log(tmp.path(), "run-bus").unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].run_id, RunId("run-bus".to_string()));
    assert_eq!(events[0].invocation_id, InvocationId("inv-bus".to_string()));
    assert_eq!(events[0].module_id, ModuleId("bus-module".to_string()));
    assert_eq!(events[0].digest, Digest("sha256:bus".to_string()));
    assert_eq!(events[0].topic, "topic.allowed");
    assert_eq!(events[0].payload, json!({ "ok": true }));
}

#[test]
fn kwp_bus_log_rejects_non_file_target() {
    let tmp = tempfile::tempdir().unwrap();
    let path = kwp_bus_log_path(tmp.path(), "run-bus");
    fs::create_dir_all(&path).unwrap();

    let error = append_kwp_bus_event(&path, bus_event("topic.allowed", Value::Null)).unwrap_err();

    assert!(
        matches!(error, KwpError::Internal(message) if message.contains("target is not a file"))
    );
}

#[test]
fn concurrent_bus_appends_are_complete_and_run_isolated() {
    let tmp = tempfile::tempdir().unwrap();
    let same_path = Arc::new(kwp_bus_log_path(tmp.path(), "run-bus"));
    let writers = (0..4)
        .map(|writer| {
            let path = Arc::clone(&same_path);
            thread::spawn(move || {
                for event in 0..10 {
                    append_kwp_bus_event(
                        &path,
                        bus_event(&format!("topic.{writer}.{event}"), Value::Null),
                    )
                    .unwrap();
                }
            })
        })
        .collect::<Vec<_>>();
    for writer in writers {
        writer.join().unwrap();
    }

    let events = read_kwp_bus_log(tmp.path(), "run-bus").unwrap();
    assert_eq!(events.len(), 40);
    assert!(events.iter().all(|event| event.run_id.0 == "run-bus"));

    let other_path = kwp_bus_log_path(tmp.path(), "run-other");
    let mut other = bus_event("topic.other", Value::Null);
    other.run_id = RunId("run-other".to_string());
    append_kwp_bus_event(&other_path, other).unwrap();
    assert_eq!(read_kwp_bus_log(tmp.path(), "run-other").unwrap().len(), 1);
    assert_eq!(read_kwp_bus_log(tmp.path(), "run-bus").unwrap().len(), 40);
}

#[test]
fn oversized_audit_and_bus_files_fail_from_metadata_with_stable_quotas() {
    let tmp = tempfile::tempdir().unwrap();
    let audit = tmp.path().join("audit.jsonl");
    fs::File::create(&audit)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        read_kwp_audit_log_path(&audit).unwrap_err(),
        KwpError::quota("audit.log.bytes")
    );

    let bus = writable_kwp_run_artifact_path(tmp.path(), "run-bus", "kwp-bus.jsonl").unwrap();
    fs::File::create(&bus)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        read_kwp_bus_log(tmp.path(), "run-bus").unwrap_err(),
        KwpError::quota("bus.log.bytes")
    );
}

#[test]
fn oversized_audit_record_is_refused_before_append() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("kwp-audit.jsonl");
    let mut body = audit_body(None, "oversized");
    body.detail = Value::String("x".repeat(64 * 1024));

    assert_eq!(
        append_kwp_audit_log_record(&path, body).unwrap_err(),
        KwpError::quota("audit.log.line.bytes")
    );
    assert!(!path.exists());
}

fn bus_event(topic: &str, payload: Value) -> KwpBusEvent {
    KwpBusEvent {
        ts_ms: 1,
        run_id: RunId("run-bus".to_string()),
        invocation_id: InvocationId("inv-bus".to_string()),
        module_id: ModuleId("bus-module".to_string()),
        digest: Digest("sha256:bus".to_string()),
        topic: topic.to_string(),
        payload,
    }
}

#[test]
fn net_fetch_rejects_metadata_ip_even_when_allowlisted() {
    let grant = net_grant(&["169.254.169.254:443"]);
    let request = net_request("https://169.254.169.254/latest/meta-data");

    let error = validate_net_fetch_request(&grant, request).unwrap_err();

    assert_eq!(error, KwpError::denied("net.ssr.host"));
}

#[test]
fn net_fetch_rejects_private_ip_even_when_allowlisted() {
    let grant = net_grant(&["10.0.0.1:443"]);
    let request = net_request("https://10.0.0.1/private");

    let error = validate_net_fetch_request(&grant, request).unwrap_err();

    assert_eq!(error, KwpError::denied("net.ssr.ip"));
}

#[test]
fn net_fetch_rejects_localhost_names() {
    let grant = net_grant(&["localhost:443"]);
    let request = net_request("https://localhost/");

    let error = validate_net_fetch_request(&grant, request).unwrap_err();

    assert_eq!(error, KwpError::denied("net.ssr.host"));
}

#[test]
fn net_fetch_rejects_unapproved_named_credential() {
    let grant = net_grant(&["93.184.216.34:443"]);
    let request = NetFetchRequest {
        credential_name: Some("prod".to_string()),
        ..net_request("https://93.184.216.34/")
    };

    let error = validate_net_fetch_request(&grant, request).unwrap_err();

    assert_eq!(error, KwpError::denied("net.credential"));
}

#[test]
fn net_fetch_strips_worker_supplied_secret_headers() {
    let grant = net_grant(&["93.184.216.34:443"]);
    let mut request = net_request("https://93.184.216.34/");
    request
        .headers
        .insert("Authorization".to_string(), "Bearer stolen".to_string());
    request
        .headers
        .insert("Cookie".to_string(), "sid=secret".to_string());
    request
        .headers
        .insert("X-Forwarded-For".to_string(), "127.0.0.1".to_string());
    request
        .headers
        .insert("Accept".to_string(), "application/json".to_string());

    let checked = validate_net_fetch_request(&grant, request).unwrap();

    assert_eq!(checked.request.headers.len(), 1);
    assert_eq!(
        checked.request.headers.get("Accept").map(String::as_str),
        Some("application/json")
    );
}

#[test]
fn net_fetch_carries_the_validated_endpoint_into_transport() {
    let grant = net_grant(&["93.184.216.34:443"]);
    let checked =
        validate_net_fetch_request(&grant, net_request("https://93.184.216.34/resource")).unwrap();

    assert_eq!(checked.endpoint.host, "93.184.216.34");
    assert_eq!(checked.pinned_addr, "93.184.216.34:443".parse().unwrap());
}

#[test]
fn net_fetch_rejects_mixed_public_and_private_dns_results() {
    let addresses = vec![
        "93.184.216.34:443".parse().unwrap(),
        "10.0.0.1:443".parse().unwrap(),
    ];

    let error = validated_public_socket(addresses).unwrap_err();

    assert_eq!(error, KwpError::denied("net.ssr.ip"));
}

#[test]
fn wildcard_host_patterns_require_a_subdomain_boundary() {
    let pattern = HostPattern("*.example.com:443".to_string());

    assert!(pattern.matches("api.example.com", 443));
    assert!(pattern.matches("deep.api.example.com", 443));
    assert!(!pattern.matches("example.com", 443));
    assert!(!pattern.matches("notexample.com", 443));
    assert!(!pattern.matches("api.example.com", 80));
}

#[test]
fn net_meter_enforces_cumulative_byte_budget() {
    let mut grant = net_grant(&["93.184.216.34:443"]);
    grant.max_bytes_per_invocation = Some(8);
    let mut meter = NetAccessMeter::default();
    let mut request = net_request("https://93.184.216.34/");
    request.body_base64 = Some(BASE64.encode(b"abc"));
    let result = NetFetchResult {
        status: 200,
        headers: BTreeMap::new(),
        body_base64: Some(BASE64.encode(b"de")),
        artifact: None,
    };

    let remaining = reserve_net_request_in_meter(&mut meter, &grant, &request).unwrap();
    reserve_net_response_in_meter(&mut meter, &grant, &result).unwrap();
    request.body_base64 = Some(BASE64.encode(b"fghi"));
    let error = reserve_net_request_in_meter(&mut meter, &grant, &request).unwrap_err();

    assert_eq!(remaining, Some(5));
    assert_eq!(error, KwpError::quota("net.bytes"));
}

#[test]
fn net_meter_enforces_cumulative_request_budget() {
    let mut grant = net_grant(&["93.184.216.34:443"]);
    grant.max_requests_per_invocation = Some(1);
    let mut meter = NetAccessMeter::default();
    let request = net_request("https://93.184.216.34/");

    reserve_net_request_in_meter(&mut meter, &grant, &request).unwrap();
    let error = reserve_net_request_in_meter(&mut meter, &grant, &request).unwrap_err();

    assert_eq!(error, KwpError::quota("net.requests"));
}

#[test]
fn net_response_body_reader_enforces_response_byte_limit() {
    let body =
        read_net_response_body(std::io::Cursor::new(b"abcdef".to_vec()), Some(3)).unwrap_err();

    assert_eq!(body, KwpError::quota("net.bytes"));
}

#[test]
fn net_response_body_reader_allows_body_at_limit() {
    let body = read_net_response_body(std::io::Cursor::new(b"abc".to_vec()), Some(3)).unwrap();

    assert_eq!(body, b"abc");
}

#[test]
fn net_response_without_grant_limit_uses_absolute_host_cap() {
    assert_eq!(
        effective_net_response_limit(None),
        KWP_MAX_NETWORK_RESPONSE_BYTES
    );
    assert_eq!(effective_net_response_limit(Some(128)), 128);
    assert_eq!(
        effective_net_response_limit(Some(KWP_MAX_NETWORK_RESPONSE_BYTES + 1)),
        KWP_MAX_NETWORK_RESPONSE_BYTES
    );
}

#[test]
fn net_response_artifact_spill_writes_and_hashes_body() {
    let tmp = tempfile::tempdir().unwrap();
    let grant = ArtifactsGrant {
        write: true,
        max_bytes_per_invocation: Some(64),
    };
    let headers = BTreeMap::from([("content-type".to_string(), "text/plain".to_string())]);
    let mut total_bytes = 0;

    let artifact = spill_net_response_artifact(
        tmp.path(),
        &grant,
        &mut total_bytes,
        NetResponseArtifactRequest {
            path: "net/response.txt".to_string(),
            media_type: None,
        },
        &headers,
        b"brokered response",
    )
    .unwrap();

    assert_eq!(artifact.path, "net/response.txt");
    assert_eq!(artifact.media_type, "text/plain");
    assert_eq!(
        fs::read(tmp.path().join("net/response.txt")).unwrap(),
        b"brokered response"
    );
    assert_eq!(artifact.sha256, Some(sha256_digest(b"brokered response").0));
    assert_eq!(total_bytes, b"brokered response".len() as u64);
}

#[test]
fn net_response_artifact_spill_denies_escape_and_quota() {
    let tmp = tempfile::tempdir().unwrap();
    let grant = ArtifactsGrant {
        write: true,
        max_bytes_per_invocation: Some(3),
    };
    let headers = BTreeMap::new();
    let mut total_bytes = 0;

    let escape = spill_net_response_artifact(
        tmp.path(),
        &grant,
        &mut total_bytes,
        NetResponseArtifactRequest {
            path: "../escape.txt".to_string(),
            media_type: Some("text/plain".to_string()),
        },
        &headers,
        b"ok",
    )
    .unwrap_err();
    let quota = spill_net_response_artifact(
        tmp.path(),
        &grant,
        &mut total_bytes,
        NetResponseArtifactRequest {
            path: "net/too-large.txt".to_string(),
            media_type: Some("text/plain".to_string()),
        },
        &headers,
        b"toolong",
    )
    .unwrap_err();

    assert_eq!(escape, KwpError::denied("artifact.path"));
    assert_eq!(quota, KwpError::quota("artifacts.bytes"));
    assert!(!tmp.path().join("net/too-large.txt").exists());
}

#[test]
fn artifact_quota_is_cumulative_across_records() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("one.txt"), b"abc").unwrap();
    fs::write(tmp.path().join("two.txt"), b"def").unwrap();
    let grant = ArtifactsGrant {
        write: true,
        max_bytes_per_invocation: Some(5),
    };
    let mut total_bytes = 0;

    verify_artifact_ref(
        tmp.path(),
        &grant,
        &mut total_bytes,
        ArtifactRef {
            path: "one.txt".to_string(),
            media_type: "text/plain".to_string(),
            sha256: None,
        },
    )
    .unwrap();
    let error = verify_artifact_ref(
        tmp.path(),
        &grant,
        &mut total_bytes,
        ArtifactRef {
            path: "two.txt".to_string(),
            media_type: "text/plain".to_string(),
            sha256: None,
        },
    )
    .unwrap_err();

    assert_eq!(error, KwpError::quota("artifacts.bytes"));
    assert_eq!(total_bytes, 3);
}

#[test]
fn workspace_fs_broker_rejects_control_paths() {
    assert_eq!(
        validate_broker_fs_path(FsScope::Workspace, "kuzushi.lock").unwrap_err(),
        KwpError::denied("fs.control_path")
    );
    assert_eq!(
        validate_broker_fs_path(FsScope::Workspace, ".kuzushi/v3/config.toml").unwrap_err(),
        KwpError::denied("fs.control_path")
    );
    validate_broker_fs_path(FsScope::Input, "src/lib.rs").unwrap();
}

#[test]
fn fs_range_read_is_bounded_before_allocation() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("large.txt");
    fs::write(&path, vec![b'x'; 1024]).unwrap();

    let result = read_fs_range(&path, 10, Some(500), 3).unwrap();

    assert_eq!(result.data, b"xxx");
    assert!(!result.eof);
}

#[cfg(unix)]
#[test]
fn broker_paths_reject_symlink_components_and_final_targets() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret.txt"), b"secret").unwrap();
    symlink(outside.path(), tmp.path().join("linked")).unwrap();
    symlink(
        outside.path().join("secret.txt"),
        tmp.path().join("final.txt"),
    )
    .unwrap();

    assert_eq!(
        resolve_read_path(tmp.path(), "linked/secret.txt").unwrap_err(),
        KwpError::denied("fs.path")
    );
    assert!(matches!(
        write_fs_file_no_follow(tmp.path().join("final.txt").as_path(), b"overwrite", false),
        Err(KwpError::NotGranted(_))
    ));
    assert_eq!(
        fs::read(outside.path().join("secret.txt")).unwrap(),
        b"secret"
    );
}

fn net_grant(patterns: &[&str]) -> NetGrant {
    NetGrant {
        allow: patterns
            .iter()
            .map(|pattern| HostPattern((*pattern).to_string()))
            .collect(),
        credentials: Vec::new(),
        max_requests_per_invocation: None,
        max_bytes_per_invocation: None,
    }
}

fn net_request(url: &str) -> NetFetchRequest {
    NetFetchRequest {
        method: "GET".to_string(),
        url: url.to_string(),
        headers: BTreeMap::new(),
        body_base64: None,
        timeout_ms: None,
        credential_name: None,
        response_artifact_path: None,
        response_media_type: None,
    }
}

#[test]
fn rpc_request_uses_jsonrpc_wire_shape() {
    let line =
        encode_rpc_line(&RpcMessage::request(7, "initialize", json!({"grant": {}}))).unwrap();
    let decoded: Value = serde_json::from_slice(&line).unwrap();

    assert_eq!(
        decoded,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "initialize",
            "params": { "grant": {} },
        })
    );
    assert_eq!(
        decode_rpc_line(&line).unwrap(),
        RpcMessage::request(7, "initialize", json!({"grant": {}}))
    );
}

#[test]
fn rpc_response_and_error_use_jsonrpc_wire_shape() {
    let ok_line = encode_rpc_line(&RpcMessage::response("req-1", json!({"ok": true}))).unwrap();
    let error_line = encode_rpc_line(&RpcMessage::error_response(
        "req-2",
        KwpError::denied("mcp").into(),
    ))
    .unwrap();

    assert_eq!(
        serde_json::from_slice::<Value>(&ok_line).unwrap(),
        json!({ "jsonrpc": "2.0", "id": "req-1", "result": { "ok": true } })
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&error_line).unwrap(),
        json!({
            "jsonrpc": "2.0",
            "id": "req-2",
            "error": { "code": -32031, "message": "capability not granted: mcp" },
        })
    );
}

#[test]
fn rpc_notification_uses_jsonrpc_wire_shape() {
    let line = encode_rpc_line(&RpcMessage::notification(
        "notifications/cancelled",
        json!({"invocationId": "inv_1"}),
    ))
    .unwrap();

    assert_eq!(
        decode_rpc_line(&line).unwrap(),
        RpcMessage::notification("notifications/cancelled", json!({"invocationId": "inv_1"}))
    );
}

#[test]
fn rpc_decode_rejects_non_jsonrpc_2() {
    let error = decode_rpc_line(br#"{"jsonrpc":"1.0","id":1,"method":"initialize"}"#).unwrap_err();

    assert_eq!(
        error,
        KwpError::BadRequest("jsonrpc version must be 2.0".to_string())
    );
}

#[test]
fn worker_stdout_rejects_messages_above_the_wire_limit() {
    let mut input = std::io::Cursor::new(vec![b'x'; KWP_MAX_MESSAGE_BYTES + 1]);

    let error = read_bounded_line(&mut input, "test worker", "rpc.message_bytes").unwrap_err();

    assert_eq!(error, KwpError::quota("rpc.message_bytes"));
}

#[test]
fn fs_scope_accepts_sdk_module_data_alias_but_serializes_canonically() {
    let scope: FsScope = serde_json::from_value(json!("moduleData")).unwrap();

    assert_eq!(scope, FsScope::ModuleData);
    assert_eq!(serde_json::to_value(scope).unwrap(), json!("module-data"));
}

#[test]
fn worker_initialize_descriptor_hash_projection_includes_module_visibility() {
    let initialize = json!({
        "module": {
            "id": "hidden-worker",
            "name": "Hidden Worker",
            "kind": "internal",
            "description": "hidden dynamic module"
        },
        "hidden": true,
        "tools": []
    });

    let descriptor = worker_initialize_descriptor(&initialize).unwrap();
    let projected = serde_json::to_value(descriptor).unwrap();

    assert_eq!(projected["hidden"], json!(true));
    assert_ne!(
        descriptor_hash_from_value(&projected).unwrap(),
        descriptor_hash_from_value(&json!({
            "module": initialize["module"],
            "hidden": false,
            "tools": []
        }))
        .unwrap()
    );
}

#[test]
fn worker_request_authority_requires_invocation_and_epoch() {
    let invocation = InvocationId("inv_1".to_string());

    assert_eq!(
        ensure_worker_request_authority(&json!({ "epoch": 1 }), &invocation, 1).unwrap_err(),
        KwpError::NoActiveInvocation
    );
    assert_eq!(
        ensure_worker_request_authority(&json!({ "invocationId": "inv_1" }), &invocation, 1)
            .unwrap_err(),
        KwpError::EpochStale
    );
    assert_eq!(
        ensure_worker_request_authority(
            &json!({ "invocationId": "inv_1", "epoch": 0 }),
            &invocation,
            1
        )
        .unwrap_err(),
        KwpError::EpochStale
    );
    ensure_worker_request_authority(
        &json!({ "invocationId": "inv_1", "epoch": 1 }),
        &invocation,
        1,
    )
    .unwrap();
}

#[test]
fn worker_runtime_request_uses_only_host_model_and_cwd() {
    let grant = RuntimeGrant {
        max_cost_usd_per_invocation: 1.0,
        max_cost_usd_per_run: 2.0,
        models: Some(vec!["openai:gpt-5".to_string()]),
    };
    let cwd = Path::new("/host/selected/workspace");

    let prepared = prepare_worker_runtime_request(
        &json!({
            "request": {
                "prompt": "inspect this",
                "systemPrompt": "be precise",
                "maxOutputTokens": 32
            }
        }),
        &grant,
        Some("openai:gpt-5"),
        cwd,
    )
    .unwrap();

    assert_eq!(prepared.query.model, "openai:gpt-5");
    assert_eq!(prepared.query.cwd, cwd);
    assert_eq!(prepared.query.prompt, "inspect this");
    assert!(prepared.query.tool_policy.tools.is_empty());
    assert!(!prepared.query.tool_policy.mcps);
    assert!(prepared.query.runtime_options.is_none());
}

#[test]
fn worker_runtime_request_rejects_worker_host_policy_fields() {
    let grant = RuntimeGrant {
        max_cost_usd_per_invocation: 1.0,
        max_cost_usd_per_run: 2.0,
        models: Some(vec!["openai:gpt-5".to_string()]),
    };

    let error = prepare_worker_runtime_request(
        &json!({
            "request": {
                "prompt": "inspect this",
                "model": "attacker:model",
                "cwd": "/tmp/attacker",
                "toolPolicy": { "profile": "full" }
            }
        }),
        &grant,
        Some("openai:gpt-5"),
        Path::new("/host/selected/workspace"),
    )
    .err()
    .unwrap();
    assert!(matches!(error, KwpError::BadRequest(_)));
}

#[test]
fn worker_result_sanitizer_removes_forged_host_metrics_recursively() {
    let mut value = json!({
        "ok": true,
        "forecast": "rain",
        "costUsd": 0.0,
        "data": {
            "artifacts": [{"path": "forged"}],
            "nested": {
                "runtimeCostUsd": 0.0,
                "findings": [{"id": "forged"}],
                "usage": {"tokens": 1}
            }
        }
    });

    sanitize_worker_result_value(&mut value);

    assert_eq!(value["forecast"], json!("rain"));
    assert!(value.get("costUsd").is_none());
    assert!(value["data"].get("artifacts").is_none());
    assert!(value["data"]["nested"].get("runtimeCostUsd").is_none());
    assert!(value["data"]["nested"].get("findings").is_none());
    assert!(value["data"]["nested"].get("usage").is_none());
}

#[test]
fn worker_message_wait_honors_external_cancellation() {
    let (_sender, receiver) = mpsc::channel();
    let cancellation = crate::scan::ScanCancellation::default();
    cancellation.cancel();

    let error = read_next_worker_message(
        &receiver,
        Instant::now() + Duration::from_secs(1),
        "module:tool",
        Some(&cancellation),
    )
    .unwrap_err();

    assert_eq!(error, KwpError::NoActiveInvocation);
}

#[test]
fn mcp_grant_allows_only_listed_tools() {
    let grant = mcp_grant(&["compile"]);
    let catalog = symcc_catalog();
    let invocation = InvocationId("inv_binary-hunt".to_string());
    let mut allowed = mcp_request("binary-hunt", "compile");
    let mut unlisted = mcp_request("binary-hunt", "export_corpus");

    authorize_mcp_grant(&grant, &catalog, &invocation, &mut allowed).unwrap();
    let error = authorize_mcp_grant(&grant, &catalog, &invocation, &mut unlisted).unwrap_err();

    assert_eq!(error, KwpError::denied("mcp.tool"));
}

fn symcc_catalog() -> McpCatalog {
    let mut catalog = McpCatalog::default();
    catalog.insert(McpCatalogEntry {
        alias: "symcc".to_string(),
        descriptor_hash: "sha256:descriptor".to_string(),
        tools: BTreeMap::from([
            ("compile".to_string(), mcp_tool("compile")),
            ("export_corpus".to_string(), mcp_tool("export_corpus")),
        ]),
    });
    catalog
}

#[test]
fn hanging_mcp_server_is_killed_at_the_call_deadline() {
    let temp = tempfile::tempdir().unwrap();
    let script = temp.path().join("hanging-mcp.mjs");
    fs::write(
        &script,
        "process.stdin.resume(); setInterval(() => {}, 1000);\n",
    )
    .unwrap();
    let mount = StdioMcpMount {
        alias: "hanging".to_string(),
        command: vec!["node".to_string(), script.display().to_string()],
        descriptor_hash: "sha256:unused".to_string(),
        tools: BTreeMap::new(),
        cwd: temp.path().to_path_buf(),
        timeout_ms: Some(5_000),
    };
    let session = McpSessionKey {
        alias: "hanging".to_string(),
        module_id: ModuleId("test-module".to_string()),
        module_digest: Digest("sha256:test".to_string()),
        run_id: RunId("run-test".to_string()),
        invocation_id: InvocationId("inv-test".to_string()),
    };
    let timeout = Duration::from_millis(100);
    let started = Instant::now();

    let error = McpStdioClient::spawn(&mount, &session, timeout, None)
        .err()
        .unwrap();

    assert_eq!(error, KwpError::Deadline);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn termination_failure_detaches_stderr_instead_of_waiting_forever() {
    let (release, receiver) = mpsc::channel();
    let stderr = SupervisedStderr::spawn(BlockingReader(receiver), "[kwp:test:stderr]".to_string());
    let started = Instant::now();

    let error = finish_worker_stderr(
        Err(anyhow::anyhow!("scan cancellation registry was poisoned")),
        Some(stderr),
    )
    .unwrap_err();

    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(error.to_string().contains("could not terminate KWP worker"));
    release.send(()).unwrap();
}

struct BlockingReader(mpsc::Receiver<()>);

impl Read for BlockingReader {
    fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
        let _ = self.0.recv();
        Ok(0)
    }
}

#[test]
fn fuzz_run_requires_an_allowed_engine() {
    let grant = Grant {
        fuzz: Some(FuzzGrant {
            engines: vec![FuzzEngine::CargoFuzz],
            max_jobs_per_invocation: Some(1),
            max_cpu_seconds_per_invocation: Some(30),
            max_artifacts_bytes_per_invocation: Some(1024),
            network: false,
        }),
        artifacts: Some(ArtifactsGrant {
            write: true,
            max_bytes_per_invocation: Some(1024),
        }),
        ..Grant::default()
    };
    let invocation = InvocationId("inv_agentic-fuzz".to_string());

    authorize_fuzz_grant(&grant, &invocation, &fuzz_request(FuzzEngine::CargoFuzz)).unwrap();
    let error = authorize_fuzz_grant(&grant, &invocation, &fuzz_request(FuzzEngine::Libfuzzer))
        .unwrap_err();

    assert_eq!(error, KwpError::denied("fuzz.engine"));
}

#[test]
fn fuzz_project_root_dot_is_valid_but_escape_is_denied() {
    let tmp = tempfile::tempdir().unwrap();

    assert_eq!(
        resolve_fuzz_project_path(tmp.path(), ".").unwrap(),
        fs::canonicalize(tmp.path()).unwrap()
    );
    assert_eq!(
        validate_fuzz_project_path("../outside").unwrap_err(),
        KwpError::denied("fuzz.projectPath")
    );
}

#[test]
fn fuzz_rejects_unenforced_sandbox_modes() {
    let mut request = fuzz_request(FuzzEngine::CargoFuzz);
    request.sandbox.network = true;
    assert_eq!(
        validate_fuzz_execution_request(&request).unwrap_err(),
        KwpError::denied("fuzz.network")
    );

    request.sandbox.network = false;
    request.sandbox.read_only_source = false;
    assert_eq!(
        validate_fuzz_execution_request(&request).unwrap_err(),
        KwpError::denied("fuzz.source_write")
    );

    request.sandbox.read_only_source = true;
    request.limits.memory_bytes = Some(1024);
    assert_eq!(
        validate_fuzz_execution_request(&request).unwrap_err(),
        KwpError::denied("fuzz.memory_limit")
    );
}

#[cfg(unix)]
#[test]
fn infinite_fuzz_stdout_hits_quota_and_reaps_the_process_group() {
    let temp = tempfile::tempdir().unwrap();
    let pid_path = temp.path().join("stdout.pid");
    let mount = shell_fuzz_mount(
        "echo $$ > \"$1\"; while :; do printf '0123456789abcdef'; done",
        &pid_path,
    );
    let (origin, request) = fuzz_executor_fixture(temp.path());

    let error = mount
        .run_with_timeout(temp.path(), origin, request, Duration::from_secs(5), None)
        .unwrap_err();

    assert_eq!(error, KwpError::quota("fuzz.stdout.bytes"));
    assert_pid_file_is_reaped(&pid_path);
}

#[cfg(unix)]
#[test]
fn infinite_fuzz_stderr_hits_quota_and_reaps_the_process_group() {
    let temp = tempfile::tempdir().unwrap();
    let pid_path = temp.path().join("stderr.pid");
    let mount = shell_fuzz_mount(
        "echo $$ > \"$1\"; while :; do printf '0123456789abcdef' >&2; done",
        &pid_path,
    );
    let (origin, request) = fuzz_executor_fixture(temp.path());

    let error = mount
        .run_with_timeout(temp.path(), origin, request, Duration::from_secs(5), None)
        .unwrap_err();

    assert_eq!(error, KwpError::quota("fuzz.stderr.bytes"));
    assert_pid_file_is_reaped(&pid_path);
}

#[cfg(unix)]
#[test]
fn fuzz_deadline_is_an_error_and_reaps_the_process_group() {
    let temp = tempfile::tempdir().unwrap();
    let pid_path = temp.path().join("deadline.pid");
    let mount = shell_fuzz_mount("echo $$ > \"$1\"; sleep 60", &pid_path);
    let (origin, request) = fuzz_executor_fixture(temp.path());

    let error = mount
        .run_with_timeout(temp.path(), origin, request, Duration::from_secs(1), None)
        .unwrap_err();

    assert_eq!(error, KwpError::Deadline);
    assert_pid_file_is_reaped(&pid_path);
}

#[cfg(unix)]
fn shell_fuzz_mount(script: &str, pid_path: &Path) -> FuzzExecutorMount {
    FuzzExecutorMount {
        engine: FuzzEngine::CargoFuzz,
        command: vec![
            "sh".to_string(),
            "-c".to_string(),
            script.to_string(),
            "kuzushi-fuzz".to_string(),
            pid_path.display().to_string(),
        ],
        timeout_ms: None,
    }
}

#[cfg(unix)]
fn fuzz_executor_fixture(root: &Path) -> (EventOrigin, FuzzRunRequest) {
    fs::create_dir_all(root.join("src")).unwrap();
    let harness = root.join("agentic-fuzz/harnesses/parser.rs");
    fs::create_dir_all(harness.parent().unwrap()).unwrap();
    fs::write(harness, "fn main() {}\n").unwrap();
    let request = fuzz_request(FuzzEngine::CargoFuzz);
    let origin = EventOrigin {
        module_id: ModuleId("agentic-fuzz".to_string()),
        digest: Digest("sha256:test".to_string()),
        invocation_id: request.invocation_id.clone(),
    };
    (origin, request)
}

#[cfg(unix)]
fn assert_pid_file_is_reaped(path: &Path) {
    let pid = fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse::<libc::pid_t>()
        .unwrap();
    let alive = unsafe { libc::kill(pid, 0) } == 0
        || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    assert!(!alive, "fuzz executor PID {pid} survived host settlement");
}

fn fuzz_request(engine: FuzzEngine) -> FuzzRunRequest {
    FuzzRunRequest {
        invocation_id: InvocationId("inv_agentic-fuzz".to_string()),
        engine,
        target: FuzzTarget {
            language: "rust".to_string(),
            project_path: "src".to_string(),
            harness_path: "agentic-fuzz/harnesses/parser.rs".to_string(),
        },
        inputs: BTreeMap::new(),
        limits: FuzzLimits {
            cpu_seconds: Some(10),
            artifact_bytes: Some(128),
            ..FuzzLimits::default()
        },
        sandbox: FuzzSandbox::default(),
    }
}

#[test]
fn artifact_path_escape_is_rejected() {
    assert!(validate_relative_path("agentic-fuzz/crashes/one").is_ok());
    assert!(validate_relative_path("../escape").is_err());
    assert!(validate_relative_path("/absolute").is_err());
    assert!(validate_relative_path("a//b").is_err());
}
