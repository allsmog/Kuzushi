use super::*;

pub(super) struct WorkerHostSession<'a> {
    pub(super) module: &'a VerifiedModule,
    pub(super) tool_name: &'a str,
    pub(super) invocation_id: InvocationId,
    pub(super) run_id: RunId,
    pub(super) context: &'a crate::modules::ToolExecutionContext<'a>,
    pub(super) runtime: Option<&'a dyn crate::runtime::AgentRuntime>,
    pub(super) fs_access: FsAccessMeter,
    pub(super) net_access: NetAccessMeter,
    pub(super) net_clients: PinnedHttpClientPool,
    mcp_calls: BTreeMap<String, u32>,
    mcp_bytes: BTreeMap<String, u64>,
    pub(super) mcp_host: HostMcpBroker,
    fuzz_jobs: u32,
    pub(super) fuzz_host: HostFuzzExecutor,
    pub(super) recorded_artifacts: Vec<ArtifactRef>,
    artifact_bytes: u64,
    pub(super) created_findings: usize,
    pub(super) audit_writer: Option<KwpAuditWriterLease>,
    pub(super) cost_ledger: Option<RunCostLedgerLease>,
    pub(super) deadline: Instant,
    epoch: u64,
    pub(super) initializing: bool,
    pub(super) cancel_recorded: bool,
    pub(super) settled: bool,
}

pub(super) fn new_worker_host_session<'a>(
    module: &'a VerifiedModule,
    tool_name: &'a str,
    context: &'a crate::modules::ToolExecutionContext<'a>,
    runtime: Option<&'a dyn crate::runtime::AgentRuntime>,
    invocation_id: InvocationId,
    run_id: RunId,
    audit_writer: Option<KwpAuditWriterLease>,
    cost_ledger: RunCostLedgerLease,
) -> WorkerHostSession<'a> {
    WorkerHostSession {
        module,
        tool_name,
        invocation_id,
        run_id,
        context,
        runtime,
        fs_access: FsAccessMeter::default(),
        net_access: NetAccessMeter::default(),
        net_clients: PinnedHttpClientPool::default(),
        mcp_calls: BTreeMap::new(),
        mcp_bytes: BTreeMap::new(),
        mcp_host: HostMcpBroker::from_config(context.config, context.workspace),
        fuzz_jobs: 0,
        fuzz_host: HostFuzzExecutor::from_config(context.config, context.workspace),
        recorded_artifacts: Vec::new(),
        artifact_bytes: 0,
        created_findings: 0,
        audit_writer,
        cost_ledger: Some(cost_ledger),
        deadline: worker_deadline(context.config),
        epoch: KWP_WORKER_EPOCH,
        initializing: true,
        cancel_recorded: false,
        settled: false,
    }
}

impl WorkerHostSession<'_> {
    pub(super) fn handle_worker_request(&mut self, method: String, params: Value) -> Result<Value, KwpError> {
        let event = broker_audit_event(&method);
        let reservation = self.reserve_broker_audit(&event)?;
        let result = self.handle_worker_request_inner(method, params);
        self.record_reserved_broker_decision(reservation, &event, &result)?;
        result
    }

    fn reserve_broker_audit(&self, event: &str) -> Result<Option<KwpAuditReservation>, KwpError> {
        let Some(writer) = self.audit_writer.as_ref() else {
            return Ok(None);
        };
        let fallback = self.audit_body(
            event,
            AuditDecision::Deny,
            serde_json::json!({
                "status": "unknown-outcome",
                "reason": "broker request interrupted before terminal audit decision"
            }),
        );
        writer
            .reserve_until(fallback, self.deadline, || {
                tool_execution_cancelled(self.context)
            })
            .map(Some)
    }

    fn handle_worker_request_inner(
        &mut self,
        method: String,
        params: Value,
    ) -> Result<Value, KwpError> {
        self.ensure_unsettled()?;
        ensure_tool_execution_active(self.context)?;
        self.ensure_before_deadline()?;
        self.ensure_invocation_param(&params)?;
        self.ensure_init_capability(&method)?;
        match method.as_str() {
            METHOD_FS_READ => self.handle_fs_read(params),
            METHOD_FS_WRITE => self.handle_fs_write(params),
            METHOD_FS_LIST => self.handle_fs_list(params),
            METHOD_FS_STAT => self.handle_fs_stat(params),
            METHOD_FS_REMOVE => self.handle_fs_remove(params),
            METHOD_RUNTIME_QUERY => self.handle_runtime_query(params),
            METHOD_ARTIFACTS_RECORD => self.handle_artifacts_record(params),
            METHOD_FINDINGS_CREATE => self.handle_findings_create(params),
            METHOD_MCP_CALL => self.handle_mcp_call(params),
            METHOD_FUZZ_RUN => self.handle_fuzz_run(params),
            METHOD_NET_FETCH => self.handle_net_fetch(params),
            METHOD_BUS_PUBLISH => self.handle_bus_publish(params),
            _ => Err(KwpError::BadRequest(format!("unknown KWP method {method}"))),
        }
    }

    fn ensure_unsettled(&self) -> Result<(), KwpError> {
        if self.settled {
            Err(KwpError::NoActiveInvocation)
        } else {
            Ok(())
        }
    }

    pub(super) fn ensure_before_deadline(&self) -> Result<(), KwpError> {
        remaining_worker_time(self.deadline).map(|_| ())
    }

    fn ensure_invocation_param(&self, params: &Value) -> Result<(), KwpError> {
        ensure_worker_request_authority(params, &self.invocation_id, self.epoch)
    }

    fn ensure_init_capability(&self, method: &str) -> Result<(), KwpError> {
        if !self.initializing {
            return Ok(());
        }
        if self.module.grant.init_capabilities == InitCapabilities::FsRead
            && method == METHOD_FS_READ
        {
            return Ok(());
        }
        Err(KwpError::denied("initialize.capability"))
    }
}

impl WorkerHostSession<'_> {
    pub(super) fn scope_root(&self, scope: FsScope) -> Result<PathBuf, KwpError> {
        match scope {
            FsScope::Workspace | FsScope::Input => self
                .context
                .workspace
                .map(|workspace| workspace.root().to_path_buf())
                .ok_or_else(|| KwpError::denied("workspace")),
            FsScope::ModuleData => Ok(module_data_root(self.module, self.context)),
        }
    }

    pub(super) fn verified_artifacts(
        &mut self,
        grant: &ArtifactsGrant,
        artifacts: Vec<ArtifactRef>,
    ) -> Result<Vec<ArtifactRef>, KwpError> {
        validate_artifact_refs(&artifacts)?;
        let root = self.artifact_root();
        verify_artifact_refs(&root, grant, &mut self.artifact_bytes, artifacts)
    }

    pub(super) fn verified_mcp_result(
        &mut self,
        grant: &McpGrant,
        mut result: McpCallResult,
    ) -> Result<McpCallResult, KwpError> {
        validate_mcp_result(result.clone())?;
        let artifact_grant = ArtifactsGrant {
            write: true,
            max_bytes_per_invocation: grant.max_artifacts_bytes_per_invocation,
        };
        result.artifacts = verify_artifact_refs(
            &self.artifact_root(),
            &artifact_grant,
            &mut self.artifact_bytes,
            result.artifacts,
        )?;
        Ok(result)
    }

    pub(super) fn verified_fuzz_result(
        &mut self,
        grant: &FuzzGrant,
        limits: &FuzzLimits,
        mut result: FuzzRunResult,
    ) -> Result<FuzzRunResult, KwpError> {
        validate_fuzz_result(result.clone(), limits)?;
        let artifact_grant = self.fuzz_artifact_grant(grant)?;
        result.artifacts = verify_artifact_refs(
            &self.artifact_root(),
            &artifact_grant,
            &mut self.artifact_bytes,
            result.artifacts,
        )?;
        Ok(result)
    }

    fn fuzz_artifact_grant(&self, grant: &FuzzGrant) -> Result<ArtifactsGrant, KwpError> {
        let artifacts = self.required_artifact_grant()?;
        Ok(ArtifactsGrant {
            write: true,
            max_bytes_per_invocation: min_optional_u64(
                artifacts.max_bytes_per_invocation,
                grant.max_artifacts_bytes_per_invocation,
            ),
        })
    }

    pub(super) fn ensure_artifacts_granted(&self) -> Result<(), KwpError> {
        self.required_artifact_grant().map(|_| ())
    }

    fn required_artifact_grant(&self) -> Result<&ArtifactsGrant, KwpError> {
        authorize_artifact_grant(&self.module.grant)
    }

    pub(super) fn spill_net_response_artifact(
        &mut self,
        request: NetResponseArtifactRequest,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<ArtifactRef, KwpError> {
        let root = self.artifact_root();
        let grant = self.required_artifact_grant()?.clone();
        spill_net_response_artifact(
            &root,
            &grant,
            &mut self.artifact_bytes,
            request,
            headers,
            body,
        )
    }

    pub(super) fn reserve_mcp_call(
        &mut self,
        grant: &McpGrant,
        request: &McpCallRequest,
    ) -> Result<(), KwpError> {
        reserve_mcp_call_in_meter(&mut self.mcp_calls, grant, request)
    }

    pub(super) fn reserve_mcp_result(
        &mut self,
        grant: &McpGrant,
        result: &McpCallResult,
    ) -> Result<(), KwpError> {
        reserve_mcp_result_in_meter(&mut self.mcp_bytes, grant, result)
    }

    pub(super) fn reserve_fuzz_job(
        &mut self,
        grant: &FuzzGrant,
        request: &FuzzRunRequest,
    ) -> Result<(), KwpError> {
        reserve_fuzz_job_in_meter(&mut self.fuzz_jobs, grant, request)
    }

    pub(super) fn mcp_session(&self, alias: &str) -> McpSessionKey {
        McpSessionKey {
            alias: alias.to_string(),
            module_id: self.module.module_id.clone(),
            module_digest: self.module.digest.clone(),
            run_id: self.run_id.clone(),
            invocation_id: self.invocation_id.clone(),
        }
    }

    pub(super) fn event_origin(&self) -> EventOrigin {
        EventOrigin {
            module_id: self.module.module_id.clone(),
            digest: self.module.digest.clone(),
            invocation_id: self.invocation_id.clone(),
        }
    }

    fn artifact_root(&self) -> PathBuf {
        self.context
            .workspace
            .map(|workspace| workspace.root().to_path_buf())
            .unwrap_or_else(|| module_data_root(self.module, self.context))
    }
}
