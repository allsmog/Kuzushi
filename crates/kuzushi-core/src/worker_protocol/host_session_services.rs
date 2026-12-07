use super::*;

impl WorkerHostSession<'_> {
    pub(super) fn handle_runtime_query(&mut self, params: Value) -> Result<Value, KwpError> {
        let grant = authorize_runtime_grant(&self.module.grant)?.clone();
        let Some(runtime) = self.runtime else {
            return Err(KwpError::denied("runtime.unavailable"));
        };
        let cwd = worker_runtime_cwd(self.module, self.context);
        let prepared = prepare_worker_runtime_request(
            &params,
            &grant,
            self.context.config.model.as_deref(),
            &cwd,
        )?;
        let control = crate::runtime::AgentQueryControl::new(
            self.context.cancellation.cloned(),
            Some(self.deadline),
        );
        control
            .ensure_active()
            .map_err(|error| controlled_runtime_error(&control, error))?;
        let reservation = self.runtime_cost_ledger()?.reserve(
            &self.invocation_id,
            grant.max_cost_usd_per_invocation,
            grant.max_cost_usd_per_run,
        )?;
        let response = match runtime.query_blocking_controlled(prepared.query, control.clone()) {
            Ok(response) => response,
            Err(error) => {
                reservation.retain_unresolved();
                return Err(controlled_runtime_error(&control, error));
            }
        };
        let response = settle_worker_runtime_response(reservation, response)?;
        worker_runtime_response(response, prepared.response_shape)
    }

    fn runtime_cost_ledger(&self) -> Result<&RunCostLedgerLease, KwpError> {
        self.cost_ledger
            .as_ref()
            .ok_or_else(|| KwpError::Internal("KWP runtime cost ledger is unavailable".to_string()))
    }

    pub(super) fn runtime_cost_report(&self) -> Result<cost_ledger::LedgerCostReport, KwpError> {
        self.runtime_cost_ledger()?
            .invocation_cost_report(&self.invocation_id)
    }

    pub(super) fn runtime_run_cost_report(&self) -> Result<cost_ledger::LedgerCostReport, KwpError> {
        self.runtime_cost_ledger()?.run_cost_report()
    }

    pub(super) fn handle_artifacts_record(&mut self, params: Value) -> Result<Value, KwpError> {
        let grant = authorize_artifact_grant(&self.module.grant)?.clone();
        let artifacts = artifacts_from_params(&params)?;
        let artifacts = self.verified_artifacts(&grant, artifacts)?;
        self.recorded_artifacts.extend(artifacts.iter().cloned());
        Ok(serde_json::json!({ "artifacts": artifacts }))
    }

    pub(super) fn handle_findings_create(&mut self, params: Value) -> Result<Value, KwpError> {
        let grant = authorize_findings_grant(&self.module.grant, 0)?;
        let Some(store) = self.context.findings_store else {
            return Err(KwpError::denied("findings.unavailable"));
        };
        let findings = params
            .get("findings")
            .cloned()
            .ok_or_else(|| KwpError::BadRequest("findings omitted".to_string()))?;
        let findings = worker_findings_from_value(&findings, self.tool_name)?;
        let next_finding_count = self
            .created_findings
            .checked_add(findings.len())
            .ok_or_else(|| KwpError::quota("findings.count"))?;
        authorize_findings_grant(&self.module.grant, next_finding_count)?;
        ensure_finding_severities_allowed(grant, &findings)?;
        self.record_findings_run(store)?;
        for finding in &findings {
            store
                .insert_finding(&self.run_id.0, finding)
                .map_err(|error| KwpError::Internal(error.to_string()))?;
        }
        self.created_findings = next_finding_count;
        Ok(serde_json::json!({ "created": findings.len() }))
    }

    pub(super) fn handle_mcp_call(&mut self, params: Value) -> Result<Value, KwpError> {
        let mut request: McpCallRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        let grant = authorize_mcp_grant(
            &self.module.grant,
            self.mcp_host.catalog(),
            &self.invocation_id,
            &mut request,
        )?
        .clone();
        self.reserve_mcp_call(&grant, &request)?;
        let session = self.mcp_session(&request.alias);
        let result = self.mcp_host.call_blocking_before(
            session,
            request,
            self.deadline,
            self.context.cancellation,
        )?;
        self.reserve_mcp_result(&grant, &result)?;
        let result = self.verified_mcp_result(&grant, result)?;
        self.recorded_artifacts
            .extend(result.artifacts.iter().cloned());
        serde_json::to_value(result).map_err(|error| KwpError::Internal(error.to_string()))
    }

    pub(super) fn handle_fuzz_run(&mut self, params: Value) -> Result<Value, KwpError> {
        let request: FuzzRunRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        let grant =
            authorize_fuzz_grant(&self.module.grant, &self.invocation_id, &request)?.clone();
        self.reserve_fuzz_job(&grant, &request)?;
        let limits = request.limits.clone();
        let result = self.fuzz_host.run_blocking_before(
            self.event_origin(),
            request,
            self.deadline,
            grant.max_cpu_seconds_per_invocation,
            self.context.cancellation,
        )?;
        let result = self.verified_fuzz_result(&grant, &limits, result)?;
        self.recorded_artifacts
            .extend(result.artifacts.iter().cloned());
        serde_json::to_value(result).map_err(|error| KwpError::Internal(error.to_string()))
    }

    pub(super) fn handle_net_fetch(&mut self, params: Value) -> Result<Value, KwpError> {
        let Some(grant) = self.module.grant.net.as_ref() else {
            return Err(KwpError::denied("net"));
        };
        let request: NetFetchRequest = serde_json::from_value(params)
            .map_err(|error| KwpError::BadRequest(error.to_string()))?;
        let response_artifact = NetResponseArtifactRequest::from_request(&request);
        if response_artifact.is_some() {
            self.ensure_artifacts_granted()?;
        }
        let mut checked = validate_net_fetch_request(grant, request)?;
        let timeout = broker_timeout_before(
            self.deadline,
            DEFAULT_NET_TIMEOUT,
            &[milliseconds(checked.request.timeout_ms)],
        )?;
        checked.response_byte_limit =
            reserve_net_request_in_meter(&mut self.net_access, grant, &checked.request)?;
        let mut result = self.net_clients.fetch(checked, timeout)?;
        reserve_net_response_in_meter(&mut self.net_access, grant, &result)?;
        if let Some(response_artifact) = response_artifact {
            let body = result
                .body_base64
                .take()
                .map(|body| {
                    BASE64
                        .decode(body.as_bytes())
                        .map_err(|error| KwpError::Internal(error.to_string()))
                })
                .transpose()?
                .unwrap_or_default();
            let artifact =
                self.spill_net_response_artifact(response_artifact, &result.headers, &body)?;
            self.recorded_artifacts.push(artifact.clone());
            result.artifact = Some(artifact);
        }
        serde_json::to_value(result).map_err(|error| KwpError::Internal(error.to_string()))
    }

    pub(super) fn handle_bus_publish(&self, params: Value) -> Result<Value, KwpError> {
        let topic = params
            .get("topic")
            .and_then(Value::as_str)
            .ok_or_else(|| KwpError::BadRequest("bus topic omitted".to_string()))?;
        validate_bus_topic(topic)?;
        authorize_bus_topic(&self.module.grant, topic)?;
        let payload = params.get("payload").cloned().unwrap_or(Value::Null);
        self.record_bus_event(topic.to_string(), payload)?;
        Ok(serde_json::json!({ "published": true }))
    }
}
