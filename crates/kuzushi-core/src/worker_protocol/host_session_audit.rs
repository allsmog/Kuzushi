use super::*;

impl WorkerHostSession<'_> {
    pub(super) fn record_findings_run(&self, store: &crate::findings::FindingStore) -> Result<(), KwpError> {
        let target = self
            .context
            .workspace
            .map(|workspace| workspace.root())
            .unwrap_or(self.module.module_root.as_path());
        store
            .record_run_started(&self.run_id.0, target, "running")
            .map_err(|error| KwpError::Internal(error.to_string()))
    }

    pub(super) fn record_invocation_start(&self) -> Result<(), KwpError> {
        self.record_audit(
            "invocation.start",
            AuditDecision::Allow,
            serde_json::json!({ "tool": self.tool_name }),
        )
    }

    pub(super) fn record_invocation_end(&self, result: &Result<Value, KwpError>) -> Result<(), KwpError> {
        let runtime_cost = self.runtime_cost_report()?;
        let run_cost = self.runtime_run_cost_report()?;
        let (decision, detail) = match result {
            Ok(_) => (AuditDecision::Allow, None),
            Err(error) => (AuditDecision::Deny, Some(error)),
        };
        let detail = worker_cost_audit_detail(self.tool_name, runtime_cost, run_cost, detail);
        self.record_settlement_audit("invocation.end", decision, detail)
    }

    pub(super) fn record_invocation_cancel(&mut self, reason: &str) -> Result<(), KwpError> {
        if self.cancel_recorded {
            return Ok(());
        }
        self.record_settlement_audit(
            "invocation.cancel",
            AuditDecision::Deny,
            serde_json::json!({
                "tool": self.tool_name,
                "reason": reason,
            }),
        )?;
        self.cancel_recorded = true;
        Ok(())
    }

    pub(super) fn record_reserved_broker_decision(
        &self,
        reservation: Option<KwpAuditReservation>,
        event: &str,
        result: &Result<Value, KwpError>,
    ) -> Result<(), KwpError> {
        let Some(reservation) = reservation else {
            return Ok(());
        };
        let (decision, detail) = audit_decision(result);
        reservation.commit(self.audit_body(event, decision, detail))
    }

    fn record_audit(
        &self,
        event: &str,
        decision: AuditDecision,
        detail: Value,
    ) -> Result<(), KwpError> {
        let Some(writer) = self.audit_writer.as_ref() else {
            return Ok(());
        };
        writer.append_until(
            self.audit_body(event, decision, detail),
            self.deadline,
            || tool_execution_cancelled(self.context),
        )
    }

    fn record_settlement_audit(
        &self,
        event: &str,
        decision: AuditDecision,
        detail: Value,
    ) -> Result<(), KwpError> {
        let Some(writer) = self.audit_writer.as_ref() else {
            return Ok(());
        };
        let deadline = Instant::now()
            .checked_add(KWP_AUDIT_SETTLEMENT_GRACE)
            .unwrap_or_else(|| Instant::now() + KWP_AUDIT_SETTLEMENT_GRACE);
        writer.append_until(
            self.audit_body(event, decision, detail),
            deadline,
            || false,
        )
    }

    pub(super) fn audit_body(&self, event: &str, decision: AuditDecision, detail: Value) -> KwpAuditLogBody {
        KwpAuditLogBody {
            ts_ms: now_unix_ms(),
            run_id: self.run_id.clone(),
            invocation_id: self.invocation_id.clone(),
            module_id: self.module.module_id.clone(),
            digest: self.module.digest.clone(),
            event: event.to_string(),
            decision,
            detail,
            prev: None,
        }
    }

    pub(super) fn record_bus_event(&self, topic: String, payload: Value) -> Result<(), KwpError> {
        let Some(target) = self.context.workspace.map(|workspace| workspace.root()) else {
            return Err(KwpError::denied("bus.unavailable"));
        };
        let path = writable_kwp_run_artifact_path(target, &self.run_id.0, "kwp-bus.jsonl")?;
        append_kwp_bus_event(
            &path,
            KwpBusEvent {
                ts_ms: now_unix_ms(),
                run_id: self.run_id.clone(),
                invocation_id: self.invocation_id.clone(),
                module_id: self.module.module_id.clone(),
                digest: self.module.digest.clone(),
                topic,
                payload,
            },
        )
    }

    pub(super) fn attach_host_metrics(&self, result: Value) -> Result<Value, KwpError> {
        let mut result = normalize_worker_result_envelope(result);
        let runtime_cost = self.runtime_cost_report()?;
        let run_cost = self.runtime_run_cost_report()?;
        let data = normalized_worker_result_data(&mut result);
        if !self.recorded_artifacts.is_empty() {
            data.insert(
                "artifacts".to_string(),
                serde_json::to_value(&self.recorded_artifacts).unwrap_or(Value::Array(Vec::new())),
            );
        }
        let metrics = worker_session_metrics(self, runtime_cost, run_cost);
        data.insert("kwp".to_string(), Value::Object(metrics));
        crate::module_result::apply_runtime_cost_report(
            &mut result,
            runtime_cost.runtime_report()?,
        );
        Ok(result)
    }
}
