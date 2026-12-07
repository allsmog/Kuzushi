use super::*;

pub(super) fn validate_mcp_request(
    grant: &McpGrant,
    request: &McpCallRequest,
    catalog: &McpCatalog,
) -> Result<(), KwpError> {
    ensure_supported_mcp_grant(grant)?;
    ensure_mcp_grant_allows_tool(grant, &request.tool)?;
    ensure_mcp_catalog_allows_tool(catalog, &request.alias, &request.tool)
}

fn ensure_mcp_grant_allows_tool(grant: &McpGrant, tool: &str) -> Result<(), KwpError> {
    if !grant.allows_tool(tool) {
        return Err(KwpError::denied("mcp.tool"));
    }
    Ok(())
}

fn ensure_mcp_catalog_allows_tool(
    catalog: &McpCatalog,
    alias: &str,
    tool: &str,
) -> Result<(), KwpError> {
    let entry = catalog
        .get(alias)
        .ok_or_else(|| KwpError::denied("mcp.mount"))?;
    if !entry.tools.contains_key(tool) {
        return Err(KwpError::denied("mcp.catalog.tool"));
    }
    Ok(())
}

pub(super) fn validate_authorized_fuzz_request(
    grant_set: &Grant,
    grant: &FuzzGrant,
    request: &FuzzRunRequest,
) -> Result<(), KwpError> {
    ensure_fuzz_engine_allowed(grant, request.engine)?;
    validate_fuzz_execution_request(request)?;
    ensure_fuzz_artifact_grant(grant_set)?;
    validate_fuzz_request_paths(request)
}

fn ensure_fuzz_engine_allowed(grant: &FuzzGrant, engine: FuzzEngine) -> Result<(), KwpError> {
    if !grant.allows_engine(engine) {
        return Err(KwpError::denied("fuzz.engine"));
    }
    Ok(())
}

fn ensure_fuzz_artifact_grant(grant: &Grant) -> Result<(), KwpError> {
    if grant
        .artifacts
        .as_ref()
        .filter(|grant| grant.write)
        .is_none()
    {
        return Err(KwpError::denied("artifacts.write"));
    }
    Ok(())
}

pub(super) fn validate_mcp_result(result: McpCallResult) -> Result<McpCallResult, KwpError> {
    validate_artifact_refs(&result.artifacts)?;
    Ok(result)
}

pub(super) fn validate_fuzz_result(
    result: FuzzRunResult,
    limits: &FuzzLimits,
) -> Result<FuzzRunResult, KwpError> {
    validate_artifact_refs(&result.artifacts)?;
    if limits
        .max_crashes
        .is_some_and(|max| result.crashes.len() > max as usize)
    {
        return Err(KwpError::quota("fuzz.crashes"));
    }
    Ok(result)
}

pub(super) fn commit_runtime_result<T>(
    reservation: RuntimeCostReservation,
    actual_cost: f64,
    result: T,
) -> Result<T, KwpError> {
    let commit = reservation.commit(actual_cost)?;
    if commit.exceeded_reservation {
        Err(KwpError::RuntimeBudget)
    } else {
        Ok(result)
    }
}

pub(super) fn settle_worker_runtime_response(
    reservation: RuntimeCostReservation,
    response: crate::runtime::AgentQueryResponse,
) -> Result<crate::runtime::AgentQueryResponse, KwpError> {
    let cost = match response.checked_cost_report() {
        Ok(cost) => cost,
        Err(error) => {
            reservation.retain_unresolved();
            return Err(KwpError::Internal(error.to_string()));
        }
    };
    let Some(exact_cost) = cost.exact_usd() else {
        reservation.retain_unresolved();
        return Ok(response);
    };
    commit_runtime_result(reservation, exact_cost, response)
}
