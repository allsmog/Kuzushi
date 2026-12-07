use super::*;

pub(super) fn write_mcp_rpc(
    writer: &mut impl Write,
    id: u64,
    method: &str,
    params: Value,
) -> Result<(), KwpError> {
    let mut line = serde_json::to_string(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    }))
    .map_err(|error| KwpError::Internal(error.to_string()))?;
    line.push('\n');
    enforce_message_size(line.len(), "mcp.message_bytes")?;
    writer
        .write_all(line.as_bytes())
        .map_err(|error| KwpError::Internal(format!("MCP stdin write failed: {error}")))?;
    writer
        .flush()
        .map_err(|error| KwpError::Internal(format!("MCP stdin flush failed: {error}")))
}

pub(super) fn matching_mcp_response(line: &str, expected_id: u64) -> Result<Option<Value>, KwpError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let response: Value = serde_json::from_str(trimmed)
        .map_err(|error| KwpError::Internal(format!("MCP sent invalid JSON: {error}")))?;
    let matches = response
        .get("id")
        .and_then(Value::as_u64)
        .is_some_and(|id| id == expected_id);
    Ok(matches.then_some(response))
}

pub(super) fn mcp_result_from_response(method: &str, response: Value) -> Result<Value, KwpError> {
    if let Some(error) = response.get("error") {
        return Err(KwpError::Internal(format!(
            "MCP {method} error: {}",
            mcp_error_message(error)
        )));
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}

fn mcp_error_message(error: &Value) -> String {
    error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("unknown MCP error")
        .to_string()
}

pub(super) fn mcp_tools_from_list_result(
    result: &Value,
) -> Result<BTreeMap<String, McpToolDescriptor>, KwpError> {
    let tools = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| KwpError::BadRequest("MCP tools/list omitted tools".to_string()))?;
    tools
        .iter()
        .map(mcp_tool_from_value)
        .map(|tool| tool.map(|tool| (tool.name.clone(), tool)))
        .collect()
}

fn mcp_tool_from_value(value: &Value) -> Result<McpToolDescriptor, KwpError> {
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| KwpError::BadRequest("MCP tool name omitted".to_string()))?;
    Ok(McpToolDescriptor {
        name: name.to_string(),
        description: mcp_tool_description(value),
        input_schema: mcp_tool_schema(value, "inputSchema", "input_schema"),
        output_schema: mcp_optional_tool_schema(value, "outputSchema", "output_schema"),
    })
}

fn mcp_tool_description(value: &Value) -> String {
    value
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn mcp_tool_schema(value: &Value, camel: &str, snake: &str) -> Value {
    value
        .get(camel)
        .or_else(|| value.get(snake))
        .cloned()
        .unwrap_or_else(|| serde_json::json!({ "type": "object" }))
}

fn mcp_optional_tool_schema(value: &Value, camel: &str, snake: &str) -> Option<Value> {
    value.get(camel).or_else(|| value.get(snake)).cloned()
}

pub(super) fn mcp_call_result_from_tool_result(result: Value) -> Result<McpCallResult, KwpError> {
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return Err(KwpError::Internal(mcp_tool_error_detail(&result)));
    }
    Ok(McpCallResult {
        structured_content: mcp_structured_content(&result),
        artifacts: mcp_artifacts_from_result(&result)?,
    })
}

fn mcp_structured_content(result: &Value) -> Value {
    result
        .get("structuredContent")
        .or_else(|| result.get("structured_content"))
        .cloned()
        .unwrap_or_else(|| result.clone())
}

fn mcp_artifacts_from_result(result: &Value) -> Result<Vec<ArtifactRef>, KwpError> {
    let artifacts = result
        .pointer("/_kuzushi/artifacts")
        .or_else(|| result.get("artifacts"))
        .cloned()
        .unwrap_or_else(|| Value::Array(Vec::new()));
    serde_json::from_value(artifacts).map_err(|error| KwpError::BadRequest(error.to_string()))
}

fn mcp_tool_error_detail(result: &Value) -> String {
    result
        .get("content")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("MCP tool returned an error")
        .to_string()
}
