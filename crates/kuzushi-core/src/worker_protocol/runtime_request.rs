use super::*;

#[derive(Clone, Copy)]
pub(super) enum WorkerRuntimeResponseShape {
    Agent,
    Kwp,
}

pub(super) struct PreparedWorkerRuntimeRequest {
    pub(super) query: crate::runtime::AgentQueryRequest,
    pub(super) response_shape: WorkerRuntimeResponseShape,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerAgentRuntimeRequest {
    prompt: String,
    #[serde(default, alias = "systemPrompt")]
    system_prompt: Option<String>,
    #[serde(default, alias = "structuredOutput")]
    structured_output: Option<crate::runtime::AgentStructuredOutput>,
    #[serde(default, alias = "thinkingLevel")]
    thinking_level: Option<String>,
    #[serde(default, alias = "maxOutputTokens")]
    max_output_tokens: Option<u32>,
    #[serde(default)]
    temperature: Option<f32>,
}

pub(super) fn prepare_worker_runtime_request(
    params: &Value,
    grant: &RuntimeGrant,
    configured_model: Option<&str>,
    cwd: &Path,
) -> Result<PreparedWorkerRuntimeRequest, KwpError> {
    if let Some(request) = params.get("request") {
        return prepare_agent_runtime_request(request.clone(), grant, configured_model, cwd);
    }
    let request: RuntimeQueryRequest = serde_json::from_value(params.clone())
        .map_err(|error| KwpError::BadRequest(error.to_string()))?;
    prepare_kwp_runtime_request(request, grant, configured_model, cwd)
}

fn prepare_agent_runtime_request(
    value: Value,
    grant: &RuntimeGrant,
    configured_model: Option<&str>,
    cwd: &Path,
) -> Result<PreparedWorkerRuntimeRequest, KwpError> {
    let request: WorkerAgentRuntimeRequest =
        serde_json::from_value(value).map_err(|error| KwpError::BadRequest(error.to_string()))?;
    let model = resolve_worker_runtime_model(configured_model, grant)?;
    validate_runtime_output_tokens(request.max_output_tokens)?;
    validate_runtime_sampling(request.thinking_level.as_deref(), request.temperature)?;
    let mut query = crate::runtime::AgentQueryRequest::new(
        model,
        cwd,
        request.system_prompt.unwrap_or_default(),
        request.prompt,
    );
    query.structured_output = request.structured_output;
    query.thinking_level = request.thinking_level;
    query.max_output_tokens = request.max_output_tokens;
    query.temperature = request.temperature;
    Ok(PreparedWorkerRuntimeRequest {
        query,
        response_shape: WorkerRuntimeResponseShape::Agent,
    })
}

fn prepare_kwp_runtime_request(
    request: RuntimeQueryRequest,
    grant: &RuntimeGrant,
    configured_model: Option<&str>,
    cwd: &Path,
) -> Result<PreparedWorkerRuntimeRequest, KwpError> {
    let model = resolve_worker_runtime_model(configured_model, grant)?;
    ensure_model_preference_matches(request.model_preferences.as_ref(), &model)?;
    validate_runtime_output_tokens(Some(request.max_tokens))?;
    let mut query = crate::runtime::AgentQueryRequest::new(
        model,
        cwd,
        request.system_prompt.unwrap_or_default(),
        kwp_runtime_prompt(&request.messages)?,
    );
    query.max_output_tokens = Some(request.max_tokens);
    Ok(PreparedWorkerRuntimeRequest {
        query,
        response_shape: WorkerRuntimeResponseShape::Kwp,
    })
}

fn resolve_worker_runtime_model(
    configured_model: Option<&str>,
    grant: &RuntimeGrant,
) -> Result<String, KwpError> {
    let selected = configured_model
        .map(str::trim)
        .filter(|model| !model.is_empty())
        .ok_or_else(|| KwpError::denied("runtime.model"))?;
    if grant
        .models
        .as_ref()
        .is_some_and(|models| !models.iter().any(|model| model == selected))
    {
        return Err(KwpError::denied("runtime.model"));
    }
    Ok(selected.to_string())
}

fn validate_runtime_output_tokens(tokens: Option<u32>) -> Result<(), KwpError> {
    if tokens.is_some_and(|tokens| tokens == 0 || tokens > KWP_MAX_RUNTIME_OUTPUT_TOKENS) {
        Err(KwpError::quota("runtime.output_tokens"))
    } else {
        Ok(())
    }
}

fn validate_runtime_sampling(
    thinking_level: Option<&str>,
    temperature: Option<f32>,
) -> Result<(), KwpError> {
    if thinking_level.is_some_and(|level| level.trim().is_empty()) {
        return Err(KwpError::BadRequest(
            "runtime thinking_level must not be empty".to_string(),
        ));
    }
    if temperature.is_some_and(|value| !value.is_finite() || !(0.0..=1.0).contains(&value)) {
        return Err(KwpError::BadRequest(
            "runtime temperature must be between 0 and 1".to_string(),
        ));
    }
    Ok(())
}

fn ensure_model_preference_matches(
    preferences: Option<&Value>,
    selected_model: &str,
) -> Result<(), KwpError> {
    let Some(hints) = preferences.and_then(|value| value.get("hints")) else {
        return Ok(());
    };
    let hints = hints.as_array().ok_or_else(|| {
        KwpError::BadRequest("modelPreferences.hints must be an array".to_string())
    })?;
    if hints.is_empty()
        || hints
            .iter()
            .any(|hint| hint.get("name").and_then(Value::as_str) == Some(selected_model))
    {
        Ok(())
    } else {
        Err(KwpError::denied("runtime.model"))
    }
}

fn kwp_runtime_prompt(messages: &Value) -> Result<String, KwpError> {
    let messages = messages
        .as_array()
        .ok_or_else(|| KwpError::BadRequest("runtime messages must be an array".to_string()))?;
    let mut lines = Vec::with_capacity(messages.len());
    for message in messages {
        let role = message
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user");
        let content = message
            .get("content")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                KwpError::BadRequest("runtime message content must be an array".to_string())
            })?;
        let text = content
            .iter()
            .filter_map(kwp_text_content)
            .collect::<Vec<_>>();
        if text.is_empty() {
            return Err(KwpError::BadRequest(
                "runtime message has no text content".to_string(),
            ));
        }
        lines.push(format!("{role}: {}", text.join("\n")));
    }
    if lines.is_empty() {
        Err(KwpError::BadRequest(
            "runtime messages must not be empty".to_string(),
        ))
    } else {
        Ok(lines.join("\n\n"))
    }
}

fn kwp_text_content(content: &Value) -> Option<&str> {
    (content.get("type").and_then(Value::as_str) == Some("text"))
        .then(|| content.get("text").and_then(Value::as_str))
        .flatten()
}

pub(super) fn worker_runtime_response(
    response: crate::runtime::AgentQueryResponse,
    shape: WorkerRuntimeResponseShape,
) -> Result<Value, KwpError> {
    match shape {
        WorkerRuntimeResponseShape::Agent => serde_json::to_value(response),
        WorkerRuntimeResponseShape::Kwp => Ok(serde_json::json!({
            "content": [{ "type": "text", "text": response.text }],
            "stopReason": response.stop_reason,
        })),
    }
    .map_err(|error| KwpError::Internal(error.to_string()))
}
