use super::*;

pub(super) fn initialize_then_call_worker(
    receiver: &mpsc::Receiver<Result<Option<RpcMessage>, KwpError>>,
    stdin: &mut impl Write,
    run: NodeWorkerRun<'_>,
    session: &mut WorkerHostSession<'_>,
) -> Result<Value, KwpError> {
    let initialize_id = RpcId::from(1_u64);
    write_rpc_message(
        stdin,
        &RpcMessage::request(
            initialize_id.clone(),
            "initialize",
            worker_initialize_params(session.module),
        ),
    )?;
    let initialize = drive_worker_until_response(receiver, stdin, &initialize_id, session, false)?;
    validate_worker_initialize(&initialize, session.module, session.tool_name)?;
    session.initializing = false;

    let tool_call_id = RpcId::from(2_u64);
    write_rpc_message(
        stdin,
        &RpcMessage::request(
            tool_call_id.clone(),
            "tools/call",
            worker_tool_call_params(
                session.module,
                session.tool_name,
                run.input,
                run.context,
                &session.invocation_id,
                &session.run_id,
            ),
        ),
    )?;
    drive_worker_until_response(receiver, stdin, &tool_call_id, session, true)
}

fn worker_initialize_params(module: &VerifiedModule) -> Value {
    serde_json::json!({
        "_kuzushi": {
            "protocolVersion": KWP_VERSION,
            "moduleDigest": module.digest.0,
            "descriptorHash": module.descriptor_hash,
            "grant": module.grant.as_ref(),
            "limits": {
                "maxConcurrentInvocations": 1
            }
        }
    })
}

fn worker_tool_call_params(
    module: &VerifiedModule,
    tool_name: &str,
    input: &Value,
    ctx: &crate::modules::ToolExecutionContext<'_>,
    invocation_id: &InvocationId,
    run_id: &RunId,
) -> Value {
    serde_json::json!({
        "name": tool_name,
        "arguments": input,
        "_kuzushi": {
            "invocationId": invocation_id.0,
            "runId": run_id.0,
            "epoch": KWP_WORKER_EPOCH,
        },
        "context": worker_context_json(module, ctx, invocation_id, run_id),
    })
}

fn worker_context_json(
    module: &VerifiedModule,
    ctx: &crate::modules::ToolExecutionContext<'_>,
    invocation_id: &InvocationId,
    run_id: &RunId,
) -> Value {
    serde_json::json!({
        "cwd": ".",
        "config": {
            "model": ctx.config.model,
        },
        "kwp": {
            "version": KWP_VERSION,
            "invocationId": invocation_id.0,
            "runId": run_id.0,
            "epoch": KWP_WORKER_EPOCH,
            "moduleDigest": module.digest.0,
            "descriptorHash": module.descriptor_hash,
        }
    })
}

pub(super) fn worker_runtime_cwd(
    module: &VerifiedModule,
    ctx: &crate::modules::ToolExecutionContext<'_>,
) -> PathBuf {
    ctx.workspace
        .map(|workspace| workspace.root().to_path_buf())
        .unwrap_or_else(|| module.module_root.clone())
}

pub(super) fn write_rpc_message(writer: &mut impl Write, message: &RpcMessage) -> Result<(), KwpError> {
    let bytes = encode_rpc_line(message)?;
    writer
        .write_all(&bytes)
        .map_err(|error| KwpError::Internal(format!("could not write KWP message: {error}")))?;
    writer
        .flush()
        .map_err(|error| KwpError::Internal(format!("could not flush KWP message: {error}")))
}

fn validate_worker_initialize(
    initialize: &Value,
    module: &VerifiedModule,
    tool_name: &str,
) -> Result<(), KwpError> {
    let version = worker_protocol_version(initialize)?;
    ensure_worker_protocol_version(version)?;
    let descriptor = worker_initialize_descriptor(initialize)?;
    ensure_worker_module_id(&descriptor, module)?;
    ensure_worker_tool_advertised(&descriptor, tool_name)?;
    let descriptor_hash = worker_initialize_descriptor_hash(&descriptor)?;
    ensure_worker_descriptor_hash(&descriptor_hash, module)
}

fn worker_protocol_version(initialize: &Value) -> Result<&str, KwpError> {
    initialize
        .get("protocolVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            KwpError::BadRequest("worker initialize omitted protocolVersion".to_string())
        })
}

fn ensure_worker_protocol_version(version: &str) -> Result<(), KwpError> {
    if version != KWP_VERSION {
        return Err(KwpError::BadRequest(format!(
            "worker protocolVersion {version:?} does not match host {KWP_VERSION:?}"
        )));
    }
    Ok(())
}

fn ensure_worker_module_id(
    descriptor: &WorkerInitializeDescriptor,
    module: &VerifiedModule,
) -> Result<(), KwpError> {
    if descriptor.module.id != module.module_id.0 {
        return Err(KwpError::BadRequest(format!(
            "worker module id {module_id:?} does not match approved module {:?}",
            module.module_id.0,
            module_id = descriptor.module.id
        )));
    }
    Ok(())
}

fn ensure_worker_tool_advertised(
    descriptor: &WorkerInitializeDescriptor,
    tool_name: &str,
) -> Result<(), KwpError> {
    if !descriptor.tools.iter().any(|tool| tool.name == tool_name) {
        return Err(KwpError::BadRequest(format!(
            "worker initialize did not advertise tool {tool_name:?}"
        )));
    }
    Ok(())
}

fn worker_initialize_descriptor_hash(
    descriptor: &WorkerInitializeDescriptor,
) -> Result<String, KwpError> {
    let descriptor_value =
        serde_json::to_value(&descriptor).map_err(|error| KwpError::Internal(error.to_string()))?;
    descriptor_hash_from_value(&descriptor_value)
        .map_err(|error| KwpError::Internal(error.to_string()))
}

fn ensure_worker_descriptor_hash(
    descriptor_hash: &str,
    module: &VerifiedModule,
) -> Result<(), KwpError> {
    if descriptor_hash != module.descriptor_hash {
        return Err(KwpError::BadRequest(format!(
            "worker descriptor hash changed after approval: lockfile has {}, worker initialized with {}",
            module.descriptor_hash, descriptor_hash
        )));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
pub(super) struct WorkerInitializeDescriptor {
    module: crate::modules::ModuleMetadata,
    #[serde(default)]
    hidden: bool,
    tools: Vec<crate::modules::ToolDescriptor>,
}

pub(super) fn worker_initialize_descriptor(
    initialize: &Value,
) -> Result<WorkerInitializeDescriptor, KwpError> {
    serde_json::from_value(serde_json::json!({
        "module": initialize.get("module").cloned().unwrap_or(Value::Null),
        "hidden": initialize.get("hidden").cloned().unwrap_or(Value::Bool(false)),
        "tools": initialize.get("tools").cloned().unwrap_or(Value::Null),
    }))
    .map_err(|error| {
        KwpError::BadRequest(format!("worker initialize descriptor is invalid: {error}"))
    })
}
