use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpCatalogEntry {
    pub alias: String,
    pub descriptor_hash: String,
    pub tools: BTreeMap<String, McpToolDescriptor>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpCatalog {
    entries: BTreeMap<String, McpCatalogEntry>,
}

impl McpCatalog {
    pub fn insert(&mut self, entry: McpCatalogEntry) {
        self.entries.insert(entry.alias.clone(), entry);
    }

    pub fn get(&self, alias: &str) -> Option<&McpCatalogEntry> {
        self.entries.get(alias)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct McpSessionKey {
    pub alias: String,
    pub module_id: ModuleId,
    pub module_digest: Digest,
    pub run_id: RunId,
    pub invocation_id: InvocationId,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpCallLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpCallRequest {
    pub invocation_id: InvocationId,
    pub alias: String,
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
    #[serde(default)]
    pub limits: McpCallLimits,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct McpCallResult {
    #[serde(default)]
    pub structured_content: Value,
    #[serde(default)]
    pub artifacts: Vec<ArtifactRef>,
}

#[derive(Clone, Debug, Default)]
pub struct HostMcpBroker {
    catalog: McpCatalog,
    mounts: BTreeMap<String, StdioMcpMount>,
}

impl HostMcpBroker {
    pub fn from_config(
        config: &crate::config::V2Config,
        workspace: Option<&crate::workspace::WorkspaceTarget>,
    ) -> Self {
        let mut broker = Self::default();
        for mount in &config.operator.mcp_mounts {
            broker.insert_mount(mount, workspace);
        }
        broker
    }

    pub fn catalog(&self) -> &McpCatalog {
        &self.catalog
    }

    pub(super) fn call_blocking_before(
        &self,
        session: McpSessionKey,
        request: McpCallRequest,
        worker_deadline: Instant,
        cancellation: Option<&crate::scan::ScanCancellation>,
    ) -> Result<McpCallResult, KwpError> {
        let mount = self
            .mounts
            .get(&request.alias)
            .ok_or_else(|| KwpError::denied("mcp.mount"))?;
        let timeout = broker_timeout_before(
            worker_deadline,
            KWP_DEFAULT_MCP_TIMEOUT,
            &[
                milliseconds(mount.timeout_ms),
                milliseconds(request.limits.deadline_ms),
                seconds(request.limits.cpu_seconds),
            ],
        )?;
        mount.call_with_timeout(session, request, timeout, cancellation)
    }

    fn insert_mount(
        &mut self,
        config: &crate::config::McpMountConfig,
        workspace: Option<&crate::workspace::WorkspaceTarget>,
    ) {
        let mount = StdioMcpMount::from_config(config, workspace);
        self.catalog.insert(mount.catalog_entry());
        self.mounts.insert(mount.alias.clone(), mount);
    }
}

#[derive(Clone, Debug)]
pub(super) struct StdioMcpMount {
    pub(super) alias: String,
    pub(super) command: Vec<String>,
    pub(super) descriptor_hash: String,
    pub(super) tools: BTreeMap<String, McpToolDescriptor>,
    pub(super) cwd: PathBuf,
    pub(super) timeout_ms: Option<u64>,
}

impl StdioMcpMount {
    fn from_config(
        config: &crate::config::McpMountConfig,
        workspace: Option<&crate::workspace::WorkspaceTarget>,
    ) -> Self {
        Self {
            alias: config.alias.clone(),
            command: config.command.clone(),
            descriptor_hash: config.descriptor_hash.clone(),
            tools: mcp_tools_from_config(&config.tools),
            cwd: mcp_mount_cwd(workspace),
            timeout_ms: config.timeout_ms,
        }
    }

    fn catalog_entry(&self) -> McpCatalogEntry {
        McpCatalogEntry {
            alias: self.alias.clone(),
            descriptor_hash: self.descriptor_hash.clone(),
            tools: self.tools.clone(),
        }
    }

    fn call_with_timeout(
        &self,
        session: McpSessionKey,
        request: McpCallRequest,
        timeout: Duration,
        cancellation: Option<&crate::scan::ScanCancellation>,
    ) -> Result<McpCallResult, KwpError> {
        let mut client = McpStdioClient::spawn(self, &session, timeout, cancellation)?;
        let tools = client.list_tools()?;
        ensure_mcp_descriptor_matches(&self.descriptor_hash, &tools)?;
        client.call_tool(&request.tool, request.arguments)
    }
}

fn mcp_mount_cwd(workspace: Option<&crate::workspace::WorkspaceTarget>) -> PathBuf {
    workspace
        .map(|workspace| workspace.root().to_path_buf())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn mcp_tools_from_config(
    tools: &[crate::config::McpMountToolConfig],
) -> BTreeMap<String, McpToolDescriptor> {
    tools
        .iter()
        .map(|tool| {
            (
                tool.name.clone(),
                McpToolDescriptor {
                    name: tool.name.clone(),
                    description: tool.description.clone(),
                    input_schema: tool.input_schema.clone(),
                    output_schema: tool.output_schema.clone(),
                },
            )
        })
        .collect()
}

fn ensure_mcp_descriptor_matches(
    expected_hash: &str,
    tools: &BTreeMap<String, McpToolDescriptor>,
) -> Result<(), KwpError> {
    let actual = mcp_descriptor_hash_from_tools(tools)?;
    if actual == expected_hash {
        Ok(())
    } else {
        Err(KwpError::denied("mcp.descriptor"))
    }
}

pub fn mcp_descriptor_hash_from_tools(
    tools: &BTreeMap<String, McpToolDescriptor>,
) -> Result<String, KwpError> {
    descriptor_hash_from_value(&serde_json::json!({ "tools": tools }))
        .map_err(|error| KwpError::Internal(error.to_string()))
}
