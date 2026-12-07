use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct McpGrant {
    pub alias: String,
    #[serde(default)]
    pub tools: Vec<String>,
    pub mode: McpGrantMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_calls_per_invocation: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_seconds_per_invocation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_invocation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_artifacts_bytes_per_invocation: Option<u64>,
    pub workspace: McpWorkspaceMode,
}

impl McpGrant {
    pub fn allows_tool(&self, tool: &str) -> bool {
        self.tools.iter().any(|allowed| allowed == tool)
    }
}

pub(super) fn ensure_supported_mcp_grant(grant: &McpGrant) -> Result<(), KwpError> {
    if grant.mode != McpGrantMode::Dedicated {
        return Err(KwpError::denied("mcp.mode"));
    }
    if grant.workspace != McpWorkspaceMode::ReadWrite {
        return Err(KwpError::denied("mcp.workspace"));
    }
    Ok(())
}

pub(super) fn apply_mcp_grant_limits(grant: &McpGrant, limits: &mut McpCallLimits) {
    let grant_deadline_ms = grant
        .max_cpu_seconds_per_invocation
        .and_then(|seconds| seconds.checked_mul(1_000));
    limits.deadline_ms = min_optional_u64(limits.deadline_ms, grant_deadline_ms);
    limits.artifact_bytes = min_optional_u64(
        limits.artifact_bytes,
        grant.max_artifacts_bytes_per_invocation,
    );
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum McpGrantMode {
    Shared,
    Dedicated,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum McpWorkspaceMode {
    ReadOnly,
    ScratchOnly,
    ReadWrite,
}
