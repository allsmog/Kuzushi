use super::*;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Grant {
    #[serde(default)]
    pub fs: Vec<FsScopeGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<NetGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<RuntimeGrant>,
    #[serde(default)]
    pub bus: BusGrant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<FindingsGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ArtifactsGrant>,
    #[serde(default)]
    pub mcp: Vec<McpGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuzz: Option<FuzzGrant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exec: Option<Vec<ExecGrant>>,
    #[serde(default)]
    pub init_capabilities: InitCapabilities,
}

impl Grant {
    pub fn fs_scope(&self, scope: FsScope) -> Option<&FsScopeGrant> {
        self.fs.iter().find(|grant| grant.scope == scope)
    }

    pub fn allows_fs_write(&self, scope: FsScope) -> bool {
        if scope == FsScope::Input {
            return false;
        }
        self.fs_scope(scope)
            .is_some_and(|grant| grant.mode == FsMode::Rw)
    }

    pub fn mcp_grant(&self, alias: &str) -> Option<&McpGrant> {
        self.mcp.iter().find(|grant| grant.alias == alias)
    }

    pub fn validate(&self) -> Result<(), TrustError> {
        validate_input_fs_grants(&self.fs)?;
        validate_mcp_grants(&self.mcp)?;
        validate_fuzz_grant(self.fuzz.as_ref())?;
        validate_exec_grants(self.exec.as_deref())?;
        validate_runtime_grant(self.runtime.as_ref())?;
        Ok(())
    }
}

fn validate_input_fs_grants(grants: &[FsScopeGrant]) -> Result<(), TrustError> {
    if grants
        .iter()
        .any(|grant| grant.scope == FsScope::Input && grant.mode == FsMode::Rw)
    {
        return Err(invalid_grant("input filesystem scope must be read-only"));
    }
    Ok(())
}

fn validate_mcp_grants(grants: &[McpGrant]) -> Result<(), TrustError> {
    if grants.iter().any(|grant| {
        grant.mode != McpGrantMode::Dedicated || grant.workspace != McpWorkspaceMode::ReadWrite
    }) {
        return Err(invalid_grant(
            "MCP grants currently require mode=dedicated and workspace=read-write",
        ));
    }
    Ok(())
}

fn validate_fuzz_grant(grant: Option<&FuzzGrant>) -> Result<(), TrustError> {
    if grant.is_some_and(|grant| grant.network) {
        return Err(invalid_grant(
            "fuzz network grants are not supported by the host sandbox",
        ));
    }
    Ok(())
}

fn validate_exec_grants(grants: Option<&[ExecGrant]>) -> Result<(), TrustError> {
    if grants.is_some_and(|grants| !grants.is_empty()) {
        return Err(invalid_grant(
            "exec grants are not supported by the Node worker host",
        ));
    }
    Ok(())
}

fn validate_runtime_grant(grant: Option<&RuntimeGrant>) -> Result<(), TrustError> {
    let Some(grant) = grant else {
        return Ok(());
    };
    validate_runtime_budget(grant.max_cost_usd_per_invocation, "maxCostUsdPerInvocation")?;
    validate_runtime_budget(grant.max_cost_usd_per_run, "maxCostUsdPerRun")
}

fn validate_runtime_budget(value: f64, field: &str) -> Result<(), TrustError> {
    if !value.is_finite() || value < 0.0 {
        return Err(invalid_grant(&format!(
            "runtime {field} must be finite and non-negative"
        )));
    }
    Ok(())
}

fn invalid_grant(message: &str) -> TrustError {
    TrustError::LockfileInvalid(message.to_string())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FsScopeGrant {
    pub scope: FsScope,
    pub mode: FsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_files: Option<u64>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum FsScope {
    Workspace,
    #[serde(alias = "moduleData")]
    ModuleData,
    Input,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FsMode {
    Ro,
    Rw,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetGrant {
    #[serde(default)]
    pub allow: Vec<HostPattern>,
    #[serde(default)]
    pub credentials: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_requests_per_invocation: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_invocation: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostPattern(pub String);

impl HostPattern {
    pub fn matches(&self, host: &str, port: u16) -> bool {
        let Some((pattern_host, pattern_port)) = self.0.rsplit_once(':') else {
            return false;
        };
        if pattern_port.parse::<u16>().ok() != Some(port) {
            return false;
        }
        if let Some(suffix) = pattern_host.strip_prefix("*.") {
            let host = host.to_ascii_lowercase();
            let suffix = suffix.to_ascii_lowercase();
            return host
                .strip_suffix(&suffix)
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1);
        }
        pattern_host.eq_ignore_ascii_case(host)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeGrant {
    pub max_cost_usd_per_invocation: f64,
    pub max_cost_usd_per_run: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<Vec<String>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BusGrant {
    #[serde(default)]
    pub produce: Vec<TopicPattern>,
    #[serde(default)]
    pub consume: Vec<TopicPattern>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TopicPattern(pub String);

impl TopicPattern {
    pub fn matches(&self, topic: &str) -> bool {
        if self.0 == topic {
            return true;
        }
        if let Some(prefix) = self.0.strip_suffix("/*") {
            return topic.starts_with(prefix) && topic[prefix.len()..].starts_with('/');
        }
        false
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindingsGrant {
    pub create: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_per_invocation: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_severities: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactsGrant {
    pub write: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes_per_invocation: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FuzzGrant {
    #[serde(default)]
    pub engines: Vec<FuzzEngine>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_jobs_per_invocation: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cpu_seconds_per_invocation: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_artifacts_bytes_per_invocation: Option<u64>,
    #[serde(default)]
    pub network: bool,
}

impl FuzzGrant {
    pub fn allows_engine(&self, engine: FuzzEngine) -> bool {
        self.engines.iter().any(|allowed| *allowed == engine)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FuzzEngine {
    CargoFuzz,
    Libfuzzer,
    Aflplusplus,
    Jazzer,
    GoFuzz,
    Atheris,
    JsFuzzilli,
    PropertyTests,
    Symcc,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecGrant {
    pub bin: String,
    #[serde(default)]
    pub argv_allow: Vec<String>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum InitCapabilities {
    FsRead,
}

impl Default for InitCapabilities {
    fn default() -> Self {
        Self::FsRead
    }
}
