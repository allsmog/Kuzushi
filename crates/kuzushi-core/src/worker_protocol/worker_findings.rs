use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkerFindingInput {
    #[serde(default, alias = "rule_id")]
    rule_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default, alias = "file_path")]
    file_path: Option<String>,
    #[serde(default, alias = "start_line")]
    start_line: Option<u32>,
    #[serde(default, alias = "end_line")]
    end_line: Option<u32>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    fingerprint: Option<String>,
    #[serde(default, alias = "actor_fingerprint")]
    actor_fingerprint: Option<String>,
    #[serde(default, alias = "static_proof_state")]
    static_proof_state: Option<crate::findings::StaticProofState>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    evidence: Vec<crate::findings::FindingEvidence>,
    #[serde(default, alias = "dedup_key")]
    dedup_key: Option<String>,
    #[serde(default, alias = "source_signature")]
    source_signature: Option<String>,
    #[serde(default, alias = "vuln_source")]
    vuln_source: Option<crate::findings::VulnSource>,
}

pub(super) fn worker_findings_from_value(
    value: &Value,
    default_tool: &str,
) -> Result<Vec<crate::findings::Finding>, KwpError> {
    let Some(findings) = value.as_array() else {
        return Err(KwpError::BadRequest(
            "findings must be an array".to_string(),
        ));
    };
    findings
        .iter()
        .cloned()
        .map(|finding| worker_finding_from_value(finding, default_tool))
        .collect()
}

pub(super) fn worker_finding_from_value(
    value: Value,
    default_tool: &str,
) -> Result<crate::findings::Finding, KwpError> {
    let input: WorkerFindingInput =
        serde_json::from_value(value).map_err(|error| KwpError::BadRequest(error.to_string()))?;
    reject_worker_identity_overrides(&input)?;
    let file_path = required_text(input.file_path.clone(), "finding.filePath")?;
    let start_line = input.start_line.unwrap_or(1);
    let message = input
        .message
        .clone()
        .or_else(|| input.title.clone())
        .unwrap_or_else(|| "worker finding".to_string());
    let rule_id = input
        .rule_id
        .clone()
        .unwrap_or_else(|| format!("{default_tool}:finding"));
    let severity = worker_finding_severity(input.severity.clone())?;
    let mut finding = crate::findings::Finding::new_tool(
        default_tool,
        rule_id,
        file_path,
        start_line,
        input.end_line,
        severity,
        message,
    );
    apply_worker_finding_overrides(&mut finding, input);
    Ok(finding)
}

fn apply_worker_finding_overrides(
    finding: &mut crate::findings::Finding,
    input: WorkerFindingInput,
) {
    if let Some(value) = nonempty_text(input.title) {
        finding.title = value;
    }
    finding.actor_fingerprint = input.actor_fingerprint;
    finding.static_proof_state = input.static_proof_state;
    finding.remediation = input.remediation;
    finding.references = input.references;
    finding.evidence = input.evidence;
    finding.vuln_source = input.vuln_source.or_else(|| finding.vuln_source.take());
}

fn reject_worker_identity_overrides(input: &WorkerFindingInput) -> Result<(), KwpError> {
    let forbidden = [
        ("fingerprint", input.fingerprint.as_ref()),
        ("dedupKey", input.dedup_key.as_ref()),
        ("sourceSignature", input.source_signature.as_ref()),
    ];
    if let Some((field, _)) = forbidden.into_iter().find(|(_, value)| value.is_some()) {
        return Err(KwpError::BadRequest(format!(
            "finding.{field} is host-owned; use actorFingerprint for producer identity"
        )));
    }
    Ok(())
}

fn required_text(value: Option<String>, field: &str) -> Result<String, KwpError> {
    nonempty_text(value).ok_or_else(|| KwpError::BadRequest(format!("{field} omitted")))
}

fn nonempty_text(value: Option<String>) -> Option<String> {
    value
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn worker_finding_severity(value: Option<String>) -> Result<crate::findings::Severity, KwpError> {
    let Some(value) = value else {
        return Ok(crate::findings::Severity::Unknown);
    };
    crate::findings::Severity::try_from(value.as_str())
        .map_err(|error| KwpError::BadRequest(error.to_string()))
}

pub(super) fn ensure_finding_severities_allowed(
    grant: &FindingsGrant,
    findings: &[crate::findings::Finding],
) -> Result<(), KwpError> {
    if grant.allowed_severities.is_empty() {
        return Ok(());
    }
    if findings
        .iter()
        .all(|finding| severity_allowed(grant, finding.severity))
    {
        Ok(())
    } else {
        Err(KwpError::denied("findings.severity"))
    }
}

fn severity_allowed(grant: &FindingsGrant, severity: crate::findings::Severity) -> bool {
    grant
        .allowed_severities
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(severity.as_str()))
}
