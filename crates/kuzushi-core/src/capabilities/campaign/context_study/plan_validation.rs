use super::*;

pub(super) fn validate_context_identity(id: &str, plan: &Value) -> Result<()> {
    anyhow::ensure!(
        plan["kind"] == KIND && plan["schemaVersion"] == 1,
        "not a supported context study"
    );
    anyhow::ensure!(
        plan["campaignId"] == id && plan["requiresWorkApproval"] == true,
        "context study identity or approval requirement changed"
    );
    Ok(())
}

pub(super) fn validate_generation_job(plan: &Value, job: &Value, tool: &str) -> Result<()> {
    anyhow::ensure!(
        job["jobId"] == JOB && job["tool"] == tool,
        "context study job changed"
    );
    anyhow::ensure!(
        plan["model"] == job["input"]["model"],
        "context study model differs from its job"
    );
    Ok(())
}

pub(super) fn required_text(value: &Value, key: &str) -> Result<String> {
    value[key]
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .map(str::to_owned)
        .with_context(|| format!("context study needs {key}"))
}
