//! Operator-confirmed review notes. Compiled only with the
//! `review-annotation-writes` feature so default builds expose no new write.
//!
//! The tool accepts explicit input only: stored options never apply, the
//! descriptor requires explicit approval, and no runtime, model, or network is
//! involved. Draft and plan contents are never echoed in output or errors.
use super::*;

pub(in crate::modules) const ANNOTATE_TOOL: &str = "findings:annotate";

pub(crate) fn annotate_tool() -> ToolDescriptor {
    let mut tool = tool_with_options(
        ANNOTATE_TOOL,
        "Record an operator review note from a reviewed draft and plan. Requires the exact preview digest; stored options never apply.",
        annotate_options(),
    )
    .with_policy(tool_policy(
        ToolPhase::Review,
        RuntimeRequirement::Never,
        ToolEffect::WorkspaceWrite,
        WorkspaceRequirement::Required,
        FindingStoreRequirement::Required,
    ))
    .without_phase_result();
    tool.approval = ApprovalPolicy::Explicit;
    tool
}

fn annotate_options() -> Vec<OptionSpec> {
    vec![
        opt("draftPath", OptionType::Path, "Reviewed note draft file.")
            .external_read()
            .required(),
        opt(
            "planPath",
            OptionType::Path,
            "Reviewed annotation plan file.",
        )
        .external_read()
        .required(),
        opt(
            "confirm",
            OptionType::String,
            "Exact preview digest shown to the operator.",
        )
        .required(),
    ]
}

/// Annotation input is never merged from global, workspace, or session options.
pub(in crate::modules) fn requires_explicit_input_only(name: &str) -> bool {
    name == ANNOTATE_TOOL
}

pub(in crate::modules) fn execute(input: &Value, ctx: &ToolExecutionContext<'_>) -> Result<Value> {
    ctx.ensure_active()?;
    let target = ctx
        .workspace
        .context("findings:annotate requires an explicit workspace target")?;
    let request = AnnotateRequest::from_input(input)?;
    crate::storage_v3::review_annotation::submit_operator_note(
        target,
        &request.draft_path,
        &request.plan_path,
        request.confirm,
    )
}

struct AnnotateRequest<'a> {
    draft_path: std::path::PathBuf,
    plan_path: std::path::PathBuf,
    confirm: &'a str,
}

impl<'a> AnnotateRequest<'a> {
    fn from_input(input: &'a Value) -> Result<Self> {
        Ok(Self {
            draft_path: required_path(input, "draftPath")?,
            plan_path: required_path(input, "planPath")?,
            confirm: required_text(input, "confirm")?,
        })
    }
}

fn required_path(input: &Value, key: &str) -> Result<std::path::PathBuf> {
    required_text(input, key).map(std::path::PathBuf::from)
}

fn required_text<'a>(input: &'a Value, key: &str) -> Result<&'a str> {
    input
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .with_context(|| format!("findings:annotate requires {key}"))
}

#[cfg(test)]
mod tests;
