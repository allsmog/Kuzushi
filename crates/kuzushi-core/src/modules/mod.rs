use self::support::resolve_tool_target;
use crate::findings::FindingStore;
use crate::runtime::AgentRuntime;
use anyhow::{Context, Result};
pub(in crate::modules) use bounty_module::*;
pub(in crate::modules) use campaign_module::*;
pub(in crate::modules) use carlini_threat_hunt_module::*;
pub(in crate::modules) use classifier_score::run_classifier_score_tool;
pub(in crate::modules) use codeql_db_module::*;
pub(in crate::modules) use coverage_module::*;
pub(in crate::modules) use cpg_module::*;
pub(in crate::modules) use descriptor::*;
pub(in crate::modules) use engagement_module::*;
pub(in crate::modules) use entry_points_module::*;
pub(in crate::modules) use findings_module::*;
pub(in crate::modules) use fleet_module::*;
pub(in crate::modules) use full_mode_config_paths::*;
pub(in crate::modules) use full_mode_dry_run::*;
pub(in crate::modules) use full_mode_module::*;
pub(in crate::modules) use full_mode_tool_input::*;
pub(in crate::modules) use fuzz_module::*;
pub(in crate::modules) use input::*;
pub(in crate::modules) use offense_module::*;
pub(in crate::modules) use offense_review_module::*;
pub(in crate::modules) use options::*;
pub(in crate::modules) use pack_module::*;
pub(in crate::modules) use patch_module::*;
pub(in crate::modules) use pipeline_module::*;
pub(in crate::modules) use plugin_resolution::*;
pub(in crate::modules) use pwn::*;
pub(in crate::modules) use recon_module::*;
pub(in crate::modules) use report_module::*;
pub(in crate::modules) use resolve_tool_model::*;
pub(in crate::modules) use router_module::*;
pub(in crate::modules) use router_show_tool::*;
pub(in crate::modules) use run_deep_audit_tool::*;
pub(in crate::modules) use sast_run::*;
use serde_json::{json, Value};
pub(in crate::modules) use support::*;
pub(in crate::modules) use suppress_module::*;
pub(in crate::modules) use suppress_run::*;
pub(in crate::modules) use taint_iris::*;
pub(in crate::modules) use taint_iris_next::*;
pub(in crate::modules) use threat_intel_module::*;
pub(in crate::modules) use threat_leads_module::*;
pub(in crate::modules) use threat_model_module::*;
pub(in crate::modules) use trace::*;
pub(in crate::modules) use trace_module::*;
pub(in crate::modules) use triage::*;
pub(in crate::modules) use triage_module::*;
pub(in crate::modules) use uaf_hunt_module::*;
pub(in crate::modules) use verify::*;
pub(in crate::modules) use verify_module::*;
pub(in crate::modules) use worklist_module::*;
pub(in crate::modules) use workspace_module::*;
mod agentic_sast;
mod allowance_dispatch;
mod application;
mod scan_planning;
pub(crate) use scan_planning::validate_study_scan_selection;
pub use scan_planning::{
    inactive_scan_task_options, validate_scan_scope_contract, InactiveScanTaskOptions,
    ScanTaskPreview,
};
pub mod autonomy;
mod builtins;
mod catalog_query;
mod chrome_rce;
mod classifier_score;
pub(crate) mod context;
mod context_enrichment_adapter;
mod contracts;
mod descriptor;
pub mod display_name;
mod dynamic_loader;
mod engagement_module;
mod execution_context;
#[cfg(feature = "review-annotation-writes")]
mod findings_annotation;
mod findings_goals;
mod findings_groups;
mod findings_lessons;
mod findings_module;
mod findings_relationships;
mod findings_source_review;
mod fleet_module;
mod fuzz_module;
mod input;
mod native_scanners;
mod offense_module;
mod offense_review_module;
mod options;
pub(crate) use options::selected_source_paths;
mod pack_module;
mod patch_module;
mod phase_results;
mod pipeline;
mod planner_module;
pub use phase_results::phase_result_phase;
mod plugin_adapters;
mod plugin_resolution;
mod prompt_armor;
mod pwn;
mod registry;
mod report_module;
mod runtime_requirements;
mod sast_run;
mod sast_scan_delegation;
mod support;
mod taint_iris;
mod taint_iris_next;
mod trace;
mod trace_module;
mod triage;
pub(crate) use triage::freeze_triage_review_input;
pub(crate) use triage::source_evidence;
mod vendor_assessment;
mod verification_mode;
mod verify;
mod workspace_tools;

mod bounty_module;
mod campaign_module;
mod carlini_threat_hunt_module;
mod codeql_db_module;
mod coverage_module;
mod cpg_module;
mod entry_points_module;
mod full_mode_config_paths;
mod full_mode_dry_run;
mod full_mode_module;
mod full_mode_tool_input;
mod pipeline_module;
mod recon_module;
mod resolve_tool_model;
mod router_module;
mod router_show_tool;
mod run_deep_audit_tool;
mod suppress_module;
mod suppress_run;
#[cfg(test)]
mod tests;
mod threat_intel_module;
mod threat_leads_module;
mod threat_model_module;
mod triage_module;
mod uaf_hunt_module;
mod verify_module;
mod worklist_module;
mod workspace_module;

pub use agentic_sast::{AgenticSastPersistedRun, AgenticSastReport};
pub use autonomy::{
    gate as autonomy_gate, tool_phase, AutonomyDecision, AutonomyPosture, AutonomyRefusal,
    WorkflowPhase,
};
pub use builtins::{
    ApplicationToolCall, ObservedDispatchOutcome, PendingToolCallCompletion, PreparedToolInput,
    ToolCallIdentity,
};
pub use catalog_query::{RuntimeFilter, ToolQuery};
pub use contracts::{
    canonical_tool_phase, ApprovalPolicy, BuiltinModule, ContinuationSupport, DagNodeDescriptor,
    FileReferenceSemantics, FindingStoreRequirement, ModuleKind, ModuleMaturity, ModuleMetadata,
    OptionSpec, OptionType, PathSemantics, PromptSpec, RuntimeRequirement, ToolDescriptor,
    ToolEffect, ToolPhase, ToolPolicy, WorkspaceRequirement,
};
pub use contracts::{ExecutionAuthorization, ToolExecutionContext};
pub use display_name::tool_display_name;
pub use dynamic_loader::{
    approve_dynamic_module, default_dynamic_lockfile_path, inspect_dynamic_module,
    kwp_node_execution_available, revoke_dynamic_module, DynamicModuleInspection,
    DynamicModuleLoadOptions,
};
pub use options::{coerce_option_text, coerce_option_value, ensure_declared_tool_option};
pub use registry::{missing_executable_requirements, ExecutableRequirement, ModuleRegistry};
pub(crate) use runtime_requirements::tool_uses_frozen_threat_context;
pub use runtime_requirements::{
    agent_runtime_tool_names, tool_continuation, tool_defaults_to_workspace, tool_execution_model,
    tool_needs_finding_store, tool_needs_runtime, tool_requires_agent_runtime,
    tool_uses_agent_runtime, tool_uses_finding_store, tool_wants_runtime, wants_sast_runtime,
};
pub use sast_scan_delegation::sast_scan_delegated_tools;
pub use verification_mode::{delegated_execution_tools, verification_is_empirical};
