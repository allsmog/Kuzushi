use super::*;
use crate::options::{OptionScope, OptionTarget, ToolOptionStore};

const DRAFT_SECRET: &str = "draft-body-must-not-leak";

struct Fixture {
    _root: tempfile::TempDir,
    outside: tempfile::TempDir,
    workspace: crate::WorkspaceTarget,
    store: FindingStore,
    config: crate::V2Config,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let workspace = crate::WorkspaceTarget::new(root.path()).unwrap();
        let store = FindingStore::open(workspace.findings_db_path()).unwrap();
        std::fs::write(outside.path().join("draft.md"), DRAFT_SECRET).unwrap();
        std::fs::write(outside.path().join("plan.json"), "{}").unwrap();
        Self {
            _root: root,
            outside,
            workspace,
            store,
            config: crate::V2Config::default(),
        }
    }

    fn ctx(&self) -> ToolExecutionContext<'_> {
        ToolExecutionContext {
            config: &self.config,
            workspace: Some(&self.workspace),
            findings_store: Some(&self.store),
            trace: None,
            cancellation: None,
            authorization: Default::default(),
        }
    }

    fn input(&self) -> Value {
        json!({
            "draftPath": self.outside.path().join("draft.md").display().to_string(),
            "planPath": self.outside.path().join("plan.json").display().to_string(),
            "confirm": "sha256:preview",
        })
    }
}

#[test]
fn annotate_descriptor_is_explicit_runtime_free_workspace_write() {
    let registry = ModuleRegistry::with_v2_builtins();
    let tool = registry.resolve_tool(ANNOTATE_TOOL).unwrap();
    assert_eq!(tool.approval, ApprovalPolicy::Explicit);
    assert_eq!(tool.effect, ToolEffect::WorkspaceWrite);
    assert_eq!(tool.runtime_requirement, RuntimeRequirement::Never);
    assert_eq!(tool.workspace_requirement, WorkspaceRequirement::Required);
    assert!(tool.headless);
    assert!(!tool.phase_result);
    let names: Vec<&str> = tool.options.iter().map(|spec| spec.name.as_str()).collect();
    assert_eq!(names, ["draftPath", "planPath", "confirm"]);
    assert!(tool
        .options
        .iter()
        .all(|spec| spec.required && spec.default.is_none()));
    for spec in &tool.options[..2] {
        assert_eq!(spec.path_semantics, Some(PathSemantics::ExternalRead));
    }
    assert!(tool.prompts.is_empty());
}

#[test]
fn annotate_never_loads_stored_options() {
    let fixture = Fixture::new();
    let registry = ModuleRegistry::with_v2_builtins();
    let mut options = ToolOptionStore::new();
    for (scope, target) in [
        (OptionScope::Global, OptionTarget::All),
        (
            OptionScope::Session,
            OptionTarget::Module("findings".into()),
        ),
        (
            OptionScope::Workspace,
            OptionTarget::Tool(ANNOTATE_TOOL.into()),
        ),
    ] {
        options.set_value(scope, target, "confirm", json!("sha256:stored"));
    }
    let mut partial = fixture.input();
    partial.as_object_mut().unwrap().remove("confirm");
    assert!(registry
        .prepare_tool_input(ANNOTATE_TOOL, partial.clone(), Some(&options))
        .is_err());
    assert!(registry
        .prepare_dispatch_input(ANNOTATE_TOOL, partial, &fixture.ctx(), Some(&options))
        .is_err());
    let prepared = registry
        .prepare_tool_input(ANNOTATE_TOOL, fixture.input(), Some(&options))
        .unwrap();
    assert_eq!(prepared["confirm"], json!("sha256:preview"));
}

#[test]
fn annotate_rejects_unknown_or_missing_input() {
    let fixture = Fixture::new();
    let registry = ModuleRegistry::with_v2_builtins();
    let mut extra = fixture.input();
    extra["note"] = json!("inline");
    assert!(registry
        .prepare_dispatch_input(ANNOTATE_TOOL, extra, &fixture.ctx(), None)
        .is_err());
    assert!(registry
        .prepare_dispatch_input(ANNOTATE_TOOL, json!({}), &fixture.ctx(), None)
        .is_err());
}

#[test]
fn annotate_requires_explicit_authorization_without_leaking_draft() {
    let fixture = Fixture::new();
    let registry = ModuleRegistry::with_v2_builtins();
    let ctx = fixture.ctx();
    let outcome = registry
        .prepare_dispatch_input(ANNOTATE_TOOL, fixture.input(), &ctx, None)
        .and_then(|prepared| registry.dispatch_prepared_input_with_runtime(prepared, &ctx, None));
    let error = format!("{:#}", outcome.unwrap_err());
    assert!(error.contains("authorization"), "{error}");
    assert!(!error.contains(DRAFT_SECRET));
}

#[test]
fn annotate_executor_requires_a_workspace_and_never_uses_cwd() {
    let fixture = Fixture::new();
    let ctx = ToolExecutionContext {
        workspace: None,
        ..fixture.ctx()
    };
    let error = format!("{:#}", execute(&fixture.input(), &ctx).unwrap_err());
    assert!(error.contains("workspace target"), "{error}");
    assert!(!error.contains(DRAFT_SECRET));
}

#[test]
fn annotate_request_requires_every_field() {
    let input = json!({"draftPath": "a", "planPath": "b", "confirm": "  "});
    let error = AnnotateRequest::from_input(&input)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("confirm"));
    assert!(requires_explicit_input_only(ANNOTATE_TOOL));
    assert!(!requires_explicit_input_only("findings:lesson-save"));
}
