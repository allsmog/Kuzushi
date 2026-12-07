use super::*;
use crate::{PrereqPlanAction, PrereqPlanStep};

#[test]
fn plain_prerequisite_plan_preserves_the_held_draft_control_limit() {
    let model = PlainPrereqPlanModel::from_prompt_model(PrereqPromptModel {
        input_blocked: true,
        final_tool: "sast:scan".into(),
        recommended_action: "reuse".into(),
        steps: Vec::new(),
    });
    assert!(model.rows.iter().any(|row| row.contains("Finish or clear")));
    assert!(!model.rows.iter().any(|row| row.starts_with("actions:")));
}

fn context_snapshot_fixture_path() -> std::path::PathBuf {
    kuzushi_core::context_snapshot_path("")
}

#[test]
fn prereq_prompt_model_formats_step_details() {
    let prompt = PendingPrereqPrompt {
        final_tool: "offense-review:threat-hunt".to_string(),
        recommended_action: PrereqPlanAction::Reuse,
        steps: vec![PrereqPlanStep {
            tool: "context-lite:index".to_string(),
            artifact_path: context_snapshot_fixture_path(),
            artifact_label: "context snapshot".to_string(),
            artifact_state: PrereqArtifactState::Cached,
            writes: vec![context_snapshot_fixture_path()],
            model_backed: false,
            expensive: false,
            risk: "local filesystem reads only".to_string(),
            cost_hint: "no model cost".to_string(),
        }],
    };

    let model = PrereqPromptModel::from_prompt(&prompt);

    assert_eq!(model.final_tool, "offense-review:threat-hunt");
    assert_eq!(model.recommended_action, "reuse");
    assert_eq!(model.steps[0].state_label, "cached");
    assert!(model.steps[0].cached);
    assert_eq!(model.steps[0].state_hint, None);
    assert_eq!(model.steps[0].artifact_label, "context snapshot");
    assert_eq!(model.steps[0].tool, "context-lite:index");
    assert_eq!(model.steps[0].writes, ".kuzushi/context-snapshot.json");
    assert_eq!(model.steps[0].risk, "local filesystem reads only");
    assert_eq!(model.steps[0].cost_hint, "no model cost");
}

#[test]
fn prereq_prompt_model_marks_invalid_artifacts_non_reusable() {
    let prompt = PendingPrereqPrompt {
        final_tool: "sast:scan".to_string(),
        recommended_action: PrereqPlanAction::Approve,
        steps: vec![PrereqPlanStep {
            tool: "context:build".to_string(),
            artifact_path: context_snapshot_fixture_path(),
            artifact_label: "context snapshot".to_string(),
            artifact_state: PrereqArtifactState::Invalid,
            writes: vec![context_snapshot_fixture_path()],
            model_backed: false,
            expensive: false,
            risk: "local filesystem reads only".to_string(),
            cost_hint: "no model cost".to_string(),
        }],
    };

    let model = PrereqPromptModel::from_prompt(&prompt);

    assert_eq!(model.recommended_action, "approve");
    assert_eq!(model.steps[0].state_label, "invalid");
    assert!(!model.steps[0].cached);
    assert_eq!(
        model.steps[0].state_hint,
        Some("invalid artifact; approve or regenerate before reuse")
    );
}

#[test]
fn plain_prereq_plan_model_formats_operator_rows() {
    let prompt = PendingPrereqPrompt {
        final_tool: "offense-review:threat-hunt".to_string(),
        recommended_action: PrereqPlanAction::Reuse,
        steps: vec![PrereqPlanStep {
            tool: "context-lite:index".to_string(),
            artifact_path: context_snapshot_fixture_path(),
            artifact_label: "context snapshot".to_string(),
            artifact_state: PrereqArtifactState::Cached,
            writes: vec![context_snapshot_fixture_path()],
            model_backed: false,
            expensive: false,
            risk: "local filesystem reads only".to_string(),
            cost_hint: "no model cost".to_string(),
        }],
    };

    let model = PlainPrereqPlanModel::from_prompt_model(PrereqPromptModel::from_prompt(&prompt));

    assert_eq!(model.title, "PREREQUISITE PLAN");
    assert_eq!(
        model.rows,
        vec![
            "final tool: offense-review:threat-hunt".to_string(),
            "review required before prerequisites or final tool start".to_string(),
            "- cached context snapshot via context-lite:index".to_string(),
            "  writes: .kuzushi/context-snapshot.json".to_string(),
            "  risk: local filesystem reads only".to_string(),
            "  cost: no model cost".to_string(),
            "actions: approve | reuse cached | regenerate | cancel (recommended: reuse)"
                .to_string(),
        ]
    );
}

#[test]
fn plain_prereq_plan_model_explains_invalid_artifact_state() {
    let prompt = PendingPrereqPrompt {
        final_tool: "sast:scan".to_string(),
        recommended_action: PrereqPlanAction::Approve,
        steps: vec![PrereqPlanStep {
            tool: "context:build".to_string(),
            artifact_path: context_snapshot_fixture_path(),
            artifact_label: "context snapshot".to_string(),
            artifact_state: PrereqArtifactState::Invalid,
            writes: vec![context_snapshot_fixture_path()],
            model_backed: false,
            expensive: false,
            risk: "local filesystem reads only".to_string(),
            cost_hint: "no model cost".to_string(),
        }],
    };

    let model = PlainPrereqPlanModel::from_prompt_model(PrereqPromptModel::from_prompt(&prompt));

    assert!(model
        .rows
        .contains(&"- invalid context snapshot via context:build".to_string()));
    assert!(model
        .rows
        .contains(&"  state: invalid artifact; approve or regenerate before reuse".to_string()));
}
