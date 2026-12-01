use super::document::regeneration_title;

pub(super) fn generation_title_override(
    generation: &crate::app::StudyContextGeneration,
) -> Option<&'static str> {
    if generation.show_rejected || generation.result_error.is_some() {
        return None;
    }
    if generation.context_input.get("sourcePaths").is_some() {
        return Some(if generation.has_result() {
            " EVIDENCE CONTEXT DRAFT "
        } else {
            " PLAN EVIDENCE CONTEXT "
        });
    }
    if generation.is_workflow_proposal() {
        return Some(" WORKFLOW PROPOSAL PLAN ");
    }
    remaining_generation_title_override(generation)
}

fn remaining_generation_title_override(
    generation: &crate::app::StudyContextGeneration,
) -> Option<&'static str> {
    if generation.is_question() {
        return Some(if generation.show_answer {
            " CONTEXT ANSWER "
        } else {
            " ASK ABOUT CONTEXT "
        });
    }
    if generation.is_scope_context() {
        return Some(if generation.has_result() {
            " FILE-GROUP CONTEXT DRAFT "
        } else {
            " GENERATE FILE-GROUP CONTEXT "
        });
    }
    if generation.is_lesson() {
        return Some(if generation.has_result() {
            " GENERATED LESSON DRAFT "
        } else {
            " GENERATE LESSON DRAFT "
        });
    }
    generation
        .is_regeneration()
        .then(|| regeneration_title(generation.has_result()))
}
