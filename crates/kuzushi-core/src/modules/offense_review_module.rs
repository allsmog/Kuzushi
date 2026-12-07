use super::*;

pub(crate) fn offense_review_module() -> BuiltinModule {
    builtin_module(
        "offense-review",
        "Offense Review",
        ModuleKind::Offense,
        "Model-backed offensive review tools over existing threat-model artifacts.",
        tools_with_policy(
            workspace_policy(
                ToolPhase::Scan,
                RuntimeRequirement::Always,
                FindingStoreRequirement::Required,
            ),
            vec![threat_hunt_tool()],
        ),
        vec![dag(
            "offense-review:threat-hunt",
            "findings",
            &["threat-model:build"],
        )],
    )
}

fn threat_hunt_tool() -> ToolDescriptor {
    tool_with_options(
        "offense-review:threat-hunt",
        "Experimental actor-guided source observations from threat-model context. Snippet coverage, immutable discovery scope and useful outcomes remain unqualified; this action does not complete Scan.",
        carlini_threat_hunt_options(),
    )
    .with_discovery_maturity(ModuleMaturity::Labs)
    .without_phase_result()
    .with_continuation(ContinuationSupport::Staged)
    .with_prompt(editable_prompt(
        "offensive review mission",
        "offense-review",
        "threat-hunt",
        "CARLINI_THREAT_HUNT_PROMPT",
        crate::capabilities::carlini_threat_hunt::DEFAULT_CARLINI_MISSION.to_string(),
    ))
}

fn carlini_threat_hunt_options() -> Vec<OptionSpec> {
    vec![
        target_option(),
        bound_threat_model_option(),
        max_findings_option(20).integer_range(1, 500),
        carlini_max_actors_option(),
        carlini_runs_per_actor_option(),
        carlini_prompt_context_option(),
        carlini_debug_inline_threats_option(),
        carlini_query_reasoning_option(),
        carlini_query_limit(
            "maxOutputTokens",
            &["max_output_tokens", "maxTokens"],
            "Requested response tokens per initial, retry or repair query. Adapter support varies; use approved call limits for spending control.",
            4096,
            256,
            32768,
        ),
        carlini_query_limit(
            "maxModelTurns",
            &["max_model_turns"],
            "Maximum model turns per initial, retry or repair query.",
            4,
            1,
            16,
        ),
        opt(
            "CARLINI_THREAT_HUNT_PROMPT",
            OptionType::String,
            "Prompt text or path override for Carlini threat hunt.",
        )
        .inline_or_workspace_file()
        .advanced(),
        model_option(),
    ]
}

fn carlini_query_reasoning_option() -> OptionSpec {
    opt(
        "thinkingLevel",
        OptionType::Enum,
        "Optional reasoning override; omitted values inherit the selected runtime.",
    )
    .aliases(&["thinking_level", "reasoningEffort", "effort"])
    .choices(&["minimal", "low", "medium", "high", "xhigh"])
    .advanced()
}

fn carlini_query_limit(
    name: &str,
    aliases: &[&str],
    description: &str,
    default: i64,
    min: i64,
    max: i64,
) -> OptionSpec {
    opt(name, OptionType::Int, description)
        .aliases(aliases)
        .default(json!(default))
        .integer_range(min, max)
        .advanced()
}

fn carlini_max_actors_option() -> OptionSpec {
    opt(
        "maxActors",
        OptionType::Int,
        "Maximum threat-model actors to hunt.",
    )
    .aliases(&["max_actors"])
    .default(json!(5))
    .integer_range(1, 8)
    .advanced()
}

fn carlini_runs_per_actor_option() -> OptionSpec {
    opt("runsPerActor", OptionType::Int, "Runs per selected actor.")
        .aliases(&["runs_per_actor"])
        .default(json!(1))
        .integer_range(1, 3)
        .advanced()
}

fn carlini_prompt_context_option() -> OptionSpec {
    opt(
        "promptContext",
        OptionType::Enum,
        "Actor prompt context variant.",
    )
    .aliases(&["prompt_context"])
    .choices(&["actor-flows", "actor-flows-threat-titles"])
    .default(json!("actor-flows"))
    .advanced()
}

fn carlini_debug_inline_threats_option() -> OptionSpec {
    opt(
        "debugInlineThreats",
        OptionType::Bool,
        "Inline raw threat-model details in actor prompts.",
    )
    .aliases(&["debug_inline_threats"])
    .default(json!(false))
    .advanced()
}
