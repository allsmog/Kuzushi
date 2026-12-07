use super::*;

/// The bounded investigation plan card: why, evidence goals, the safety
/// boundary radio (a real `verify:finding mode` choice), the stop conditions
/// that actually hold, and the exact command Enter drafts.
pub(super) fn render_investigation_card(
    frame: &mut Frame<'_>,
    area: Rect,
    plan: &InvestigationPlanModel,
    state: PhaseRenderState,
) {
    let width = area.width.saturating_sub(2) as usize;
    let mut lines = investigation_lines(plan, width);
    if width < 60 {
        lines.remove(0);
    }
    render_lines_pane(
        frame,
        area,
        format!("{} · {}", plan.reference, investigation_status_title(plan)),
        lines,
        PhaseSurfaceId::ProveInvestigation,
        state,
    );
}

fn investigation_status_title(plan: &InvestigationPlanModel) -> &'static str {
    if plan.empirical
        && !plan
            .local_readiness
            .is_some_and(|readiness| readiness.can_attempt())
    {
        return "UNAVAILABLE";
    }
    "INVESTIGATE"
}

pub(super) fn investigation_lines(
    plan: &InvestigationPlanModel,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::styled(
        fit(&format!("{} · {}", plan.reference, plan.severity), width),
        theme::heading(),
    )];
    append_backend_readiness(&mut lines, plan, width);
    append_model_ladder(&mut lines, plan, width);
    lines.push(Line::styled("SAFETY BOUNDARY", theme::label()));
    lines.extend(boundary_lines(plan.empirical, width));
    append_wrapped(&mut lines, &plan.why, width, theme::muted());
    lines.push(Line::styled("EVIDENCE GOALS", theme::label()));
    append_evidence_goals(&mut lines, plan, width);
    append_investigation_stop_conditions(&mut lines, width);
    append_wrapped(&mut lines, &plan.command, width, theme::accent());
    lines
}

fn append_wrapped(
    lines: &mut Vec<Line<'static>>,
    text: &str,
    width: usize,
    style: ratatui::style::Style,
) {
    lines.extend(
        wrap_text(text, width.max(1))
            .into_iter()
            .map(|row| Line::styled(row, style)),
    );
}

fn append_backend_readiness(
    lines: &mut Vec<Line<'static>>,
    plan: &InvestigationPlanModel,
    width: usize,
) {
    if !plan.empirical {
        return;
    }
    let message = plan
        .local_readiness
        .map(|readiness| readiness.message())
        .unwrap_or("Local reproduction availability has not been checked; reopen the card");
    append_wrapped(lines, message, width, theme::primary());
    append_wrapped(
        lines,
        "No model is used in this mode. Supported execution requires confirmation when submitted.",
        width,
        theme::muted(),
    );
}

fn append_evidence_goals(
    lines: &mut Vec<Line<'static>>,
    plan: &InvestigationPlanModel,
    width: usize,
) {
    for goal in &plan.evidence_goals {
        append_wrapped(lines, &format!("  ▸ {goal}"), width, theme::primary());
    }
}

fn append_model_ladder(
    lines: &mut Vec<Line<'static>>,
    plan: &InvestigationPlanModel,
    width: usize,
) {
    if plan.empirical {
        return;
    }
    if width >= 60 {
        lines.push(Line::styled("MODEL SETTINGS", theme::label()));
    }
    for rung in &plan.model_ladder {
        append_wrapped(lines, &format!("  · {rung}"), width, theme::muted());
    }
}

fn append_investigation_stop_conditions(lines: &mut Vec<Line<'static>>, width: usize) {
    lines.push(Line::styled("STOP CONDITIONS", theme::label()));
    append_wrapped(
        lines,
        "  · nothing runs until you submit the drafted command",
        width,
        theme::muted(),
    );
    append_wrapped(
        lines,
        "  · local reproduction requires a supported backend and explicit confirmation",
        width,
        theme::muted(),
    );
}

fn boundary_lines(empirical: bool, width: usize) -> Vec<Line<'static>> {
    let rows = [
        (
            !empirical,
            "Static-only (mode=model) — source analysis, no target or harness code executes",
        ),
        (
            empirical,
            "Local reproduction (mode=empirical) — attempt an isolated proof harness",
        ),
    ];
    let mut lines = Vec::new();
    for (selected, label) in rows {
        let marker = if selected { "(•)" } else { "( )" };
        append_wrapped(
            &mut lines,
            &format!("  {marker} {label}"),
            width,
            theme::primary(),
        );
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(empirical: bool) -> InvestigationPlanModel {
        InvestigationPlanModel {
            reference: "F-7".to_string(),
            severity: "HIGH".to_string(),
            why: "evidence message-only".to_string(),
            evidence_goals: vec![
                "Recover structured evidence anchors (source and sink lines)".to_string(),
                "Attempt safe reproduction and record a runtime witness".to_string(),
            ],
            empirical,
            local_readiness: Some(kuzushi_core::verification::application::LocalVerificationReadiness::NoSupportedBackend),
            model_ladder: vec![
                "gate: not set (rejection only)".to_string(),
                "panel: workspace model x 1 pass(es)".to_string(),
            ],
            command: "run verify:finding {\"fingerprint\":\"abc\",\"mode\":\"model\"}".to_string(),
        }
    }

    fn text(lines: &[Line<'static>]) -> String {
        lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn card_states_goals_boundary_stop_conditions_and_the_exact_command() {
        let body = text(&investigation_lines(&plan(false), 100));
        assert!(body.contains("F-7 · HIGH"), "{body}");
        assert!(body.contains("EVIDENCE GOALS"), "{body}");
        assert!(
            body.contains("▸ Recover structured evidence anchors"),
            "{body}"
        );
        assert!(body.contains("(•) Static-only (mode=model)"), "{body}");
        assert!(
            body.contains("( ) Local reproduction (mode=empirical)"),
            "{body}"
        );
        assert!(
            body.contains("nothing runs until you submit the drafted command"),
            "{body}"
        );
        assert!(body.contains("run verify:finding {"), "{body}");
    }

    #[test]
    fn boundary_radio_follows_the_selected_mode() {
        let body = text(&investigation_lines(&plan(true), 100));
        assert!(
            body.contains("(•) Local reproduction (mode=empirical)"),
            "{body}"
        );
        assert!(body.contains("( ) Static-only (mode=model)"), "{body}");
    }

    #[test]
    fn local_mode_shows_the_missing_backend_without_a_model_ladder() {
        for width in [38, 78] {
            let lines = investigation_lines(&plan(true), width);
            let body = text(&lines);
            let joined = body.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(joined.contains("bubblewrap on Linux"), "{body}");
            assert!(joined.contains("No model is used"), "{body}");
            assert!(!body.contains("MODEL SETTINGS"), "{body}");
            assert!(lines.iter().all(|line| line.width() <= width), "{body}");
            assert!(joined.contains("explicit confirmation"), "{body}");
        }
    }

    #[test]
    fn card_discloses_the_configured_models() {
        let body = text(&investigation_lines(&plan(false), 100));
        assert!(body.contains("MODEL SETTINGS"), "{body}");
        assert!(body.contains("gate: not set (rejection only)"), "{body}");
        assert!(
            body.contains("panel: workspace model x 1 pass(es)"),
            "{body}"
        );
        // The ladder sits above the drafted command it summarizes.
        let ladder_at = body.find("MODEL SETTINGS").unwrap();
        let command_at = body.find("run verify:finding {").unwrap();
        assert!(ladder_at < command_at, "{body}");
    }
}
