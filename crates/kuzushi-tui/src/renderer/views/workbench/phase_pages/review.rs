use super::*;
use crate::ui_view_models::{NextScansState, ReviewPhaseModel};
use ratatui::layout::{Constraint, Direction, Layout};

mod chain_artifacts;

use chain_artifacts::{chain_artifact_lines, render_chain_artifacts};

const SIDE_BY_SIDE_MIN_WIDTH: u16 = 78;

pub(super) fn render(
    frame: &mut Frame<'_>,
    area: Rect,
    _app: &ShellApp,
    model: &ReviewPhaseModel,
    state: PhaseRenderState,
) {
    if let Some(trace) = &model.trace {
        super::prove::trace::render_surface(frame, area, trace, state, PhaseSurfaceId::ReviewTrace);
        return;
    }
    if let Some(pane) = state.surface {
        render_review_pane(frame, area, model, state, pane);
        return;
    }
    let panes = if area.width >= SIDE_BY_SIDE_MIN_WIDTH {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(44), Constraint::Percentage(56)])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
            .split(area)
    };
    render_review_list(frame, panes[0], model, state);
    render_review_detail(frame, panes[1], model, state);
}

pub(super) fn plain_lines(model: &ReviewPhaseModel, width: usize) -> Vec<Line<'static>> {
    if let Some(trace) = &model.trace {
        return super::prove::trace::lines(trace);
    }
    let mut lines = divider_lines("FINDINGS", review_lines(model, width, u16::MAX), width);
    lines.extend(divider_lines(
        "SELECTED FINDING",
        review_detail_lines(model, width),
        width,
    ));
    let plan = next_plan_lines(&model.next_plan, width);
    if !plan.is_empty() {
        lines.extend(divider_lines("NEXT INVESTIGATION PLAN", plan, width));
    }
    if model.chains.is_some() {
        lines.extend(divider_lines(
            "ATTACK CHAINS",
            chain_artifact_lines(model.chains.as_ref(), width),
            width,
        ));
    }
    lines
}

fn render_review_pane(
    frame: &mut Frame<'_>,
    area: Rect,
    model: &ReviewPhaseModel,
    state: PhaseRenderState,
    surface: PhaseSurfaceId,
) {
    match surface {
        PhaseSurfaceId::ReviewDetail => render_review_detail(frame, area, model, state),
        PhaseSurfaceId::ReviewNextPlan => render_next_plan_drawer(frame, area, model, state),
        PhaseSurfaceId::ReviewChains => render_chain_artifacts(frame, area, model, state),
        _ => render_review_list(frame, area, model, state),
    }
}

/// The scan-complete recommendation moment: the recommender proposes
/// follow-up passes with their evidence, and Enter merely drafts the command
/// Kuzushi recommends; the operator authorizes.
fn render_next_plan_drawer(
    frame: &mut Frame<'_>,
    area: Rect,
    model: &ReviewPhaseModel,
    state: PhaseRenderState,
) {
    render_lines_pane(
        frame,
        area,
        "NEXT INVESTIGATION PLAN · Enter draft next · Tab next pane",
        next_plan_lines(&model.next_plan, area.width.saturating_sub(2) as usize),
        PhaseSurfaceId::ReviewNextPlan,
        state,
    );
}

fn next_plan_lines(next_plan: &NextScansState, width: usize) -> Vec<Line<'static>> {
    let NextScansState::Ready(rows) = next_plan else {
        return Vec::new();
    };
    if rows.is_empty() {
        return Vec::new();
    }
    let mut lines = vec![Line::styled(
        fit(
            &format!(
                "Coverage and staleness evidence recommends {} follow-up pass(es):",
                rows.len()
            ),
            width,
        ),
        theme::muted(),
    )];
    lines.extend(rows.iter().map(|row| {
        Line::styled(
            fit(
                &format!(
                    "▸ {} {} · {} · {}",
                    row.phase, row.scope, row.reason, row.evidence
                ),
                width,
            ),
            theme::primary(),
        )
    }));
    lines.push(Line::styled(
        fit(
            "Enter drafts `next`. Submit it to open the planner; approve work separately.",
            width,
        ),
        theme::subtle(),
    ));
    lines
}

fn render_review_list(
    frame: &mut Frame<'_>,
    area: Rect,
    model: &ReviewPhaseModel,
    state: PhaseRenderState,
) {
    render_lines_pane(
        frame,
        area,
        review_queue_title(model, area.height.saturating_sub(2)),
        review_lines(
            model,
            area.width.saturating_sub(2) as usize,
            area.height.saturating_sub(2),
        ),
        PhaseSurfaceId::ReviewQueue,
        state,
    );
}

fn review_queue_title(model: &ReviewPhaseModel, height: u16) -> String {
    let title = model.review.population_title();
    if height >= 5 {
        return title;
    }
    let Some(disclosure) = model.selection_disclosure.as_ref() else {
        return title;
    };
    let reference = model
        .finding
        .as_ref()
        .map(|finding| finding.alias.as_deref().unwrap_or(&finding.identity_label))
        .unwrap_or("selected");
    let pin = if disclosure.filter.is_none() {
        "earlier"
    } else {
        "pin"
    };
    format!(
        "{} · {pin} {reference}",
        title.strip_prefix("FINDINGS · ").unwrap_or(&title)
    )
}

fn review_lines(model: &ReviewPhaseModel, width: usize, height: u16) -> Vec<Line<'static>> {
    let mut lines = review_queue_disclosure_lines(model, width, height);
    let disclosure_rows = lines.len().min(u16::MAX as usize) as u16;
    lines.extend(super::super::panes::review_queue_pane_lines(
        &model.review,
        Rect::new(
            0,
            0,
            width.min(u16::MAX as usize) as u16,
            height.saturating_sub(disclosure_rows),
        ),
    ));
    lines
}

fn review_queue_disclosure_lines(
    model: &ReviewPhaseModel,
    width: usize,
    height: u16,
) -> Vec<Line<'static>> {
    let mut lines = selection_disclosure_lines(model.selection_disclosure.as_ref(), width);
    if height != u16::MAX {
        // Keep identity and title visible; detail and plain output retain the full notice.
        lines.truncate(usize::from(height.saturating_sub(2)));
    }
    lines
}

fn render_review_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    model: &ReviewPhaseModel,
    state: PhaseRenderState,
) {
    render_lines_pane(
        frame,
        area,
        review_detail_title(model),
        review_detail_lines(model, area.width.saturating_sub(2) as usize),
        PhaseSurfaceId::ReviewDetail,
        state,
    );
}

fn review_detail_title(model: &ReviewPhaseModel) -> String {
    let heading = model
        .comparison_control
        .as_ref()
        .map(|control| format!("FINDING · {control}"))
        .unwrap_or_else(|| "SELECTED FINDING".to_string());
    model
        .finding
        .as_ref()
        .map(|finding| {
            let identity = finding.alias.as_deref().unwrap_or(&finding.identity_label);
            format!("{identity} · {heading}")
        })
        .unwrap_or(heading)
}

fn review_detail_lines(model: &ReviewPhaseModel, width: usize) -> Vec<Line<'static>> {
    let Some(finding) = model.finding.as_ref() else {
        return empty_state_panel(
            "no finding selected",
            &["move through FINDINGS to inspect a result"],
            &[("Enter", "open selected finding")],
        );
    };
    let mut lines = selection_disclosure_lines(model.selection_disclosure.as_ref(), width);
    lines.extend(review_identity_lines(finding, width));
    lines.extend(review_presence_lines(finding, width));
    lines.extend(super::super::detail_pane::review_detail_lines(
        finding, width,
    ));
    lines
}

fn review_identity_lines(
    finding: &crate::ui_view_models::FindingDetailModel,
    width: usize,
) -> Vec<Line<'static>> {
    let alias = finding.alias.as_deref().unwrap_or(&finding.identity_label);
    let text = format!(
        "{alias} · {} · {}",
        finding.decision, finding.severity_label
    );
    wrap_text(&text, width)
        .into_iter()
        .map(|line| Line::styled(line, theme::label()))
        .collect()
}

fn review_presence_lines(
    finding: &crate::ui_view_models::FindingDetailModel,
    width: usize,
) -> Vec<Line<'static>> {
    if finding.observation_gap.is_none() {
        return wrap_text(
            &format!(
                "Evidence: {} · sources:{}",
                finding.proof_label, finding.source_count
            ),
            width,
        )
        .into_iter()
        .map(|line| Line::styled(line, theme::muted()))
        .collect();
    }
    if width < 50 {
        return vec![Line::styled("Not seen; no fix established.", theme::warn())];
    }
    [
        "Not observed in later scan.",
        "Absence does not establish a fix.",
    ]
    .into_iter()
    .flat_map(|text| wrap_text(text, width))
    .map(|line| Line::styled(line, theme::warn()))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_view_models::NextScanRow;

    fn text(lines: &[Line<'_>]) -> String {
        lines
            .iter()
            .map(|line| line.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn tiny_queue_keeps_the_selected_row_and_detail_keeps_full_recovery() {
        let mut app = ShellApp::new(kuzushi_core::V2Config::default(), None);
        *app.findings_mut() = vec![kuzushi_core::Finding::new_tool(
            "fixture",
            "resize",
            "lib.rs",
            1,
            None,
            kuzushi_core::Severity::Low,
            "Chosen finding remains visible",
        )];
        let crate::ui_view_models::PhaseCockpitBody::Review(mut model) =
            crate::ui_view_models::phase_cockpit_model_for_phase(
                &app,
                kuzushi_core::WorkflowPhase::Review,
            )
            .body
        else {
            panic!("Review expected");
        };
        model.selection_disclosure = Some(crate::ui_view_models::SelectionDisclosureModel {
            message: "F-0001 shows an earlier observation; decisions stay bound to it".into(),
            filter: None,
            reveal_command: "open F-0001".into(),
            reveal_label: "inspect current",
        });
        let queue = review_lines(&model, 38, 3);
        assert!(review_queue_title(&model, 3).contains("earlier F-0001"));
        assert!(queue.len() <= 3);
        assert!(text(&queue).contains("earlier observation"));
        assert!(text(&queue).contains("Chosen finding remains visible"));
        let detail = text(&review_detail_lines(&model, 38));
        assert!(detail.contains("decisions stay bound to it"));
        assert!(detail.contains("open F-0001 inspect current"));
        assert!(text(&plain_lines(&model, 38)).contains("open F-0001 inspect current"));
    }

    #[test]
    fn observation_gap_summary_fits_a_two_line_review_viewport() {
        let finding = crate::ui_view_models::FindingDetailModel {
            alias: Some("F-0001".to_string()),
            decision: "confirmed".to_string(),
            severity_label: "high".to_string(),
            observation_gap: Some("last seen in an earlier scan".to_string()),
            ..Default::default()
        };
        let mut lines = review_identity_lines(&finding, 36);
        lines.extend(review_presence_lines(&finding, 36));
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|line| line.width() <= 36));
        let body = text(&lines);
        assert!(body.contains("F-0001 · confirmed"));
        assert!(body.contains("Not seen; no fix established."));
    }

    #[test]
    fn review_pane_title_keeps_selected_identity_when_body_scrolls() {
        let app = ShellApp::new(kuzushi_core::V2Config::default(), None);
        let crate::ui_view_models::PhaseCockpitBody::Review(mut model) =
            crate::ui_view_models::phase_cockpit_model_for_phase(
                &app,
                kuzushi_core::WorkflowPhase::Review,
            )
            .body
        else {
            panic!("Review model");
        };
        model.finding = Some(crate::ui_view_models::FindingDetailModel {
            alias: Some("F-0001".into()),
            ..Default::default()
        });
        assert_eq!(review_detail_title(&model), "F-0001 · SELECTED FINDING");
        model.comparison_control = Some("v compare scans".into());
        assert_eq!(
            review_detail_title(&model),
            "F-0001 · FINDING · v compare scans"
        );
        model.finding = None;
        assert_eq!(review_detail_title(&model), "FINDING · v compare scans");
    }

    #[test]
    fn next_plan_lines_state_the_evidence_and_the_authorization_boundary() {
        let ready = NextScansState::Ready(vec![NextScanRow {
            scope: "root".to_string(),
            phase: "scan".to_string(),
            reason: "changed".to_string(),
            evidence: "14 files changed since a1b2c3d4".to_string(),
        }]);

        let rendered = text(&next_plan_lines(&ready, 100));

        assert!(rendered.contains("recommends 1 follow-up pass(es)"));
        assert!(rendered.contains("▸ scan root · changed · 14 files changed since a1b2c3d4"));
        assert!(rendered.contains("Submit it to open the planner; approve work separately."));
    }

    #[test]
    fn pending_or_empty_recommendations_render_no_plan_card_content() {
        assert!(next_plan_lines(&NextScansState::Pending, 80).is_empty());
        assert!(next_plan_lines(&NextScansState::Ready(Vec::new()), 80).is_empty());
        assert!(next_plan_lines(&NextScansState::Unavailable("boom".to_string()), 80).is_empty());
    }
}
