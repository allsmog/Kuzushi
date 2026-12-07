use super::*;

/// The Attack Chains screen: chains as first-class artifacts over the SET of
/// confirmed findings — constituent references, assumption-labeled
/// prerequisites as side nodes, and the triage mutation each chain implies.
pub(super) fn render_chain_artifacts(
    frame: &mut Frame<'_>,
    area: Rect,
    model: &ReviewPhaseModel,
    state: PhaseRenderState,
) {
    render_lines_pane(
        frame,
        area,
        "ATTACK CHAINS · Enter open constituent · C close",
        chain_artifact_lines(model.chains.as_ref(), area.width.saturating_sub(2) as usize),
        PhaseSurfaceId::ReviewChains,
        state,
    );
}

pub(super) fn chain_artifact_lines(
    chains: Option<&crate::ui_view_models::ChainArtifactsModel>,
    width: usize,
) -> Vec<Line<'static>> {
    let Some(chains) = chains else {
        return Vec::new();
    };
    if chains.candidates.is_empty() && chains.grounded.is_empty() {
        return empty_chain_artifact_lines(chains.confirmed_count, width);
    }
    populated_chain_artifact_lines(chains, width)
}

fn empty_chain_artifact_lines(confirmed_count: usize, width: usize) -> Vec<Line<'static>> {
    // The zero state is a statement about the human-confirmed set, not a
    // shrug: it names how many reviewed findings were folded and why no
    // scenario composed.
    let mut lines = vec![Line::styled(
        fit(
            &format!(
                "no chain artifacts · {confirmed_count} human-confirmed finding(s) compose no entry→impact pair"
            ),
            width,
        ),
        theme::muted(),
    )];
    lines.extend(empty_state_panel(
        "no chain artifacts yet",
        &[
            "chains compose over human-confirmed findings with entry- and impact-class roles",
            "record confirmed human decisions in Review, then run `run exploit-chain:scan {}` for grounded chains",
        ],
        &[("C", "close attack chains")],
    ));
    lines
}

fn populated_chain_artifact_lines(
    chains: &crate::ui_view_models::ChainArtifactsModel,
    width: usize,
) -> Vec<Line<'static>> {
    let summary = format!(
        "composed over {} human-confirmed finding(s) · deterministic fold seeds, exploit-chain:scan grounds",
        chains.confirmed_count
    );
    let mut lines = vec![Line::styled(fit(&summary, width), theme::muted())];
    if let Some(identity) = chains.identity.as_ref() {
        lines.push(Line::styled(fit(identity, width), theme::muted()));
    }
    for (index, candidate) in chains.candidates.iter().enumerate() {
        lines.extend(candidate_lines(index, candidate, width));
    }
    for grounded in &chains.grounded {
        lines.extend(grounded_chain_lines(grounded, width));
    }
    lines
}

fn candidate_lines(
    index: usize,
    candidate: &crate::ui_view_models::ChainCandidateModel,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![candidate_heading_line(index, candidate, width)];
    lines.extend(
        candidate
            .links
            .iter()
            .map(|link| candidate_link_line(link, width)),
    );
    lines.push(Line::styled(
        fit(&format!("  {}", candidate.rationale), width),
        theme::muted(),
    ));
    if let Some(note) = candidate.mutation_note.as_deref() {
        lines.push(Line::styled(
            fit(&format!("  ⚠ {note}"), width),
            theme::warn(),
        ));
    }
    lines
}

fn candidate_heading_line(
    index: usize,
    candidate: &crate::ui_view_models::ChainCandidateModel,
    width: usize,
) -> Line<'static> {
    let constituents = candidate
        .links
        .iter()
        .map(|link| link.reference.as_str())
        .collect::<Vec<_>>()
        .join(" + ");
    Line::styled(
        fit(
            &format!(
                "CANDIDATE {} · {} = {}",
                index + 1,
                candidate.surface,
                constituents
            ),
            width,
        ),
        theme::heading(),
    )
}

fn candidate_link_line(
    link: &crate::ui_view_models::ChainLinkModel,
    width: usize,
) -> Line<'static> {
    Line::styled(
        fit(
            &format!(
                "  {} {} [{}] {} · {}",
                role_glyph(&link.role),
                link.reference,
                link.severity,
                link.title,
                link.file
            ),
            width,
        ),
        theme::primary(),
    )
}

fn grounded_chain_lines(
    chain: &crate::app::ExploitChainDetail,
    width: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![Line::styled(
        fit(
            &format!(
                "GROUNDED {} · {:?} · {}",
                chain.id, chain.severity, chain.title
            ),
            width,
        ),
        theme::heading(),
    )];
    for step in &chain.steps {
        lines.push(Line::styled(
            fit(
                &format!(
                    "  ▸ {} — {} · {}:{}",
                    step.role, step.description, step.file, step.line
                ),
                width,
            ),
            theme::primary(),
        ));
    }
    for precondition in &chain.preconditions {
        lines.push(Line::styled(
            fit(&format!("  ? assumes: {precondition}"), width),
            theme::warn(),
        ));
    }
    if let Some(impact) = chain.impact_description.as_deref() {
        lines.push(Line::styled(
            fit(&format!("  impact: {impact}"), width),
            theme::muted(),
        ));
    }
    lines
}

fn role_glyph(role: &str) -> &'static str {
    match role {
        "entry" => "→",
        "pivot" => "↝",
        _ => "☒",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_view_models::{ChainArtifactsModel, ChainCandidateModel, ChainLinkModel};

    fn candidate() -> ChainCandidateModel {
        let link = |role: &str, reference: &str, severity: &str| ChainLinkModel {
            role: role.to_string(),
            reference: reference.to_string(),
            severity: severity.to_string(),
            title: format!("{role} finding"),
            file: "src/net/handler.rs".to_string(),
        };
        ChainCandidateModel {
            surface: "src/net".to_string(),
            links: vec![
                link("entry", "F-1", "medium"),
                link("impact", "F-3", "high"),
            ],
            rationale: "entry reaches impact on one surface".to_string(),
            mutation_note: Some(
                "chain would raise F-1 toward the composed impact (advisory)".to_string(),
            ),
            open_command: "open F-1".to_string(),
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
    fn chain_screen_names_constituents_and_the_advisory_triage_mutation() {
        let chains = ChainArtifactsModel {
            identity: None,
            confirmed_count: 2,
            candidates: vec![candidate()],
            grounded: Vec::new(),
        };
        let body = text(&chain_artifact_lines(Some(&chains), 120));
        assert!(body.contains("F-1 + F-3"), "{body}");
        assert!(body.contains("[medium]"), "{body}");
        assert!(body.contains("⚠ chain would raise F-1"), "{body}");
        assert!(body.contains("2 human-confirmed finding(s)"), "{body}");
    }

    #[test]
    fn grounded_chains_render_assumptions_as_side_nodes() {
        let chains = ChainArtifactsModel {
            identity: None,
            confirmed_count: 0,
            candidates: Vec::new(),
            grounded: vec![crate::app::ExploitChainDetail {
                id: "AC-1".to_string(),
                title: "bucket tamper to heap write".to_string(),
                severity: crate::app::ChainSeverity::Critical,
                narrative: None,
                impact_description: Some("arbitrary heap write".to_string()),
                preconditions: vec!["attacker controls bucket contents".to_string()],
                steps: Vec::new(),
            }],
        };
        let body = text(&chain_artifact_lines(Some(&chains), 120));
        assert!(body.contains("GROUNDED AC-1"), "{body}");
        assert!(
            body.contains("? assumes: attacker controls bucket contents"),
            "{body}"
        );
        assert!(body.contains("impact: arbitrary heap write"), "{body}");
    }

    #[test]
    fn empty_chain_screen_explains_how_artifacts_come_to_exist() {
        let chains = ChainArtifactsModel {
            identity: None,
            confirmed_count: 0,
            candidates: Vec::new(),
            grounded: Vec::new(),
        };
        let body = text(&chain_artifact_lines(Some(&chains), 120));
        assert!(body.contains("no chain artifacts yet"), "{body}");
        assert!(body.contains("human-confirmed findings"), "{body}");
    }
}
