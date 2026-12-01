use super::*;

pub(super) fn sticky_controls(app: &ShellApp, width: u16) -> Vec<Line<'static>> {
    let deck = app.router.campaign();
    let text = qualify_study_return_control(app, sticky_control_text(deck));
    text.lines()
        .flat_map(|line| wrap_text(line, usize::from(width).max(1)))
        .take(2)
        .map(|line| Line::styled(line, theme::accent()))
        .collect()
}

fn qualify_study_return_control(app: &ShellApp, text: String) -> String {
    let Some(binding) = crate::ui_view_models::linked_study_return_binding(app) else {
        return text;
    };
    let hint = format!("{} {}", binding.key, binding.label);
    text.replace("q list", &hint).replace("q jobs", &hint)
}

fn sticky_control_text(deck: &crate::app::CampaignRouteState) -> String {
    if deck.has_dispatcher_failure_notice() {
        return "R report · a plan/allowance\nr refresh · PgUp/Dn".into();
    }
    active_control_text(deck)
}

fn active_control_text(deck: &crate::app::CampaignRouteState) -> String {
    if deck.job_detail {
        return job_detail_controls(deck);
    }
    let commands = super::super::campaign_lines::deck_commands(deck);
    if deck.dispatcher_stop_requested {
        "Stop requested · saving partial work\nr refresh · PgUp/Dn · q list".into()
    } else if commands.contains(&"K stop") {
        "K stop · L launch · R report\na plan/allowance · ↑↓ jobs · Enter inspect · r refresh · q list".into()
    } else {
        settled_control_text(commands)
    }
}

fn job_detail_controls(deck: &crate::app::CampaignRouteState) -> String {
    if deck.dispatcher_stop_requested {
        return "Stop requested · saving partial work\nq jobs · r refresh · PgUp/Dn read".into();
    }
    if deck.dispatcher_pid.is_some() {
        return "K stop · R report · q jobs\na plan/allowance · ↑↓ jobs · PgUp/Dn read · r refresh"
            .into();
    }
    "R report · q jobs · a plan/allowance\n↑↓ jobs · PgUp/Dn read · r refresh".into()
}

fn settled_control_text(commands: &[&str]) -> String {
    if commands.contains(&"work paused") {
        "R report · a plan/allowance\nwork paused · review plan to resume · ↑↓ jobs · r refresh · q list".into()
    } else if commands.contains(&"work ended") {
        "R report · a plan/allowance\nwork ended · new work needs a new plan".into()
    } else if commands.contains(&"work finished") {
        "R report · a plan/allowance\nwork finished · ↑↓ jobs · Enter inspect · r refresh · q list"
            .into()
    } else {
        commands.join(" · ")
    }
}
