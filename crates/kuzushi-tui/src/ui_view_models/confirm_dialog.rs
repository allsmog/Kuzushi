use super::{confirm_card_model, screen_footer, screen_status, ScreenFooter, ScreenStatus};
use crate::ShellApp;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfirmDialogModel {
    pub(crate) status: ScreenStatus,
    pub(crate) body_rows: Vec<String>,
    pub(crate) footer: ScreenFooter,
}

pub(crate) fn confirm_dialog_model(app: &ShellApp) -> ConfirmDialogModel {
    ConfirmDialogModel {
        status: screen_status(app, "approval"),
        body_rows: default_body_rows(app),
        footer: default_footer(app),
    }
}

fn default_body_rows(app: &ShellApp) -> Vec<String> {
    let Some(confirm) = confirm_card_model(app) else {
        return vec![
            "--:--:--  ·  approvals · no pending runtime gate".to_string(),
            String::new(),
            " -- CONFIRM ------------------------------------------------------------------------------------------------------------".to_string(),
            "   no tool dispatch is waiting for operator approval".to_string(),
        ];
    };
    let action_row = confirm_dialog_action_row(&confirm);
    vec![
        "--:--:--  ◆  pending runtime approval".to_string(),
        String::new(),
        format!("   {} {}", confirm.header_glyph, confirm.header_label),
        format!("   tool          {}", confirm.tool),
        format!("   target        {}", confirm.target),
        optional_row("actor", confirm.actor),
        optional_row("rationale", confirm.rationale),
        optional_row("allowlist", confirm.allowlist),
        String::new(),
        action_row,
    ]
    .into_iter()
    .filter(|row| !row.is_empty())
    .collect()
}

fn confirm_dialog_action_row(confirm: &super::ConfirmCardModel) -> String {
    if !confirm.allows_decision {
        if !confirm.header_danger {
            return "   PgUp/PgDn review terms · Esc cancel".to_string();
        }
        return "   this request is refused unconditionally".to_string();
    }
    if confirm.allows_remembered_yes {
        return "   y allow once · Y remember · n deny once · N deny + remember".to_string();
    }
    "   y allow once · n deny once · N deny + remember".to_string()
}

fn optional_row(label: &str, value: Option<String>) -> String {
    value
        .map(|value| format!("   {label:<13} {value}"))
        .unwrap_or_default()
}

fn default_footer(app: &ShellApp) -> ScreenFooter {
    let stage = if app.advisory().pending_confirm.is_some() {
        "pending confirm"
    } else {
        "no pending confirms"
    };
    screen_footer(app, stage, confirm_dialog_footer_keybinds(app), None)
}

fn confirm_dialog_footer_keybinds(app: &ShellApp) -> Vec<(String, String)> {
    let Some(confirm) = confirm_card_model(app) else {
        return vec![("Esc".to_string(), "back".to_string())];
    };
    if !confirm.allows_decision {
        return vec![
            ("n/Esc".to_string(), "close refusal".to_string()),
            ("N".to_string(), "deny + remember".to_string()),
        ];
    }
    let mut keybinds = vec![("y/n".to_string(), "once".to_string())];
    if confirm.allows_remembered_yes {
        keybinds.push(("Y/N".to_string(), "remember".to_string()));
    } else {
        keybinds.push(("N".to_string(), "deny + remember".to_string()));
    }
    keybinds.push(("Esc".to_string(), "deny once".to_string()));
    keybinds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ConfirmKind, PendingConfirm};
    use kuzushi_core::V2Config;

    fn app_with_confirm(kind: ConfirmKind) -> ShellApp {
        let mut app = ShellApp::new(V2Config::default(), None);
        app.advisory_mut().pending_confirm = Some(PendingConfirm {
            kind,
            tool: "recon:nmap".to_string(),
            target: "127.0.0.1".to_string(),
            rationale: None,
            allowlist: None,
            actor: None,
            remembered: false,
        });
        app
    }

    #[test]
    fn descriptor_dialog_omits_remembered_allow_from_body_and_footer() {
        let app = app_with_confirm(ConfirmKind::DescriptorEffect);

        let model = confirm_dialog_model(&app);

        assert!(model
            .body_rows
            .iter()
            .any(|row| row.contains("y allow once")));
        assert!(model
            .body_rows
            .iter()
            .any(|row| row.contains("N deny + remember")));
        assert!(model
            .body_rows
            .iter()
            .all(|row| !row.contains("Y remember")));
        assert!(model
            .footer
            .keybinds
            .iter()
            .all(|(key, _)| !key.contains('Y')));
    }

    #[test]
    fn allowlistable_dialog_keeps_remembered_allow() {
        let app = app_with_confirm(ConfirmKind::NetworkEgress);

        let model = confirm_dialog_model(&app);

        assert!(model.body_rows.iter().any(|row| row.contains("Y remember")));
        assert!(model.footer.keybinds.iter().any(|(key, _)| key == "Y/N"));
    }
}
