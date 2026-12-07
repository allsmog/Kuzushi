use super::{keybinds, screen_footer, screen_status, ScreenFooter, ScreenStatus};
use crate::{build_version, ShellApp};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdateAvailableModel {
    pub(crate) status: ScreenStatus,
    pub(crate) body_rows: Vec<String>,
    pub(crate) footer: ScreenFooter,
}

pub(crate) fn update_available_model(app: &ShellApp) -> UpdateAvailableModel {
    UpdateAvailableModel {
        status: screen_status(app, "update"),
        body_rows: default_body_rows(),
        footer: default_footer(app),
    }
}

fn default_body_rows() -> Vec<String> {
    vec![
        "--:--:--  ·  update check · not running from this shell".to_string(),
        String::new(),
        " -- UPDATE -------------------------------------------------------------------------------------------------------------".to_string(),
        format!("current binary      {}", build_version()),
        "release feed        not configured in the Rust shell".to_string(),
        "next step           use the repository workflow outside the TUI to pull, test, and restart".to_string(),
        String::new(),
        " -- OPTIONS ------------------------------------------------------------------------------------------------------------".to_string(),
        "   /update             reopen this status screen".to_string(),
        "   /doctor             inspect local toolchain and optional binaries".to_string(),
        "   /config             inspect runtime configuration".to_string(),
    ]
}

fn default_footer(app: &ShellApp) -> ScreenFooter {
    let binds = keybinds(&[
        ("/update", "status"),
        ("/doctor", "preflight"),
        ("/config", "config"),
    ]);
    screen_footer(app, "update status", binds, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuzushi_core::V2Config;

    #[test]
    fn default_update_status_does_not_claim_release_availability() {
        let app = ShellApp::new(V2Config::default(), None);

        let model = update_available_model(&app);

        assert!(model
            .body_rows
            .iter()
            .any(|row| row.contains("release feed") && row.contains("not configured")));
    }
}
