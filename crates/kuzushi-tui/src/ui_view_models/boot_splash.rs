use crate::{build_provenance, BootSplashCheck, BootSplashCheckState, ShellApp};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BootSplashModel {
    pub(crate) version_line: String,
    pub(crate) checks: Vec<BootSplashCheck>,
    pub(crate) primary_hint: String,
    pub(crate) secondary_hint: String,
}

pub(crate) fn boot_splash_model(app: &ShellApp) -> BootSplashModel {
    let provenance = build_provenance();
    BootSplashModel {
        version_line: format!(
            "v{}  ·  {}  ·  channel {}",
            provenance.version,
            build_git_cell(provenance.git_sha, provenance.dirty),
            provenance.profile
        ),
        checks: default_boot_checks(app),
        primary_hint:
            "press ? for help · type /catalog for the menu · /doctor if anything looks off"
                .to_string(),
        secondary_hint: "ctrl-c quits · config + history persist across sessions".to_string(),
    }
}

fn default_boot_checks(app: &ShellApp) -> Vec<BootSplashCheck> {
    vec![
        BootSplashCheck::new(BootSplashCheckState::Ok, "config", "operator config loaded"),
        workspace_check(app),
        model_check(app),
        BootSplashCheck::new(
            BootSplashCheckState::Wait,
            "context-snapshot",
            "not built yet · run context status",
        ),
        BootSplashCheck::new(
            BootSplashCheckState::Wait,
            "auth",
            "not inspected here · run /auth",
        ),
        BootSplashCheck::new(
            BootSplashCheckState::Wait,
            "plugins",
            "not enumerated here · run /tools",
        ),
    ]
}

fn workspace_check(app: &ShellApp) -> BootSplashCheck {
    match app.target() {
        Some(path) => BootSplashCheck::new(
            BootSplashCheckState::Ok,
            "workspace",
            path.display().to_string(),
        ),
        None => BootSplashCheck::new(
            BootSplashCheckState::Wait,
            "workspace",
            "none selected · run target <path>",
        ),
    }
}

fn model_check(app: &ShellApp) -> BootSplashCheck {
    match app.config().model.as_deref() {
        Some(model) => BootSplashCheck::new(BootSplashCheckState::Ok, "model", model),
        None => BootSplashCheck::new(
            BootSplashCheckState::Err,
            "model",
            "not configured · run model",
        ),
    }
}

fn build_git_cell(git_sha: &str, dirty: bool) -> String {
    if dirty {
        format!("{git_sha}+dirty")
    } else {
        git_sha.to_string()
    }
}
