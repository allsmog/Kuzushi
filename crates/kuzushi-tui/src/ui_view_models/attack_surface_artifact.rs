use super::{attack_surface_risk_model, AttackSurfaceRiskModel};
use crate::{
    app::{JsonFileState, ViewDataState},
    ShellApp,
};
use kuzushi_core::LatestRunPointerState;
use std::path::PathBuf;

const ATTACK_SURFACE_LEAF: &str = "attack-surface.json";

/// Project the latest run's already-hydrated attack-surface artifact for the
/// durable Map page.
pub(crate) fn attack_surface_model(app: &ShellApp) -> Option<AttackSurfaceRiskModel> {
    match attack_surface_json(app) {
        ViewDataState::Ready(artifact) => attack_surface_risk_model(artifact),
        ViewDataState::NotRequested | ViewDataState::Loading => None,
    }
}

/// The three deck-relevant dispositions of the already-hydrated
/// `attack-surface.json` artifact. Distinguishing a present-but-corrupt file
/// (`Malformed`/`Unreadable`/`NonFile`) from a genuinely absent one lets the
/// worklist fold degrade the former and leave the latter `Unavailable`,
/// matching the headless `worklist:rank` honesty instead of collapsing every
/// non-`Present` disposition into "no map". It reads the in-memory cache
/// entry, so there is no new per-frame IO and no re-stat.
pub(crate) enum AttackSurfaceArtifactState {
    /// The artifact hydrated to a JSON value. It may still be the wrong shape;
    /// the fold decides whether it parses into a surface map.
    Present(serde_json::Value),
    /// A file backs the artifact but its bytes did not parse as JSON, could not
    /// be read, or is not a regular file. A map WAS persisted, so this is a
    /// `context:build` recovery hint, never the absent "no map" state.
    CorruptOrUnreadable,
    /// No artifact backs this engagement (absent, or not yet hydrated).
    Absent,
}

pub(crate) fn attack_surface_artifact_state(app: &ShellApp) -> AttackSurfaceArtifactState {
    match attack_surface_json(app) {
        ViewDataState::Ready(JsonFileState::Present(value)) => {
            AttackSurfaceArtifactState::Present(value)
        }
        ViewDataState::Ready(
            JsonFileState::Malformed | JsonFileState::Unreadable | JsonFileState::NonFile,
        ) => AttackSurfaceArtifactState::CorruptOrUnreadable,
        ViewDataState::Ready(JsonFileState::Missing)
        | ViewDataState::NotRequested
        | ViewDataState::Loading => AttackSurfaceArtifactState::Absent,
    }
}

/// Hydration identity for assertions about the latest-run artifact fallback.
#[cfg(test)]
pub(crate) fn attack_surface_artifact_version(app: &ShellApp) -> Option<u64> {
    let LatestRun::Known { target, run_id } = LatestRun::from_app(app) else {
        return None;
    };
    app.workbench_cache().borrow().cached_run_artifact_version(
        &target,
        &run_id,
        ATTACK_SURFACE_LEAF,
    )
}

fn attack_surface_json(app: &ShellApp) -> ViewDataState<JsonFileState> {
    match LatestRun::from_app(app) {
        LatestRun::Known { target, run_id } => app
            .workbench_cache()
            .borrow()
            .cached_run_artifact_json(&target, &run_id, ATTACK_SURFACE_LEAF),
        LatestRun::Pending => ViewDataState::Loading,
        LatestRun::Unknown => ViewDataState::Ready(JsonFileState::Missing),
    }
}

/// What the cached latest-run pointer says about the active target.
enum LatestRun {
    Known {
        target: PathBuf,
        run_id: String,
    },
    /// The pointer has not been hydrated yet.
    Pending,
    /// No target, or the pointer is missing or invalid.
    Unknown,
}

impl LatestRun {
    fn from_app(app: &ShellApp) -> Self {
        let Some(target) = app.target_path_buf() else {
            return Self::Unknown;
        };
        let pointer = app
            .workbench_cache()
            .borrow()
            .cached_latest_run_pointer(Some(target));
        match pointer {
            ViewDataState::Ready(LatestRunPointerState::Ready(run_id)) => Self::Known {
                target: target.clone(),
                run_id: run_id.as_str().to_string(),
            },
            ViewDataState::Ready(
                LatestRunPointerState::Missing | LatestRunPointerState::Invalid(_),
            ) => Self::Unknown,
            ViewDataState::NotRequested | ViewDataState::Loading => Self::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_view_models::ui_run_dir;

    #[test]
    fn placeholder_attack_surface_does_not_render_zero_risk() {
        let temp = tempfile::tempdir().unwrap();
        let run_id = "run-placeholder-surface";
        let summary = kuzushi_core::RunSummary::running(
            run_id,
            "tool",
            None,
            temp.path().display().to_string(),
        );
        kuzushi_core::write_run_summary(temp.path(), &summary).unwrap();
        std::fs::write(
            ui_run_dir(Some(temp.path()), run_id).join(ATTACK_SURFACE_LEAF),
            r#"{"status":"skipped"}"#,
        )
        .unwrap();
        let mut app = ShellApp::new(kuzushi_core::V2Config::default(), None);
        app.set_target(Some(temp.path().to_path_buf()));
        app.set_shell_view(crate::app::ShellView::Workbench);
        app.hydrate_active_view_blocking();

        assert!(attack_surface_model(&app).is_none());
        assert!(matches!(
            attack_surface_artifact_state(&app),
            AttackSurfaceArtifactState::Present(_)
        ));
    }
}
