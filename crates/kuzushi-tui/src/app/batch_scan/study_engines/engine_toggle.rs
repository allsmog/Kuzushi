use super::StudyEnginePicker;

pub(super) fn engine_selection_notice(changed: bool) -> &'static str {
    if changed {
        "Engine choices updated for this study. Prepare a new draft; spending history is retained and no jobs start."
    } else {
        "Engine choices retained. The saved plan and spending history are unchanged. No jobs start."
    }
}

pub(super) fn toggle_engine(
    picker: &mut StudyEnginePicker,
    row: Option<&crate::ui_view_models::study_engines::StudyEngineRow>,
) {
    let Some(row) = row else {
        return;
    };
    if row.id.is_none() {
        picker.automatic = true;
        picker.notice = None;
        return;
    }
    toggle_explicit_engine(picker, row);
}

pub(super) fn toggle_explicit_engine(
    picker: &mut StudyEnginePicker,
    row: &crate::ui_view_models::study_engines::StudyEngineRow,
) {
    let id = row.id.as_ref().unwrap();
    if !picker.automatic && picker.selected.remove(id) {
        picker.order.retain(|entry| entry != id);
        picker.notice = None;
        return;
    }
    if row.unsupported.is_some() {
        picker.notice = Some("Unsupported for this scope. Choose another engine or cancel.".into());
        return;
    }
    enable_explicit_engine(picker, id);
}

fn enable_explicit_engine(picker: &mut StudyEnginePicker, id: &str) {
    if picker.automatic {
        picker.selected.clear();
        picker.order.clear();
    }
    picker.automatic = false;
    picker.selected.insert(id.to_string());
    picker.order.push(id.to_string());
    picker.notice = None;
}
