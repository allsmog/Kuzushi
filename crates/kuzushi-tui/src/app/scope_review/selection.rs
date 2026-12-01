use super::*;
use kuzushi_core::workspace::ScopeFileFilter;

pub(crate) fn selected_scope(
    state: &ScopeReviewState,
) -> Option<&kuzushi_core::workspace::ProposedScanScope> {
    let review = state.review.as_ref()?;
    review
        .record
        .draft
        .scopes
        .iter()
        .chain(review.record.draft.shared_scope.iter())
        .find(|scope| Some(scope.id.as_str()) == state.selected_id())
}

pub(crate) fn merge_destinations(
    state: &ScopeReviewState,
) -> Vec<&kuzushi_core::workspace::ProposedScanScope> {
    let Some(review) = &state.review else {
        return Vec::new();
    };
    if !review
        .record
        .draft
        .scopes
        .iter()
        .any(|scope| Some(scope.id.as_str()) == state.selected_id())
    {
        return Vec::new();
    }
    review
        .record
        .draft
        .scopes
        .iter()
        .filter(|scope| Some(scope.id.as_str()) != state.selected_id())
        .collect()
}

pub(crate) fn selected_filter(state: &ScopeReviewState) -> Option<ScopeFileFilter> {
    Some(state.selected_row()?.branch().filter())
}

pub(super) fn scope_form_template(
    state: Option<&ScopeReviewState>,
    kind: ScopeEditKind,
) -> Option<kuzushi_core::workspace::ProposedScanScope> {
    let state = state?;
    if kind == ScopeEditKind::ExcludePath {
        return selected_scope(state)
            .or_else(|| state.review.as_ref()?.record.draft.scopes.first())
            .cloned();
    }
    selected_scope(state).cloned()
}

pub(super) fn recorded_exclusion<'a>(
    review: &'a ScanScopeReview,
    path: Option<&str>,
) -> Option<&'a kuzushi_core::workspace::ScanScopeExclusion> {
    let exclusions = &review.record.draft.exclusions;
    let Some(path) = path else {
        return exclusions.first();
    };
    exclusions.iter().find(|rule| {
        path == rule.path
            || path
                .strip_prefix(&rule.path)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}
