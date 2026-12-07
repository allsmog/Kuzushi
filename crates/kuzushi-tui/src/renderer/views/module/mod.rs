use super::*;
pub(in crate::renderer) use super::*;

/// Returns `(option-name, formatted-value)` for every tool-scoped
/// option in this module that has a stored value in the session/global
/// option store.  Used by `module_lines` OPTIONS section to mirror
/// `design/mockups/modules-detail.jsx::s2`.

/// Render the "RECENT … ACTIVITY" rows for a given module from projected
/// activity rows. The view model prefers structured cached snapshots over the
/// bounded transcript fallback.
pub(in crate::renderer) use module_lines::*;
pub(in crate::renderer) use recent_module_activity_lines::*;
mod module_lines;
mod recent_module_activity_lines;
pub(crate) use module_lines::module_lines;
pub(crate) use recent_module_activity_lines::recent_module_activity_lines;
#[cfg(test)]
pub(crate) use recent_module_activity_lines::transcript_finding_line;
