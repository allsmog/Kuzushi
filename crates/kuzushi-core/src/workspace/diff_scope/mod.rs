use crate::attack_surface::{build_attack_surface_map, AttackSurfaceMap};
use crate::findings::Finding;
use anyhow::{Context, Result};
pub(crate) use parse_name_status::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
mod build_whitebox_diff_scope_report;
mod contains_path;
mod diff_scope_model;
mod parse_name_status;
mod status_from_name_status;
pub(in crate::workspace::diff_scope) use status_from_name_status::*;
#[cfg(test)]
mod tests;

pub use build_whitebox_diff_scope_report::build_whitebox_diff_scope_report;
pub use contains_path::git_diff_files;
pub use contains_path::ChangedFile;
pub use contains_path::DiffScope;
pub use contains_path::WhiteboxDiffScopeReport;
pub use diff_scope_model::ChangedLineRange;
pub use diff_scope_model::DiffContext;
pub use diff_scope_model::DiffContextKind;
pub use diff_scope_model::DiffFileStatus;
pub use diff_scope_model::DiffFindingStatus;
pub use diff_scope_model::DiffFindingTag;
pub use diff_scope_model::DiffRangeKind;
pub use diff_scope_model::DiffScopeSummary;
