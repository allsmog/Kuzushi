use super::export_decision_basis::{WorkspaceReviewDecisionBasis, WorkspaceReviewSourceComparison};
use crate::{RunTargetGitMetadata, WorkspaceTarget};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceReviewSourceApplicability {
    LatestObservation,
    MatchingRecordedSource,
    ReassessmentRequired,
    LaterSourceUnverified,
    UnrecordedSource,
}

impl WorkspaceReviewSourceApplicability {
    pub fn needs_reassessment(self) -> bool {
        matches!(
            self,
            Self::ReassessmentRequired | Self::LaterSourceUnverified | Self::UnrecordedSource
        )
    }
}

/// Bound on distinct run summaries one reader resolves. Cached entries stay
/// readable after the bound; an unseen run beyond it is `LimitReached`.
pub(super) const RUN_LOOKUP_LIMIT: usize = 128;

/// Why a recorded run's source revision is or is not available. Only
/// `Found` can ever contribute to a source match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RecordedRunLookup {
    Found { git: RunTargetGitMetadata },
    Unreadable,
    OtherTarget,
    NoGitMetadata,
    InvalidCommit,
    LimitReached,
}

/// Compare recorded revisions without repairing metadata or inspecting source
/// again. Missing dirty/unversioned content identity never establishes reuse.
pub(super) struct ReviewSourceReader<'a> {
    workspace: &'a WorkspaceTarget,
    revisions: HashMap<String, RecordedRunLookup>,
}

impl<'a> ReviewSourceReader<'a> {
    pub(super) fn new(workspace: &'a WorkspaceTarget) -> Self {
        Self {
            workspace,
            revisions: HashMap::new(),
        }
    }

    pub(super) fn attach_recorded_source(&mut self, basis: &mut WorkspaceReviewDecisionBasis) {
        basis.source_git = self.revision(&basis.run_id);
        if let Some(later) = basis.later_observation.as_mut() {
            later.source_git = self.revision(&later.run_id);
        }
        basis.source_applicability = self.classify(basis);
    }

    pub(super) fn classify(
        &mut self,
        basis: &WorkspaceReviewDecisionBasis,
    ) -> WorkspaceReviewSourceApplicability {
        use WorkspaceReviewSourceApplicability::*;
        let Some(later) = &basis.later_observation else {
            return LatestObservation;
        };
        if basis.source_comparison == WorkspaceReviewSourceComparison::DifferentCitedSource {
            return ReassessmentRequired;
        }
        let before = self.revision(&basis.run_id);
        let after = self.revision(&later.run_id);
        classify_recorded_revisions(before.as_ref(), after.as_ref())
    }

    fn revision(&mut self, run_id: &str) -> Option<RunTargetGitMetadata> {
        match self.lookup(run_id) {
            RecordedRunLookup::Found { git } => Some(git),
            _ => None,
        }
    }

    /// Resolve one run's recorded revision, naming why it is unavailable.
    /// Reads run summaries without repair and never touches the checkout.
    pub(super) fn lookup(&mut self, run_id: &str) -> RecordedRunLookup {
        if let Some(value) = self.revisions.get(run_id) {
            return value.clone();
        }
        if self.revisions.len() >= RUN_LOOKUP_LIMIT {
            return RecordedRunLookup::LimitReached;
        }
        let value = lookup_recorded_run(self.workspace, run_id);
        self.revisions.insert(run_id.to_owned(), value.clone());
        value
    }
}

fn lookup_recorded_run(workspace: &WorkspaceTarget, run_id: &str) -> RecordedRunLookup {
    let Ok(summary) =
        crate::run_artifacts::load_run_summary_without_repair(workspace.root(), run_id)
    else {
        return RecordedRunLookup::Unreadable;
    };
    if crate::workflow_attempts::canonical_target_identity(&summary.target)
        != crate::workflow_attempts::canonical_target_identity(workspace.root())
    {
        return RecordedRunLookup::OtherTarget;
    }
    recorded_git_lookup(summary.target_git)
}

fn recorded_git_lookup(git: Option<RunTargetGitMetadata>) -> RecordedRunLookup {
    match git {
        None => RecordedRunLookup::NoGitMetadata,
        Some(git) if !valid_commit(&git.sha) => RecordedRunLookup::InvalidCommit,
        Some(git) => RecordedRunLookup::Found { git },
    }
}

fn classify_recorded_revisions(
    before: Option<&RunTargetGitMetadata>,
    after: Option<&RunTargetGitMetadata>,
) -> WorkspaceReviewSourceApplicability {
    use WorkspaceReviewSourceApplicability::*;
    let (Some(before), Some(after)) = (before, after) else {
        return LaterSourceUnverified;
    };
    if before != after {
        return ReassessmentRequired;
    }
    if !clean_recorded_commit(before) {
        return LaterSourceUnverified;
    }
    MatchingRecordedSource
}

fn clean_recorded_commit(revision: &RunTargetGitMetadata) -> bool {
    !revision.dirty && valid_commit(&revision.sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(sha: char, branch: &str, dirty: bool) -> RunTargetGitMetadata {
        RunTargetGitMetadata {
            sha: sha.to_string().repeat(40),
            branch: Some(branch.into()),
            dirty,
        }
    }

    #[test]
    fn matching_clean_revision_is_reusable_but_branch_changes_are_not() {
        let before = git('a', "main", false);
        assert_eq!(
            classify_recorded_revisions(Some(&before), Some(&before)),
            WorkspaceReviewSourceApplicability::MatchingRecordedSource
        );
        let branch = git('a', "other", false);
        assert_eq!(
            classify_recorded_revisions(Some(&before), Some(&branch)),
            WorkspaceReviewSourceApplicability::ReassessmentRequired
        );
    }

    #[test]
    fn missing_source_and_identical_dirty_metadata_do_not_prove_reuse() {
        let dirty = git('a', "main", true);
        assert_eq!(
            classify_recorded_revisions(None, Some(&dirty)),
            WorkspaceReviewSourceApplicability::LaterSourceUnverified
        );
        assert_eq!(
            classify_recorded_revisions(Some(&dirty), Some(&dirty)),
            WorkspaceReviewSourceApplicability::LaterSourceUnverified
        );
    }

    fn reader_with_cached_runs(
        workspace: &WorkspaceTarget,
        count: usize,
    ) -> ReviewSourceReader<'_> {
        let mut reader = ReviewSourceReader::new(workspace);
        for index in 0..count {
            reader.revisions.insert(
                format!("cached-{index}"),
                RecordedRunLookup::Found {
                    git: git('a', "main", false),
                },
            );
        }
        reader
    }

    #[test]
    fn run_lookup_boundary_distinguishes_limit_from_unreadable_runs() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceTarget::new(root.path()).unwrap();

        let mut below = reader_with_cached_runs(&workspace, RUN_LOOKUP_LIMIT - 1);
        assert_eq!(below.lookup("missing-127"), RecordedRunLookup::Unreadable);
        assert_eq!(
            below.revisions.len(),
            RUN_LOOKUP_LIMIT,
            "128th run is cached"
        );
        assert_eq!(below.lookup("missing-128"), RecordedRunLookup::LimitReached);

        let mut full = reader_with_cached_runs(&workspace, RUN_LOOKUP_LIMIT);
        assert!(matches!(
            full.lookup("cached-0"),
            RecordedRunLookup::Found { .. }
        ));
        assert_eq!(full.lookup("unseen-129"), RecordedRunLookup::LimitReached);
        assert_eq!(full.revision("unseen-129"), None, "never a guessed match");
        assert_eq!(full.revisions.len(), RUN_LOOKUP_LIMIT);
    }

    #[test]
    fn git_lookup_names_missing_and_invalid_revisions() {
        assert_eq!(recorded_git_lookup(None), RecordedRunLookup::NoGitMetadata);
        let invalid = RunTargetGitMetadata {
            sha: "unknown".into(),
            ..git('a', "main", false)
        };
        assert_eq!(
            recorded_git_lookup(Some(invalid)),
            RecordedRunLookup::InvalidCommit
        );
    }

    #[test]
    fn different_commits_require_reassessment_and_invalid_commit_is_unverified() {
        let before = git('a', "main", false);
        let after = git('b', "main", false);
        assert_eq!(
            classify_recorded_revisions(Some(&before), Some(&after)),
            WorkspaceReviewSourceApplicability::ReassessmentRequired
        );
        let invalid = RunTargetGitMetadata {
            sha: "unknown".into(),
            ..before
        };
        assert_eq!(
            classify_recorded_revisions(Some(&invalid), Some(&invalid)),
            WorkspaceReviewSourceApplicability::LaterSourceUnverified
        );
    }
}

fn valid_commit(commit: &str) -> bool {
    matches!(commit.len(), 40 | 64) && commit.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
#[path = "tests/recorded_review_source.rs"]
mod recorded_source_tests;
