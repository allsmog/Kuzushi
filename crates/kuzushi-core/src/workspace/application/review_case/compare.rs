//! Target comparisons. Recorded mode builds none. A named run compares only
//! recorded revisions. A checkout comparison is constructed only on explicit
//! request and reads the one cited file the reviewer captured, bounded and
//! symlink-safe, once per request. Neither can be exact: no requirement
//! manifest is recorded yet, so a match stays `unknown` and only a known
//! change is decisive. Every other outcome keeps its own input status:
//! changed, missing on one side, excluded on both sides, unstable during the
//! read, or incomparable.
use super::super::review_source_applicability::RecordedRunLookup;
use super::snapshot::{self, Stamp};
use super::view::CaseObservedBasis;
use crate::content_store::{object_hash, ObjectKind};
use crate::findings::assess_case::{
    ComparedTarget, InputComparison, InputStatus, TargetComparison,
};
use crate::findings::{ReviewCapturedFile, ReviewCapturedFileState, ReviewSourceCapture};
use crate::{RunTargetGitMetadata, WorkspaceTarget};
use std::path::{Component, Path, PathBuf};

pub const CHECKOUT_TARGET_ID: &str = "checkout";
const CHECKOUT_READ_LIMIT: usize = 256 * 1024;
const RECORDED_REVISION_INPUT: &str = "recorded-revision";

pub(super) fn named_run_comparison(
    observed: Option<&CaseObservedBasis>,
    named: &CaseObservedBasis,
) -> TargetComparison {
    let Some(observed) = observed else {
        return unbound(&named.run_id);
    };
    match (&observed.run_lookup, &named.run_lookup) {
        (_, RecordedRunLookup::Unreadable | RecordedRunLookup::OtherTarget) => {
            unbound(&named.run_id)
        }
        (RecordedRunLookup::Found { git: before }, RecordedRunLookup::Found { git: after }) => {
            TargetComparison::Compared(revision_comparison(&named.run_id, before, after))
        }
        (before, after) => TargetComparison::Compared(revision_input(
            &named.run_id,
            None,
            unresolved_revision_status(before, after),
        )),
    }
}

/// The named target cannot be bound to this workspace or decision basis.
fn unbound(run_id: &str) -> TargetComparison {
    TargetComparison::Unbound {
        target_id: Some(run_id.to_owned()),
    }
}

/// The named run is bound but a revision is unusable on at least one side.
/// Absent on both sides is excluded, absent on one side is missing, and an
/// invalid commit or refused lookup cannot be compared.
fn unresolved_revision_status(
    before: &RecordedRunLookup,
    after: &RecordedRunLookup,
) -> InputStatus {
    use RecordedRunLookup::{Found, NoGitMetadata};
    match (before, after) {
        (NoGitMetadata, NoGitMetadata) => InputStatus::Excluded,
        (NoGitMetadata, Found { .. }) | (Found { .. }, NoGitMetadata) => InputStatus::Missing,
        _ => InputStatus::Incomparable,
    }
}

fn revision_comparison(
    target_id: &str,
    before: &RunTargetGitMetadata,
    after: &RunTargetGitMetadata,
) -> ComparedTarget {
    let status = if before.sha == after.sha {
        InputStatus::Matched
    } else {
        InputStatus::Changed
    };
    ComparedTarget {
        context_caution: before.branch != after.branch,
        ..revision_input(target_id, Some(before.dirty || after.dirty), status)
    }
}

fn revision_input(target_id: &str, dirty: Option<bool>, status: InputStatus) -> ComparedTarget {
    ComparedTarget {
        target_id: target_id.to_owned(),
        dirty,
        requirements_declared: false,
        inputs: vec![InputComparison {
            input: RECORDED_REVISION_INPUT.to_owned(),
            status,
        }],
        undeclared_change: false,
        context_caution: false,
    }
}

/// One explicit checkout read and the witness needed to detect later drift.
#[derive(Debug, Clone)]
pub(super) struct CheckoutRead {
    pub(super) comparison: TargetComparison,
    /// Cited path and its stamp before hashing. `None` when nothing was read.
    witness: Option<(PathBuf, Option<Stamp>)>,
}

impl CheckoutRead {
    /// True while the cited checkout file is still the one that was compared.
    pub(super) fn unchanged(&self) -> bool {
        match &self.witness {
            None => true,
            Some((path, before)) => snapshot::stamp(path).ok().as_ref() == Some(before),
        }
    }
}

/// Hash the checkout at most once per request; retries reuse the result and
/// the end-of-read recheck decides whether it still holds.
#[derive(Debug, Default)]
pub(super) struct CheckoutMemo {
    entry: Option<(Option<ReviewCapturedFile>, CheckoutRead)>,
}

impl CheckoutMemo {
    pub(super) fn read(
        &mut self,
        workspace: &WorkspaceTarget,
        capture: Option<&ReviewSourceCapture>,
    ) -> TargetComparison {
        let key = capture.and_then(|capture| capture.cited_file.clone());
        if let Some((cached, read)) = &self.entry {
            if *cached == key {
                return read.comparison.clone();
            }
        }
        let read = checkout_read(workspace, key.as_ref());
        let comparison = read.comparison.clone();
        self.entry = Some((key, read));
        comparison
    }

    pub(super) fn unchanged(&self) -> bool {
        self.entry.as_ref().is_none_or(|(_, read)| read.unchanged())
    }
}

/// Explicit checkout inspection of the reviewer-captured cited file, without
/// request memoization. Production reads go through `CheckoutMemo`.
#[cfg(test)]
pub(super) fn checkout_comparison(
    workspace: &WorkspaceTarget,
    capture: Option<&ReviewSourceCapture>,
) -> TargetComparison {
    checkout_read(
        workspace,
        capture.and_then(|capture| capture.cited_file.as_ref()),
    )
    .comparison
}

fn checkout_read(workspace: &WorkspaceTarget, file: Option<&ReviewCapturedFile>) -> CheckoutRead {
    let Some(file) = file else {
        return CheckoutRead {
            comparison: unbound(CHECKOUT_TARGET_ID),
            witness: None,
        };
    };
    let full = logical_path(&file.path).map(|path| workspace.root().join(path));
    let witness = full.as_deref().and_then(witness_of);
    let status = match &full {
        Some(full) => cited_status(workspace.root(), file, full),
        None => InputStatus::Incomparable,
    };
    CheckoutRead {
        comparison: TargetComparison::Compared(cited_file_target(&file.path, status)),
        witness,
    }
}

/// Stamp taken before hashing; a path that cannot be stamped has no witness
/// and its comparison is already incomparable.
fn witness_of(path: &Path) -> Option<(PathBuf, Option<Stamp>)> {
    snapshot::stamp(path)
        .ok()
        .map(|stamp| (path.to_path_buf(), stamp))
}

fn cited_file_target(path: &str, status: InputStatus) -> ComparedTarget {
    ComparedTarget {
        target_id: CHECKOUT_TARGET_ID.to_owned(),
        dirty: None,
        requirements_declared: false,
        inputs: vec![InputComparison {
            input: path.to_owned(),
            status,
        }],
        undeclared_change: false,
        context_caution: false,
    }
}

/// Only a relative path of normal components is a portable logical path.
/// Anything else is refused before the filesystem is touched.
fn logical_path(path: &str) -> Option<&Path> {
    let path = Path::new(path);
    let portable = !path.as_os_str().is_empty()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
    portable.then_some(path)
}

fn cited_status(root: &Path, file: &ReviewCapturedFile, full: &Path) -> InputStatus {
    match (&file.state, &file.blob_hash) {
        (ReviewCapturedFileState::Captured, Some(expected)) => {
            captured_status(root, full, expected.as_str())
        }
        (ReviewCapturedFileState::ExcludedOrMissing, _) => uncaptured_status(root, full),
        // Too large, binary or a capture without a digest: nothing to compare.
        _ => InputStatus::Incomparable,
    }
}

/// The reviewer recorded no bytes. Absent now too is excluded on both sides;
/// present now is missing from the reviewed side.
fn uncaptured_status(root: &Path, full: &Path) -> InputStatus {
    match crate::bounded_file::open_regular_file_within(root, full) {
        Ok(_) => InputStatus::Missing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => InputStatus::Excluded,
        Err(_) => InputStatus::Incomparable,
    }
}

fn captured_status(root: &Path, full: &Path, expected: &str) -> InputStatus {
    match read_stable_bytes(root, full) {
        Ok(read) => read_status(read, expected),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => InputStatus::Missing,
        Err(_) => InputStatus::Incomparable,
    }
}

enum CitedRead {
    Bytes(Vec<u8>),
    OverLimit,
    Moved,
}

fn read_status(read: CitedRead, expected: &str) -> InputStatus {
    match read {
        CitedRead::Bytes(bytes) if object_hash(ObjectKind::Blob, &bytes).as_str() == expected => {
            InputStatus::Matched
        }
        CitedRead::Bytes(_) => InputStatus::Changed,
        CitedRead::OverLimit => InputStatus::Incomparable,
        CitedRead::Moved => InputStatus::Unstable,
    }
}

/// Read through one containment-checked handle and confirm that neither the
/// handle nor the path moved while hashing. Over the limit is incomparable,
/// never a guessed match.
fn read_stable_bytes(root: &Path, full: &Path) -> std::io::Result<CitedRead> {
    let file = crate::bounded_file::open_regular_file_within(root, full)?;
    let held = file.try_clone()?;
    let opened = held.metadata()?;
    if opened.len() > CHECKOUT_READ_LIMIT as u64 {
        return Ok(CitedRead::OverLimit);
    }
    let before = Stamp::of(&opened)?;
    let bytes = crate::bounded_file::read_open_regular_bytes(full, file, CHECKOUT_READ_LIMIT)?;
    let settled =
        Stamp::of(&held.metadata()?)? == before && snapshot::stamp(full)?.as_ref() == Some(&before);
    Ok(if settled {
        CitedRead::Bytes(bytes)
    } else {
        CitedRead::Moved
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(sha: char, branch: &str, dirty: bool) -> RunTargetGitMetadata {
        RunTargetGitMetadata {
            sha: sha.to_string().repeat(40),
            branch: Some(branch.to_owned()),
            dirty,
        }
    }

    fn basis(run_id: &str, run_lookup: RecordedRunLookup) -> CaseObservedBasis {
        CaseObservedBasis {
            run_id: run_id.to_owned(),
            snapshot_hash: "not_recorded".to_owned(),
            run_lookup,
        }
    }

    fn found(git: RunTargetGitMetadata) -> RecordedRunLookup {
        RecordedRunLookup::Found { git }
    }

    fn statuses(comparison: &TargetComparison) -> Vec<InputStatus> {
        match comparison {
            TargetComparison::Compared(target) => {
                target.inputs.iter().map(|input| input.status).collect()
            }
            _ => Vec::new(),
        }
    }

    #[test]
    fn named_run_keeps_changed_dirty_context_and_unresolved_cases_apart() {
        let observed = basis("run-a", found(git('a', "main", false)));
        let compare = |lookup| named_run_comparison(Some(&observed), &basis("run-b", lookup));

        let same = compare(found(git('a', "main", false)));
        assert_eq!(statuses(&same), [InputStatus::Matched]);
        let changed = compare(found(git('b', "main", false)));
        assert_eq!(statuses(&changed), [InputStatus::Changed]);
        let TargetComparison::Compared(dirty) = compare(found(git('a', "main", true))) else {
            panic!("dirty run is still bound");
        };
        assert_eq!(dirty.dirty, Some(true));
        let TargetComparison::Compared(context) = compare(found(git('a', "release", false))) else {
            panic!("branch change is still bound");
        };
        assert!(context.context_caution);
        assert_eq!(
            statuses(&compare(RecordedRunLookup::NoGitMetadata)),
            [InputStatus::Missing]
        );
        assert_eq!(
            statuses(&compare(RecordedRunLookup::InvalidCommit)),
            [InputStatus::Incomparable]
        );
        assert_eq!(
            statuses(&compare(RecordedRunLookup::LimitReached)),
            [InputStatus::Incomparable]
        );
    }

    #[test]
    fn named_run_that_cannot_be_bound_is_never_compared() {
        let observed = basis("run-a", found(git('a', "main", false)));
        for lookup in [
            RecordedRunLookup::Unreadable,
            RecordedRunLookup::OtherTarget,
        ] {
            let named = basis("run-b", lookup);
            assert!(matches!(
                named_run_comparison(Some(&observed), &named),
                TargetComparison::Unbound { .. }
            ));
        }
        let named = basis("run-b", found(git('a', "main", false)));
        assert!(matches!(
            named_run_comparison(None, &named),
            TargetComparison::Unbound { .. }
        ));
        let unrecorded = basis("run-a", RecordedRunLookup::NoGitMetadata);
        let both_unrecorded = basis("run-b", RecordedRunLookup::NoGitMetadata);
        assert_eq!(
            statuses(&named_run_comparison(Some(&unrecorded), &both_unrecorded)),
            [InputStatus::Excluded]
        );
    }

    fn cited(path: &str, state: ReviewCapturedFileState, text: Option<&str>) -> ReviewCapturedFile {
        ReviewCapturedFile {
            path: path.to_owned(),
            state,
            blob_hash: text.map(|text| object_hash(ObjectKind::Blob, text.as_bytes())),
            byte_count: text.map(|text| text.len() as u64),
        }
    }

    fn checkout_status(workspace: &WorkspaceTarget, file: &ReviewCapturedFile) -> Vec<InputStatus> {
        statuses(&checkout_read(workspace, Some(file)).comparison)
    }

    #[test]
    fn checkout_states_are_classified_separately() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("src")).unwrap();
        std::fs::write(root.path().join("src/present.rs"), b"present\n").unwrap();
        let workspace = WorkspaceTarget::new(root.path()).unwrap();
        use ReviewCapturedFileState::*;
        let cases = [
            (
                cited("src/present.rs", Captured, Some("present\n")),
                InputStatus::Matched,
            ),
            (
                cited("src/present.rs", Captured, Some("older\n")),
                InputStatus::Changed,
            ),
            (
                cited("src/gone.rs", Captured, Some("present\n")),
                InputStatus::Missing,
            ),
            (
                cited("src/gone.rs", ExcludedOrMissing, None),
                InputStatus::Excluded,
            ),
            (
                cited("src/present.rs", ExcludedOrMissing, None),
                InputStatus::Missing,
            ),
            (
                cited("src/present.rs", TooLarge, None),
                InputStatus::Incomparable,
            ),
            (
                cited("src/present.rs", BinaryOrInvalidText, None),
                InputStatus::Incomparable,
            ),
            (
                cited("src/present.rs", Captured, None),
                InputStatus::Incomparable,
            ),
        ];
        for (file, expected) in cases {
            assert_eq!(checkout_status(&workspace, &file), [expected], "{file:?}");
        }
    }

    #[test]
    fn non_portable_cited_paths_are_refused_before_any_read() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceTarget::new(root.path()).unwrap();
        for path in ["../outside.rs", "/etc/hosts", "", "src/../../x.rs"] {
            let file = cited(path, ReviewCapturedFileState::Captured, Some("x"));
            let read = checkout_read(&workspace, Some(&file));
            assert_eq!(
                statuses(&read.comparison),
                [InputStatus::Incomparable],
                "{path}"
            );
            assert!(read.witness.is_none(), "{path}");
        }
    }

    #[test]
    fn oversized_cited_file_is_incomparable_not_a_match() {
        let root = tempfile::tempdir().unwrap();
        let text = "a".repeat(CHECKOUT_READ_LIMIT + 1);
        std::fs::write(root.path().join("big.rs"), &text).unwrap();
        let workspace = WorkspaceTarget::new(root.path()).unwrap();
        let file = cited("big.rs", ReviewCapturedFileState::Captured, Some(&text));
        assert_eq!(
            checkout_status(&workspace, &file),
            [InputStatus::Incomparable]
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_cited_file_is_never_followed() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("real.rs"), b"outside\n").unwrap();
        std::os::unix::fs::symlink(outside.path().join("real.rs"), root.path().join("link.rs"))
            .unwrap();
        let workspace = WorkspaceTarget::new(root.path()).unwrap();
        let file = cited(
            "link.rs",
            ReviewCapturedFileState::Captured,
            Some("outside\n"),
        );
        assert_ne!(checkout_status(&workspace, &file), [InputStatus::Matched]);
    }

    #[test]
    fn memo_hashes_once_per_request_and_reports_later_drift() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("cited.rs"), b"first\n").unwrap();
        let workspace = WorkspaceTarget::new(root.path()).unwrap();
        let capture = ReviewSourceCapture {
            schema_version: 1,
            target_identity: String::new(),
            finding_id: 1,
            stable_fp: String::new(),
            read_watermark: 1,
            snapshot_hash: String::new(),
            tree_hash: String::new(),
            source_git: None,
            captured_at: String::new(),
            cited_file: Some(cited(
                "cited.rs",
                ReviewCapturedFileState::Captured,
                Some("first\n"),
            )),
        };
        let mut memo = CheckoutMemo::default();
        assert!(memo.unchanged(), "nothing read yet");
        let first = memo.read(&workspace, Some(&capture));
        assert_eq!(statuses(&first), [InputStatus::Matched]);
        assert!(memo.unchanged());

        std::fs::write(root.path().join("cited.rs"), b"second, longer\n").unwrap();
        assert_eq!(
            memo.read(&workspace, Some(&capture)),
            first,
            "no second hash"
        );
        assert!(!memo.unchanged(), "drift after the hash is detected");
    }

    #[test]
    fn checkout_without_a_cited_capture_is_unbound() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkspaceTarget::new(root.path()).unwrap();
        assert!(matches!(
            checkout_comparison(&workspace, None),
            TargetComparison::Unbound { .. }
        ));
    }
}
