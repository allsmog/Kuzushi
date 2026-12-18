//! Explicit hash-only review. Uses the same source boundary and hash domain
//! as the incremental index. Does not register a snapshot or invoke Git.
use super::{
    current_tree_entry, hash_current_entries,
    source_walk::{self, SourceWalkEvent},
    IndexBudget, MAX_INDEXED_FILE_BYTES,
};
use anyhow::{ensure, Result};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewTree {
    pub format: &'static str,
    pub revision: String,
    pub files: usize,
    pub excluded_roots: usize,
    pub oversized_files: usize,
    pub non_regular: usize,
    pub max_file_bytes: u64,
    pub exclusion_policy: &'static str,
    pub git_status: &'static str,
    pub consistency: &'static str,
    pub capture_written: bool,
}

pub fn review_checkout_tree(root: &Path, canceled: &dyn Fn() -> bool) -> Result<ReviewTree> {
    ensure!(
        root.symlink_metadata()?.is_dir(),
        "Expected a regular checkout directory"
    );
    let root = root.canonicalize()?;
    let mut entries = Vec::new();
    let mut budget = IndexBudget::tree_identity();
    let (mut excluded_roots, mut oversized_files, mut non_regular) = (0, 0, 0);
    source_walk::check_cancellation(canceled)?;
    source_walk::walk_source_files(&root, canceled, &mut |event| {
        match event {
            SourceWalkEvent::File(path) => {
                entries.push(current_tree_entry(&root, &path, &mut budget, canceled)?)
            }
            SourceWalkEvent::Excluded => excluded_roots += 1,
            SourceWalkEvent::Oversized => oversized_files += 1,
            SourceWalkEvent::NonRegular => non_regular += 1,
            SourceWalkEvent::Progress => {}
        }
        Ok(())
    })?;
    source_walk::check_cancellation(canceled)?;
    let files = entries.len();
    let revision = format!("tree:{}", hash_current_entries(entries)?);
    source_walk::check_cancellation(canceled)?;
    Ok(ReviewTree {
        format: "kuzushi.review-tree/1",
        revision,
        files,
        excluded_roots,
        oversized_files,
        non_regular,
        max_file_bytes: MAX_INDEXED_FILE_BYTES,
        exclusion_policy:
            ".git, .kuzushi, node_modules, target, dist, bazel-*, links and special files",
        git_status: "unchecked",
        consistency: "single walk, not an atomic snapshot; executable bits excluded",
        capture_written: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn review_tree_matches_current_identity_but_never_registers_a_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        fs::write(dir.join("input.rs"), "one").unwrap();
        fs::create_dir(dir.join("dist")).unwrap();
        fs::write(dir.join("dist/output.rs"), "excluded").unwrap();
        fs::File::create(dir.join("too-large"))
            .unwrap()
            .set_len(MAX_INDEXED_FILE_BYTES + 1)
            .unwrap();
        let r = review_checkout_tree(dir, &|| false).unwrap();
        assert_eq!((r.files, r.excluded_roots, r.oversized_files), (1, 1, 1));
        assert_eq!(
            r.revision,
            format!(
                "tree:{}",
                super::super::current_workspace_tree_hash(dir).unwrap()
            )
        );
        fs::write(dir.join("dist/output.rs"), "ignored").unwrap();
        assert_eq!(
            review_checkout_tree(dir, &|| false).unwrap().revision,
            r.revision
        );
        fs::write(dir.join("input.rs"), "two").unwrap();
        assert_ne!(
            review_checkout_tree(dir, &|| false).unwrap().revision,
            r.revision
        );
        assert!(review_checkout_tree(dir, &|| true).is_err());
        assert!(!dir.join(".kuzushi").exists());
    }
}
