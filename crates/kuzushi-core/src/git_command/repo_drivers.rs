//! Safe discovery of repository-local `filter.<driver>` and `diff.<driver>`
//! sections from `.git/config` (and linked worktree / bounded include configs)
//! without invoking `git` or following symlinks outside repository bounds.

use std::collections::{BTreeSet, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use super::config_parser::{self, ParsedConfigFile};

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_POINTER_BYTES: u64 = 8 * 1024;
const MAX_INCLUDE_DEPTH: usize = 4;
const MAX_CONFIG_FILES: usize = 16;

/// Named filter and diff drivers declared in repository-local Git config.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct RepoDrivers {
    pub(super) filter_drivers: BTreeSet<String>,
    pub(super) diff_drivers: BTreeSet<String>,
}

struct GitConfigLayout {
    allowed_roots: Vec<PathBuf>,
    seed_files: Vec<PathBuf>,
}

struct ScanState {
    allowed_roots: Vec<PathBuf>,
    visited: HashSet<PathBuf>,
    drivers: RepoDrivers,
}

/// Discover `filter.<driver>` and `diff.<driver>` names declared by the Git
/// repository enclosing `repo_root`, if any.
pub(super) fn discover_repo_drivers(repo_root: &Path) -> RepoDrivers {
    let Some(layout) = resolve_git_layout(repo_root) else {
        return RepoDrivers::default();
    };
    let mut state = ScanState {
        allowed_roots: layout.allowed_roots,
        visited: HashSet::new(),
        drivers: RepoDrivers::default(),
    };
    for seed in layout.seed_files {
        scan_config_file(&seed, 0, &mut state);
    }
    state.drivers
}

fn resolve_git_layout(repo_root: &Path) -> Option<GitConfigLayout> {
    if let Some((worktree, dot_git)) = find_git_entry(repo_root) {
        return layout_from_dot_git(&worktree, &dot_git);
    }
    layout_from_bare_repo(repo_root)
}

fn find_git_entry(repo_root: &Path) -> Option<(PathBuf, PathBuf)> {
    for ancestor in repo_root.ancestors() {
        let dot_git = ancestor.join(".git");
        if std::fs::symlink_metadata(&dot_git).is_ok() {
            return Some((ancestor.to_path_buf(), dot_git));
        }
    }
    None
}

fn layout_from_dot_git(worktree: &Path, dot_git: &Path) -> Option<GitConfigLayout> {
    let metadata = std::fs::symlink_metadata(dot_git).ok()?;
    if metadata.file_type().is_symlink() {
        return None;
    }
    if metadata.file_type().is_dir() {
        return build_layout(Some(worktree), dot_git);
    }
    let git_dir = parse_gitdir_file(worktree, dot_git)?;
    build_layout(Some(worktree), &git_dir)
}

fn layout_from_bare_repo(repo_root: &Path) -> Option<GitConfigLayout> {
    if !is_real_git_dir(repo_root) {
        return None;
    }
    build_layout(None, repo_root)
}

fn parse_gitdir_file(worktree: &Path, dot_git: &Path) -> Option<PathBuf> {
    let contents = read_bounded_utf8(dot_git, MAX_POINTER_BYTES)?;
    let target = contents.lines().next()?.strip_prefix("gitdir:")?.trim();
    if target.is_empty() {
        return None;
    }
    let resolved = resolve_relative_path(worktree, target);
    is_real_git_dir(&resolved).then_some(resolved)
}

fn build_layout(worktree: Option<&Path>, git_dir: &Path) -> Option<GitConfigLayout> {
    let canonical_git_dir = std::fs::canonicalize(git_dir).ok()?;
    let mut allowed_roots = vec![canonical_git_dir.clone()];
    if let Some(root) = worktree.and_then(|path| std::fs::canonicalize(path).ok()) {
        allowed_roots.push(root);
    }
    let mut seed_files = vec![
        canonical_git_dir.join("config"),
        canonical_git_dir.join("config.worktree"),
    ];
    append_commondir_config(&canonical_git_dir, &mut allowed_roots, &mut seed_files);
    Some(GitConfigLayout {
        allowed_roots,
        seed_files,
    })
}

fn append_commondir_config(
    git_dir: &Path,
    allowed_roots: &mut Vec<PathBuf>,
    seed_files: &mut Vec<PathBuf>,
) {
    let Some(common_dir) = resolve_commondir(git_dir) else {
        return;
    };
    allowed_roots.push(common_dir.clone());
    seed_files.push(common_dir.join("config"));
}

fn resolve_commondir(git_dir: &Path) -> Option<PathBuf> {
    let commondir_file = git_dir.join("commondir");
    let raw = read_bounded_utf8(&commondir_file, MAX_POINTER_BYTES)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = resolve_relative_path(git_dir, trimmed);
    if !is_real_git_dir(&candidate) {
        return None;
    }
    std::fs::canonicalize(&candidate).ok()
}

fn scan_config_file(path: &Path, depth: usize, state: &mut ScanState) {
    let Some(canonical) = confined_regular_file(path, &state.allowed_roots) else {
        return;
    };
    if !mark_visited(canonical.clone(), depth, state) {
        return;
    }
    let Some(contents) = read_bounded_utf8(&canonical, MAX_CONFIG_BYTES) else {
        return;
    };
    let parsed = config_parser::parse_git_config(&contents);
    merge_parsed_drivers(parsed, &canonical, depth, state);
}

fn mark_visited(canonical: PathBuf, depth: usize, state: &mut ScanState) -> bool {
    if depth > MAX_INCLUDE_DEPTH || state.visited.len() >= MAX_CONFIG_FILES {
        return false;
    }
    state.visited.insert(canonical)
}

fn merge_parsed_drivers(
    parsed: ParsedConfigFile,
    source_file: &Path,
    depth: usize,
    state: &mut ScanState,
) {
    state.drivers.filter_drivers.extend(parsed.filter_drivers);
    state.drivers.diff_drivers.extend(parsed.diff_drivers);
    let Some(base_dir) = source_file.parent() else {
        return;
    };
    for include in parsed.include_paths {
        if let Some(target) = resolve_include_target(base_dir, &include) {
            scan_config_file(&target, depth + 1, state);
        }
    }
}

fn resolve_include_target(base_dir: &Path, include: &str) -> Option<PathBuf> {
    let trimmed = include.trim();
    if trimmed.is_empty() || trimmed.starts_with('~') {
        return None;
    }
    Some(resolve_relative_path(base_dir, trimmed))
}

fn resolve_relative_path(base_dir: &Path, raw: &str) -> PathBuf {
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        base_dir.join(candidate)
    }
}

fn confined_regular_file(path: &Path, allowed_roots: &[PathBuf]) -> Option<PathBuf> {
    if !is_regular_file(path) {
        return None;
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    allowed_roots
        .iter()
        .any(|root| canonical.starts_with(root))
        .then_some(canonical)
}

fn is_real_git_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
        && is_regular_file(&path.join("HEAD"))
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

fn read_bounded_utf8(path: &Path, limit: u64) -> Option<String> {
    if !is_regular_file(path) {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(limit).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}
