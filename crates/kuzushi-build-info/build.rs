//! Embed build provenance (git sha, dirty flag, profile, branch) so a
//! published release binary and a working-tree build are distinguishable at
//! runtime. Builds outside a git checkout (published tarballs) fall back to
//! "unknown" or an absent value rather than failing.
//!
//! This is the only build script that watches git state. Keeping it in this
//! tiny crate means a new commit or branch switch recompiles this crate and
//! the binary that links it, never kuzushi-core or kuzushi-tui.

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    emit_display_provenance();
    emit_overridable("KUZUSHI_GIT_SHA", &["rev-parse", "--short=12", "HEAD"]);
    emit_overridable("KUZUSHI_GIT_BRANCH", &["rev-parse", "--abbrev-ref", "HEAD"]);
    emit_git_rerun_paths();
}

/// Short sha, dirty flag, and cargo profile shown by `--version` and the shell.
fn emit_display_provenance() {
    let sha = git(&["rev-parse", "--short=9", "HEAD"]).unwrap_or_else(|| "unknown".to_string());
    let dirty = git(&["status", "--porcelain"]).is_some_and(|out| !out.is_empty());
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=KUZUSHI_BUILD_GIT_SHA={sha}");
    println!(
        "cargo:rustc-env=KUZUSHI_BUILD_GIT_DIRTY={}",
        u8::from(dirty)
    );
    println!("cargo:rustc-env=KUZUSHI_BUILD_PROFILE={profile}");
}

/// Run-artifact identity. Source copies without `.git` (mutation testing)
/// supply it through the same-named environment variable.
fn emit_overridable(name: &str, git_args: &[&str]) {
    println!("cargo:rerun-if-env-changed={name}");
    if let Some(value) = env_value(name).or_else(|| git(git_args)) {
        println!("cargo:rustc-env={name}={value}");
    }
}

fn emit_git_rerun_paths() {
    let Some(git_dir) = git_path(&["rev-parse", "--absolute-git-dir"]) else {
        return;
    };
    // A symbolic HEAD file does not change when its branch advances. Watch the
    // resolved branch ref too; the common dir keeps this correct in worktrees.
    let common_dir = git_path(&["rev-parse", "--path-format=absolute", "--git-common-dir"])
        .unwrap_or_else(|| git_dir.clone());
    emit_rerun_path(&git_dir.join("HEAD"));
    emit_rerun_path(&common_dir.join("packed-refs"));
    if let Some(head_ref) = git(&["symbolic-ref", "-q", "HEAD"]) {
        emit_rerun_path(&common_dir.join(head_ref));
    }
}

fn git_path(args: &[&str]) -> Option<PathBuf> {
    git(args).map(PathBuf::from)
}

fn emit_rerun_path(path: &Path) {
    println!("cargo:rerun-if-changed={}", path.display());
}

fn env_value(name: &str) -> Option<String> {
    std::env::var(name).ok().and_then(non_empty)
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    non_empty(String::from_utf8_lossy(&output.stdout).to_string())
}

fn non_empty(value: String) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}
