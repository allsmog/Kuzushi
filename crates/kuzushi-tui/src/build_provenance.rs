//! Runtime access to the build provenance the binary entry point installs
//! from `kuzushi_build_info`. This is what makes a published npm release
//! binary and a `pnpm dev` working-tree build visibly different: same version
//! string, different `(sha · profile)` suffix. The shell never reads git
//! state at compile time, so a new commit does not recompile this crate; a
//! process that installs nothing reports `unknown` provenance.

use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildProvenance {
    pub version: &'static str,
    pub git_sha: &'static str,
    pub dirty: bool,
    pub profile: &'static str,
}

static INSTALLED: OnceLock<BuildProvenance> = OnceLock::new();

const UNINSTALLED: BuildProvenance = BuildProvenance {
    version: env!("CARGO_PKG_VERSION"),
    git_sha: "unknown",
    dirty: false,
    profile: "unknown",
};

/// Record the running binary's git sha, dirty flag, and cargo profile. Call
/// once at startup, before anything renders a version; the first call wins.
pub fn install_build_provenance(git_sha: &'static str, dirty: bool, profile: &'static str) {
    let _ = INSTALLED.set(BuildProvenance {
        git_sha,
        dirty,
        profile,
        ..UNINSTALLED
    });
}

pub fn build_provenance() -> BuildProvenance {
    INSTALLED.get().copied().unwrap_or(UNINSTALLED)
}

/// `/config` summary cell: `0.24.0-alpha.4 · ac5a80f12+dirty · debug`.
pub fn build_summary() -> String {
    let p = build_provenance();
    format_build_summary(p.version, p.git_sha, p.dirty, p.profile)
}

/// `--version` string: `0.24.0-alpha.4 (ac5a80f12+dirty · debug)`.
pub fn build_version() -> String {
    let p = build_provenance();
    format!(
        "{} ({} · {})",
        p.version,
        format_git_cell(p.git_sha, p.dirty),
        p.profile
    )
}

/// `build_version()` interned once — clap's `version` attribute needs a
/// `&'static str` (the `string` feature is off workspace-wide).
pub fn build_version_static() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(build_version).as_str()
}

fn format_build_summary(version: &str, git_sha: &str, dirty: bool, profile: &str) -> String {
    format!(
        "{version} · {} · {profile}",
        format_git_cell(git_sha, dirty)
    )
}

fn format_git_cell(git_sha: &str, dirty: bool) -> String {
    if dirty {
        format!("{git_sha}+dirty")
    } else {
        git_sha.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_marks_dirty_trees() {
        assert_eq!(
            format_build_summary("1.2.3", "abc123def", true, "debug"),
            "1.2.3 · abc123def+dirty · debug"
        );
        assert_eq!(
            format_build_summary("1.2.3", "abc123def", false, "release"),
            "1.2.3 · abc123def · release"
        );
    }

    #[test]
    fn provenance_is_always_populated() {
        let p = build_provenance();
        assert!(!p.version.is_empty());
        assert!(!p.git_sha.is_empty());
        assert!(!p.profile.is_empty());
    }

    #[test]
    fn uninstalled_provenance_is_honestly_unknown() {
        let expected = BuildProvenance {
            version: env!("CARGO_PKG_VERSION"),
            git_sha: "unknown",
            dirty: false,
            profile: "unknown",
        };
        assert_eq!(UNINSTALLED, expected);
    }
}
