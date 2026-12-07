//! Compile-time provenance of the current Kuzushi build.
//!
//! Only binary entry points depend on this crate. They read
//! [`build_info`] once at startup and install the values into the libraries
//! that report them (`kuzushi_core::identity::build`,
//! `kuzushi_tui::install_build_provenance`). Libraries never depend on this
//! crate directly: Cargo recompiles every dependent of a rebuilt crate, so a
//! direct dependency would recompile them on every commit.

/// Git and profile facts captured by `build.rs` when this crate was compiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildInfo {
    /// `git rev-parse --short=9 HEAD`, or `"unknown"` outside a checkout.
    pub git_sha: &'static str,
    /// Whether `git status --porcelain` reported changes at build time.
    pub dirty: bool,
    /// Cargo's `PROFILE` (`debug` or `release`), or `"unknown"`.
    pub profile: &'static str,
    /// Run-artifact commit identity (`--short=12`), honoring a
    /// `KUZUSHI_GIT_SHA` build-environment override; absent outside a checkout.
    pub commit: Option<&'static str>,
    /// Run-artifact branch identity, honoring a `KUZUSHI_GIT_BRANCH`
    /// build-environment override; absent outside a checkout.
    pub branch: Option<&'static str>,
}

/// The provenance embedded into this build.
pub fn build_info() -> BuildInfo {
    BuildInfo {
        git_sha: env!("KUZUSHI_BUILD_GIT_SHA"),
        dirty: env!("KUZUSHI_BUILD_GIT_DIRTY") == "1",
        profile: env!("KUZUSHI_BUILD_PROFILE"),
        commit: option_env!("KUZUSHI_GIT_SHA"),
        branch: option_env!("KUZUSHI_GIT_BRANCH"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_provenance_is_always_populated() {
        let info = build_info();
        assert!(!info.git_sha.is_empty());
        assert!(!info.profile.is_empty());
    }

    #[test]
    fn artifact_identity_is_absent_or_non_empty() {
        let info = build_info();
        assert!(info.commit.is_none_or(|commit| !commit.trim().is_empty()));
        assert!(info.branch.is_none_or(|branch| !branch.trim().is_empty()));
    }
}
