//! Build identity of the running executable (git commit and branch).
//!
//! The binary entry point installs it once at startup from
//! `kuzushi_build_info`; core never reads git state at compile time, so a new
//! commit does not recompile this crate. A process that installs nothing
//! (embedding library, integration test) has no build identity, which
//! disables identity-bound features such as stage checkpoints rather than
//! inventing one. Core's own unit tests see a fixed test identity.

use std::sync::OnceLock;

/// Commit and branch the running executable was built from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BuildIdentity {
    pub git_sha: Option<&'static str>,
    pub git_branch: Option<&'static str>,
}

static INSTALLED: OnceLock<BuildIdentity> = OnceLock::new();

/// Record the executable's build identity. The first installation wins;
/// later calls are ignored so the identity cannot change mid-process.
pub fn install_build_identity(identity: BuildIdentity) {
    let _ = INSTALLED.set(identity);
}

/// The installed build identity, with blank values treated as absent.
pub(crate) fn build_identity() -> BuildIdentity {
    let identity = INSTALLED.get().copied().unwrap_or_else(uninstalled);
    BuildIdentity {
        git_sha: non_blank(identity.git_sha),
        git_branch: non_blank(identity.git_branch),
    }
}

fn non_blank(value: Option<&'static str>) -> Option<&'static str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

#[cfg(not(test))]
fn uninstalled() -> BuildIdentity {
    BuildIdentity::default()
}

#[cfg(test)]
fn uninstalled() -> BuildIdentity {
    BuildIdentity {
        git_sha: Some("0123456789ab"),
        git_branch: Some("unit-test"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_values_are_absent() {
        assert_eq!(non_blank(Some("  ")), None);
        assert_eq!(non_blank(Some(" abc ")), Some("abc"));
        assert_eq!(non_blank(None), None);
    }

    #[test]
    fn unit_tests_see_a_fixed_identity() {
        let identity = build_identity();
        assert!(identity.git_sha.is_some());
        assert!(identity.git_branch.is_some());
    }
}
