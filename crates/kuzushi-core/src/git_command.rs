//! Hardened `git` process construction for target repositories.
//!
//! A target repository is untrusted input. Its `.git/config` (an unpacked
//! archive or a copied checkout carries one) can name programs that git runs
//! during ordinary commands: `core.fsmonitor` executes on `status`, `diff`
//! and `ls-files`, and hooks execute on commits, checkouts and merges.
//! Every git process Kuzushi spawns against a repository therefore starts
//! from [`safe_git_command`], whose command-line configuration overrides the
//! repository's own values for those keys.
//!
//! Command-line `-c` values take precedence over every configuration file,
//! so the overrides hold whatever the repository, global or system config
//! says. Callers keep choosing their own working directory, environment,
//! arguments and output bounds.

use std::process::Command;

/// Configuration overrides applied before any caller argument.
///
/// `core.hooksPath=/dev/null` points hook lookup at a path that holds no
/// hooks; `core.fsmonitor=false` disables the file-system monitor hook.
pub(crate) const SAFE_GIT_CONFIG_ARGS: [&str; 4] = [
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
];

/// A `git` command whose repository configuration cannot run hooks or a
/// file-system monitor.
pub(crate) fn safe_git_command() -> Command {
    let mut command = Command::new("git");
    command.args(SAFE_GIT_CONFIG_ARGS);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arguments(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn safe_git_command_runs_git_with_hooks_and_fsmonitor_disabled() {
        let command = safe_git_command();

        assert_eq!(command.get_program(), "git");
        assert_eq!(
            arguments(&command),
            [
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false"
            ]
        );
    }

    #[test]
    fn safe_git_command_places_overrides_before_caller_arguments() {
        let mut command = safe_git_command();
        command
            .arg("-C")
            .arg("/target")
            .args(["status", "--porcelain"]);

        let arguments = arguments(&command);
        assert_eq!(arguments[..4], SAFE_GIT_CONFIG_ARGS);
        assert_eq!(arguments[4..], ["-C", "/target", "status", "--porcelain"]);
    }

    #[test]
    fn safe_git_command_leaves_environment_and_cwd_to_the_caller() {
        let command = safe_git_command();

        assert_eq!(command.get_envs().count(), 0);
        assert!(command.get_current_dir().is_none());
    }

    #[test]
    fn repository_fsmonitor_hook_does_not_run_during_status() {
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let repository = tempfile::tempdir().unwrap();
        let marker = repository.path().join("fsmonitor-ran");
        let init = Command::new("git")
            .arg("-C")
            .arg(repository.path())
            .args(["init", "-q"])
            .status()
            .unwrap();
        assert!(init.success());
        let hook = format!("touch '{}'; false", marker.display());
        let configure = Command::new("git")
            .arg("-C")
            .arg(repository.path())
            .args(["config", "core.fsmonitor", &hook])
            .status()
            .unwrap();
        assert!(configure.success());

        let mut command = safe_git_command();
        let status = command
            .arg("-C")
            .arg(repository.path())
            .args(["status", "--porcelain"])
            .output()
            .unwrap();

        assert!(status.status.success());
        assert!(!marker.exists(), "repository fsmonitor hook was executed");
    }
}
