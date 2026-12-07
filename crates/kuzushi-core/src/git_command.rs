//! Hardened `git` process construction for target repositories.
//!
//! A target repository is untrusted input. Its `.git/config` and
//! `.gitattributes` (an unpacked archive or a copied checkout carries both)
//! can name programs that git runs during ordinary read and write commands:
//! `core.fsmonitor`, `core.hooksPath`, `core.pager`, `diff.external`,
//! `diff.<driver>.textconv`, `diff.<driver>.command`, and
//! `filter.<driver>.{clean,smudge,process,required}`.
//!
//! Every git process Kuzushi spawns starts from [`safe_git_command`] (for
//! non-target operations such as remote provisioning clones) or
//! [`safe_git_command_for_repo`] (for target repositories, which also
//! discovers and neutralizes repo-local `filter.<driver>.*` and
//! `diff.<driver>.*` sections). `diff`, `show`, and `log` callers also pass
//! `--no-ext-diff --no-textconv` via [`append_safe_git_args`] so neutralized
//! external diff / textconv settings remain fail-closed without breaking
//! legitimate diff/show/log output.
//!
//! `core.sshCommand` and `GIT_SSH_COMMAND` are intentionally NOT disabled by
//! [`safe_git_command`] because remote provisioning clones rely on SSH.

mod config_parser;
mod repo_drivers;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// Static configuration overrides applied before any caller argument.
///
/// Command-line `-c` values take precedence over every configuration file,
/// neutralizing hooks, fsmonitor, pagers, external attributes files, external
/// diff helpers, and non-standard diff path prefixes.
pub(crate) const SAFE_GIT_CONFIG_ARGS: [&str; 14] = [
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.pager=cat",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "diff.external=",
    "-c",
    "diff.mnemonicPrefix=false",
    "-c",
    "diff.noprefix=false",
];

/// Inherited Git environment variables scrubbed from every spawned `git`
/// process because they can steer external diff, pager, diff flags, or
/// injected config.
pub(crate) const SCRUBBED_GIT_ENV_VARS: [&str; 5] = [
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_DIFF_OPTS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
];

/// A `git` command with static config overrides and dangerous Git environment
/// variables scrubbed.
///
/// Prefer [`safe_git_command_for_repo`] whenever running against a target
/// repository so repo-local `filter.<driver>.*` and `diff.<driver>.*` sections
/// are also neutralized.
pub(crate) fn safe_git_command() -> Command {
    let mut command = Command::new("git");
    apply_static_git_hardening(&mut command);
    command
}

/// A `git` command hardened for a specific target repository.
///
/// In addition to [`safe_git_command`], this inspects the repository's local
/// Git configuration safely (without invoking `git` or following symlinks
/// outside repository bounds) and disables every discovered `filter.<driver>`
/// and `diff.<driver>` section.
pub(crate) fn safe_git_command_for_repo(repo_root: &Path) -> Command {
    let mut command = safe_git_command();
    apply_repo_driver_overrides(&mut command, repo_root);
    command
}

/// Apply static and repository-local Git hardening to an existing `Command`.
///
/// Useful for callers that first clear and build a minimal environment before
/// appending Git arguments.
pub(crate) fn apply_safe_git_for_repo(command: &mut Command, repo_root: &Path) {
    apply_static_git_hardening(command);
    apply_repo_driver_overrides(command, repo_root);
}

/// Append a Git subcommand and arguments, ensuring `diff`, `show`, and `log`
/// always carry `--no-ext-diff` and `--no-textconv`.
pub(crate) fn append_safe_git_args(command: &mut Command, args: &[&str]) {
    let Some((&subcommand, rest)) = args.split_first() else {
        return;
    };
    command.arg(subcommand);
    if is_diff_like_subcommand(subcommand) {
        append_missing_diff_flags(command, rest);
    }
    command.args(rest);
}

fn apply_static_git_hardening(command: &mut Command) {
    command.args(SAFE_GIT_CONFIG_ARGS);
    for key in SCRUBBED_GIT_ENV_VARS {
        command.env_remove(key);
    }
    command.env("GIT_ATTR_NOSYSTEM", "1");
}

fn apply_repo_driver_overrides(command: &mut Command, repo_root: &Path) {
    let drivers = repo_drivers::discover_repo_drivers(repo_root);
    let mut env_pairs = Vec::new();
    apply_filter_driver_overrides(command, &drivers.filter_drivers, &mut env_pairs);
    apply_diff_driver_overrides(command, &drivers.diff_drivers, &mut env_pairs);
    apply_env_config_pairs(command, &env_pairs);
}

fn apply_filter_driver_overrides(
    command: &mut Command,
    drivers: &BTreeSet<String>,
    env_pairs: &mut Vec<(String, &'static str)>,
) {
    for driver in drivers {
        let entries = [
            (format!("filter.{driver}.required"), "false"),
            (format!("filter.{driver}.clean"), ""),
            (format!("filter.{driver}.smudge"), ""),
            (format!("filter.{driver}.process"), ""),
        ];
        push_config_entries(command, driver, entries, env_pairs);
    }
}

fn apply_diff_driver_overrides(
    command: &mut Command,
    drivers: &BTreeSet<String>,
    env_pairs: &mut Vec<(String, &'static str)>,
) {
    for driver in drivers {
        let entries = [
            (format!("diff.{driver}.textconv"), ""),
            (format!("diff.{driver}.command"), ""),
        ];
        push_config_entries(command, driver, entries, env_pairs);
    }
}

fn push_config_entries<const N: usize>(
    command: &mut Command,
    driver: &str,
    entries: [(String, &'static str); N],
    env_pairs: &mut Vec<(String, &'static str)>,
) {
    if driver.contains('=') {
        env_pairs.extend(entries);
        return;
    }
    for (key, value) in entries {
        command.arg("-c").arg(format!("{key}={value}"));
    }
}

fn apply_env_config_pairs(command: &mut Command, pairs: &[(String, &'static str)]) {
    if pairs.is_empty() {
        return;
    }
    command.env("GIT_CONFIG_COUNT", pairs.len().to_string());
    for (index, (key, value)) in pairs.iter().enumerate() {
        command.env(format!("GIT_CONFIG_KEY_{index}"), key);
        command.env(format!("GIT_CONFIG_VALUE_{index}"), value);
    }
}

fn is_diff_like_subcommand(subcommand: &str) -> bool {
    matches!(subcommand, "diff" | "show" | "log")
}

fn append_missing_diff_flags(command: &mut Command, rest: &[&str]) {
    let options = rest.split(|&arg| arg == "--").next().unwrap_or(rest);
    for flag in ["--no-ext-diff", "--no-textconv"] {
        if !options.contains(&flag) {
            command.arg(flag);
        }
    }
}
