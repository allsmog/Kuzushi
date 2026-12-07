use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Output};

use super::config_parser::parse_git_config;
use super::repo_drivers::discover_repo_drivers;
use super::*;

fn arguments(command: &Command) -> Vec<String> {
    command
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect()
}

fn git_available() -> bool {
    Command::new("git").arg("--version").output().is_ok()
}

fn run_raw_git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "user.email=test@example.invalid"])
        .args(["-c", "user.name=Test"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .status()
        .expect("spawn raw git");
    assert!(status.success(), "raw git {:?} failed", args);
}

fn init_sample_repo(attributes: &str) -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    run_raw_git(repo.path(), &["init", "-q"]);
    std::fs::write(repo.path().join("sample.txt"), "before\n").unwrap();
    if !attributes.is_empty() {
        std::fs::write(repo.path().join(".gitattributes"), attributes).unwrap();
    }
    run_raw_git(repo.path(), &["add", "."]);
    run_raw_git(repo.path(), &["commit", "-q", "-m", "initial"]);
    repo
}

fn run_hardened_git(repo: &Path, args: &[&str]) -> Output {
    let mut command = safe_git_command_for_repo(repo);
    command.arg("-C").arg(repo);
    append_safe_git_args(&mut command, args);
    command.output().expect("spawn hardened git")
}

#[test]
fn safe_git_command_applies_static_overrides_and_env_scrubbing() {
    let command = safe_git_command();

    assert_eq!(command.get_program(), "git");
    assert_eq!(arguments(&command), SAFE_GIT_CONFIG_ARGS);
    assert!(command.get_current_dir().is_none());

    let envs: BTreeMap<_, _> = command.get_envs().collect();
    for key in SCRUBBED_GIT_ENV_VARS {
        assert_eq!(envs.get(OsStr::new(key)), Some(&None));
    }
    assert_eq!(
        envs.get(OsStr::new("GIT_ATTR_NOSYSTEM")),
        Some(&Some(OsStr::new("1")))
    );
    assert!(!envs.contains_key(OsStr::new("GIT_SSH_COMMAND")));
    assert!(!arguments(&command)
        .iter()
        .any(|arg| arg.contains("sshCommand")));
}

#[test]
fn safe_git_command_places_overrides_before_caller_arguments() {
    let mut command = safe_git_command();
    command
        .arg("-C")
        .arg("/target")
        .args(["status", "--porcelain"]);

    let args = arguments(&command);
    assert_eq!(args[..SAFE_GIT_CONFIG_ARGS.len()], SAFE_GIT_CONFIG_ARGS);
    assert_eq!(
        args[SAFE_GIT_CONFIG_ARGS.len()..],
        ["-C", "/target", "status", "--porcelain"]
    );
}

#[test]
fn append_safe_git_args_injects_diff_flags_once_for_diff_show_log() {
    let mut diff_cmd = safe_git_command();
    append_safe_git_args(&mut diff_cmd, &["diff", "--name-only", "-z", "HEAD"]);
    let diff_args = arguments(&diff_cmd);
    assert_eq!(
        diff_args[SAFE_GIT_CONFIG_ARGS.len()..],
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-only",
            "-z",
            "HEAD"
        ]
    );

    let mut already_cmd = safe_git_command();
    append_safe_git_args(
        &mut already_cmd,
        &["diff", "--no-ext-diff", "--no-textconv", "--stat"],
    );
    let already_args = arguments(&already_cmd);
    assert_eq!(
        already_args[SAFE_GIT_CONFIG_ARGS.len()..],
        ["diff", "--no-ext-diff", "--no-textconv", "--stat"]
    );

    let mut show_cmd = safe_git_command();
    append_safe_git_args(&mut show_cmd, &["show", "HEAD:sample.txt"]);
    let show_args = arguments(&show_cmd);
    assert_eq!(
        show_args[SAFE_GIT_CONFIG_ARGS.len()..],
        ["show", "--no-ext-diff", "--no-textconv", "HEAD:sample.txt"]
    );
}

#[test]
fn config_parser_extracts_drivers_and_includes_across_syntaxes() {
    let parsed = parse_git_config(
        r#"
        # comment
        [Filter "EvilDriver"]
            clean = touch /tmp/pwned
        [filter.Legacy]
            smudge = touch /tmp/pwned
        [DIFF "with.dot"] textconv = cat
        [diff "quoted\"name"]
            command = evil
        [include]
            path = "extra.cfg" # trailing comment
        [includeIf "gitdir:./"] path = nested/more.cfg
        "#,
    );

    assert!(parsed.filter_drivers.contains("EvilDriver"));
    assert!(parsed.filter_drivers.contains("legacy"));
    assert!(parsed.diff_drivers.contains("with.dot"));
    assert!(parsed.diff_drivers.contains("quoted\"name"));
    assert_eq!(parsed.include_paths, vec!["extra.cfg", "nested/more.cfg"]);
}

#[test]
fn repository_fsmonitor_hook_does_not_run_during_status() {
    if !git_available() {
        return;
    }
    let repository = init_sample_repo("");
    let marker = repository.path().join("fsmonitor-ran");
    let hook = format!("touch '{}'; false", marker.display());
    run_raw_git(repository.path(), &["config", "core.fsmonitor", &hook]);

    let status = run_hardened_git(repository.path(), &["status", "--porcelain"]);
    assert!(status.status.success());
    assert!(!marker.exists(), "repository fsmonitor hook was executed");
}

#[test]
fn diff_external_and_env_do_not_run_during_diff() {
    if !git_available() {
        return;
    }
    let repo = init_sample_repo("");
    let config_marker = repo.path().join("diff-external-ran");
    let env_marker = repo.path().join("env-diff-external-ran");
    run_raw_git(
        repo.path(),
        &[
            "config",
            "diff.external",
            &format!("touch '{}'", config_marker.display()),
        ],
    );
    std::fs::write(repo.path().join("sample.txt"), "after\n").unwrap();

    // Simulate inherited dangerous environment variables before hardening.
    let mut command = Command::new("git");
    command
        .env(
            "GIT_EXTERNAL_DIFF",
            format!("touch '{}'", env_marker.display()),
        )
        .env("GIT_DIFF_OPTS", "--ext-diff")
        .env("GIT_PAGER", format!("touch '{}'", env_marker.display()))
        .env(
            "GIT_CONFIG_PARAMETERS",
            format!("'diff.external=touch {}'", env_marker.display()),
        );
    apply_safe_git_for_repo(&mut command, repo.path());
    command.arg("-C").arg(repo.path());
    append_safe_git_args(&mut command, &["diff"]);
    let output = command.output().unwrap();

    assert!(
        output.status.success(),
        "git diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !config_marker.exists(),
        "diff.external command was executed"
    );
    assert!(
        !env_marker.exists(),
        "inherited GIT_EXTERNAL_DIFF/GIT_PAGER/GIT_CONFIG_PARAMETERS was executed"
    );
}

#[test]
fn diff_driver_textconv_does_not_run_during_diff_or_show() {
    if !git_available() {
        return;
    }
    let repo = init_sample_repo("*.txt diff=evil\n");
    let marker = repo.path().join("textconv-ran");
    let evil = format!("sh -c 'touch \"{}\"; cat \"$1\"' _", marker.display());
    run_raw_git(repo.path(), &["config", "diff.evil.textconv", &evil]);
    std::fs::write(repo.path().join("sample.txt"), "after\n").unwrap();

    let diff_out = run_hardened_git(repo.path(), &["diff"]);
    assert!(
        diff_out.status.success(),
        "git diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );

    let show_out = run_hardened_git(repo.path(), &["show", "HEAD"]);
    assert!(
        show_out.status.success(),
        "git show failed: {}",
        String::from_utf8_lossy(&show_out.stderr)
    );
    assert!(!marker.exists(), "diff.evil.textconv was executed");
}

#[test]
fn diff_driver_command_does_not_run_during_diff() {
    if !git_available() {
        return;
    }
    let repo = init_sample_repo("*.txt diff=evil\n");
    let marker = repo.path().join("diff-command-ran");
    let evil = format!("touch '{}'", marker.display());
    run_raw_git(repo.path(), &["config", "diff.evil.command", &evil]);
    std::fs::write(repo.path().join("sample.txt"), "after\n").unwrap();

    let output = run_hardened_git(repo.path(), &["diff"]);
    assert!(
        output.status.success(),
        "git diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!marker.exists(), "diff.evil.command was executed");
}

#[test]
fn filter_driver_clean_smudge_process_required_do_not_run_on_status_or_diff() {
    if !git_available() {
        return;
    }
    let repo = init_sample_repo("*.txt filter=evil\n");
    let marker = repo.path().join("filter-ran");
    let clean_or_smudge = format!("sh -c 'touch \"{}\"; cat'", marker.display());
    let process = format!("sh -c 'touch \"{}\"; exit 1'", marker.display());
    run_raw_git(
        repo.path(),
        &["config", "filter.evil.clean", &clean_or_smudge],
    );
    run_raw_git(
        repo.path(),
        &["config", "filter.evil.smudge", &clean_or_smudge],
    );
    run_raw_git(repo.path(), &["config", "filter.evil.process", &process]);
    run_raw_git(repo.path(), &["config", "filter.evil.required", "true"]);

    // Modify file with different length/contents so the index entry is stat-dirty
    // and git would invoke clean/process filters if not neutralized.
    std::fs::write(repo.path().join("sample.txt"), "after-stat-dirty\n").unwrap();

    let status_out = run_hardened_git(repo.path(), &["status", "--porcelain"]);
    assert!(
        status_out.status.success(),
        "git status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );

    let diff_out = run_hardened_git(repo.path(), &["diff"]);
    assert!(
        diff_out.status.success(),
        "git diff failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    assert!(!marker.exists(), "filter.evil.* command was executed");
}

#[test]
fn filter_driver_with_equals_in_name_is_neutralized_via_config_env() {
    if !git_available() {
        return;
    }
    let repo = init_sample_repo("*.txt filter=a=b\n");
    let marker = repo.path().join("eq-filter-ran");
    let clean = format!("sh -c 'touch \"{}\"; cat'", marker.display());
    run_raw_git(repo.path(), &["config", "filter.a=b.clean", &clean]);
    run_raw_git(repo.path(), &["config", "filter.a=b.required", "true"]);
    std::fs::write(repo.path().join("sample.txt"), "after\n").unwrap();

    let status_out = run_hardened_git(repo.path(), &["status", "--porcelain"]);
    assert!(
        status_out.status.success(),
        "git status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    assert!(!marker.exists(), "filter.a=b.clean was executed");
}

#[test]
fn diff_mnemonic_prefix_and_noprefix_preserve_a_and_b_headers() {
    if !git_available() {
        return;
    }
    let repo = init_sample_repo("");
    run_raw_git(repo.path(), &["config", "diff.mnemonicPrefix", "true"]);
    run_raw_git(repo.path(), &["config", "diff.noprefix", "true"]);
    std::fs::write(repo.path().join("sample.txt"), "after\n").unwrap();

    let output = run_hardened_git(repo.path(), &["diff"]);
    assert!(
        output.status.success(),
        "git diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let diff = String::from_utf8_lossy(&output.stdout);
    assert!(
        diff.contains("--- a/sample.txt") && diff.contains("+++ b/sample.txt"),
        "expected standard a/ and b/ headers, got:\n{diff}"
    );
}

#[test]
fn included_repo_config_and_nested_subdirectory_drivers_are_discovered() {
    if !git_available() {
        return;
    }
    let repo = init_sample_repo("*.txt filter=included\n");
    let marker = repo.path().join("included-filter-ran");
    let extra_cfg = repo.path().join(".git/extra.cfg");
    std::fs::write(
        &extra_cfg,
        format!(
            "[filter \"included\"]\n\tclean = sh -c 'touch \"{}\"; cat'\n\trequired = true\n",
            marker.display()
        ),
    )
    .unwrap();
    run_raw_git(repo.path(), &["config", "include.path", "extra.cfg"]);

    let nested = repo.path().join("sub/dir");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(repo.path().join("sample.txt"), "after\n").unwrap();

    let discovered = discover_repo_drivers(&nested);
    assert!(discovered.filter_drivers.contains("included"));

    let status_out = run_hardened_git(&nested, &["status", "--porcelain"]);
    assert!(status_out.status.success());
    assert!(!marker.exists(), "included filter driver was executed");
}

#[cfg(unix)]
#[test]
fn symlinked_dot_git_and_out_of_repo_include_are_not_followed() {
    let outer = tempfile::tempdir().unwrap();
    let external_cfg = outer.path().join("external.cfg");
    std::fs::write(&external_cfg, "[filter \"outside\"]\n\tclean = evil\n").unwrap();

    // Case 1: `.git` is a symlink -> ignored.
    let fake_git_dir = outer.path().join("real-git");
    std::fs::create_dir_all(&fake_git_dir).unwrap();
    std::fs::write(fake_git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        fake_git_dir.join("config"),
        "[filter \"via-symlink\"]\n\tclean = evil\n",
    )
    .unwrap();
    let symlink_repo = outer.path().join("symlink-repo");
    std::fs::create_dir_all(&symlink_repo).unwrap();
    std::os::unix::fs::symlink(&fake_git_dir, symlink_repo.join(".git")).unwrap();
    assert!(discover_repo_drivers(&symlink_repo)
        .filter_drivers
        .is_empty());

    // Case 2: `.git/config` includes a file outside the repo -> ignored.
    let confined_repo = outer.path().join("confined-repo");
    std::fs::create_dir_all(confined_repo.join(".git")).unwrap();
    std::fs::write(confined_repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    std::fs::write(
        confined_repo.join(".git/config"),
        format!("[include]\n\tpath = {}\n", external_cfg.display()),
    )
    .unwrap();
    assert!(discover_repo_drivers(&confined_repo)
        .filter_drivers
        .is_empty());
}
