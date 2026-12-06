//! Shared HOME isolation for the integration-test binaries. Mirrors
//! `src/test_support.rs::isolate_operator_home_from_tests` for the lib tests:
//! tests must never observe the operator's real `$HOME/.kuzushi` state,
//! because a globally configured model or runtime silently flips "no model
//! configured" expectations. Runs before `main`, while the process is still
//! single-threaded; scoped overrides like `ScopedHome` still apply on top.

#[ctor::ctor(unsafe)]
fn isolate_operator_home_from_tests() {
    let home = std::env::temp_dir().join(format!("kuzushi-tui-test-home-{}", std::process::id()));
    std::fs::create_dir_all(&home).expect("create isolated test HOME");
    std::env::set_var("HOME", &home);
    install_test_build_identity();
}

/// Core leaves identity-bound features (stage checkpoints) off until the
/// binary installs a build identity; give tests the same stable identity the
/// shipped binary would have.
fn install_test_build_identity() {
    kuzushi_core::identity::install_build_identity(kuzushi_core::identity::BuildIdentity {
        git_sha: Some("0123456789ab"),
        git_branch: Some("tui-test"),
    });
}
