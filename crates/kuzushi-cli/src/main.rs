use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    install_build_provenance();
    kuzushi_cli::run().await
}

/// Hand the git/profile facts embedded in this binary to the libraries that
/// report them, before anything renders a version or writes a run artifact.
fn install_build_provenance() {
    let info = kuzushi_build_info::build_info();
    kuzushi_tui::install_build_provenance(info.git_sha, info.dirty, info.profile);
    kuzushi_core::identity::install_build_identity(kuzushi_core::identity::BuildIdentity {
        git_sha: info.commit,
        git_branch: info.branch,
    });
}
