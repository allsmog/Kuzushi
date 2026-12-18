use clap::Subcommand;

/// Read-only review case commands. `--target` names the workspace only; it
/// never requests a checkout comparison.
#[derive(Debug, Subcommand)]
pub(crate) enum ReviewCommand {
    /// Validate an annotation draft against recorded versions without writing it.
    PreviewAnnotation { draft: std::path::PathBuf },
    /// List recorded annotation notes. An actor label does not establish identity.
    Annotations {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Prepare a bound model-check request from a local FVA comparison. No execution.
    RequestFva {
        comparison: std::path::PathBuf,
        #[arg(long)]
        question: String,
    },
    /// Read an external model result against an independently supplied comparison.
    AssessFva {
        request: std::path::PathBuf,
        response: std::path::PathBuf,
        #[arg(long)]
        current: std::path::PathBuf,
    },
    /// Open an interactive read-only board of recorded review questions and costs.
    Board { document: std::path::PathBuf },
    /// Compare supplied manifests and show affected questions. No checkout access.
    AssessInputs { document: std::path::PathBuf },
    /// Compute a bounded content identity without recording a capture or running Git.
    HashCheckout { directory: std::path::PathBuf },
    /// Compare two offline assessment manifests. Never opens a workspace.
    CompareAssessments {
        base: std::path::PathBuf,
        head: std::path::PathBuf,
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Diagnose the single pinned MIR fixture. Always reports a hold.
    InspectAnneal { receipt: std::path::PathBuf },
    /// Read an untrusted response to a separately authenticated bundle. No import.
    PreviewResponse {
        directory: std::path::PathBuf,
        response: std::path::PathBuf,
        #[arg(long)]
        expected_digest: String,
    },
    /// Inspect the pinned atomic-token search archive from an FVA checkout offline.
    InspectFva {
        root: std::path::PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Explain one finding's recorded review case without writing state.
    Explain {
        /// Finding alias (F-0001), full fingerprint, or fingerprint prefix.
        reference: String,
        /// Compare the decision basis with a named recorded run id.
        #[arg(long, conflicts_with = "check_checkout")]
        snapshot: Option<String>,
        /// Explicitly read the reviewer-captured cited file in the checkout.
        #[arg(long = "check-checkout")]
        check_checkout: bool,
        /// Render a separate review assessment, leaving legacy exports unchanged.
        #[arg(long, value_enum, conflicts_with = "json")]
        assessment:
            Option<crate::application::review_case_explain::assessment::ReviewAssessmentFormat>,
        /// Emit one typed `kuzushi.review-case/1` envelope on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Preview a recorded case, or save the reviewed package outside the workspace.
    Handoff {
        reference: String,
        #[arg(long, conflicts_with_all = ["out", "accept_digest"])]
        preview: bool,
        #[arg(long, requires = "accept_digest")]
        out: Option<std::path::PathBuf>,
        #[arg(long, requires = "out")]
        accept_digest: Option<String>,
    },
    /// Validate an offline directory. Origin stays unknown without a separate digest.
    VerifyBundle {
        directory: std::path::PathBuf,
        #[arg(long)]
        expected_digest: Option<String>,
    },
}
