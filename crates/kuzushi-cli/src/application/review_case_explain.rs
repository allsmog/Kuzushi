//! `kuzushi review explain`: a thin adapter over the shared core review-case
//! query and presenter. It never opens a writable store, runs a tool, calls a
//! provider or reads the checkout unless `--check-checkout` is given.
//!
//! Exit status: 0 when a case view was produced (inspect the assessment; the
//! question may still be contradicted), 2 when unavailable, absent or not
//! found, 3 when the read position changed and a refresh is required.
//!
//! The opt-in assessment output (JSON or SARIF) and the offline comparison
//! artifact live in [`assessment`]; the default outputs are unchanged.
pub(crate) mod assessment;
mod exchange;
mod notes;

use crate::application::run_exit::RunCommandExit;
use crate::command::ReviewCommand;
use crate::support::require_cli_target;
use anyhow::Result;
use assessment::ReviewAssessmentFormat;
use kuzushi_core::workspace::review_case::{
    explain_review_case, present_review_case, ReviewCaseQuery, ReviewCaseResponse,
    ReviewTargetRequest,
};
use kuzushi_core::WorkspaceTarget;
use std::path::PathBuf;

pub(crate) const EXIT_REVIEW_UNAVAILABLE: i32 = 2;
pub(crate) const EXIT_REVIEW_REFRESH_REQUIRED: i32 = 3;

pub(crate) fn review_command(
    command: ReviewCommand,
    default_target: Option<PathBuf>,
) -> Result<()> {
    match command {
        ReviewCommand::PreviewAnnotation { draft } => {
            let workspace = WorkspaceTarget::new(require_cli_target(
                "review preview-annotation",
                default_target,
                None,
            )?)?;
            println!("{}", notes::preview(&workspace, &draft)?);
            Ok(())
        }
        ReviewCommand::Annotations { limit } => {
            let workspace = WorkspaceTarget::new(require_cli_target(
                "review annotations",
                default_target,
                None,
            )?)?;
            println!("{}", notes::list(&workspace, limit)?);
            Ok(())
        }
        ReviewCommand::RequestFva {
            comparison,
            question,
        } => {
            println!("{}", exchange::prepare(&comparison, &question)?);
            Ok(())
        }
        ReviewCommand::AssessFva {
            request,
            response,
            current,
        } => {
            println!("{}", exchange::assess(&request, &response, &current)?);
            Ok(())
        }
        ReviewCommand::Board { document } => {
            let bytes = kuzushi_core::workspace::review_handoff::read_review_document(&document)?;
            kuzushi_core::workspace::review_handoff::parse_strict_json(&bytes, 32)?;
            kuzushi_tui::review_board::run(&bytes)
        }
        ReviewCommand::AssessInputs { document } => {
            let report =
                kuzushi_core::workspace::review_handoff::assess_declared_inputs(&document)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        ReviewCommand::HashCheckout { directory } => {
            let report =
                kuzushi_core::incremental_index::review_checkout_tree(&directory, &|| false)?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        ReviewCommand::CompareAssessments { base, head, out } => {
            assessment::compare_assessment_command(&base, &head, out.as_deref())
        }
        ReviewCommand::InspectAnneal { receipt } => {
            let diagnostic = kuzushi_core::workspace::review_handoff::anneal_diagnostic(&receipt)?;
            println!("{}", serde_json::to_string_pretty(&diagnostic)?);
            Ok(())
        }
        ReviewCommand::PreviewResponse {
            directory,
            response,
            expected_digest,
        } => {
            let preview = kuzushi_core::workspace::review_handoff::preview_recipient_response(
                &directory,
                &response,
                &expected_digest,
            )?;
            println!("{}", serde_json::to_string_pretty(&preview)?);
            Ok(())
        }
        ReviewCommand::InspectFva { root, json } => super::review_fva::inspect(&root, json),
        ReviewCommand::Handoff {
            reference,
            preview,
            out,
            accept_digest,
        } => {
            let workspace =
                WorkspaceTarget::new(require_cli_target("review handoff", default_target, None)?)?;
            super::review_package::handoff(
                &workspace,
                &reference,
                preview,
                out.as_deref(),
                accept_digest.as_deref(),
            )
        }
        ReviewCommand::VerifyBundle {
            directory,
            expected_digest,
        } => super::review_package::verify(&directory, expected_digest.as_deref()),
        ReviewCommand::Explain {
            reference,
            snapshot,
            check_checkout,
            assessment,
            json,
        } => {
            let request = target_request(snapshot, check_checkout)?;
            if let Some(format) = assessment {
                return review_explain_assessment_command(
                    default_target,
                    reference,
                    request,
                    format,
                );
            }
            review_explain_command(default_target, reference, request, json)
        }
    }
}

/// Exactly one optional comparison mode; a named run and a checkout read
/// are mutually exclusive.
pub(crate) fn target_request(
    snapshot: Option<String>,
    check_checkout: bool,
) -> Result<ReviewTargetRequest> {
    match (snapshot, check_checkout) {
        (Some(_), true) => anyhow::bail!("choose either --snapshot or --check-checkout, not both"),
        (Some(run_id), false) => Ok(ReviewTargetRequest::NamedRun { run_id }),
        (None, true) => Ok(ReviewTargetRequest::Checkout),
        (None, false) => Ok(ReviewTargetRequest::Recorded),
    }
}

pub(crate) fn review_explain_command(
    target: Option<PathBuf>,
    reference: String,
    request: ReviewTargetRequest,
    json: bool,
) -> Result<()> {
    let query = explain_query(reference, request);
    let response = read_review_case(target, &query)?;
    print_response(&response, json)?;
    response_exit(&response)
}

/// `review explain --assessment <json|sarif>`: the same read, rendered as
/// the opt-in assessment document. Exit codes match `review explain`.
pub(crate) fn review_explain_assessment_command(
    target: Option<PathBuf>,
    reference: String,
    request: ReviewTargetRequest,
    format: ReviewAssessmentFormat,
) -> Result<()> {
    let query = explain_query(reference, request);
    let response = read_review_case(target, &query)?;
    let rendered =
        assessment::render_assessment(&query.reference, &query.policy.version, &response, format)?;
    println!("{rendered}");
    response_exit(&response)
}

fn explain_query(reference: String, request: ReviewTargetRequest) -> ReviewCaseQuery {
    ReviewCaseQuery {
        target: request,
        ..ReviewCaseQuery::recorded(reference)
    }
}

fn read_review_case(
    target: Option<PathBuf>,
    query: &ReviewCaseQuery,
) -> Result<ReviewCaseResponse> {
    let target = require_cli_target("review explain", target, None)?;
    let workspace = WorkspaceTarget::new(target)?;
    explain_review_case(&workspace, query)
}

fn print_response(response: &ReviewCaseResponse, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(response)?);
        return Ok(());
    }
    for line in present_review_case(response).plain_lines() {
        println!("{line}");
    }
    Ok(())
}

pub(crate) fn response_exit(response: &ReviewCaseResponse) -> Result<()> {
    let code = match response {
        ReviewCaseResponse::Case(_) => return Ok(()),
        ReviewCaseResponse::Stale { .. } | ReviewCaseResponse::ChangedDuringRead => {
            EXIT_REVIEW_REFRESH_REQUIRED
        }
        _ => EXIT_REVIEW_UNAVAILABLE,
    };
    Err(RunCommandExit::new(code, "review case unavailable; see output above").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kuzushi_core::findings::{
        Finding, FindingStore, ReviewDecision, ReviewDecisionVerdict, Severity, TriageAuthor,
    };

    fn seeded_workspace() -> (tempfile::TempDir, String) {
        let tmp = tempfile::tempdir().unwrap();
        let store = FindingStore::open(tmp.path().join(".kuzushi/v3/index.sqlite3")).unwrap();
        store
            .record_run_started("scan-explain", tmp.path(), "completed")
            .unwrap();
        let finding = Finding::new_tool(
            "semgrep",
            "synthetic.empty-export",
            "src/export.rs",
            42,
            None,
            Severity::Medium,
            "Synthetic export fixture finding",
        );
        let id = store.insert_finding("scan-explain", &finding).unwrap();
        store
            .append_user_review_decision(
                id,
                &ReviewDecision {
                    verdict: ReviewDecisionVerdict::RejectedFalsePositive,
                    author: TriageAuthor::Human,
                    confidence: 1.0,
                    rationale: "zero data rows on the recorded fixture".into(),
                    dismiss_reason: None,
                    actor: None,
                },
            )
            .unwrap();
        (tmp, finding.fingerprint)
    }

    #[test]
    fn explain_cli_parses_one_comparison_mode() {
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "kuzushi",
            "review",
            "explain",
            "F-0001",
            "--snapshot",
            "run-b",
            "--json",
        ])
        .unwrap();
        let Some(crate::command::Command::Review {
            command:
                ReviewCommand::Explain {
                    reference,
                    snapshot,
                    check_checkout,
                    json,
                    ..
                },
        }) = cli.command
        else {
            panic!("expected review explain");
        };
        assert_eq!(reference, "F-0001");
        assert_eq!(snapshot.as_deref(), Some("run-b"));
        assert!(!check_checkout && json);

        assert!(crate::cli::Cli::try_parse_from([
            "kuzushi",
            "review",
            "explain",
            "F-0001",
            "--snapshot",
            "run-b",
            "--check-checkout",
        ])
        .is_err());
    }

    #[test]
    fn target_request_defaults_to_recorded_and_rejects_two_modes() {
        assert_eq!(
            target_request(None, false).unwrap(),
            ReviewTargetRequest::Recorded
        );
        assert_eq!(
            target_request(None, true).unwrap(),
            ReviewTargetRequest::Checkout
        );
        assert!(target_request(Some("run-b".into()), true).is_err());
    }

    #[test]
    fn explain_requires_an_explicit_target() {
        let error =
            review_explain_command(None, "F-0001".into(), ReviewTargetRequest::Recorded, true)
                .unwrap_err();
        assert!(
            error.to_string().contains("review explain needs a target"),
            "{error}"
        );
    }

    #[test]
    fn recorded_explain_succeeds_without_writing_the_index() {
        let (tmp, fingerprint) = seeded_workspace();
        let index = tmp.path().join(".kuzushi/v3/index.sqlite3");
        let before = std::fs::read(&index).unwrap();
        review_explain_command(
            Some(tmp.path().to_path_buf()),
            fingerprint.clone(),
            ReviewTargetRequest::Recorded,
            true,
        )
        .unwrap();
        review_explain_command(
            Some(tmp.path().to_path_buf()),
            "F-0001".into(),
            ReviewTargetRequest::Recorded,
            false,
        )
        .unwrap();
        assert_eq!(before, std::fs::read(&index).unwrap());
    }

    #[test]
    fn json_and_plain_surfaces_report_the_same_case() {
        let (tmp, fingerprint) = seeded_workspace();
        let workspace = WorkspaceTarget::new(tmp.path()).unwrap();
        let response =
            explain_review_case(&workspace, &ReviewCaseQuery::recorded(fingerprint)).unwrap();
        let value = serde_json::to_value(&response).unwrap();
        assert_eq!(value["status"], "case");
        assert_eq!(value["schema"], "kuzushi.review-case/1");
        assert_eq!(
            value["decision"]["value"]["verdict"],
            "rejected_false_positive"
        );
        assert_eq!(value["assessment"]["checkout"], "unchecked");
        assert_eq!(value["checkout"]["touched"], false);
        let plain = present_review_case(&response).plain_lines().join("\n");
        let headline = value["assessment"]["headline"].as_str().unwrap();
        assert!(plain.contains(headline), "{plain}");
        assert!(plain.contains("rejected_false_positive"), "{plain}");
        assert!(plain.contains("unchecked; checkout not read"), "{plain}");
    }

    #[test]
    fn unavailable_and_refresh_responses_map_to_distinct_exit_codes() {
        let exit = |response: ReviewCaseResponse| {
            response_exit(&response)
                .unwrap_err()
                .downcast_ref::<RunCommandExit>()
                .map(RunCommandExit::code)
        };
        assert_eq!(
            exit(ReviewCaseResponse::NoRecordedInvestigation),
            Some(EXIT_REVIEW_UNAVAILABLE)
        );
        assert_eq!(
            exit(ReviewCaseResponse::ChangedDuringRead),
            Some(EXIT_REVIEW_REFRESH_REQUIRED)
        );
    }

    #[test]
    fn missing_workspace_state_is_reported_without_initializing_it() {
        let tmp = tempfile::tempdir().unwrap();
        let error = review_explain_command(
            Some(tmp.path().to_path_buf()),
            "F-0001".into(),
            ReviewTargetRequest::Recorded,
            true,
        )
        .unwrap_err();
        assert_eq!(
            error
                .downcast_ref::<RunCommandExit>()
                .map(RunCommandExit::code),
            Some(EXIT_REVIEW_UNAVAILABLE)
        );
        assert!(!tmp.path().join(".kuzushi").exists());
    }
}
