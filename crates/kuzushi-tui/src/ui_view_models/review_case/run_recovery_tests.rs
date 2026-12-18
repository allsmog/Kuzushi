use super::*;

#[test]
fn finished_and_running_runs_need_no_recovery_text() {
    for status in ["completed", "Running", " skipped "] {
        assert!(
            RunRecovery::from_recorded("R-1", status, Some(3), None).is_none(),
            "{status} must not show an interruption"
        );
    }
}

#[test]
fn partial_canceled_and_unavailable_runs_each_name_their_state() {
    let cases = [
        ("partial", RunInterruption::Partial, "PARTIAL"),
        ("cancelled", RunInterruption::Canceled, "CANCELED"),
        ("canceled", RunInterruption::Canceled, "CANCELED"),
        ("interrupted", RunInterruption::Interrupted, "INTERRUPTED"),
        ("failed", RunInterruption::Failed, "FAILED"),
        (
            "mystery",
            RunInterruption::Unavailable,
            "RUN RECORD UNAVAILABLE",
        ),
    ];
    for (status, kind, label) in cases {
        let recovery = RunRecovery::from_recorded("R-7", status, Some(2), Some("rev:abc1234"))
            .expect("interrupted status explains itself");
        assert_eq!(recovery.kind, kind);
        assert!(recovery.headline().starts_with(&format!("{label} run R-7")));
        assert!(recovery.compact().starts_with(label));
    }
}

#[test]
fn every_interruption_says_missing_findings_are_unknown_not_passed() {
    let partial = RunRecovery::from_recorded("R-2", "partial", Some(0), None).unwrap();
    let unreadable = RunRecovery::unavailable(None, "run metadata is malformed");
    for recovery in [partial, unreadable] {
        let text = recovery.lines().join("\n");
        assert!(text.contains(MISSING_IS_UNKNOWN));
        assert!(recovery.compact().contains("unknown"));
        assert_eq!(
            text.matches("passed").count(),
            text.matches("not passed").count(),
            "only `not passed` may appear: {text}"
        );
        for favorable in [
            "clean",
            "no issues",
            "all clear",
            "no findings",
            "safe to ship",
        ] {
            assert!(
                !text.to_lowercase().contains(favorable),
                "missing work must not read as `{favorable}`: {text}"
            );
        }
    }
}

#[test]
fn last_reliable_position_uses_only_recorded_count_and_revision() {
    let counted =
        RunRecovery::from_recorded("R-3", "canceled", Some(4), Some("rev:abc1234*")).unwrap();
    assert_eq!(
        counted.last_reliable(),
        "Last reliable position: 4 findings recorded at rev:abc1234* before the run stopped."
    );
    let one = RunRecovery::from_recorded("R-3", "partial", Some(1), Some("-")).unwrap();
    assert_eq!(
        one.last_reliable(),
        "Last reliable position: 1 finding recorded before the run stopped."
    );
    let uncounted = RunRecovery::from_recorded("R-3", "interrupted", None, None).unwrap();
    assert!(uncounted
        .last_reliable()
        .contains("no finding count was recorded"));
}

#[test]
fn safe_next_action_never_offers_to_spend_or_rerun() {
    let recovery = RunRecovery::from_recorded("R-4", "failed", Some(1), None).unwrap();
    let text = recovery.lines().join("\n").to_lowercase();
    assert!(text.contains("spends nothing"));
    for spend in ["retry", "re-run", "rerun", "resume the run", "start a run"] {
        assert!(
            !text.contains(spend),
            "next action must not offer `{spend}`"
        );
    }
}

#[test]
fn unavailable_record_keeps_its_reason_and_blank_ids_are_dropped() {
    let recovery = RunRecovery::unavailable(Some("  "), "run metadata is not a file");
    assert_eq!(recovery.run_id, None);
    assert_eq!(
        recovery.headline(),
        format!(
            "RUN RECORD UNAVAILABLE latest run: run metadata is not a file. {MISSING_IS_UNKNOWN}"
        )
    );
    assert!(recovery.last_reliable().contains("already recorded"));
}
