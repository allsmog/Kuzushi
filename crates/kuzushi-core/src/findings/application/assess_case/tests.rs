//! Named synthetic comparisons from the design fixture
//! (`kuzushi.design.fixtures/1`, question `empty-export/1`, decision D-17).
//! Byte digests are the fixture's raw SHA-256 values; every case compares two
//! named snapshots and never reads a checkout. The fixture's `qualified`
//! flag is an oracle premise: tests assert that structural qualification
//! agrees with it instead of passing it in.
use super::*;
use crate::findings::ReviewDecisionVerdict;
use std::collections::BTreeMap;

const CALLER: &str = "662e6db6ce342ca6ea4bdd9d875d8c50c5bd25678084fe981889906e9e449e75";
const CALLER2: &str = "49095a24b90c68bb504088c1fcf9271ff43195d7f529a013ae12243a074868b6";
const HELPER: &str = "f243fc33e73e0f1ed46ff7462fc221a4d3b066366a7d1775fbb4dc74c2c4af87";
const HELPER2: &str = "5e614994381a336ecd3543fc83f63659c57bd8231f87d98bcef0f40859d40085";
const MANUAL: &str = "3da9161c942fe17b325f6f8fe1ba3978e6746107d0fd18187b31b99afa41e124";
const MANUAL2: &str = "4d7093fc584a08c430772dc4c61f47407e8fb41deca1755a51f4fa87e4d2da2e";
const ZERO_ROWS: u64 = 0;
const ONE_ROW: u64 = 1;

struct Vector {
    id: &'static str,
    reviewed: &'static [(&'static str, &'static str)],
    target_id: &'static str,
    dirty: bool,
    target: &'static [(&'static str, &'static str)],
    measurements: &'static [(&'static str, u64)],
    alignment: Alignment,
    support: Support,
    need: ReviewNeed,
    headline: ReasonCode,
}

const FULL: &[(&str, &str)] = &[
    ("src/export.rs", CALLER),
    ("src/defaults.rs", HELPER),
    ("guide.txt", MANUAL),
];
const HELPER_CHANGED: &[(&str, &str)] = &[
    ("src/export.rs", CALLER),
    ("src/defaults.rs", HELPER2),
    ("guide.txt", MANUAL),
];
const HELPER_EXCLUDED: &[(&str, &str)] = &[("src/export.rs", CALLER), ("guide.txt", MANUAL)];

fn vectors() -> Vec<Vector> {
    use Alignment as A;
    use ReasonCode as R;
    use ReviewNeed as N;
    use Support as S;
    vec![
        vector(
            "E0",
            FULL,
            "R17",
            false,
            FULL,
            &[("O-17", ZERO_ROWS)],
            A::ExactInDeclaredScope,
            S::Supported,
            N::NoNewBlocker,
            R::MatchingInputs,
        ),
        vector(
            "E1",
            FULL,
            "R18-E1",
            false,
            HELPER_CHANGED,
            &[("O-18", ONE_ROW)],
            A::Changed,
            S::Contradicted,
            N::Required,
            R::ContraryObservation,
        ),
        vector(
            "E2",
            FULL,
            "R18-E2",
            false,
            &[
                ("src/export.rs", CALLER2),
                ("src/defaults.rs", HELPER),
                ("guide.txt", MANUAL),
            ],
            &[("O-18", ONE_ROW)],
            A::Changed,
            S::Contradicted,
            N::Required,
            R::ContraryObservation,
        ),
        vector(
            "E3a",
            HELPER_EXCLUDED,
            "R18-E3a",
            false,
            HELPER_EXCLUDED,
            &[],
            A::Unknown,
            S::Indeterminate,
            N::Unresolved,
            R::InputExcluded,
        ),
        vector(
            "E3b",
            HELPER_EXCLUDED,
            "R18-E3b",
            false,
            HELPER_EXCLUDED,
            &[("O-18", ONE_ROW)],
            A::Unknown,
            S::Contradicted,
            N::Required,
            R::ContraryObservation,
        ),
        vector(
            "E4",
            FULL,
            "R18-E4",
            false,
            &[
                ("src/export.rs", CALLER),
                ("src/defaults.rs", HELPER),
                ("guide.txt", MANUAL2),
            ],
            &[("O-18", ZERO_ROWS)],
            A::ConfirmScope,
            S::Supported,
            N::Required,
            R::ScopeConfirmation,
        ),
        vector(
            "E5",
            FULL,
            "R18-E5",
            false,
            HELPER_CHANGED,
            &[],
            A::Changed,
            S::Indeterminate,
            N::Required,
            R::SourceChanged,
        ),
        vector(
            "E6",
            FULL,
            "R18-E6",
            false,
            HELPER_CHANGED,
            &[("O-18", ONE_ROW), ("O-18b", ZERO_ROWS)],
            A::Changed,
            S::Contested,
            N::Required,
            R::ConflictingEvidence,
        ),
        vector(
            "E7",
            FULL,
            "R18-E7",
            true,
            FULL,
            &[("O-18", ZERO_ROWS)],
            A::ConfirmScope,
            S::Supported,
            N::Required,
            R::DirtyTarget,
        ),
    ]
}

#[allow(clippy::too_many_arguments)]
fn vector(
    id: &'static str,
    reviewed: &'static [(&'static str, &'static str)],
    target_id: &'static str,
    dirty: bool,
    target: &'static [(&'static str, &'static str)],
    measurements: &'static [(&'static str, u64)],
    alignment: Alignment,
    support: Support,
    need: ReviewNeed,
    headline: ReasonCode,
) -> Vector {
    Vector {
        id,
        reviewed,
        target_id,
        dirty,
        target,
        measurements,
        alignment,
        support,
        need,
        headline,
    }
}

fn manifest(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, digest)| (path.to_string(), digest.to_string()))
        .collect()
}

fn required() -> Vec<String> {
    vec!["src/export.rs".into(), "src/defaults.rs".into()]
}

fn d17() -> DecisionFact {
    DecisionFact {
        id: "D-17".into(),
        verdict: ReviewDecisionVerdict::RejectedFalsePositive,
        event_hash: Some("event-d17".into()),
        conflict: None,
        reviewed_capture: true,
    }
}

fn measurement(id: &str, bound_to: &str, rows: u64) -> EvidenceNode {
    EvidenceNode {
        id: id.into(),
        kind: EvidenceKind::Measurement,
        question: Some("empty-export/1".into()),
        bound_to: Some(bound_to.into()),
        measured_count: Some(rows),
        parents: Vec::new(),
    }
}

fn question() -> PropertyQuestion {
    PropertyQuestion {
        id: "empty-export/1".into(),
        expected_count: 0,
    }
}

fn facts_for(vector: &Vector) -> CaseFacts {
    CaseFacts {
        decision: Some(d17()),
        recorded_source: RecordedSourceStatus::LatestObservation,
        target: compare_named_snapshots(
            vector.target_id,
            Some(vector.dirty),
            &required(),
            &manifest(vector.reviewed),
            &manifest(vector.target),
        ),
        checkout: TargetComparison::NotRequested,
        question: Some(question()),
        evidence: vector
            .measurements
            .iter()
            .map(|(id, rows)| measurement(id, vector.target_id, *rows))
            .collect(),
    }
}

#[test]
fn every_named_vector_matches_its_expected_assessment() {
    for vector in vectors() {
        let assessment = assess_case(&facts_for(&vector), &CasePolicy::v1());
        let id = vector.id;
        assert_eq!(assessment.alignment, vector.alignment, "{id} alignment");
        assert_eq!(assessment.support, vector.support, "{id} support");
        assert_eq!(assessment.need, vector.need, "{id} need");
        assert_eq!(assessment.headline, Some(vector.headline), "{id} headline");
        assert_eq!(assessment.checkout, Alignment::Unchecked, "{id} checkout");
        assert_eq!(
            assessment.evidence.qualified,
            vector.measurements.len(),
            "{id}: structural qualification must agree with the oracle premise"
        );
    }
}

#[test]
fn changed_helper_names_the_helper_and_the_contrary_observation() {
    let assessment = assess_case(&facts_for(&vectors()[1]), &CasePolicy::v1());
    let codes = assessment
        .reasons
        .iter()
        .map(|r| r.code)
        .collect::<Vec<_>>();
    assert_eq!(
        codes,
        [ReasonCode::ContraryObservation, ReasonCode::SourceChanged]
    );
    assert_eq!(assessment.reasons[0].evidence, ["O-18"]);
    assert_eq!(assessment.reasons[0].next, NextAction::OpenObservation);
    assert_eq!(assessment.reasons[1].inputs, ["src/defaults.rs"]);
}

#[test]
fn conflicting_results_preserve_both_records() {
    let assessment = assess_case(&facts_for(&vectors()[7]), &CasePolicy::v1());
    assert_eq!(assessment.reasons[0].evidence, ["O-18", "O-18b"]);
    assert_eq!(assessment.reasons[0].next, NextAction::ReconcileEvidence);
}

#[test]
fn reordered_and_repeated_input_gives_identical_assessment() {
    for vector in vectors() {
        let facts = facts_for(&vector);
        let mut reordered = facts.clone();
        reordered.evidence.reverse();
        let repeated = reordered.evidence.clone();
        reordered.evidence.extend(repeated);
        let first = assess_case(&facts, &CasePolicy::v1());
        let second = assess_case(&reordered, &CasePolicy::v1());
        assert_eq!(first.reasons, second.reasons, "{}", vector.id);
        assert_eq!(first.support, second.support, "{}", vector.id);
        assert_eq!(
            first,
            assess_case(&facts, &CasePolicy::v1()),
            "{}",
            vector.id
        );
        assert_eq!(
            second.evidence.unique_observations,
            first.evidence.unique_observations
        );
    }
}

#[test]
fn observation_bound_to_another_revision_never_qualifies() {
    let mut facts = facts_for(&vectors()[1]);
    facts.evidence = vec![measurement("O-17", "R17", ONE_ROW)];
    let assessment = assess_case(&facts, &CasePolicy::v1());
    assert_eq!(assessment.support, Support::Indeterminate);
    assert_eq!(assessment.evidence.qualified, 0);
}

#[test]
fn interpretation_adds_no_independent_measurement() {
    let mut facts = facts_for(&vectors()[0]);
    facts.evidence.push(EvidenceNode {
        id: "H-17".into(),
        kind: EvidenceKind::Interpretation,
        question: Some("empty-export/1".into()),
        bound_to: Some("R17".into()),
        measured_count: Some(ONE_ROW),
        parents: vec!["O-17".into()],
    });
    let assessment = assess_case(&facts, &CasePolicy::v1());
    assert_eq!(assessment.support, Support::Supported);
    assert_eq!(assessment.evidence.qualified, 1);
    assert_eq!(assessment.evidence.primary_roots, Some(1));
}

#[test]
fn derived_measurements_share_a_root_and_disclose_common_origin() {
    let mut facts = facts_for(&vectors()[0]);
    let mut copy = measurement("O-17-export", "R17", ZERO_ROWS);
    copy.parents = vec!["O-17".into()];
    facts.evidence.push(copy);
    let assessment = assess_case(&facts, &CasePolicy::v1());
    assert_eq!(assessment.evidence.qualified, 2);
    assert_eq!(assessment.evidence.primary_roots, Some(1));
    assert!(assessment
        .reasons
        .iter()
        .any(|reason| reason.code == ReasonCode::CommonOrigin));
}

#[test]
fn cycles_missing_parents_and_limits_make_ancestry_unknown() {
    let all = vectors();
    let e0 = &all[0];
    for parents in [vec!["O-17".to_string()], vec!["S-missing".to_string()]] {
        let mut facts = facts_for(e0);
        facts.evidence[0].parents = parents;
        let assessment = assess_case(&facts, &CasePolicy::v1());
        assert_eq!(assessment.evidence.primary_roots, None);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == ReasonCode::AncestryUnknown));
    }
    let mut facts = facts_for(e0);
    facts.evidence[0].parents = vec!["L-1".into()];
    facts.evidence.push(EvidenceNode {
        id: "L-1".into(),
        kind: EvidenceKind::Locator,
        question: None,
        bound_to: None,
        measured_count: None,
        parents: Vec::new(),
    });
    let policy = CasePolicy {
        max_ancestry_depth: 0,
        ..CasePolicy::v1()
    };
    assert_eq!(assess_case(&facts, &policy).evidence.primary_roots, None);
}

fn recorded_facts(decision: Option<DecisionFact>, source: RecordedSourceStatus) -> CaseFacts {
    CaseFacts {
        decision,
        recorded_source: source,
        target: TargetComparison::NotRequested,
        checkout: TargetComparison::NotRequested,
        question: None,
        evidence: Vec::new(),
    }
}

#[test]
fn recorded_mode_keeps_target_and_checkout_unchecked() {
    let assessment = assess_case(
        &recorded_facts(Some(d17()), RecordedSourceStatus::LatestObservation),
        &CasePolicy::v1(),
    );
    assert_eq!(assessment.alignment, Alignment::Unchecked);
    assert_eq!(assessment.checkout, Alignment::Unchecked);
    assert_eq!(assessment.support, Support::Unassessed);
    assert_eq!(assessment.need, ReviewNeed::NoNewBlocker);
    assert_eq!(assessment.headline, Some(ReasonCode::NoTargetRequested));
}

#[test]
fn deferred_is_never_favorable_assurance() {
    let deferred = DecisionFact {
        verdict: ReviewDecisionVerdict::Deferred,
        ..d17()
    };
    let assessment = assess_case(
        &recorded_facts(Some(deferred), RecordedSourceStatus::LatestObservation),
        &CasePolicy::v1(),
    );
    assert_eq!(assessment.need, ReviewNeed::Unresolved);
    assert_eq!(assessment.headline, Some(ReasonCode::DecisionDeferred));
}

#[test]
fn missing_or_open_decisions_are_unreviewed_not_rejected() {
    let open = DecisionFact {
        verdict: ReviewDecisionVerdict::NeedsReview,
        ..d17()
    };
    for decision in [None, Some(open)] {
        let assessment = assess_case(
            &recorded_facts(decision, RecordedSourceStatus::NoDecision),
            &CasePolicy::v1(),
        );
        assert_eq!(assessment.need, ReviewNeed::Unresolved);
        assert_eq!(assessment.headline, Some(ReasonCode::Unreviewed));
    }
}

#[test]
fn recorded_source_states_map_to_separate_reasons() {
    use RecordedSourceStatus as S;
    let cases = [
        (
            S::ReassessmentRequired,
            ReviewNeed::Required,
            ReasonCode::SourceChanged,
        ),
        (
            S::LaterSourceUnverified,
            ReviewNeed::Unresolved,
            ReasonCode::InputMissing,
        ),
        (
            S::UnrecordedSource,
            ReviewNeed::Unresolved,
            ReasonCode::InputMissing,
        ),
        (
            S::RunLookupLimit,
            ReviewNeed::Unresolved,
            ReasonCode::RunLookupLimit,
        ),
    ];
    for (source, need, headline) in cases {
        let assessment = assess_case(&recorded_facts(Some(d17()), source), &CasePolicy::v1());
        assert_eq!(assessment.need, need, "{source:?}");
        assert_eq!(assessment.headline, Some(headline), "{source:?}");
    }
}

#[test]
fn conflicted_decision_and_observation_only_basis_are_disclosed() {
    let conflicted = DecisionFact {
        conflict: Some("proof_contradicts_rejection".into()),
        ..d17()
    };
    let assessment = assess_case(
        &recorded_facts(Some(conflicted), RecordedSourceStatus::LatestObservation),
        &CasePolicy::v1(),
    );
    assert_eq!(assessment.need, ReviewNeed::Required);
    assert_eq!(assessment.headline, Some(ReasonCode::DecisionConflict));

    let observed_only = DecisionFact {
        reviewed_capture: false,
        ..d17()
    };
    let assessment = assess_case(
        &recorded_facts(Some(observed_only), RecordedSourceStatus::LatestObservation),
        &CasePolicy::v1(),
    );
    assert!(assessment
        .reasons
        .iter()
        .any(|reason| reason.code == ReasonCode::ObservationOnly));
}

#[test]
fn unknown_dirty_state_and_missing_manifest_are_unknown_not_exact() {
    let mut unknown_dirty =
        compare_named_snapshots("R17", None, &required(), &manifest(FULL), &manifest(FULL));
    let assessment = assess_case(
        &CaseFacts {
            target: unknown_dirty.clone(),
            ..recorded_facts(Some(d17()), RecordedSourceStatus::LatestObservation)
        },
        &CasePolicy::v1(),
    );
    assert_eq!(assessment.alignment, Alignment::Unknown);
    assert_eq!(assessment.headline, Some(ReasonCode::DirtyStateUnknown));
    if let TargetComparison::Compared(target) = &mut unknown_dirty {
        target.dirty = Some(false);
        target.requirements_declared = false;
    }
    let assessment = assess_case(
        &CaseFacts {
            target: unknown_dirty,
            ..recorded_facts(Some(d17()), RecordedSourceStatus::LatestObservation)
        },
        &CasePolicy::v1(),
    );
    assert_eq!(assessment.alignment, Alignment::Unknown);
    assert_eq!(assessment.headline, Some(ReasonCode::InputMissing));
}

#[test]
fn unbound_target_is_a_scope_mismatch() {
    let assessment = assess_case(
        &CaseFacts {
            target: TargetComparison::Unbound {
                target_id: Some("R99".into()),
            },
            ..recorded_facts(Some(d17()), RecordedSourceStatus::LatestObservation)
        },
        &CasePolicy::v1(),
    );
    assert_eq!(assessment.alignment, Alignment::Unknown);
    assert_eq!(assessment.headline, Some(ReasonCode::ScopeMismatch));
    assert_eq!(assessment.need, ReviewNeed::Unresolved);
}

#[test]
fn changed_checkout_is_reported_separately_and_requires_review() {
    let checkout = compare_named_snapshots(
        "checkout",
        Some(false),
        &required(),
        &manifest(FULL),
        &manifest(HELPER_CHANGED),
    );
    let assessment = assess_case(
        &CaseFacts {
            checkout,
            ..recorded_facts(Some(d17()), RecordedSourceStatus::LatestObservation)
        },
        &CasePolicy::v1(),
    );
    assert_eq!(assessment.alignment, Alignment::Unchecked);
    assert_eq!(assessment.checkout, Alignment::Changed);
    assert_eq!(assessment.need, ReviewNeed::Required);
}

#[test]
fn reason_wire_tokens_match_the_catalog_strings() {
    use ReasonCode::*;
    let all = [
        AmbiguousSubject,
        IndexUnavailable,
        ProjectionBehind,
        ChangedDuringRead,
        NoTargetRequested,
        ObservationOnly,
        ScopeMismatch,
        DirtyTarget,
        DirtyStateUnknown,
        ScopeConfirmation,
        MatchingInputs,
        SourceChanged,
        InputMissing,
        InputExcluded,
        RunLookupLimit,
        RulesetChanged,
        AssumptionExpired,
        IntegrityFailed,
        Withheld,
        CommonOrigin,
        AncestryUnknown,
        ContraryObservation,
        ConflictingEvidence,
        ObservationMissing,
        Unreviewed,
        DecisionDeferred,
        DecisionConflict,
    ];
    for code in all {
        assert_eq!(
            serde_json::to_value(code).unwrap(),
            serde_json::Value::String(code.as_str().to_owned())
        );
    }
}

#[test]
fn assessment_serializes_with_stable_wire_names() {
    let assessment = assess_case(&facts_for(&vectors()[1]), &CasePolicy::v1());
    let value = serde_json::to_value(&assessment).unwrap();
    assert_eq!(value["alignment"], "changed");
    assert_eq!(value["support"], "contradicted");
    assert_eq!(value["need"], "required");
    assert_eq!(value["checkout"], "unchecked");
    assert_eq!(value["headline"], "CONTRARY_OBSERVATION");
    assert_eq!(value["recordedSource"], "latest_observation");
    assert_eq!(value["policy"], CASE_POLICY_VERSION);
}

#[test]
fn conflicting_copies_of_an_id_are_quarantined_in_either_order() {
    let mut facts = facts_for(&vectors()[0]);
    let mut conflicting = facts.evidence[0].clone();
    conflicting.measured_count = Some(ONE_ROW);
    facts.evidence.push(conflicting);
    let result = assess_case(&facts, &CasePolicy::v1());
    facts.evidence.reverse();
    assert_eq!(result, assess_case(&facts, &CasePolicy::v1()));
    assert_eq!(result.support, Support::Indeterminate);
    assert_eq!(result.headline, Some(ReasonCode::IntegrityFailed));
}

#[test]
fn unknown_scope_or_missing_requirement_cannot_be_a_positive_match() {
    let mut facts = facts_for(&vectors()[0]);
    if let TargetComparison::Compared(target) = &mut facts.target {
        target.inputs.clear();
    }
    assert_eq!(
        assess_case(&facts, &CasePolicy::v1()).alignment,
        Alignment::Unknown
    );
    facts.target = TargetComparison::Unbound {
        target_id: Some("R17".into()),
    };
    assert_ne!(
        assess_case(&facts, &CasePolicy::v1()).support,
        Support::Supported
    );
}

#[test]
fn evidence_with_partially_overlapping_ancestry_has_common_origin() {
    let mut facts = facts_for(&vectors()[0]);
    let mut copy = measurement("derived", "R17", ZERO_ROWS);
    copy.parents = vec!["O-17".into(), "other".into()];
    let mut other = measurement("other", "R17", ZERO_ROWS);
    other.kind = EvidenceKind::Locator;
    facts.evidence.extend([copy, other]);
    let result = assess_case(&facts, &CasePolicy::v1());
    assert!(result
        .reasons
        .iter()
        .any(|r| r.code == ReasonCode::CommonOrigin));
    assert_eq!(result.evidence.primary_roots, Some(2));
}
