//! KZ-19 questions and obligations; KZ-33 declared dependency listing.
use super::fixtures::{entry, manifest, question, requirement};
use crate::findings::assess_case::{
    Alignment, CasePolicy, EvidenceKind, EvidenceNode, InputStatus, PropertyQuestion, ReasonCode,
    ReviewNeed, Support, TargetComparison,
};
use crate::review_inputs::{
    assess_question, compare_manifests, list_declared_dependencies, ChangeState,
    DeclarationCoverage, DependencyFilter, InputRole, ObjectiveState, OwnerFilter, QuestionContext,
    ReviewQuestion,
};

fn declared_question() -> ReviewQuestion {
    question(
        "Q-1",
        Some("billing"),
        Some("team-a"),
        Some(vec![
            requirement("src/query.rs", InputRole::Source, None),
            requirement(
                "src/helper.rs",
                InputRole::Helper,
                Some("helper::row_filter"),
            ),
        ]),
    )
}

fn empty_context<'a>() -> QuestionContext<'a> {
    QuestionContext {
        reviewed: None,
        target: None,
        property: None,
        evidence: &[],
    }
}

#[test]
fn question_without_finding_reports_unanswered_objective_and_requirements() {
    let assessment = assess_question(&declared_question(), empty_context(), &CasePolicy::v1());
    assert_eq!(assessment.finding, None);
    assert_eq!(assessment.objective_state, ObjectiveState::Unanswered);
    assert_eq!(assessment.support, Support::Unassessed);
    assert_eq!(assessment.alignment, Alignment::Unchecked);
    assert_eq!(assessment.need, ReviewNeed::Unresolved);
    assert!(assessment.declared);
    let inputs = assessment
        .requirements
        .iter()
        .map(|row| (row.requirement.input.as_str(), row.comparison))
        .collect::<Vec<_>>();
    assert_eq!(
        inputs,
        vec![("src/query.rs", None), ("src/helper.rs", None)]
    );
    assert!(assessment
        .reasons
        .iter()
        .any(|reason| reason.code == ReasonCode::Unreviewed));
}

#[test]
fn interpretation_alone_never_supports_the_objective() {
    let property = PropertyQuestion {
        id: "Q-1".to_owned(),
        expected_count: 0,
    };
    let summary = EvidenceNode {
        id: "H-1".to_owned(),
        kind: EvidenceKind::Interpretation,
        question: Some("Q-1".to_owned()),
        bound_to: Some("snapshot-r17".to_owned()),
        measured_count: Some(0),
        parents: Vec::new(),
    };
    let base = manifest(
        "snapshot-r17",
        vec![entry("src/query.rs", InputRole::Source, "a")],
    );
    let evidence = [summary];
    let context = QuestionContext {
        reviewed: Some(&base),
        target: Some(&base),
        property: Some(&property),
        evidence: &evidence,
    };
    let assessment = assess_question(&declared_question(), context, &CasePolicy::v1());
    assert_eq!(assessment.support, Support::Indeterminate);
    assert_eq!(assessment.objective_state, ObjectiveState::Unanswered);
    let helper = &assessment.requirements[1];
    assert_eq!(helper.comparison, Some(InputStatus::Missing));
}

#[test]
fn undeclared_question_keeps_requirement_completeness_unknown() {
    let undeclared = question("Q-2", Some("billing"), None, None);
    let base = manifest(
        "snapshot-r17",
        vec![entry("src/query.rs", InputRole::Source, "a")],
    );
    let context = QuestionContext {
        reviewed: Some(&base),
        target: Some(&base),
        ..empty_context()
    };
    let assessment = assess_question(&undeclared, context, &CasePolicy::v1());
    assert!(!assessment.declared);
    assert_eq!(assessment.alignment, Alignment::Unknown);
    assert!(assessment.requirements.is_empty());
}

#[test]
fn target_without_reviewed_manifest_is_unbound() {
    let target = manifest("snapshot-r18", Vec::new());
    let context = QuestionContext {
        target: Some(&target),
        ..empty_context()
    };
    let assessment = assess_question(&declared_question(), context, &CasePolicy::v1());
    assert_eq!(assessment.alignment, Alignment::Unknown);
}

fn listing_questions() -> Vec<ReviewQuestion> {
    vec![
        declared_question(),
        question(
            "Q-3",
            Some("billing"),
            None,
            Some(vec![requirement(
                "config/app.toml",
                InputRole::Config,
                None,
            )]),
        ),
        question("Q-4", Some("billing"), Some("team-b"), None),
        question(
            "Q-5",
            Some("search"),
            Some("team-a"),
            Some(vec![requirement("src/search.rs", InputRole::Source, None)]),
        ),
    ]
}

fn listing_comparison() -> TargetComparison {
    let before = manifest(
        "snapshot-r17",
        vec![
            entry("src/query.rs", InputRole::Source, "a"),
            entry("src/helper.rs", InputRole::Helper, "b"),
            entry("config/app.toml", InputRole::Config, "c"),
        ],
    );
    let mut after = before.clone();
    after.basis = "snapshot-r18".to_owned();
    after.entries[1] = entry("src/helper.rs", InputRole::Helper, "b2");
    let required = ["src/query.rs", "src/helper.rs", "config/app.toml"].map(str::to_owned);
    compare_manifests(&before, &after, &required)
}

#[test]
fn listing_shows_helper_source_and_keeps_unknown_owner_visible() {
    let filter = DependencyFilter {
        component: Some("billing".to_owned()),
        ..DependencyFilter::default()
    };
    let list = list_declared_dependencies(&listing_questions(), &listing_comparison(), &filter);
    assert_eq!(list.rows.len(), 3);
    let helper = list
        .rows
        .iter()
        .find(|row| row.input == "src/helper.rs")
        .expect("helper");
    assert_eq!(helper.change, ChangeState::Changed);
    assert_eq!(
        helper.declared_by.cited_helper.as_deref(),
        Some("helper::row_filter")
    );
    assert_eq!(helper.declared_by.file, "review/questions.json");
    let config = list
        .rows
        .iter()
        .find(|row| row.question == "Q-3")
        .expect("Q-3");
    assert_eq!(config.owner, None);
    assert_eq!(
        list.coverage,
        DeclarationCoverage::Unknown {
            undeclared: vec!["Q-4".to_owned()]
        }
    );
}

#[test]
fn listing_filters_by_owner_and_change_without_hiding_the_total() {
    let comparison = listing_comparison();
    let unknown_owner = DependencyFilter {
        owner: OwnerFilter::Unknown,
        ..DependencyFilter::default()
    };
    let list = list_declared_dependencies(&listing_questions(), &comparison, &unknown_owner);
    assert_eq!(list.unfiltered_rows, 4);
    assert_eq!(list.rows.len(), 1);
    assert_eq!(list.rows[0].question, "Q-3");
    let changed = DependencyFilter {
        owner: OwnerFilter::Owner("team-a".to_owned()),
        change: Some(ChangeState::Changed),
        ..DependencyFilter::default()
    };
    let list = list_declared_dependencies(&listing_questions(), &comparison, &changed);
    assert_eq!(list.rows.len(), 1);
    assert_eq!(list.rows[0].input, "src/helper.rs");
}

#[test]
fn listing_without_comparison_reports_not_compared_and_full_declaration() {
    let filter = DependencyFilter {
        component: Some("search".to_owned()),
        ..DependencyFilter::default()
    };
    let list = list_declared_dependencies(
        &listing_questions(),
        &TargetComparison::NotRequested,
        &filter,
    );
    assert_eq!(list.rows[0].change, ChangeState::NotCompared);
    assert_eq!(
        list.coverage,
        DeclarationCoverage::Declared { questions: 1 }
    );
}

#[test]
fn equal_manifests_cannot_satisfy_an_incompatible_requirement() {
    use crate::review_inputs::{ExpectedPresence, Recorded};
    let check = |absent, expected, role| {
        let mut item = entry("same.rs", InputRole::Source, "value");
        if absent {
            item.digest = Recorded::Absent;
        }
        let frozen = manifest("snapshot", vec![item]);
        let mut req = requirement("same.rs", role, None);
        req.expected = expected;
        let q = question("Q", None, None, Some(vec![req]));
        let result = assess_question(
            &q,
            QuestionContext {
                reviewed: Some(&frozen),
                target: Some(&frozen),
                ..empty_context()
            },
            &CasePolicy::v1(),
        );
        result.requirements[0].comparison
    };
    use ExpectedPresence::{Absent, Present};
    for (missing, expected) in [(true, Absent), (false, Present)] {
        assert_eq!(
            check(missing, expected, InputRole::Source),
            Some(InputStatus::Matched)
        );
        assert_eq!(
            check(!missing, expected, InputRole::Source),
            Some(InputStatus::Incomparable)
        );
        assert_eq!(
            check(missing, expected, InputRole::Helper),
            Some(InputStatus::Incomparable)
        );
    }
}
