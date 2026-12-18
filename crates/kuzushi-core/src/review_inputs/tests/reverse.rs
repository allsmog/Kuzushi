//! KZ-32 bounded reverse dependency view; KZ-31 closure recall.
use super::fixtures::{question, requirement, strings};
use crate::review_inputs::{
    measure_closure_recall, Counter, DependencyIndex, FixtureMutation, InputDerivation, InputRole,
    MissReason, ReverseLimits, ReviewQuestion,
};

fn questions() -> Vec<ReviewQuestion> {
    let req = |input: &str| requirement(input, InputRole::Source, None);
    vec![
        question(
            "Q-1",
            None,
            None,
            Some(vec![req("src/query.rs"), req("src/helper.rs")]),
        ),
        question("Q-2", None, None, Some(vec![req("config/app.toml")])),
        question("Q-3", None, None, Some(vec![req("gen/schema.rs")])),
        question("Q-4", None, None, None),
    ]
}

fn derivation(from: &str, to: &str) -> InputDerivation {
    InputDerivation {
        from: from.to_owned(),
        to: to.to_owned(),
    }
}

fn index() -> DependencyIndex {
    DependencyIndex::new(
        &questions(),
        &[
            derivation("config/app.toml", "gen/schema.rs"),
            derivation("gen/schema.rs", "gen/bindings.rs"),
            derivation("gen/bindings.rs", "src/helper.rs"),
        ],
    )
}

fn affected(view: &crate::review_inputs::ReverseDependencyView) -> Vec<(&str, usize)> {
    view.affected
        .iter()
        .map(|row| (row.question.as_str(), row.depth))
        .collect()
}

#[test]
fn direct_change_reaches_its_question_and_lists_undeclared_questions() {
    let view = index().reverse_view(&strings(&["src/helper.rs"]), ReverseLimits::default());
    assert_eq!(affected(&view), vec![("Q-1", 0)]);
    assert_eq!(view.affected[0].via, strings(&["src/helper.rs"]));
    assert!(!view.truncated);
    assert!(view.unknown_inputs.is_empty());
    assert_eq!(view.undeclared_questions, strings(&["Q-4"]));
}

#[test]
fn derived_inputs_are_followed_to_every_dependent_question() {
    let view = index().reverse_view(&strings(&["config/app.toml"]), ReverseLimits::default());
    assert_eq!(affected(&view), vec![("Q-1", 3), ("Q-2", 0), ("Q-3", 1)]);
    assert_eq!(view.visited_inputs, 4);
}

#[test]
fn depth_limit_truncates_visibly_with_a_frontier() {
    let limits = ReverseLimits {
        max_depth: 1,
        max_inputs: 100,
    };
    let view = index().reverse_view(&strings(&["config/app.toml"]), limits);
    assert_eq!(affected(&view), vec![("Q-2", 0), ("Q-3", 1)]);
    assert!(view.truncated);
    assert_eq!(view.frontier, strings(&["gen/bindings.rs"]));
}

#[test]
fn input_limit_truncates_visibly_with_a_frontier() {
    let limits = ReverseLimits {
        max_depth: 32,
        max_inputs: 2,
    };
    let view = index().reverse_view(&strings(&["config/app.toml"]), limits);
    assert_eq!(view.visited_inputs, 2);
    assert!(view.truncated);
    assert_eq!(view.frontier, strings(&["gen/bindings.rs"]));
}

#[test]
fn change_without_declared_dependents_is_unknown_not_unaffected() {
    let view = index().reverse_view(&strings(&["docs/notes.md"]), ReverseLimits::default());
    assert!(view.affected.is_empty());
    assert_eq!(view.unknown_inputs, strings(&["docs/notes.md"]));
}

#[test]
fn view_is_deterministic_and_cycles_terminate() {
    let cyclic = DependencyIndex::new(
        &questions(),
        &[
            derivation("src/query.rs", "gen/schema.rs"),
            derivation("gen/schema.rs", "src/query.rs"),
        ],
    );
    let forward = cyclic.reverse_view(
        &strings(&["src/query.rs", "config/app.toml"]),
        ReverseLimits::default(),
    );
    let backward = cyclic.reverse_view(
        &strings(&["config/app.toml", "src/query.rs", "src/query.rs"]),
        ReverseLimits::default(),
    );
    assert_eq!(forward, backward);
    assert_eq!(affected(&forward), vec![("Q-1", 0), ("Q-2", 0), ("Q-3", 1)]);
}

fn mutation(id: &str, input: &str, relevant: &[&str]) -> FixtureMutation {
    FixtureMutation {
        id: id.to_owned(),
        changed_input: input.to_owned(),
        relevant_questions: strings(relevant),
    }
}

#[test]
fn recall_reports_missed_changes_and_unnecessary_flags_separately() {
    let mutations = [
        mutation("M1", "src/helper.rs", &["Q-1"]),
        mutation("M2", "config/app.toml", &["Q-2", "Q-4"]),
        mutation("M3", "docs/notes.md", &["Q-1"]),
    ];
    let report = measure_closure_recall(&index(), &mutations, ReverseLimits::default());
    assert_eq!(
        report.recall,
        Counter::Known {
            numerator: 2,
            denominator: 4
        }
    );
    assert_eq!(
        report.flag_precision,
        Counter::Known {
            numerator: 2,
            denominator: 4
        }
    );
    let missed = report
        .missed
        .iter()
        .map(|miss| (miss.mutation.as_str(), miss.question.as_str(), miss.reason))
        .collect::<Vec<_>>();
    assert_eq!(
        missed,
        vec![
            ("M2", "Q-4", MissReason::QuestionUndeclared),
            ("M3", "Q-1", MissReason::NotReached),
        ]
    );
    let unnecessary = report
        .unnecessary
        .iter()
        .map(|flag| (flag.mutation.as_str(), flag.question.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(unnecessary, vec![("M2", "Q-1"), ("M2", "Q-3")]);
    let wire = serde_json::to_string(&report).expect("serialize");
    assert!(
        !wire.contains("approv"),
        "the report must not carry approvals: {wire}"
    );
}

#[test]
fn recall_attributes_misses_to_truncation_and_handles_empty_ground_truth() {
    let limits = ReverseLimits {
        max_depth: 0,
        max_inputs: 100,
    };
    let mutations = [mutation("M4", "config/app.toml", &["Q-3"])];
    let report = measure_closure_recall(&index(), &mutations, limits);
    assert_eq!(report.truncated_mutations, strings(&["M4"]));
    assert_eq!(report.missed[0].reason, MissReason::TraversalTruncated);
    let empty = measure_closure_recall(&index(), &[], ReverseLimits::default());
    assert_eq!(empty.recall, Counter::NotApplicable);
}
