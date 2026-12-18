//! Dependency-closure recall on fixture mutations (KZ-31).
//!
//! Each fixture mutation names one changed input and the questions a
//! fixture author marked as truly affected. The declared closure is run
//! through the bounded reverse view, and the report lists missed relevant
//! questions and unnecessary flags separately. The report is a measurement
//! of the declarations only: it carries no decision, and a question that
//! was not flagged is "not flagged", never approved or carried over.
use super::counter::Counter;
use super::reverse::{DependencyIndex, ReverseDependencyView, ReverseLimits};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FixtureMutation {
    pub id: String,
    pub changed_input: String,
    /// Ground truth supplied by the fixture author.
    pub relevant_questions: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MissReason {
    /// The question has no declaration, so the closure cannot reach it.
    QuestionUndeclared,
    /// The walk stopped at a limit before it could rule the question out.
    TraversalTruncated,
    /// The declared closure does not connect the input to the question.
    NotReached,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MissedFlag {
    pub mutation: String,
    pub question: String,
    pub reason: MissReason,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnnecessaryFlag {
    pub mutation: String,
    pub question: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecallReport {
    pub mutations: usize,
    pub limits: ReverseLimits,
    /// Relevant (mutation, question) pairs that were flagged / all relevant pairs.
    pub recall: Counter,
    /// Flags that were relevant / all flags.
    pub flag_precision: Counter,
    pub missed: Vec<MissedFlag>,
    pub unnecessary: Vec<UnnecessaryFlag>,
    /// Mutations whose walk stopped at a limit.
    pub truncated_mutations: Vec<String>,
}

/// Measure how well declared dependencies predict fixture ground truth.
pub fn measure_closure_recall(
    index: &DependencyIndex,
    mutations: &[FixtureMutation],
    limits: ReverseLimits,
) -> RecallReport {
    let mut tally = Tally::default();
    for mutation in mutations {
        let view = index.reverse_view(std::slice::from_ref(&mutation.changed_input), limits);
        tally.add(mutation, &view);
    }
    tally.missed.sort();
    tally.unnecessary.sort();
    tally.truncated.sort();
    RecallReport {
        mutations: mutations.len(),
        limits,
        recall: Counter::of(tally.hits, tally.relevant),
        flag_precision: Counter::of(tally.hits, tally.flagged),
        missed: tally.missed,
        unnecessary: tally.unnecessary,
        truncated_mutations: tally.truncated,
    }
}

#[derive(Default)]
struct Tally {
    relevant: usize,
    flagged: usize,
    hits: usize,
    missed: Vec<MissedFlag>,
    unnecessary: Vec<UnnecessaryFlag>,
    truncated: Vec<String>,
}

impl Tally {
    fn add(&mut self, mutation: &FixtureMutation, view: &ReverseDependencyView) {
        let relevant = mutation.relevant_questions.iter().collect::<BTreeSet<_>>();
        let flagged = view
            .affected
            .iter()
            .map(|row| &row.question)
            .collect::<BTreeSet<_>>();
        self.relevant += relevant.len();
        self.flagged += flagged.len();
        self.hits += relevant.intersection(&flagged).count();
        self.missed.extend(
            relevant
                .difference(&flagged)
                .map(|question| missed(mutation, question, view)),
        );
        self.unnecessary.extend(
            flagged
                .difference(&relevant)
                .map(|question| UnnecessaryFlag {
                    mutation: mutation.id.clone(),
                    question: (*question).clone(),
                }),
        );
        if view.truncated {
            self.truncated.push(mutation.id.clone());
        }
    }
}

fn missed(mutation: &FixtureMutation, question: &str, view: &ReverseDependencyView) -> MissedFlag {
    let reason = match (
        view.undeclared_questions.iter().any(|id| id == question),
        view.truncated,
    ) {
        (true, _) => MissReason::QuestionUndeclared,
        (false, true) => MissReason::TraversalTruncated,
        (false, false) => MissReason::NotReached,
    };
    MissedFlag {
        mutation: mutation.id.clone(),
        question: question.to_owned(),
        reason,
    }
}
