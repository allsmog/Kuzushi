//! Bounded reverse dependency view (KZ-32).
//!
//! From changed inputs, walk declared derivations breadth-first to the
//! questions that require any reached input. The walk is deterministic
//! (sorted seeds, sorted neighbors), stops at an explicit depth and input
//! limit, and reports the unexpanded frontier. A changed input with no
//! declared dependent, and every undeclared question, stay visible as
//! unknown instead of being treated as unaffected.
use super::obligations::ReviewQuestion;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// `to` is produced from `from`, so a change to `from` may change `to`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InputDerivation {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReverseLimits {
    pub max_depth: usize,
    pub max_inputs: usize,
}

impl Default for ReverseLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_inputs: 2_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AffectedQuestion {
    pub question: String,
    /// Reached inputs this question requires, sorted.
    pub via: Vec<String>,
    /// Smallest derivation depth from a changed input.
    pub depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReverseDependencyView {
    pub changed: Vec<String>,
    pub limits: ReverseLimits,
    pub affected: Vec<AffectedQuestion>,
    pub visited_inputs: usize,
    pub truncated: bool,
    /// Inputs reached but not expanded because a limit was hit.
    pub frontier: Vec<String>,
    /// Changed inputs with no declared dependent question or derivation.
    pub unknown_inputs: Vec<String>,
    /// Questions without a declaration; their exposure is unknown.
    pub undeclared_questions: Vec<String>,
}

/// Reverse edges from inputs to dependent questions and derived inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyIndex {
    questions_by_input: BTreeMap<String, BTreeSet<String>>,
    derived_by_input: BTreeMap<String, BTreeSet<String>>,
    undeclared: BTreeSet<String>,
}

impl DependencyIndex {
    pub fn new(questions: &[ReviewQuestion], derivations: &[InputDerivation]) -> Self {
        let mut index = Self::default();
        for question in questions {
            index.add_question(question);
        }
        for derivation in derivations {
            index
                .derived_by_input
                .entry(derivation.from.clone())
                .or_default()
                .insert(derivation.to.clone());
        }
        index
    }

    fn add_question(&mut self, question: &ReviewQuestion) {
        if !question.is_declared() {
            self.undeclared.insert(question.id.clone());
            return;
        }
        for input in question.required_inputs() {
            self.questions_by_input
                .entry(input)
                .or_default()
                .insert(question.id.clone());
        }
    }

    pub fn undeclared_questions(&self) -> Vec<String> {
        self.undeclared.iter().cloned().collect()
    }

    /// Affected questions for a set of changed inputs under explicit limits.
    pub fn reverse_view(&self, changed: &[String], limits: ReverseLimits) -> ReverseDependencyView {
        let changed = changed.iter().cloned().collect::<BTreeSet<_>>();
        let mut walk = Walk::new(self, limits);
        for input in &changed {
            walk.reach(input, 0);
        }
        walk.run();
        ReverseDependencyView {
            unknown_inputs: changed
                .iter()
                .filter(|input| self.has_no_dependents(input))
                .cloned()
                .collect(),
            changed: changed.into_iter().collect(),
            limits,
            visited_inputs: walk.depths.len(),
            truncated: !walk.frontier.is_empty(),
            affected: walk.affected(),
            frontier: walk.frontier.into_iter().collect(),
            undeclared_questions: self.undeclared_questions(),
        }
    }

    fn has_no_dependents(&self, input: &str) -> bool {
        !self.questions_by_input.contains_key(input) && !self.derived_by_input.contains_key(input)
    }

    fn derived(&self, input: &str) -> impl Iterator<Item = &String> {
        self.derived_by_input.get(input).into_iter().flatten()
    }
}

struct Walk<'a> {
    index: &'a DependencyIndex,
    limits: ReverseLimits,
    depths: BTreeMap<String, usize>,
    queue: VecDeque<(String, usize)>,
    frontier: BTreeSet<String>,
}

impl<'a> Walk<'a> {
    fn new(index: &'a DependencyIndex, limits: ReverseLimits) -> Self {
        Self {
            index,
            limits,
            depths: BTreeMap::new(),
            queue: VecDeque::new(),
            frontier: BTreeSet::new(),
        }
    }

    /// Visit an input once, or record it on the frontier when the input
    /// budget is spent.
    fn reach(&mut self, input: &str, depth: usize) {
        if self.depths.contains_key(input) {
            return;
        }
        if self.depths.len() >= self.limits.max_inputs {
            self.frontier.insert(input.to_owned());
            return;
        }
        self.depths.insert(input.to_owned(), depth);
        self.queue.push_back((input.to_owned(), depth));
    }

    fn run(&mut self) {
        while let Some((input, depth)) = self.queue.pop_front() {
            self.expand(&input, depth);
        }
    }

    fn expand(&mut self, input: &str, depth: usize) {
        let children = self.index.derived(input).cloned().collect::<Vec<_>>();
        if depth >= self.limits.max_depth {
            let unseen = children
                .into_iter()
                .filter(|c| !self.depths.contains_key(c));
            self.frontier.extend(unseen);
            return;
        }
        for child in children {
            self.reach(&child, depth + 1);
        }
    }

    fn affected(&self) -> Vec<AffectedQuestion> {
        let mut by_question = BTreeMap::<&String, (BTreeSet<String>, usize)>::new();
        for (input, depth) in &self.depths {
            let questions = self
                .index
                .questions_by_input
                .get(input)
                .into_iter()
                .flatten();
            for question in questions {
                let entry = by_question
                    .entry(question)
                    .or_insert((BTreeSet::new(), *depth));
                entry.0.insert(input.clone());
                entry.1 = entry.1.min(*depth);
            }
        }
        by_question
            .into_iter()
            .map(|(question, (via, depth))| AffectedQuestion {
                question: question.clone(),
                via: via.into_iter().collect(),
                depth,
            })
            .collect()
    }
}
