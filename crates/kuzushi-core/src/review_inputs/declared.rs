//! Explicitly declared dependencies (KZ-33).
//!
//! Lists every declared requirement with its component, owner, cited helper,
//! declaration source and change state. Filters narrow the listed rows but
//! never hide that a question lacks a declaration: a missing declaration
//! makes dependency coverage unknown, not empty.
use super::manifest::InputRole;
use super::obligations::{input_status, DeclarationSource, ReviewQuestion};
use crate::findings::assess_case::{InputStatus, TargetComparison};
use serde::Serialize;

/// Change state of one declared input. `NotCompared` when no comparison ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeState {
    Matched,
    Changed,
    Missing,
    Excluded,
    Unstable,
    Incomparable,
    NotCompared,
}

impl From<Option<InputStatus>> for ChangeState {
    fn from(status: Option<InputStatus>) -> Self {
        match status {
            Some(InputStatus::Matched) => Self::Matched,
            Some(InputStatus::Changed) => Self::Changed,
            Some(InputStatus::Missing) => Self::Missing,
            Some(InputStatus::Excluded) => Self::Excluded,
            Some(InputStatus::Unstable) => Self::Unstable,
            Some(InputStatus::Incomparable) => Self::Incomparable,
            None => Self::NotCompared,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum OwnerFilter {
    #[default]
    Any,
    Owner(String),
    /// Only rows whose ownership is unknown.
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyFilter {
    pub component: Option<String>,
    pub owner: OwnerFilter,
    pub change: Option<ChangeState>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclaredDependency {
    pub question: String,
    pub input: String,
    pub role: InputRole,
    pub component: Option<String>,
    /// `None` is displayed as unknown ownership, never as unowned.
    pub owner: Option<String>,
    pub change: ChangeState,
    pub declared_by: DeclarationSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeclarationCoverage {
    /// Every matching question declared at least one requirement.
    Declared { questions: usize },
    /// At least one matching question has no declaration.
    Unknown { undeclared: Vec<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeclaredDependencyList {
    pub rows: Vec<DeclaredDependency>,
    /// Rows before the owner and change filters, for "n of m" display.
    pub unfiltered_rows: usize,
    pub coverage: DeclarationCoverage,
}

/// List declared dependencies for the questions in the filtered component.
/// `comparison` is the manifest comparison for the same basis pair, if any.
pub fn list_declared_dependencies(
    questions: &[ReviewQuestion],
    comparison: &TargetComparison,
    filter: &DependencyFilter,
) -> DeclaredDependencyList {
    let scoped = questions
        .iter()
        .filter(|question| component_matches(question, filter))
        .collect::<Vec<_>>();
    let mut rows = scoped
        .iter()
        .flat_map(|question| question_rows(question, comparison))
        .collect::<Vec<_>>();
    rows.sort();
    let unfiltered_rows = rows.len();
    rows.retain(|row| owner_matches(row, &filter.owner) && change_matches(row, filter));
    DeclaredDependencyList {
        rows,
        unfiltered_rows,
        coverage: declaration_coverage(&scoped),
    }
}

fn question_rows(
    question: &ReviewQuestion,
    comparison: &TargetComparison,
) -> Vec<DeclaredDependency> {
    question
        .requirements
        .iter()
        .flatten()
        .map(|requirement| DeclaredDependency {
            question: question.id.clone(),
            input: requirement.input.clone(),
            role: requirement.role,
            component: question.component.clone(),
            owner: question
                .owner
                .clone()
                .filter(|owner| !owner.trim().is_empty()),
            change: input_status(comparison, &requirement.input).into(),
            declared_by: requirement.declared_by.clone(),
        })
        .collect()
}

fn component_matches(question: &ReviewQuestion, filter: &DependencyFilter) -> bool {
    filter
        .component
        .as_ref()
        .is_none_or(|component| question.component.as_ref() == Some(component))
}

fn owner_matches(row: &DeclaredDependency, filter: &OwnerFilter) -> bool {
    match filter {
        OwnerFilter::Any => true,
        OwnerFilter::Owner(owner) => row.owner.as_ref() == Some(owner),
        OwnerFilter::Unknown => row.owner.is_none(),
    }
}

fn change_matches(row: &DeclaredDependency, filter: &DependencyFilter) -> bool {
    filter.change.is_none_or(|change| row.change == change)
}

fn declaration_coverage(questions: &[&ReviewQuestion]) -> DeclarationCoverage {
    let mut undeclared = questions
        .iter()
        .filter(|question| !question.is_declared())
        .map(|question| question.id.clone())
        .collect::<Vec<_>>();
    undeclared.sort();
    if undeclared.is_empty() {
        return DeclarationCoverage::Declared {
            questions: questions.len(),
        };
    }
    DeclarationCoverage::Unknown { undeclared }
}
