//! Scoped contradictions (KZ-23).
//!
//! Claims are grouped by a polarity-free scope: question key, basis, model
//! scope and the sorted assumption set. Opposite claims in one scope are
//! contested and need reconciliation. A counterexample on the current basis
//! opens an unresolved question even when an earlier decision concluded the
//! opposite. Claims that differ in basis, model scope or assumptions stay in
//! separate rows and never cancel each other. Prior decisions are echoed
//! unchanged: nothing here dismisses, supersedes or rewrites one.
use crate::findings::assess_case::ReasonCode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Polarity {
    Holds,
    Violated,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimScope {
    /// Polarity-free key of the property being asked about.
    pub question_key: String,
    pub basis: String,
    /// `None` for the implementation itself; `Some` for a named model.
    pub model_scope: Option<String>,
    pub assumptions: Vec<String>,
}

impl ClaimScope {
    fn normalized(&self) -> Self {
        let mut scope = self.clone();
        scope.assumptions.sort();
        scope.assumptions.dedup();
        scope
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScopedClaim {
    pub id: String,
    pub scope: ClaimScope,
    pub polarity: Polarity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PriorDecision {
    pub id: String,
    pub question_key: String,
    pub model_scope: Option<String>,
    pub concluded: Polarity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeState {
    Holds,
    Violated,
    Contested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeRow {
    pub scope: ClaimScope,
    pub current: bool,
    pub state: ScopeState,
    pub holds: Vec<String>,
    pub violated: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnresolvedQuestion {
    pub scope: ClaimScope,
    pub reason: ReasonCode,
    pub counterexamples: Vec<String>,
    pub supporting: Vec<String>,
    /// Prior decisions on the same question and model scope, kept intact.
    pub decisions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ContradictionReport {
    pub current_basis: String,
    pub rows: Vec<ScopeRow>,
    pub unresolved: Vec<UnresolvedQuestion>,
    pub decisions: Vec<PriorDecision>,
}

/// Group claims by scope and open a question for every contested scope and
/// every counterexample on the current basis.
pub fn resolve_scoped_contradictions(
    claims: &[ScopedClaim],
    decisions: &[PriorDecision],
    current_basis: &str,
) -> ContradictionReport {
    let rows = scope_rows(claims, current_basis);
    let unresolved = rows
        .iter()
        .filter_map(|row| unresolved_question(row, decisions))
        .collect();
    ContradictionReport {
        current_basis: current_basis.to_owned(),
        rows,
        unresolved,
        decisions: decisions.to_vec(),
    }
}

fn scope_rows(claims: &[ScopedClaim], current_basis: &str) -> Vec<ScopeRow> {
    let mut grouped = BTreeMap::<ClaimScope, (Vec<String>, Vec<String>)>::new();
    for claim in claims {
        let (holds, violated) = grouped.entry(claim.scope.normalized()).or_default();
        match claim.polarity {
            Polarity::Holds => holds.push(claim.id.clone()),
            Polarity::Violated => violated.push(claim.id.clone()),
        }
    }
    grouped
        .into_iter()
        .map(|(scope, (holds, violated))| scope_row(scope, holds, violated, current_basis))
        .collect()
}

fn scope_row(
    scope: ClaimScope,
    mut holds: Vec<String>,
    mut violated: Vec<String>,
    current_basis: &str,
) -> ScopeRow {
    holds.sort();
    holds.dedup();
    violated.sort();
    violated.dedup();
    let state = match (holds.is_empty(), violated.is_empty()) {
        (false, false) => ScopeState::Contested,
        (true, false) => ScopeState::Violated,
        _ => ScopeState::Holds,
    };
    ScopeRow {
        current: scope.basis == current_basis,
        scope,
        state,
        holds,
        violated,
    }
}

fn unresolved_question(row: &ScopeRow, decisions: &[PriorDecision]) -> Option<UnresolvedQuestion> {
    let reason = match (row.state, row.current) {
        (ScopeState::Contested, _) => ReasonCode::ConflictingEvidence,
        (ScopeState::Violated, true) => ReasonCode::ContraryObservation,
        _ => return None,
    };
    Some(UnresolvedQuestion {
        scope: row.scope.clone(),
        reason,
        counterexamples: row.violated.clone(),
        supporting: row.holds.clone(),
        decisions: related_decisions(&row.scope, decisions),
    })
}

fn related_decisions(scope: &ClaimScope, decisions: &[PriorDecision]) -> Vec<String> {
    let mut related = decisions
        .iter()
        .filter(|decision| {
            decision.question_key == scope.question_key && decision.model_scope == scope.model_scope
        })
        .map(|decision| decision.id.clone())
        .collect::<Vec<_>>();
    related.sort();
    related
}
