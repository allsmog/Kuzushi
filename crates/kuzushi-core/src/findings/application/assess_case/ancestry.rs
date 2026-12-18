//! Bounded backward traversal of derived-from edges to primary roots.
//! A cycle, unresolved parent or exhausted limit makes independence unknown;
//! traversal is never declared complete after a limit.
use super::model::{CasePolicy, EvidenceNode};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AncestryGap {
    Cycle,
    MissingParent,
    LimitReached,
}

pub(super) struct AncestryWalk<'a> {
    nodes: BTreeMap<&'a str, &'a EvidenceNode>,
    policy: &'a CasePolicy,
    visited: usize,
}

impl<'a> AncestryWalk<'a> {
    pub(super) fn new(evidence: &[&'a EvidenceNode], policy: &'a CasePolicy) -> Self {
        Self {
            nodes: evidence
                .iter()
                .map(|node| (node.id.as_str(), *node))
                .collect(),
            policy,
            visited: 0,
        }
    }

    /// Primary roots of one record. Each call has its own node budget.
    pub(super) fn roots_of(&mut self, id: &str) -> Result<BTreeSet<String>, AncestryGap> {
        self.visited = 0;
        self.roots(id, 0, &mut Vec::new())
    }

    fn roots(
        &mut self,
        id: &str,
        depth: usize,
        active: &mut Vec<String>,
    ) -> Result<BTreeSet<String>, AncestryGap> {
        let node = self.enter(id, depth, active)?;
        if node.parents.is_empty() {
            return Ok(BTreeSet::from([id.to_owned()]));
        }
        active.push(id.to_owned());
        let roots = self.parent_roots(node, depth, active);
        active.pop();
        roots
    }

    fn enter(
        &mut self,
        id: &str,
        depth: usize,
        active: &[String],
    ) -> Result<&'a EvidenceNode, AncestryGap> {
        if active.iter().any(|seen| seen == id) {
            return Err(AncestryGap::Cycle);
        }
        self.visited += 1;
        if depth > self.policy.max_ancestry_depth || self.visited > self.policy.max_ancestry_nodes {
            return Err(AncestryGap::LimitReached);
        }
        self.nodes
            .get(id)
            .copied()
            .ok_or(AncestryGap::MissingParent)
    }

    fn parent_roots(
        &mut self,
        node: &'a EvidenceNode,
        depth: usize,
        active: &mut Vec<String>,
    ) -> Result<BTreeSet<String>, AncestryGap> {
        let mut roots = BTreeSet::new();
        for parent in &node.parents {
            roots.extend(self.roots(parent, depth + 1, active)?);
        }
        Ok(roots)
    }
}
