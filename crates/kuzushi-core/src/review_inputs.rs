//! Pure, offline review inputs: reproducible input manifests, declared
//! question obligations, bounded reverse dependency views, coverage cells and
//! attempts, review progress and spending, immutable graph references,
//! shared-origin lineage, scoped contradictions and conservative external
//! observation identity.
//!
//! Register rows: KZ-19..25, KZ-31..33 and KZ-45. See `docs/review-inputs.md`.
//!
//! Boundary rules shared by every submodule:
//!
//! - No filesystem, database, clock, network, model, process or checkout
//!   access. Every function receives frozen data and returns a projection.
//! - No writer. Nothing here records a decision, repairs a record or
//!   transfers a historical approval to a new basis.
//! - Absence stays visible. A missing capture, declaration, plan, price or
//!   range is reported as such and never reconstructed or guessed.
//! - Output is deterministic: input order never changes a result, and every
//!   set-like list is sorted by a documented stable key.
//! - Existing assessment structures are reused: manifest comparison emits
//!   `findings::assess_case::TargetComparison`, and questions, graph refs and
//!   lineage feed `assess_case` rather than re-implementing support policy.

mod contradictions;
mod counter;
mod coverage;
mod declared;
mod digest;
mod graph_refs;
mod identity;
mod lineage;
mod manifest;
mod obligations;
mod progress;
mod recall;
mod reverse;
mod spending;

pub use contradictions::{
    resolve_scoped_contradictions, ClaimScope, ContradictionReport, Polarity, PriorDecision,
    ScopeRow, ScopeState, ScopedClaim, UnresolvedQuestion,
};
pub use counter::Counter;
pub use coverage::{
    project_coverage, AttemptOutcome, AttemptRef, CellAttempt, CellRole, CellStatus, CellView,
    CoveragePlan, CoverageProjection, CoverageState, PlanCell, StatusCount,
};
pub use declared::{
    list_declared_dependencies, ChangeState, DeclarationCoverage, DeclaredDependency,
    DeclaredDependencyList, DependencyFilter, OwnerFilter,
};
pub use digest::{canonical_json, domain_digest, CanonicalError, DigestRef, SAFE_INTEGER_MAX};
pub use graph_refs::{
    map_graph, BindingGap, EdgeKind, EdgeRef, EndpointState, GraphRefMap, ImmutableRef,
    LegacyGraphEdge, LegacyGraphNode, SubjectBinding,
};
pub use identity::{
    is_placeholder_fingerprint, resolve_observation_identity, ByteRange, ExternalObservation,
    IdentityProposal, IdentityResolution, KeyField, RelationKind, ResolvedOccurrence,
    MAX_COMPARED_OBSERVATIONS,
};
pub use lineage::{
    trace_lineage, Assertion, LineageRecord, LineageTrace, OccurrenceDeliveries, OccurrenceKey,
};
pub use manifest::{
    changed_manifest_keys, compare_manifests, manifest_digest, manifest_gaps, validate_manifest,
    InputManifest, InputRole, ManifestEntry, ManifestField, ManifestGap, ManifestIssue, Recorded,
    INPUT_MANIFEST_SCHEMA,
};
pub use obligations::{
    assess_question, DeclarationSource, ExpectedPresence, ObjectiveState, QuestionAssessment,
    QuestionContext, RequiredEvidence, Requirement, RequirementStatus, ReviewQuestion,
};
pub use progress::{review_progress, ProgressInputs, QuestionReview, ReviewProgress};
pub use recall::{
    measure_closure_recall, FixtureMutation, MissReason, MissedFlag, RecallReport, UnnecessaryFlag,
};
pub use reverse::{
    AffectedQuestion, DependencyIndex, InputDerivation, ReverseDependencyView, ReverseLimits,
};
pub use spending::{
    summarize_spending, CurrencyTotal, MinorAmount, SpendState, SpendingSummary, UsageReceipt,
};

#[cfg(test)]
mod tests;
