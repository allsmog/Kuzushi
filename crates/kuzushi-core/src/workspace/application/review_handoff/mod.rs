//! Offline review handoff and scoped FVA evidence reading.
//!
//! Register tasks 26 to 28 (portable handoff) and 39 to 42 (formal receipt
//! reader). Everything here is data-only and works with no workspace, network,
//! provider, Lean runtime or live URL:
//!
//! - `disclosure`: recipient preview from explicit recorded facts (task 26).
//! - `package` and `install`: deterministic `kuzushi.review-bundle/1`
//!   package and staged directory installation (task 27).
//! - `verify`: strict offline reader with independent integrity, origin,
//!   disclosure and replay status fields (task 28).
//! - `fva_domains`: labelled native digest domains (task 39).
//! - `fva_atomic_token`: the pinned atomic-token guided example (task 40).
//! - `fva_receipt_scope`: scope and provenance limits (task 41).
//! - `fva_display`: property, assumptions and proof limits view (task 42).
//!
//! Wiring (module declaration, CLI and TUI adapters) belongs to the caller.

mod bundle_path;
mod declared_inputs;
mod digest;
mod disclosure;
mod fva_atomic_token;
mod fva_display;
mod fva_domains;
mod fva_receipt_scope;
mod install;
mod package;
mod recipient;
mod sensitive_text;
mod strict_json;
mod verify;

#[cfg(test)]
mod bundle_roundtrip_tests;

pub use bundle_path::{case_fold_key, validate_bundle_relative_path, UnsafePathReason};
pub use declared_inputs::{assess_declared_inputs, read_review_document};
pub use digest::{is_sha256_hex, parse_sha256_reference, sha256_hex, SHA256_ALGORITHM};
pub use disclosure::{
    object_bundle_path, preview_disclosure, ApprovedObject, ArtifactKind, CaseReference,
    DisclosedCase, DisclosedDecision, DisclosedEvidence, DisclosedObservation,
    DisclosedSourceBasis, DisclosedText, DisclosurePreview, DisclosureProfile,
    EvidenceArtifactInput, HandoffCaseInput, ObservationInput, Omission, OmissionReason,
    RecordedDecisionInput, SourceBasisInput,
};
pub use fva_atomic_token::{
    atomic_token_expectations, read_atomic_token_example, AtomicTokenArtifacts, AttemptArtifact,
    AttemptCheck, FvaExampleReport, ObligationInventory, PinnedByteCheck, PinnedByteStatus,
    PinnedDigestExpectation, ATOMIC_TOKEN_FINAL_ATTEMPT, ATOMIC_TOKEN_MODEL,
    ATOMIC_TOKEN_PROOF_JSON, ATOMIC_TOKEN_PROOF_RAW, ATOMIC_TOKEN_RECHECK_ATTEMPT,
    ATOMIC_TOKEN_SELECTED_TASK, ATOMIC_TOKEN_STATEMENT,
};
pub use fva_display::{
    build_formal_review_view, render_formal_review_lines, ConcreteObservation, FormalProperty,
    FormalReviewView, SubjectStatus,
};
pub use fva_domains::{
    attempt_envelope_from_value, check_attempt_native_id, check_statement_aliases,
    compare_reported_digest, digest_in_domain, json_string_bytes, parse_attempt_envelope,
    AttemptIdCheck, DigestComparison, DomainDigest, DomainDigestError, FvaAttemptEnvelope,
    NativeDigestDomain, StatementAliasCheck, StatementDigestAlias,
};
pub use fva_receipt_scope::{
    assess_receipt_scope, qualified_fva_decoders, FormalLimit, FormalReceiptFacts, FvaDecoderPin,
    LedgerEvidence, NativeProofStatus, ReceiptScopeAssessment, ReplayEvidence, SubjectByteStatus,
    VerifierEvidence, FVA_PINNED_COMMIT, PERMITTED_AXIOMS,
};
pub use install::{install_bundle_directory, BundleInstallError};
pub use package::{
    build_review_bundle, render_review_markdown, BundleBuildError, BundleFile, BundleManifest,
    CaseCoreDigest, EntryRole, HandoffEnvelopeInput, ManifestEntry, PreviewAcknowledgement,
    RevisionBinding, StagedBundle, CASE_CORE_DOMAIN, REVIEW_BUNDLE_FORMAT,
};
pub use recipient::{anneal_diagnostic, preview_recipient_response};
pub use sensitive_text::{
    inert_text, screen_sensitive_text, LocalRedactionContext, SensitiveTextKind,
};
pub use strict_json::{parse_strict_json, StrictJsonError, MAX_JSON_DEPTH};
pub use verify::{
    verify_bundle_directory, BundleProblem, BundleVerification, DisclosureStatus, IntegrityStatus,
    OriginStatus, ReplayStatus, VerificationLimits,
};
