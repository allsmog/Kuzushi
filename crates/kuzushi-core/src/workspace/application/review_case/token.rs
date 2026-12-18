//! Optimistic read token. It names the cuts that were compared and grants no
//! authority. Equal digests mean the same projection position, subject
//! identity, decision endpoint, recorded basis (observations, run summaries
//! and reviewer capture) and target bytes were read. A projection change, a
//! rekey, a changed recorded object or source drift changes the digest.
use crate::identity::hash_parts;
use serde::{Deserialize, Serialize};

/// Version 2 adds the subject identity and recorded-basis digest. Version 1
/// tokens are not well formed under this reader and therefore read as stale.
pub const REVIEW_CASE_READER_VERSION: &str = "kuzushi.review-case-reader/2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewReadToken {
    pub reader: String,
    pub policy: String,
    /// Domain-separated digest of the canonical target identity; no path.
    pub workspace: String,
    pub generation: u64,
    pub applied_seq: u64,
    pub case_id: String,
    /// Durable identity of the resolved subject, so an accepted rekey that
    /// keeps the stable fingerprint still invalidates the token.
    #[serde(default)]
    pub subject_identity: Option<String>,
    pub decision_event_hash: Option<String>,
    pub observed_runs: Vec<String>,
    /// Digest of the recorded observations, their run-summary lookups and the
    /// reviewer capture exactly as read.
    #[serde(default)]
    pub basis_digest: String,
    pub target_digest: Option<String>,
    pub digest: String,
}

pub(super) struct TokenParts<'a> {
    pub policy: &'a str,
    pub target_identity: &'a str,
    pub meta: crate::storage_v3::ProjectionMeta,
    pub case_id: &'a str,
    pub subject_identity: Option<&'a str>,
    pub decision_event_hash: Option<&'a str>,
    pub observed_runs: Vec<String>,
    pub basis_digest: String,
    pub target_digest: Option<String>,
}

impl ReviewReadToken {
    pub(super) fn build(parts: TokenParts<'_>) -> Self {
        let mut token = Self {
            reader: REVIEW_CASE_READER_VERSION.to_owned(),
            policy: parts.policy.to_owned(),
            workspace: hash_parts("review-case-workspace", &[parts.target_identity.as_bytes()])
                .to_string(),
            generation: parts.meta.generation,
            applied_seq: parts.meta.applied_seq,
            case_id: parts.case_id.to_owned(),
            subject_identity: parts.subject_identity.map(str::to_owned),
            decision_event_hash: parts.decision_event_hash.map(str::to_owned),
            observed_runs: parts.observed_runs,
            basis_digest: parts.basis_digest,
            target_digest: parts.target_digest,
            digest: String::new(),
        };
        token.digest = token.compute_digest();
        token
    }

    fn compute_digest(&self) -> String {
        let mut unsigned = self.clone();
        unsigned.digest.clear();
        let bytes = serde_json::to_vec(&unsigned).unwrap_or_default();
        hash_parts("review-case-token", &[&bytes]).to_string()
    }

    /// True when the token was produced by this reader and is internally
    /// consistent. A supplied token with a forged digest never matches.
    pub fn is_well_formed(&self) -> bool {
        self.reader == REVIEW_CASE_READER_VERSION && self.digest == self.compute_digest()
    }

    pub fn same_read(&self, other: &Self) -> bool {
        self.is_well_formed() && other.is_well_formed() && self.digest == other.digest
    }
}

/// Domain-separated digest of any serializable recorded cut.
pub(super) fn cut_digest(domain: &str, value: &impl Serialize) -> String {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    hash_parts(domain, &[&bytes]).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_v3::ProjectionMeta;

    fn token(subject: Option<&str>, basis: &str) -> ReviewReadToken {
        ReviewReadToken::build(TokenParts {
            policy: "kuzushi.case-policy/1",
            target_identity: "synthetic-target",
            meta: ProjectionMeta {
                applied_seq: 7,
                generation: 1,
            },
            case_id: "case",
            subject_identity: subject,
            decision_event_hash: Some("event"),
            observed_runs: vec!["run-a".into()],
            basis_digest: basis.to_owned(),
            target_digest: None,
        })
    }

    #[test]
    fn rekey_and_recorded_object_change_each_invalidate_the_token() {
        let base = token(Some("identity-a"), "basis-a");
        assert!(base.same_read(&token(Some("identity-a"), "basis-a")));
        assert!(
            !base.same_read(&token(Some("identity-b"), "basis-a")),
            "rekey"
        );
        assert!(!base.same_read(&token(None, "basis-a")), "identity removed");
        assert!(
            !base.same_read(&token(Some("identity-a"), "basis-b")),
            "object change"
        );
    }

    #[test]
    fn previous_reader_version_is_never_well_formed() {
        let mut old = token(Some("identity-a"), "basis-a");
        old.reader = "kuzushi.review-case-reader/1".into();
        old.digest = old.compute_digest();
        assert!(!old.is_well_formed());
        assert!(!old.same_read(&token(Some("identity-a"), "basis-a")));
    }

    #[test]
    fn token_round_trips_through_json() {
        let original = token(Some("identity-a"), "basis-a");
        let json = serde_json::to_string(&original).unwrap();
        let parsed: ReviewReadToken = serde_json::from_str(&json).unwrap();
        assert!(parsed.same_read(&original));
    }
}
