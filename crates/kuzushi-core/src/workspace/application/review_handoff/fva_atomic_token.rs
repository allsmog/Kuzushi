//! Task 40: offline reader for the pinned FVA atomic-token guided example.
//!
//! The caller supplies the pinned bytes it holds locally (model, statement,
//! generated proof, final and recheck proof files, attempt envelopes). The
//! reader checks them against the six digests recorded in the design, keeps
//! the counts of different units of work apart and reports the missing
//! bridge. Nothing is compiled or replayed, and a search result is never
//! eligible to become a filing.

use serde::Serialize;

use super::fva_domains::{
    check_attempt_native_id, check_statement_aliases, compare_reported_digest, digest_in_domain,
    parse_attempt_envelope, AttemptIdCheck, DigestComparison, NativeDigestDomain,
    StatementAliasCheck, StatementDigestAlias,
};
use super::fva_receipt_scope::{
    FormalReceiptFacts, FvaDecoderPin, LedgerEvidence, NativeProofStatus, ReplayEvidence,
    SubjectByteStatus, VerifierEvidence,
};

pub const ATOMIC_TOKEN_SELECTED_TASK: &str = "token_authorization_at_most_once";

/// One expected digest with its domain, recorded by the design author by
/// rehashing the pinned files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PinnedDigestExpectation {
    pub label: &'static str,
    pub domain: NativeDigestDomain,
    pub sha256: &'static str,
}

pub const ATOMIC_TOKEN_MODEL: PinnedDigestExpectation = PinnedDigestExpectation {
    label: "model",
    domain: NativeDigestDomain::RawBytes,
    sha256: "1a22846d6ac7d6e57a3b4f9b43f146821a70d8d4c9f3a0623db1df3f8b18017e",
};
pub const ATOMIC_TOKEN_STATEMENT: PinnedDigestExpectation = PinnedDigestExpectation {
    label: "statement",
    domain: NativeDigestDomain::Utf8Text,
    sha256: "169a3e651c9570282e977cb93ee19dcd5475a2bb3ac105d7a3183cbb8431c1ef",
};
pub const ATOMIC_TOKEN_PROOF_RAW: PinnedDigestExpectation = PinnedDigestExpectation {
    label: "proof",
    domain: NativeDigestDomain::RawBytes,
    sha256: "e27fbafda1bfb093480cb0574bac41409317500997d96efc5ffc3461954a03f3",
};
pub const ATOMIC_TOKEN_PROOF_JSON: PinnedDigestExpectation = PinnedDigestExpectation {
    label: "proof-json-string",
    domain: NativeDigestDomain::JsonStringEncoding,
    sha256: "8f27752f3a5e977b7224a5c4fc4e691a5911818aef0d972be2f8cfdb19ffd371",
};
pub const ATOMIC_TOKEN_FINAL_ATTEMPT: PinnedDigestExpectation = PinnedDigestExpectation {
    label: "final-attempt-envelope",
    domain: NativeDigestDomain::FvaAttemptEnvelopeV1,
    sha256: "5788e042e5a864c4889b30144421427b17a5fd06883e2c1806d29adf39d2bdaa",
};
pub const ATOMIC_TOKEN_RECHECK_ATTEMPT: PinnedDigestExpectation = PinnedDigestExpectation {
    label: "recheck-attempt-envelope",
    domain: NativeDigestDomain::FvaAttemptEnvelopeV1,
    sha256: "427e3bd537d23be9de173d4b83a8364378e2c9c75def28d3d7e0c1a6f4e821d8",
};

/// The six distinct digests of the acceptance fixture.
pub fn atomic_token_expectations() -> [PinnedDigestExpectation; 6] {
    [
        ATOMIC_TOKEN_MODEL,
        ATOMIC_TOKEN_STATEMENT,
        ATOMIC_TOKEN_PROOF_RAW,
        ATOMIC_TOKEN_PROOF_JSON,
        ATOMIC_TOKEN_FINAL_ATTEMPT,
        ATOMIC_TOKEN_RECHECK_ATTEMPT,
    ]
}

/// Counts of different units of work. They are never summed or compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObligationInventory {
    pub theorem_results_in_file: u32,
    pub guided_tasks_selected: u32,
    pub compiler_calls_in_selected_run: u32,
}

impl ObligationInventory {
    /// Counts stated in the design for the pinned example.
    pub fn atomic_token_design() -> Self {
        Self {
            theorem_results_in_file: 4,
            guided_tasks_selected: 2,
            compiler_calls_in_selected_run: 7,
        }
    }

    pub fn lines(&self) -> Vec<String> {
        vec![
            format!("theorem file results: {}", self.theorem_results_in_file),
            format!("guided tasks selected: {}", self.guided_tasks_selected),
            format!(
                "compiler calls in the selected run: {}",
                self.compiler_calls_in_selected_run
            ),
        ]
    }
}

/// Attempt envelope bytes with the native identifier that names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptArtifact {
    pub envelope_json: Vec<u8>,
    pub native_id: String,
}

/// Locally held pinned artifacts. `None` means not supplied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AtomicTokenArtifacts {
    pub model: Option<Vec<u8>>,
    /// Statement extracted from the generated source, trailing space kept.
    pub statement: Option<Vec<u8>>,
    pub generated_proof: Option<Vec<u8>>,
    pub final_proof_file: Option<Vec<u8>>,
    pub recheck_proof_file: Option<Vec<u8>>,
    pub final_attempt: Option<AttemptArtifact>,
    pub recheck_attempt: Option<AttemptArtifact>,
    /// Producer-reported proof source hash, compared in its native domain.
    pub reported_source_hash: Option<String>,
    pub statement_aliases: Vec<StatementDigestAlias>,
    pub native_status: Option<String>,
    pub receipt_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "status")]
pub enum PinnedByteStatus {
    Matched,
    Mismatched { computed: String },
    NotSupplied,
    NotInDomain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PinnedByteCheck {
    pub artifact: String,
    pub expectation: PinnedDigestExpectation,
    pub status: PinnedByteStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttemptCheck {
    pub artifact: String,
    pub native_id: AttemptIdCheck,
    pub extra_fields: Vec<String>,
}

/// What the offline reader can and cannot say about the example.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FvaExampleReport {
    pub decoder: FvaDecoderPin,
    pub evidence_format: &'static str,
    pub filing_eligible: bool,
    pub inventory: ObligationInventory,
    pub selected_task: &'static str,
    pub native_status: NativeProofStatus,
    pub byte_checks: Vec<PinnedByteCheck>,
    pub attempt_checks: Vec<AttemptCheck>,
    pub statement_aliases: Option<StatementAliasCheck>,
    /// Reported source hash compared in the JSON-string domain.
    pub source_hash: Option<DigestComparison>,
    pub replay: &'static str,
    pub missing_bridge: Vec<&'static str>,
    pub receipt_target: Option<String>,
}

const MISSING_BRIDGE: [&str; 4] = [
    "captured representation: no matching compiler capture or declared semantics",
    "implementation: no observation map or evidence that actual traces refine the model",
    "deployment: no binary or environment provenance",
    "mapping: no cross-project mapping evidence links the model to the review question",
];

/// Read the pinned example from locally supplied bytes. Pure: no IO.
pub fn read_atomic_token_example(artifacts: &AtomicTokenArtifacts) -> FvaExampleReport {
    FvaExampleReport {
        decoder: FvaDecoderPin::pinned_search_run(),
        evidence_format: "FVA search run result (producer report)",
        filing_eligible: false,
        inventory: ObligationInventory::atomic_token_design(),
        selected_task: ATOMIC_TOKEN_SELECTED_TASK,
        native_status: NativeProofStatus::from_native(artifacts.native_status.as_deref()),
        byte_checks: byte_checks(artifacts),
        attempt_checks: attempt_checks(artifacts),
        statement_aliases: artifacts
            .statement
            .as_deref()
            .map(|statement| check_statement_aliases(statement, &artifacts.statement_aliases)),
        source_hash: source_hash_check(artifacts),
        replay: "not performed: Kuzushi has no Lean runtime and did not compile the proof",
        missing_bridge: MISSING_BRIDGE.to_vec(),
        receipt_target: artifacts.receipt_target.clone(),
    }
}

fn byte_checks(artifacts: &AtomicTokenArtifacts) -> Vec<PinnedByteCheck> {
    let attempt_bytes =
        |attempt: &Option<AttemptArtifact>| attempt.as_ref().map(|item| item.envelope_json.clone());
    let pairs: [(&str, Option<Vec<u8>>, PinnedDigestExpectation); 8] = [
        ("model", artifacts.model.clone(), ATOMIC_TOKEN_MODEL),
        (
            "statement",
            artifacts.statement.clone(),
            ATOMIC_TOKEN_STATEMENT,
        ),
        (
            "generated-proof",
            artifacts.generated_proof.clone(),
            ATOMIC_TOKEN_PROOF_RAW,
        ),
        (
            "generated-proof",
            artifacts.generated_proof.clone(),
            ATOMIC_TOKEN_PROOF_JSON,
        ),
        (
            "final-proof-file",
            artifacts.final_proof_file.clone(),
            ATOMIC_TOKEN_PROOF_RAW,
        ),
        (
            "recheck-proof-file",
            artifacts.recheck_proof_file.clone(),
            ATOMIC_TOKEN_PROOF_RAW,
        ),
        (
            "final-attempt",
            attempt_bytes(&artifacts.final_attempt),
            ATOMIC_TOKEN_FINAL_ATTEMPT,
        ),
        (
            "recheck-attempt",
            attempt_bytes(&artifacts.recheck_attempt),
            ATOMIC_TOKEN_RECHECK_ATTEMPT,
        ),
    ];
    pairs
        .into_iter()
        .map(|(artifact, bytes, expectation)| PinnedByteCheck {
            artifact: artifact.to_string(),
            expectation,
            status: pinned_status(bytes.as_deref(), expectation),
        })
        .collect()
}

fn pinned_status(bytes: Option<&[u8]>, expectation: PinnedDigestExpectation) -> PinnedByteStatus {
    let Some(bytes) = bytes else {
        return PinnedByteStatus::NotSupplied;
    };
    match digest_in_domain(expectation.domain, bytes) {
        Ok(digest) if digest.sha256 == expectation.sha256 => PinnedByteStatus::Matched,
        Ok(digest) => PinnedByteStatus::Mismatched {
            computed: digest.sha256,
        },
        Err(_) => PinnedByteStatus::NotInDomain,
    }
}

fn attempt_checks(artifacts: &AtomicTokenArtifacts) -> Vec<AttemptCheck> {
    [
        ("final-attempt", &artifacts.final_attempt),
        ("recheck-attempt", &artifacts.recheck_attempt),
    ]
    .into_iter()
    .filter_map(|(label, attempt)| {
        attempt
            .as_ref()
            .map(|attempt| attempt_check(label, attempt))
    })
    .collect()
}

fn attempt_check(label: &str, attempt: &AttemptArtifact) -> AttemptCheck {
    match parse_attempt_envelope(&attempt.envelope_json) {
        Ok((envelope, extra_fields)) => AttemptCheck {
            artifact: label.to_string(),
            native_id: check_attempt_native_id(&envelope, &attempt.native_id),
            extra_fields,
        },
        Err(_) => AttemptCheck {
            artifact: label.to_string(),
            native_id: AttemptIdCheck::Malformed,
            extra_fields: Vec::new(),
        },
    }
}

fn source_hash_check(artifacts: &AtomicTokenArtifacts) -> Option<DigestComparison> {
    let reported = artifacts.reported_source_hash.as_deref()?;
    let proof = artifacts.generated_proof.as_deref()?;
    Some(compare_reported_digest(
        reported,
        NativeDigestDomain::JsonStringEncoding,
        proof,
    ))
}

impl FvaExampleReport {
    /// `Verified` only when every supplied check passed and nothing required
    /// is missing; any failed check names the altered artifact.
    pub fn subject_byte_status(&self) -> SubjectByteStatus {
        let altered = self.altered_artifacts();
        if !altered.is_empty() {
            return SubjectByteStatus::Altered(altered);
        }
        let complete = self
            .byte_checks
            .iter()
            .all(|check| check.status == PinnedByteStatus::Matched)
            && self.attempt_checks.len() == 2
            && matches!(
                self.statement_aliases,
                Some(
                    StatementAliasCheck::AllAgree { .. }
                        | StatementAliasCheck::NoAliasSupplied { .. }
                )
            );
        if complete {
            SubjectByteStatus::Verified
        } else {
            SubjectByteStatus::Unchecked
        }
    }

    fn altered_artifacts(&self) -> Vec<String> {
        let bytes = self
            .byte_checks
            .iter()
            .filter(|check| {
                matches!(
                    check.status,
                    PinnedByteStatus::Mismatched { .. } | PinnedByteStatus::NotInDomain
                )
            })
            .map(|check| format!("{} ({})", check.artifact, check.expectation.label));
        let attempts = self
            .attempt_checks
            .iter()
            .filter(|check| check.native_id != AttemptIdCheck::Match)
            .map(|check| format!("{} native id", check.artifact));
        let aliases = matches!(
            self.statement_aliases,
            Some(StatementAliasCheck::Disagree { .. } | StatementAliasCheck::Malformed { .. })
        )
        .then(|| "statement digest aliases".to_string());
        let source =
            matches!(self.source_hash, Some(ref check) if *check != DigestComparison::Match)
                .then(|| "reported source hash".to_string());
        bytes.chain(attempts).chain(aliases).chain(source).collect()
    }

    /// Receipt facts for task 41. Axioms and ledger state are not part of the
    /// pinned fixture and stay unreported.
    pub fn receipt_facts(&self, expected_target: &str) -> FormalReceiptFacts {
        FormalReceiptFacts {
            decoder: Some(self.decoder.clone()),
            native_status: self.native_status.clone(),
            axioms: None,
            ledger: LedgerEvidence::NotSupplied,
            verifier: VerifierEvidence::NotSupplied,
            expected_target: expected_target.to_string(),
            receipt_target: self.receipt_target.clone(),
            bound: None,
            timed_out: false,
            subject_bytes: self.subject_byte_status(),
            replay: ReplayEvidence::NotPerformed,
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("evidence format: {}", self.evidence_format),
            format!(
                "decoder: FVA {} {}",
                self.decoder.commit, self.decoder.entry_point
            ),
            format!("selected task: {}", self.selected_task),
            format!("native status: {:?}", self.native_status),
            "filing: not eligible; a search result is a producer report".to_string(),
        ];
        lines.extend(self.inventory.lines());
        lines.extend(self.byte_checks.iter().map(|check| {
            format!(
                "bytes {} as {:?}: {:?}",
                check.artifact, check.expectation.domain, check.status
            )
        }));
        lines.push(format!("replay: {}", self.replay));
        lines.extend(
            self.missing_bridge
                .iter()
                .map(|gap| format!("missing bridge: {gap}")),
        );
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::super::digest::sha256_hex;
    use super::super::fva_domains::FvaAttemptEnvelope;
    use super::super::fva_receipt_scope::{
        assess_receipt_scope, qualified_fva_decoders, FormalLimit,
    };
    use super::*;

    #[test]
    fn the_six_pinned_digests_are_distinct_and_domain_labelled() {
        let expectations = atomic_token_expectations();
        let mut digests: Vec<_> = expectations.iter().map(|item| item.sha256).collect();
        digests.sort_unstable();
        digests.dedup();
        assert_eq!(digests.len(), 6);
        assert!(expectations
            .iter()
            .all(|item| super::super::digest::is_sha256_hex(item.sha256)));
        assert_ne!(
            ATOMIC_TOKEN_PROOF_RAW.domain,
            ATOMIC_TOKEN_PROOF_JSON.domain
        );
    }

    #[test]
    fn nothing_supplied_reports_inventory_and_missing_bridge_without_filing() {
        let report = read_atomic_token_example(&AtomicTokenArtifacts::default());
        assert!(!report.filing_eligible);
        assert_eq!(report.inventory, ObligationInventory::atomic_token_design());
        assert!(report
            .byte_checks
            .iter()
            .all(|check| check.status == PinnedByteStatus::NotSupplied));
        assert_eq!(report.byte_checks.len(), 8);
        assert_eq!(report.native_status, NativeProofStatus::Missing);
        assert_eq!(report.subject_byte_status(), SubjectByteStatus::Unchecked);
        assert_eq!(report.missing_bridge.len(), 4);
        let lines = report.lines();
        assert!(lines.contains(&"compiler calls in the selected run: 7".to_string()));
        assert!(lines
            .iter()
            .any(|line| line.starts_with("filing: not eligible")));
    }

    fn synthetic_attempt(stdout: &str) -> AttemptArtifact {
        let envelope = FvaAttemptEnvelope {
            exit_code: Some(0),
            source: "theorem synthetic : True := trivial\n".into(),
            stderr: String::new(),
            stdout: stdout.into(),
            timed_out: false,
        };
        AttemptArtifact {
            envelope_json: envelope.canonical_bytes(),
            native_id: envelope.native_id(),
        }
    }

    #[test]
    fn synthetic_bytes_do_not_impersonate_the_pinned_example() {
        let proof = b"theorem synthetic : True := trivial\n".to_vec();
        let artifacts = AtomicTokenArtifacts {
            model: Some(b"-- synthetic model\n".to_vec()),
            statement: Some(b"theorem synthetic : True ".to_vec()),
            generated_proof: Some(proof.clone()),
            final_proof_file: Some(proof.clone()),
            recheck_proof_file: Some(proof),
            final_attempt: Some(synthetic_attempt("")),
            recheck_attempt: Some(synthetic_attempt("recheck")),
            native_status: Some("SOLVED".into()),
            receipt_target: Some(ATOMIC_TOKEN_SELECTED_TASK.into()),
            ..AtomicTokenArtifacts::default()
        };
        let report = read_atomic_token_example(&artifacts);
        assert!(report
            .byte_checks
            .iter()
            .all(|check| matches!(check.status, PinnedByteStatus::Mismatched { .. })));
        assert!(report
            .attempt_checks
            .iter()
            .all(|check| check.native_id == AttemptIdCheck::Match));
        let SubjectByteStatus::Altered(altered) = report.subject_byte_status() else {
            panic!("synthetic bytes must not verify");
        };
        assert!(altered.contains(&"model (model)".to_string()));
        let assessment = assess_receipt_scope(
            &report.receipt_facts(ATOMIC_TOKEN_SELECTED_TASK),
            &qualified_fva_decoders(),
        );
        assert!(assessment
            .limits
            .contains(&FormalLimit::SubjectAltered(altered)));
        assert!(assessment.limits.contains(&FormalLimit::AxiomsNotReported));
        assert!(assessment
            .limits
            .contains(&FormalLimit::LedgerAppendUnconfirmed));
        assert!(assessment.blocks_model_claim());
    }

    #[test]
    fn reported_source_hash_is_compared_in_the_json_string_domain() {
        let proof = b"theorem synthetic : True := trivial\n".to_vec();
        let json_digest =
            sha256_hex(&serde_json::to_vec("theorem synthetic : True := trivial\n").unwrap());
        let mut artifacts = AtomicTokenArtifacts {
            generated_proof: Some(proof.clone()),
            reported_source_hash: Some(json_digest),
            ..AtomicTokenArtifacts::default()
        };
        assert_eq!(
            read_atomic_token_example(&artifacts).source_hash,
            Some(DigestComparison::Match)
        );
        artifacts.reported_source_hash = Some(sha256_hex(&proof));
        assert_eq!(
            read_atomic_token_example(&artifacts).source_hash,
            Some(DigestComparison::DomainConfusion {
                claimed: NativeDigestDomain::JsonStringEncoding,
                matched: NativeDigestDomain::RawBytes,
            })
        );
    }

    #[test]
    fn tampered_attempt_id_is_flagged() {
        let mut attempt = synthetic_attempt("");
        attempt.native_id = format!("ev_{}", "0".repeat(64));
        let artifacts = AtomicTokenArtifacts {
            final_attempt: Some(attempt),
            ..AtomicTokenArtifacts::default()
        };
        let report = read_atomic_token_example(&artifacts);
        assert!(matches!(
            report.attempt_checks[0].native_id,
            AttemptIdCheck::Mismatch { .. }
        ));
        assert!(
            matches!(report.subject_byte_status(), SubjectByteStatus::Altered(ref items) if items.contains(&"final-attempt native id".to_string()))
        );
    }
}
