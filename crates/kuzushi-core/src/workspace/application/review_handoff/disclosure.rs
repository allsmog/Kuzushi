//! Task 26: recipient disclosure preview built from explicit recorded facts.
//!
//! The caller constructs `HandoffCaseInput` from the recorded case API. This
//! module never reads the workspace, a checkout or the environment. Every
//! withheld field or artifact becomes a declared `Omission` that names the
//! obligations it disables, and the complete preview (including omissions)
//! exists before any bundle byte can be written.

use serde::{Deserialize, Serialize};

use super::digest::sha256_hex;
use super::sensitive_text::{
    inert_text, screen_sensitive_text, LocalRedactionContext, SensitiveTextKind,
};

/// Recorded case facts selected for a recipient. All values come from the
/// frozen read; none are resolved lazily.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffCaseInput {
    pub case_label: String,
    pub question: String,
    pub scope: String,
    pub decision: RecordedDecisionInput,
    pub source_bases: Vec<SourceBasisInput>,
    pub change_explanation: Option<String>,
    pub observations: Vec<ObservationInput>,
    pub reason_codes: Vec<String>,
    pub unresolved_questions: Vec<String>,
    pub missing_support: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedDecisionInput {
    pub id: String,
    pub verdict: String,
    pub basis_label: String,
    pub rationale: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceBasisInput {
    /// For example `reviewed`, `current` or `target`.
    pub role: String,
    pub label: String,
    /// Tree digest of the named snapshot, when recorded.
    pub tree_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationInput {
    pub id: String,
    pub summary: String,
    /// Retained evidence bytes, or `None` when nothing was retained.
    pub evidence: Option<EvidenceArtifactInput>,
    /// Obligations this observation supports, for example `check:zero-rows`.
    pub supports: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceArtifactInput {
    pub role: String,
    pub kind: ArtifactKind,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

/// Coarse sensitivity class of a retained artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    Receipt,
    Summary,
    DerivedOutput,
    SourceText,
    RawLog,
    Prompt,
    Recording,
    ProviderConfiguration,
    Credential,
}

/// Opt-ins beyond the default profile. Credentials, absolute paths and local
/// usernames have no opt-in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosureProfile {
    pub include_source_text: bool,
    pub include_raw_logs: bool,
    pub include_prompts: bool,
    pub include_recordings: bool,
    pub include_provider_configuration: bool,
    /// The operator reviewed free-text rationale field by field.
    pub rationale_reviewed: bool,
}

impl DisclosureProfile {
    pub fn label(&self) -> String {
        let opt_ins = self.opt_in_names();
        if opt_ins.is_empty() {
            return "default".to_string();
        }
        format!("custom:{}", opt_ins.join(","))
    }

    fn opt_in_names(&self) -> Vec<&'static str> {
        [
            (self.include_source_text, "source-text"),
            (self.include_raw_logs, "raw-logs"),
            (self.include_prompts, "prompts"),
            (self.include_recordings, "recordings"),
            (
                self.include_provider_configuration,
                "provider-configuration",
            ),
            (self.rationale_reviewed, "rationale-reviewed"),
        ]
        .into_iter()
        .filter_map(|(enabled, name)| enabled.then_some(name))
        .collect()
    }

    fn permits(&self, kind: ArtifactKind) -> Result<(), OmissionReason> {
        let (allowed, reason) = match kind {
            ArtifactKind::Receipt | ArtifactKind::Summary | ArtifactKind::DerivedOutput => {
                (true, OmissionReason::NotRetained)
            }
            ArtifactKind::SourceText => (self.include_source_text, OmissionReason::SourceText),
            ArtifactKind::RawLog => (self.include_raw_logs, OmissionReason::RawLog),
            ArtifactKind::Prompt => (self.include_prompts, OmissionReason::Prompt),
            ArtifactKind::Recording => (self.include_recordings, OmissionReason::Recording),
            ArtifactKind::ProviderConfiguration => (
                self.include_provider_configuration,
                OmissionReason::ProviderConfiguration,
            ),
            ArtifactKind::Credential => (false, OmissionReason::CredentialLike),
        };
        if allowed {
            Ok(())
        } else {
            Err(reason)
        }
    }
}

/// Why a field or artifact was withheld.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OmissionReason {
    NotRetained,
    SourceText,
    RawLog,
    Prompt,
    Recording,
    ProviderConfiguration,
    CredentialLike,
    AbsolutePath,
    LocalUsername,
    RationaleNotReviewed,
}

impl From<SensitiveTextKind> for OmissionReason {
    fn from(kind: SensitiveTextKind) -> Self {
        match kind {
            SensitiveTextKind::CredentialLike => Self::CredentialLike,
            SensitiveTextKind::AbsolutePath => Self::AbsolutePath,
            SensitiveTextKind::LocalUsername => Self::LocalUsername,
        }
    }
}

/// A declared omission. `disables` names the obligations a recipient can no
/// longer check because of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Omission {
    pub id: String,
    pub subject: String,
    pub role: String,
    pub reason: OmissionReason,
    pub disables: Vec<String>,
}

/// A typed reference inside `case.json`. It resolves either to a bundle
/// object path or to a declared omission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CaseReference {
    Object(String),
    Omission(String),
}

/// Disclosed text, or a reference to the omission that withheld it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DisclosedText {
    Text(String),
    Withheld {
        #[serde(rename = "ref")]
        reference: CaseReference,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosedDecision {
    pub id: String,
    pub verdict: String,
    pub basis_label: String,
    pub rationale: Option<DisclosedText>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosedSourceBasis {
    pub role: String,
    pub label: String,
    pub tree_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosedEvidence {
    pub role: String,
    pub media_type: Option<String>,
    #[serde(rename = "ref")]
    pub reference: CaseReference,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosedObservation {
    pub id: String,
    pub summary: DisclosedText,
    pub supports: Vec<String>,
    pub evidence: DisclosedEvidence,
}

/// Canonical disclosed case. `case.json` and `REVIEW.md` both derive from
/// this one value, so a redaction changes both derivatives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisclosedCase {
    pub case_label: String,
    pub question: DisclosedText,
    pub scope: DisclosedText,
    pub decision: DisclosedDecision,
    pub source_bases: Vec<DisclosedSourceBasis>,
    pub change_explanation: Option<DisclosedText>,
    pub observations: Vec<DisclosedObservation>,
    pub reason_codes: Vec<String>,
    pub unresolved_questions: Vec<DisclosedText>,
    pub missing_support: Vec<DisclosedText>,
    pub limitations: Vec<String>,
}

/// Retained evidence approved for packaging under its content address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedObject {
    pub sha256: String,
    pub media_type: String,
    pub bytes: Vec<u8>,
}

impl ApprovedObject {
    pub fn bundle_path(&self) -> String {
        object_bundle_path(&self.sha256)
    }
}

/// Bundle path for a content-addressed object.
pub fn object_bundle_path(sha256: &str) -> String {
    format!("objects/sha256/{sha256}")
}

/// Everything a recipient would receive, shown before writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosurePreview {
    pub profile: DisclosureProfile,
    pub case: DisclosedCase,
    pub omissions: Vec<Omission>,
    pub objects: Vec<ApprovedObject>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewFingerprint<'a> {
    profile: &'a DisclosureProfile,
    case: &'a DisclosedCase,
    omissions: &'a [Omission],
    objects: Vec<&'a str>,
}

impl DisclosurePreview {
    /// Digest binding exactly this preview. A bundle build must present it.
    pub fn preview_sha256(&self) -> String {
        let fingerprint = PreviewFingerprint {
            profile: &self.profile,
            case: &self.case,
            omissions: &self.omissions,
            objects: self
                .objects
                .iter()
                .map(|object| object.sha256.as_str())
                .collect(),
        };
        let bytes = serde_json::to_vec(&fingerprint).unwrap_or_default();
        sha256_hex(&bytes)
    }

    /// Obligations that cannot be checked from the disclosed package.
    pub fn disabled_obligations(&self) -> Vec<String> {
        let mut disabled: Vec<String> = self
            .omissions
            .iter()
            .flat_map(|omission| omission.disables.iter().cloned())
            .collect();
        disabled.sort();
        disabled.dedup();
        disabled
    }

    /// Plain preview lines for the operator. Omissions come first.
    pub fn preview_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("Disclosure preview for {}", self.case.case_label),
            format!("Profile: {}", self.profile.label()),
            format!("Omissions: {}", self.omissions.len()),
        ];
        lines.extend(self.omissions.iter().map(omission_line));
        lines.push(format!("Included evidence objects: {}", self.objects.len()));
        lines.extend(self.objects.iter().map(|object| {
            format!(
                "  {} ({}, {} bytes)",
                object.bundle_path(),
                object.media_type,
                object.bytes.len()
            )
        }));
        lines.push("Limitations:".to_string());
        lines.extend(self.case.limitations.iter().map(|text| format!("  {text}")));
        lines.push(format!("Preview digest: sha256:{}", self.preview_sha256()));
        lines
    }
}

fn omission_line(omission: &Omission) -> String {
    let reason = serde_json::to_value(omission.reason)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default();
    format!(
        "  {} {} withheld ({reason}); disables: {}",
        omission.id,
        omission.subject,
        disables_label(&omission.disables)
    )
}

fn disables_label(disables: &[String]) -> String {
    if disables.is_empty() {
        return "nothing declared".to_string();
    }
    disables.join(", ")
}

/// Build the recipient disclosure preview. Pure: no IO.
pub fn preview_disclosure(
    input: &HandoffCaseInput,
    profile: &DisclosureProfile,
    redaction: &LocalRedactionContext,
) -> DisclosurePreview {
    let mut builder = ProjectionBuilder::new(profile, redaction);
    let case = builder.project_case(input);
    let ProjectionBuilder {
        omissions, objects, ..
    } = builder;
    let mut case = case;
    case.limitations = limitations_for(&omissions, input);
    DisclosurePreview {
        profile: profile.clone(),
        case,
        omissions,
        objects,
    }
}

fn limitations_for(omissions: &[Omission], input: &HandoffCaseInput) -> Vec<String> {
    let mut limitations = vec![
        "Origin is unknown unless the recipient compares the manifest digest with one received through a separately trusted route.".to_string(),
        "Independent replay is not claimed by this package.".to_string(),
    ];
    if !omissions.is_empty() {
        limitations.push(format!(
            "{} declared omission(s) prevent some claims from being checked offline.",
            omissions.len()
        ));
    }
    if !input.missing_support.is_empty() {
        limitations.push(format!(
            "{} recorded item(s) of missing support remain unresolved.",
            input.missing_support.len()
        ));
    }
    limitations
}

struct ProjectionBuilder<'a> {
    profile: &'a DisclosureProfile,
    redaction: &'a LocalRedactionContext,
    omissions: Vec<Omission>,
    objects: Vec<ApprovedObject>,
}

impl<'a> ProjectionBuilder<'a> {
    fn new(profile: &'a DisclosureProfile, redaction: &'a LocalRedactionContext) -> Self {
        Self {
            profile,
            redaction,
            omissions: Vec::new(),
            objects: Vec::new(),
        }
    }

    fn project_case(&mut self, input: &HandoffCaseInput) -> DisclosedCase {
        DisclosedCase {
            case_label: inert_text(&input.case_label),
            question: self.text("question", &input.question),
            scope: self.text("scope", &input.scope),
            decision: self.decision(&input.decision),
            source_bases: input.source_bases.iter().map(project_basis).collect(),
            change_explanation: input
                .change_explanation
                .as_deref()
                .map(|text| self.text("change-explanation", text)),
            observations: input
                .observations
                .iter()
                .map(|obs| self.observation(obs))
                .collect(),
            reason_codes: input
                .reason_codes
                .iter()
                .map(|code| inert_text(code))
                .collect(),
            unresolved_questions: self
                .text_list("unresolved-question", &input.unresolved_questions),
            missing_support: self.text_list("missing-support", &input.missing_support),
            limitations: Vec::new(),
        }
    }

    fn text_list(&mut self, subject: &str, items: &[String]) -> Vec<DisclosedText> {
        items
            .iter()
            .enumerate()
            .map(|(index, text)| self.text(&format!("{subject}[{index}]"), text))
            .collect()
    }

    fn text(&mut self, subject: &str, text: &str) -> DisclosedText {
        match screen_sensitive_text(text, self.redaction) {
            None => DisclosedText::Text(inert_text(text)),
            Some(kind) => self.withhold(
                subject,
                "text",
                kind.into(),
                vec![format!("read:{subject}")],
            ),
        }
    }

    fn decision(&mut self, decision: &RecordedDecisionInput) -> DisclosedDecision {
        let rationale = decision
            .rationale
            .as_deref()
            .map(|text| self.rationale(text));
        DisclosedDecision {
            id: inert_text(&decision.id),
            verdict: inert_text(&decision.verdict),
            basis_label: inert_text(&decision.basis_label),
            rationale,
        }
    }

    fn rationale(&mut self, text: &str) -> DisclosedText {
        if !self.profile.rationale_reviewed {
            let disables = vec!["read:decision.rationale".to_string()];
            return self.withhold(
                "decision.rationale",
                "text",
                OmissionReason::RationaleNotReviewed,
                disables,
            );
        }
        self.text("decision.rationale", text)
    }

    fn observation(&mut self, observation: &ObservationInput) -> DisclosedObservation {
        let subject = format!("observation:{}", observation.id);
        DisclosedObservation {
            id: inert_text(&observation.id),
            summary: self.text(&format!("{subject}.summary"), &observation.summary),
            supports: observation
                .supports
                .iter()
                .map(|item| inert_text(item))
                .collect(),
            evidence: self.evidence(&subject, observation),
        }
    }

    fn evidence(&mut self, subject: &str, observation: &ObservationInput) -> DisclosedEvidence {
        let mut disables = observation.supports.clone();
        disables.push(format!("check:{}", observation.id));
        let evidence_subject = format!("{subject}.evidence");
        let Some(artifact) = observation.evidence.as_ref() else {
            let reference = self.omission_ref(
                &evidence_subject,
                "unretained",
                OmissionReason::NotRetained,
                disables,
            );
            return unresolved_evidence("unretained", reference);
        };
        match self.approve_artifact(artifact) {
            Ok(sha256) => DisclosedEvidence {
                role: inert_text(&artifact.role),
                media_type: Some(inert_text(&artifact.media_type)),
                reference: CaseReference::Object(object_bundle_path(&sha256)),
            },
            Err(reason) => {
                let reference =
                    self.omission_ref(&evidence_subject, &artifact.role, reason, disables);
                unresolved_evidence(&artifact.role, reference)
            }
        }
    }

    fn approve_artifact(
        &mut self,
        artifact: &EvidenceArtifactInput,
    ) -> Result<String, OmissionReason> {
        self.profile.permits(artifact.kind)?;
        screen_artifact_bytes(&artifact.bytes, self.redaction)?;
        let sha256 = sha256_hex(&artifact.bytes);
        if !self.objects.iter().any(|object| object.sha256 == sha256) {
            self.objects.push(ApprovedObject {
                sha256: sha256.clone(),
                media_type: artifact.media_type.clone(),
                bytes: artifact.bytes.clone(),
            });
        }
        Ok(sha256)
    }

    fn withhold(
        &mut self,
        subject: &str,
        role: &str,
        reason: OmissionReason,
        disables: Vec<String>,
    ) -> DisclosedText {
        DisclosedText::Withheld {
            reference: self.omission_ref(subject, role, reason, disables),
        }
    }

    fn omission_ref(
        &mut self,
        subject: &str,
        role: &str,
        reason: OmissionReason,
        disables: Vec<String>,
    ) -> CaseReference {
        let id = format!("om-{:03}", self.omissions.len() + 1);
        self.omissions.push(Omission {
            id: id.clone(),
            subject: inert_text(subject),
            role: inert_text(role),
            reason,
            disables: disables.iter().map(|item| inert_text(item)).collect(),
        });
        CaseReference::Omission(id)
    }
}

fn unresolved_evidence(role: &str, reference: CaseReference) -> DisclosedEvidence {
    DisclosedEvidence {
        role: inert_text(role),
        media_type: None,
        reference,
    }
}

fn screen_artifact_bytes(
    bytes: &[u8],
    redaction: &LocalRedactionContext,
) -> Result<(), OmissionReason> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(());
    };
    match screen_sensitive_text(text, redaction) {
        Some(kind) => Err(kind.into()),
        None => Ok(()),
    }
}

fn project_basis(basis: &SourceBasisInput) -> DisclosedSourceBasis {
    DisclosedSourceBasis {
        role: inert_text(&basis.role),
        label: inert_text(&basis.label),
        tree_sha256: basis.tree_sha256.as_deref().map(inert_text),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Synthetic case shaped after the design fixture (F-04, D-17, R17, O-17).
    pub(in super::super) fn fixture_case() -> HandoffCaseInput {
        HandoffCaseInput {
            case_label: "F-04".into(),
            question: "Does an empty selection export zero data rows?".into(),
            scope: "src/export.rs and src/defaults.rs under the same counting rule".into(),
            decision: RecordedDecisionInput {
                id: "D-17".into(),
                verdict: "rejected_false_positive".into(),
                basis_label: "R17".into(),
                rationale: Some("Header-only output observed in O-17.".into()),
            },
            source_bases: vec![SourceBasisInput {
                role: "reviewed".into(),
                label: "R17".into(),
                tree_sha256: Some(
                    "ed7b628a4eb0c194a0a44529c7edccc0be9a8d36fb4c39fc9513976cf3ca15ce".into(),
                ),
            }],
            change_explanation: Some("Helper default changed from empty to first_row.".into()),
            observations: vec![
                ObservationInput {
                    id: "O-17".into(),
                    summary: "Export wrote only the header.".into(),
                    evidence: Some(EvidenceArtifactInput {
                        role: "export-output".into(),
                        kind: ArtifactKind::DerivedOutput,
                        media_type: "text/csv".into(),
                        bytes: b"name\n".to_vec(),
                    }),
                    supports: vec!["check:zero-data-rows".into()],
                },
                ObservationInput {
                    id: "O-18".into(),
                    summary: "Helper source at R17.".into(),
                    evidence: Some(EvidenceArtifactInput {
                        role: "helper-source".into(),
                        kind: ArtifactKind::SourceText,
                        media_type: "text/plain".into(),
                        bytes: b"\n\n\n\n\n\n\nselection_default = empty\n".to_vec(),
                    }),
                    supports: vec!["check:helper-default".into()],
                },
            ],
            reason_codes: vec!["INPUT_CHANGED".into()],
            unresolved_questions: vec!["Does the new default still export zero rows?".into()],
            missing_support: vec!["No observation at the target basis.".into()],
        }
    }

    #[test]
    fn default_profile_withholds_source_text_and_unreviewed_rationale() {
        let preview = preview_disclosure(
            &fixture_case(),
            &DisclosureProfile::default(),
            &LocalRedactionContext::default(),
        );
        let reasons: Vec<_> = preview.omissions.iter().map(|o| o.reason).collect();
        assert_eq!(
            reasons,
            vec![
                OmissionReason::RationaleNotReviewed,
                OmissionReason::SourceText
            ]
        );
        assert_eq!(preview.objects.len(), 1);
        assert_eq!(
            preview.objects[0].bundle_path(),
            "objects/sha256/f80b1fa820d95a87cf48f78eb6c298b427fda46207f7b52eaff6fb8ab1590c64"
        );
        assert_eq!(
            preview.case.observations[1].evidence.reference,
            CaseReference::Omission("om-002".into())
        );
        assert!(preview
            .disabled_obligations()
            .contains(&"check:helper-default".to_string()));
    }

    #[test]
    fn sensitive_free_text_is_replaced_by_a_declared_omission() {
        let mut input = fixture_case();
        input.change_explanation = Some("Ran from /Users/someone/project with api_key=abc".into());
        input.decision.rationale = Some("Compared on host devbox".into());
        let profile = DisclosureProfile {
            rationale_reviewed: true,
            ..DisclosureProfile::default()
        };
        let redaction = LocalRedactionContext {
            local_usernames: vec!["devbox".into()],
            absolute_roots: Vec::new(),
        };
        let preview = preview_disclosure(&input, &profile, &redaction);
        let rendered = serde_json::to_string(&preview.case).unwrap();
        assert!(!rendered.contains("/Users/"));
        assert!(!rendered.contains("api_key"));
        assert!(!rendered.contains("devbox"));
        let reasons: Vec<_> = preview.omissions.iter().map(|o| o.reason).collect();
        assert!(reasons.contains(&OmissionReason::CredentialLike));
        assert!(reasons.contains(&OmissionReason::LocalUsername));
    }

    #[test]
    fn credential_artifacts_are_never_included_even_with_opt_ins() {
        let mut input = fixture_case();
        input.observations[0].evidence.as_mut().unwrap().kind = ArtifactKind::Credential;
        let profile = DisclosureProfile {
            include_source_text: true,
            include_raw_logs: true,
            include_prompts: true,
            include_recordings: true,
            include_provider_configuration: true,
            rationale_reviewed: true,
        };
        let preview = preview_disclosure(&input, &profile, &LocalRedactionContext::default());
        assert_eq!(preview.omissions[0].reason, OmissionReason::CredentialLike);
        assert_eq!(
            preview.objects.len(),
            1,
            "only the opted-in source text remains"
        );
    }

    #[test]
    fn missing_evidence_is_declared_and_preview_lists_omissions_before_writing() {
        let mut input = fixture_case();
        input.observations[0].evidence = None;
        let preview = preview_disclosure(
            &input,
            &DisclosureProfile::default(),
            &LocalRedactionContext::default(),
        );
        assert!(preview.objects.is_empty());
        assert!(preview
            .omissions
            .iter()
            .any(|o| o.reason == OmissionReason::NotRetained
                && o.disables.contains(&"check:O-17".to_string())));
        let lines = preview.preview_lines();
        assert_eq!(lines[2], "Omissions: 3");
        assert!(lines
            .iter()
            .any(|line| line.contains("om-002 observation:O-17.evidence withheld (not-retained)")));
        assert!(lines.last().unwrap().starts_with("Preview digest: sha256:"));
    }

    #[test]
    fn terminal_controls_in_recorded_text_become_inert() {
        let mut input = fixture_case();
        input.question = "zero rows?\u{1b}]8;;http://x\u{7}".into();
        let preview = preview_disclosure(
            &input,
            &DisclosureProfile::default(),
            &LocalRedactionContext::default(),
        );
        let DisclosedText::Text(question) = &preview.case.question else {
            panic!("question should be disclosed");
        };
        assert!(!question.chars().any(|ch| ch.is_control()));
    }

    #[test]
    fn preview_digest_changes_with_the_disclosure() {
        let input = fixture_case();
        let redaction = LocalRedactionContext::default();
        let default = preview_disclosure(&input, &DisclosureProfile::default(), &redaction);
        let again = preview_disclosure(&input, &DisclosureProfile::default(), &redaction);
        let reviewed = preview_disclosure(
            &input,
            &DisclosureProfile {
                rationale_reviewed: true,
                ..DisclosureProfile::default()
            },
            &redaction,
        );
        assert_eq!(default.preview_sha256(), again.preview_sha256());
        assert_ne!(default.preview_sha256(), reviewed.preview_sha256());
    }
}
