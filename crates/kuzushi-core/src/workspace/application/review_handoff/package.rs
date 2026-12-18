//! Task 27: deterministic in-memory `kuzushi.review-bundle/1` package.
//!
//! The package is derived only from an acknowledged `DisclosurePreview`, so
//! nothing reaches a bundle that the operator has not seen. Entries are sorted
//! by path, each carries a typed role, media type, length and SHA-256 of raw
//! bytes, and the manifest digest is returned beside (never inside) the
//! manifest.

use serde::{Deserialize, Serialize};

use super::digest::{sha256_hex, SHA256_ALGORITHM};
use super::disclosure::{CaseReference, DisclosedCase, DisclosedText, DisclosurePreview, Omission};
use super::sensitive_text::inert_text;

pub const REVIEW_BUNDLE_FORMAT: &str = "kuzushi.review-bundle/1";
pub const CASE_CORE_DOMAIN: &str = "kuzushi.review-case/1";
pub const MANIFEST_PATH: &str = "manifest.json";
pub const CASE_PATH: &str = "case.json";
pub const REVIEW_TEXT_PATH: &str = "REVIEW.md";
pub const OMISSIONS_PATH: &str = "omissions.json";

/// Typed role of a bundle entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryRole {
    Case,
    ReviewText,
    Omissions,
    Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestEntry {
    pub path: String,
    pub role: EntryRole,
    pub media_type: String,
    pub length: u64,
    pub algorithm: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CaseCoreDigest {
    pub domain: String,
    pub algorithm: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevisionBinding {
    pub role: String,
    pub revision: String,
}

/// Envelope of a review bundle. Unknown fields are rejected on read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BundleManifest {
    pub format: String,
    pub case_core: CaseCoreDigest,
    pub view_schema: String,
    pub policy_version: String,
    pub workspace_id: String,
    pub revision_bindings: Vec<RevisionBinding>,
    pub disclosure_profile: String,
    pub time_basis: String,
    pub entries: Vec<ManifestEntry>,
    pub omissions: Vec<Omission>,
}

/// Envelope facts supplied by the caller from the frozen read token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandoffEnvelopeInput {
    /// Pseudonymous workspace ID. Never a path or a username.
    pub workspace_pseudonym: String,
    pub view_schema: String,
    pub policy_version: String,
    pub revision_bindings: Vec<RevisionBinding>,
    /// Declared time basis, for example the recorded decision instant.
    pub time_basis: String,
}

/// Proof that the operator saw this exact preview before writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewAcknowledgement {
    pub preview_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// A complete package held in memory, ready for staged installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedBundle {
    pub manifest: BundleManifest,
    /// Every file including `manifest.json`, sorted by path.
    pub files: Vec<BundleFile>,
    /// SHA-256 of the `manifest.json` bytes, to send by a trusted route.
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleBuildError {
    #[error("the preview acknowledgement does not match the current disclosure preview")]
    PreviewNotAcknowledged,
    #[error("envelope field `{0}` is empty")]
    EmptyEnvelopeField(&'static str),
    #[error("envelope field `{0}` looks like a path, username or sensitive value")]
    SensitiveEnvelopeField(&'static str),
    #[error("serialization failed: {0}")]
    Serialization(String),
}

/// Build the bundle from an acknowledged preview. Pure: no IO.
pub fn build_review_bundle(
    preview: &DisclosurePreview,
    envelope: &HandoffEnvelopeInput,
    acknowledgement: &PreviewAcknowledgement,
) -> Result<StagedBundle, BundleBuildError> {
    if acknowledgement.preview_sha256 != preview.preview_sha256() {
        return Err(BundleBuildError::PreviewNotAcknowledged);
    }
    validate_envelope(envelope)?;
    let case_bytes = pretty_json(&preview.case)?;
    let omissions_bytes = pretty_json(&preview.omissions)?;
    let review_bytes = render_review_markdown(&preview.case, &preview.omissions).into_bytes();
    let mut files = vec![
        BundleFile {
            path: CASE_PATH.into(),
            bytes: case_bytes,
        },
        BundleFile {
            path: OMISSIONS_PATH.into(),
            bytes: omissions_bytes,
        },
        BundleFile {
            path: REVIEW_TEXT_PATH.into(),
            bytes: review_bytes,
        },
    ];
    files.extend(preview.objects.iter().map(|object| BundleFile {
        path: object.bundle_path(),
        bytes: object.bytes.clone(),
    }));
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let manifest = manifest_for(preview, envelope, &files);
    let manifest_bytes = pretty_json(&manifest)?;
    let manifest_sha256 = sha256_hex(&manifest_bytes);
    files.push(BundleFile {
        path: MANIFEST_PATH.into(),
        bytes: manifest_bytes,
    });
    files.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(StagedBundle {
        manifest,
        files,
        manifest_sha256,
    })
}

fn validate_envelope(envelope: &HandoffEnvelopeInput) -> Result<(), BundleBuildError> {
    let fields = [
        ("workspaceId", envelope.workspace_pseudonym.as_str()),
        ("viewSchema", envelope.view_schema.as_str()),
        ("policyVersion", envelope.policy_version.as_str()),
        ("timeBasis", envelope.time_basis.as_str()),
    ];
    for (name, value) in fields {
        if value.trim().is_empty() {
            return Err(BundleBuildError::EmptyEnvelopeField(name));
        }
    }
    if !is_pseudonym(&envelope.workspace_pseudonym) {
        return Err(BundleBuildError::SensitiveEnvelopeField("workspaceId"));
    }
    Ok(())
}

fn is_pseudonym(value: &str) -> bool {
    value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
}

fn manifest_for(
    preview: &DisclosurePreview,
    envelope: &HandoffEnvelopeInput,
    files: &[BundleFile],
) -> BundleManifest {
    let case_digest = files
        .iter()
        .find(|file| file.path == CASE_PATH)
        .map(|file| sha256_hex(&file.bytes))
        .unwrap_or_default();
    BundleManifest {
        format: REVIEW_BUNDLE_FORMAT.into(),
        case_core: CaseCoreDigest {
            domain: CASE_CORE_DOMAIN.into(),
            algorithm: SHA256_ALGORITHM.into(),
            digest: case_digest,
        },
        view_schema: inert_text(&envelope.view_schema),
        policy_version: inert_text(&envelope.policy_version),
        workspace_id: envelope.workspace_pseudonym.clone(),
        revision_bindings: envelope.revision_bindings.clone(),
        disclosure_profile: preview.profile.label(),
        time_basis: inert_text(&envelope.time_basis),
        entries: files.iter().map(|file| entry_for(preview, file)).collect(),
        omissions: preview.omissions.clone(),
    }
}

fn entry_for(preview: &DisclosurePreview, file: &BundleFile) -> ManifestEntry {
    let (role, media_type) = match file.path.as_str() {
        CASE_PATH => (EntryRole::Case, "application/json".to_string()),
        OMISSIONS_PATH => (EntryRole::Omissions, "application/json".to_string()),
        REVIEW_TEXT_PATH => (
            EntryRole::ReviewText,
            "text/markdown; charset=utf-8".to_string(),
        ),
        path => (EntryRole::Evidence, evidence_media_type(preview, path)),
    };
    ManifestEntry {
        path: file.path.clone(),
        role,
        media_type,
        length: file.bytes.len() as u64,
        algorithm: SHA256_ALGORITHM.into(),
        digest: sha256_hex(&file.bytes),
    }
}

fn evidence_media_type(preview: &DisclosurePreview, path: &str) -> String {
    preview
        .objects
        .iter()
        .find(|object| object.bundle_path() == path)
        .map(|object| inert_text(&object.media_type))
        .unwrap_or_else(|| "application/octet-stream".to_string())
}

fn pretty_json<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, BundleBuildError> {
    let mut bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| BundleBuildError::Serialization(error.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Human-readable explanation derived from the same disclosed projection as
/// `case.json`. Markup characters are escaped so recorded text stays inert.
pub fn render_review_markdown(case: &DisclosedCase, omissions: &[Omission]) -> String {
    let mut lines = vec![
        format!("# Review handoff {}", markdown_inert(&case.case_label)),
        String::new(),
        format!("Question: {}", text_line(&case.question)),
        format!("Scope: {}", text_line(&case.scope)),
        format!(
            "Historical decision: {} {} on basis {}",
            markdown_inert(&case.decision.id),
            markdown_inert(&case.decision.verdict),
            markdown_inert(&case.decision.basis_label)
        ),
        format!(
            "Rationale: {}",
            optional_text_line(case.decision.rationale.as_ref())
        ),
        format!(
            "Change explanation: {}",
            optional_text_line(case.change_explanation.as_ref())
        ),
        String::new(),
    ];
    lines.extend(section(
        "Source bases",
        case.source_bases.iter().map(|basis| {
            let digest = basis.tree_sha256.as_deref().unwrap_or("not recorded");
            format!(
                "{} {} tree sha256 {}",
                markdown_inert(&basis.role),
                markdown_inert(&basis.label),
                markdown_inert(digest)
            )
        }),
    ));
    lines.extend(section(
        "Observations",
        case.observations.iter().map(|observation| {
            format!(
                "{}: {} (evidence: {})",
                markdown_inert(&observation.id),
                text_line(&observation.summary),
                reference_line(&observation.evidence.reference)
            )
        }),
    ));
    lines.extend(section(
        "Reason codes",
        case.reason_codes.iter().map(|code| markdown_inert(code)),
    ));
    lines.extend(section(
        "Unresolved questions",
        case.unresolved_questions.iter().map(text_line),
    ));
    lines.extend(section(
        "Missing support",
        case.missing_support.iter().map(text_line),
    ));
    lines.extend(section(
        "Omissions",
        omissions.iter().map(omission_markdown),
    ));
    lines.extend(section(
        "Limitations",
        case.limitations.iter().map(|text| markdown_inert(text)),
    ));
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

fn section(title: &str, items: impl Iterator<Item = String>) -> Vec<String> {
    let mut lines = vec![format!("## {title}"), String::new()];
    let before = lines.len();
    lines.extend(items.map(|item| format!("- {item}")));
    if lines.len() == before {
        lines.push("- none".to_string());
    }
    lines.push(String::new());
    lines
}

fn omission_markdown(omission: &Omission) -> String {
    let reason = serde_json::to_value(omission.reason)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default();
    let disables = if omission.disables.is_empty() {
        "nothing declared".to_string()
    } else {
        omission.disables.join(", ")
    };
    markdown_inert(&format!(
        "{} {} withheld ({reason}); disables {disables}",
        omission.id, omission.subject
    ))
}

fn text_line(text: &DisclosedText) -> String {
    match text {
        DisclosedText::Text(value) => markdown_inert(value),
        DisclosedText::Withheld { reference } => {
            format!("[withheld: {}]", reference_line(reference))
        }
    }
}

fn optional_text_line(text: Option<&DisclosedText>) -> String {
    text.map(text_line)
        .unwrap_or_else(|| "not recorded".to_string())
}

fn reference_line(reference: &CaseReference) -> String {
    match reference {
        CaseReference::Object(path) => markdown_inert(path),
        CaseReference::Omission(id) => format!("omission {}", markdown_inert(id)),
    }
}

/// Escape characters that Markdown or HTML renderers would interpret, and
/// flatten newlines so recorded text cannot open new block structures.
pub fn markdown_inert(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in inert_text(text).chars() {
        match ch {
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '&' => escaped.push_str("&amp;"),
            '\n' | '\t' => escaped.push(' '),
            '\\' | '`' | '*' | '_' | '[' | ']' | '#' | '|' | '!' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::disclosure::tests::fixture_case;
    use super::super::disclosure::{preview_disclosure, DisclosureProfile};
    use super::super::sensitive_text::LocalRedactionContext;
    use super::*;

    pub(in super::super) fn envelope() -> HandoffEnvelopeInput {
        HandoffEnvelopeInput {
            workspace_pseudonym: "ws-7f3a".into(),
            view_schema: "kuzushi.review-view/1".into(),
            policy_version: "assessment-policy/1".into(),
            revision_bindings: vec![RevisionBinding {
                role: "reviewed".into(),
                revision: "R17".into(),
            }],
            time_basis: "decision-recorded:2026-11-02T10:00:00Z".into(),
        }
    }

    fn bundle() -> StagedBundle {
        let preview = preview_disclosure(
            &fixture_case(),
            &DisclosureProfile::default(),
            &LocalRedactionContext::default(),
        );
        let ack = PreviewAcknowledgement {
            preview_sha256: preview.preview_sha256(),
        };
        build_review_bundle(&preview, &envelope(), &ack).expect("bundle")
    }

    #[test]
    fn build_requires_the_exact_previewed_disclosure() {
        let preview = preview_disclosure(
            &fixture_case(),
            &DisclosureProfile::default(),
            &LocalRedactionContext::default(),
        );
        let stale = PreviewAcknowledgement {
            preview_sha256: "0".repeat(64),
        };
        assert_eq!(
            build_review_bundle(&preview, &envelope(), &stale),
            Err(BundleBuildError::PreviewNotAcknowledged)
        );
    }

    #[test]
    fn bundle_is_deterministic_sorted_and_typed() {
        let first = bundle();
        assert_eq!(first, bundle());
        let paths: Vec<_> = first.files.iter().map(|file| file.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "REVIEW.md",
                "case.json",
                "manifest.json",
                "objects/sha256/f80b1fa820d95a87cf48f78eb6c298b427fda46207f7b52eaff6fb8ab1590c64",
                "omissions.json",
            ]
        );
        let entries = &first.manifest.entries;
        assert!(entries.iter().all(|entry| entry.path != MANIFEST_PATH));
        assert!(entries.windows(2).all(|pair| pair[0].path < pair[1].path));
        let evidence = entries
            .iter()
            .find(|entry| entry.role == EntryRole::Evidence)
            .unwrap();
        assert_eq!(evidence.length, 5);
        assert_eq!(evidence.media_type, "text/csv");
        let manifest_file = first
            .files
            .iter()
            .find(|file| file.path == MANIFEST_PATH)
            .unwrap();
        assert_eq!(sha256_hex(&manifest_file.bytes), first.manifest_sha256);
        assert!(!String::from_utf8_lossy(&manifest_file.bytes).contains(&first.manifest_sha256));
    }

    #[test]
    fn case_core_digest_binds_case_json() {
        let staged = bundle();
        let case = staged
            .files
            .iter()
            .find(|file| file.path == CASE_PATH)
            .unwrap();
        assert_eq!(staged.manifest.case_core.digest, sha256_hex(&case.bytes));
        assert_eq!(staged.manifest.case_core.domain, CASE_CORE_DOMAIN);
        assert_eq!(staged.manifest.format, REVIEW_BUNDLE_FORMAT);
        assert_eq!(staged.manifest.disclosure_profile, "default");
    }

    #[test]
    fn workspace_id_must_be_a_pseudonym() {
        let preview = preview_disclosure(
            &fixture_case(),
            &DisclosureProfile::default(),
            &LocalRedactionContext::default(),
        );
        let ack = PreviewAcknowledgement {
            preview_sha256: preview.preview_sha256(),
        };
        let mut leaky = envelope();
        leaky.workspace_pseudonym = "/home/someone/project".into();
        assert_eq!(
            build_review_bundle(&preview, &leaky, &ack),
            Err(BundleBuildError::SensitiveEnvelopeField("workspaceId"))
        );
    }

    #[test]
    fn review_markdown_is_inert_and_lists_omissions() {
        let mut input = fixture_case();
        input.question =
            "<script>alert(1)</script> [link](http://example.invalid)\n# heading".into();
        let preview = preview_disclosure(
            &input,
            &DisclosureProfile::default(),
            &LocalRedactionContext::default(),
        );
        let text = render_review_markdown(&preview.case, &preview.omissions);
        assert!(!text.contains("<script>"));
        assert!(text.contains("&lt;script&gt;"));
        assert!(text.contains("\\[link\\]"));
        assert!(!text.contains("\n# heading"));
        assert!(text.contains("om-001 decision.rationale withheld (rationale-not-reviewed)"));
        assert!(text.contains("[withheld: omission om-001]"));
    }
}
