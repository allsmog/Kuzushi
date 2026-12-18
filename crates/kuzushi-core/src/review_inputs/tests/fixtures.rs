//! Benign synthetic builders shared by the review-inputs tests.
use crate::review_inputs::{
    DeclarationSource, DigestRef, ExpectedPresence, InputManifest, InputRole, ManifestEntry,
    Recorded, RequiredEvidence, Requirement, ReviewQuestion, INPUT_MANIFEST_SCHEMA,
};

pub fn digest(value: &str) -> Recorded<DigestRef> {
    Recorded::Present(DigestRef::new("sha256.raw-bytes", value))
}

pub fn entry(key: &str, role: InputRole, value: &str) -> ManifestEntry {
    ManifestEntry {
        key: key.to_owned(),
        role,
        locator: Some(key.to_owned()),
        digest: digest(value),
        version: Recorded::NotRecorded,
    }
}

pub fn rule(key: &str, value: &str, version: &str) -> ManifestEntry {
    ManifestEntry {
        key: key.to_owned(),
        role: InputRole::Rule,
        locator: None,
        digest: digest(value),
        version: Recorded::Present(version.to_owned()),
    }
}

pub fn manifest(basis: &str, entries: Vec<ManifestEntry>) -> InputManifest {
    InputManifest {
        schema: INPUT_MANIFEST_SCHEMA.to_owned(),
        basis: basis.to_owned(),
        inclusion_policy: Recorded::Present("policy/1".to_owned()),
        context_version: Recorded::Present("context/1".to_owned()),
        dirty: Some(false),
        entries,
    }
}

pub fn requirement(input: &str, role: InputRole, helper: Option<&str>) -> Requirement {
    Requirement {
        input: input.to_owned(),
        role,
        expected: ExpectedPresence::Present,
        evidence: RequiredEvidence::Measurement,
        declared_by: DeclarationSource {
            file: "review/questions.json".to_owned(),
            line: Some(7),
            cited_helper: helper.map(str::to_owned),
        },
    }
}

pub fn question(
    id: &str,
    component: Option<&str>,
    owner: Option<&str>,
    requirements: Option<Vec<Requirement>>,
) -> ReviewQuestion {
    ReviewQuestion {
        id: id.to_owned(),
        objective: format!("objective for {id}"),
        component: component.map(str::to_owned),
        owner: owner.map(str::to_owned),
        finding: None,
        requirements,
    }
}

pub fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}
