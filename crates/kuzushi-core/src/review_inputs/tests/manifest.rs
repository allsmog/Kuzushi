//! KZ-20: reproducible input manifests and canonical digests.
use super::fixtures::{digest, entry, manifest, rule, strings};
use crate::findings::assess_case::{
    assess_case, Alignment, CaseFacts, CasePolicy, InputStatus, RecordedSourceStatus,
    TargetComparison,
};
use crate::review_inputs::{
    canonical_json, compare_manifests, domain_digest, manifest_digest, manifest_gaps,
    validate_manifest, CanonicalError, DigestRef, InputManifest, InputRole, ManifestField,
    ManifestIssue, Recorded,
};
use serde_json::json;

fn alignment_of(target: TargetComparison) -> Alignment {
    let facts = CaseFacts {
        decision: None,
        recorded_source: RecordedSourceStatus::NoDecision,
        target,
        checkout: TargetComparison::NotRequested,
        question: None,
        evidence: Vec::new(),
    };
    assess_case(&facts, &CasePolicy::v1()).alignment
}

fn statuses(comparison: &TargetComparison) -> Vec<(String, InputStatus)> {
    let TargetComparison::Compared(compared) = comparison else {
        return Vec::new();
    };
    compared
        .inputs
        .iter()
        .map(|input| (input.input.clone(), input.status))
        .collect()
}

fn reviewed() -> InputManifest {
    manifest(
        "snapshot-r17",
        vec![
            entry("src/query.rs", InputRole::Source, "aa"),
            entry("src/helper.rs", InputRole::Helper, "bb"),
            entry("config/app.toml", InputRole::Config, "cc"),
            rule("rule:row-count", "dd", "1.2.0"),
            entry("README.md", InputRole::Context, "ee"),
        ],
    )
}

const REQUIRED: &[&str] = &[
    "config/app.toml",
    "rule:row-count",
    "src/helper.rs",
    "src/query.rs",
];

#[test]
fn manifest_wire_format_round_trips_and_rejects_unknown_keys() {
    let wire = serde_json::to_value(reviewed()).expect("serialize");
    assert_eq!(wire["inclusionPolicy"]["state"], "present");
    assert_eq!(wire["entries"][3]["version"]["value"], "1.2.0");
    let back: InputManifest = serde_json::from_value(wire.clone()).expect("deserialize");
    assert_eq!(back, reviewed());
    let mut extra = wire;
    extra["surprise"] = json!(true);
    assert!(serde_json::from_value::<InputManifest>(extra).is_err());
}

#[test]
fn canonical_json_sorts_keys_and_preserves_array_order() {
    let value = json!({"b": 1, "a": [true, null, "x\n"]});
    assert_eq!(
        canonical_json(&value).expect("canonical"),
        r#"{"a":[true,null,"x\n"],"b":1}"#
    );
}

#[test]
fn canonical_json_orders_keys_by_utf16_code_units() {
    let value = json!({"\u{e000}": 1, "\u{1f600}": 2});
    let text = canonical_json(&value).expect("canonical");
    assert!(text.find('\u{1f600}') < text.find('\u{e000}'), "{text}");
}

#[test]
fn canonical_json_rejects_floats_and_unsafe_integers() {
    assert!(matches!(
        canonical_json(&json!({"x": 1.5})),
        Err(CanonicalError::UnsafeNumber(_))
    ));
    assert!(matches!(
        canonical_json(&json!(9_007_199_254_740_992_u64)),
        Err(CanonicalError::UnsafeNumber(_))
    ));
    assert!(canonical_json(&json!(9_007_199_254_740_991_u64)).is_ok());
}

#[test]
fn domain_digest_is_separated_by_domain() {
    let one = domain_digest("kuzushi.a/1", &json!({"k": "v"})).expect("digest");
    let two = domain_digest("kuzushi.b/1", &json!({"k": "v"})).expect("digest");
    assert_eq!(one.value.len(), 64);
    assert_ne!(one.value, two.value);
    assert!(!one.comparable_with(&two));
}

#[test]
fn manifest_digest_ignores_entry_order_but_not_values_or_absence() {
    let base = reviewed();
    let mut reordered = base.clone();
    reordered.entries.reverse();
    let digest_of = |m| manifest_digest(m).expect("digest");
    assert_eq!(digest_of(&base), digest_of(&reordered));
    let mut changed = base.clone();
    changed.entries[1].digest = digest("b2");
    assert_ne!(digest_of(&base), digest_of(&changed));
    let mut not_recorded = base.clone();
    not_recorded.context_version = Recorded::NotRecorded;
    let mut missing = base.clone();
    missing.context_version = Recorded::Missing;
    assert_ne!(digest_of(&not_recorded), digest_of(&missing));
}

#[test]
fn validation_names_unsafe_locators_duplicates_and_malformed_digests() {
    let mut bad = reviewed();
    bad.schema = "other/1".to_owned();
    bad.entries
        .push(entry("src/query.rs", InputRole::Source, "zz"));
    for (key, locator) in [("a", "../x"), ("b", "/abs"), ("c", "a\\b"), ("d", "C:/x")] {
        let mut unsafe_entry = entry(key, InputRole::Source, "11");
        unsafe_entry.locator = Some(locator.to_owned());
        bad.entries.push(unsafe_entry);
    }
    let mut malformed = entry("e", InputRole::Source, "11");
    malformed.digest = Recorded::Present(DigestRef::new("", "11"));
    bad.entries.push(malformed);
    let issues = validate_manifest(&bad);
    assert!(issues.contains(&ManifestIssue::UnsupportedSchema("other/1".to_owned())));
    assert!(issues.contains(&ManifestIssue::DuplicateKey("src/query.rs".to_owned())));
    for key in ["a", "b", "c", "d"] {
        assert!(
            issues.contains(&ManifestIssue::UnsafeLocator(key.to_owned())),
            "{key}"
        );
    }
    assert!(issues.contains(&ManifestIssue::MalformedDigest("e".to_owned())));
    assert!(validate_manifest(&reviewed()).is_empty());
}

#[test]
fn gaps_keep_missing_policy_capture_and_rule_versions_visible() {
    let mut partial = reviewed();
    partial.inclusion_policy = Recorded::Missing;
    partial.dirty = None;
    partial.entries[0].digest = Recorded::Withheld;
    partial.entries[3].version = Recorded::NotRecorded;
    let gaps = manifest_gaps(&partial)
        .into_iter()
        .map(|gap| (gap.subject, gap.field, gap.state))
        .collect::<Vec<_>>();
    assert!(gaps.contains(&("manifest".into(), ManifestField::InclusionPolicy, "missing")));
    assert!(gaps.contains(&("manifest".into(), ManifestField::Dirty, "not_recorded")));
    assert!(gaps.contains(&("src/query.rs".into(), ManifestField::Digest, "withheld")));
    assert!(gaps.contains(&(
        "rule:row-count".into(),
        ManifestField::Version,
        "not_recorded"
    )));
    assert!(
        !gaps.iter().any(|gap| gap.0 == "src/helper.rs"),
        "a source entry has no version to report: {gaps:?}"
    );
}

#[test]
fn identical_clean_manifests_align_exactly() {
    let comparison = compare_manifests(&reviewed(), &reviewed(), &strings(REQUIRED));
    assert!(statuses(&comparison)
        .iter()
        .all(|(_, s)| *s == InputStatus::Matched));
    assert_eq!(alignment_of(comparison), Alignment::ExactInDeclaredScope);
}

#[test]
fn helper_edit_is_changed_and_outranks_unknown_inputs() {
    let mut target = reviewed();
    target.basis = "snapshot-r18".to_owned();
    target.entries[1].digest = digest("b2");
    target.entries[2].digest = Recorded::Missing;
    let comparison = compare_manifests(&reviewed(), &target, &strings(REQUIRED));
    let found = statuses(&comparison);
    assert!(found.contains(&("src/helper.rs".to_owned(), InputStatus::Changed)));
    assert!(found.contains(&("config/app.toml".to_owned(), InputStatus::Missing)));
    assert_eq!(alignment_of(comparison), Alignment::Changed);
}

#[test]
fn missing_capture_is_never_reconstructed() {
    let mut target = reviewed();
    target.entries[0].digest = Recorded::Missing;
    let comparison = compare_manifests(&reviewed(), &target, &strings(REQUIRED));
    assert!(statuses(&comparison).contains(&("src/query.rs".to_owned(), InputStatus::Missing)));
    assert_eq!(alignment_of(comparison), Alignment::Unknown);
}

#[test]
fn absence_exclusion_withholding_and_domains_are_classified_separately() {
    let mut before = reviewed();
    let mut after = reviewed();
    before.entries[0].digest = Recorded::Absent;
    after.entries[0].digest = Recorded::Absent;
    before.entries[1].digest = Recorded::Excluded;
    after.entries[1].digest = Recorded::Excluded;
    after.entries[2].digest = Recorded::Withheld;
    after.entries[3].digest = Recorded::Present(DigestRef::new("git.blob-sha1", "dd"));
    let found = statuses(&compare_manifests(&before, &after, &strings(REQUIRED)));
    assert!(found.contains(&("src/query.rs".to_owned(), InputStatus::Matched)));
    assert!(found.contains(&("src/helper.rs".to_owned(), InputStatus::Excluded)));
    assert!(found.contains(&("config/app.toml".to_owned(), InputStatus::Incomparable)));
    assert!(found.contains(&("rule:row-count".to_owned(), InputStatus::Incomparable)));
}

#[test]
fn rule_versions_must_be_recorded_and_equal() {
    let mut bumped = reviewed();
    bumped.entries[3].version = Recorded::Present("1.3.0".to_owned());
    let mut unrecorded = reviewed();
    unrecorded.entries[3].version = Recorded::NotRecorded;
    let key = ("rule:row-count".to_owned(), InputStatus::Changed);
    assert!(statuses(&compare_manifests(&reviewed(), &bumped, &strings(REQUIRED))).contains(&key));
    let key = ("rule:row-count".to_owned(), InputStatus::Missing);
    assert!(statuses(&compare_manifests(
        &reviewed(),
        &unrecorded,
        &strings(REQUIRED)
    ))
    .contains(&key));
}

#[test]
fn undeclared_or_context_changes_need_scope_confirmation() {
    let mut docs = reviewed();
    docs.entries[4].digest = digest("e2");
    assert_eq!(
        alignment_of(compare_manifests(&reviewed(), &docs, &strings(REQUIRED))),
        Alignment::ConfirmScope
    );
    let mut context = reviewed();
    context.context_version = Recorded::Present("context/2".to_owned());
    assert_eq!(
        alignment_of(compare_manifests(&reviewed(), &context, &strings(REQUIRED))),
        Alignment::ConfirmScope
    );
}

#[test]
fn duplicate_target_keys_compare_as_missing_and_no_requirements_is_unknown() {
    let mut duplicated = reviewed();
    duplicated
        .entries
        .push(entry("src/query.rs", InputRole::Source, "aa"));
    let comparison = compare_manifests(&reviewed(), &duplicated, &strings(REQUIRED));
    assert!(statuses(&comparison).contains(&("src/query.rs".to_owned(), InputStatus::Missing)));
    assert_eq!(
        alignment_of(compare_manifests(&reviewed(), &reviewed(), &[])),
        Alignment::Unknown
    );
}
