//! KZ-45: external observation identity never merges silently.
use crate::review_inputs::{
    is_placeholder_fingerprint, resolve_observation_identity, ByteRange, DigestRef,
    ExternalObservation, IdentityResolution, KeyField, RelationKind, MAX_COMPARED_OBSERVATIONS,
};

fn observation(delivery: &str, path: &str, start: u64, ordinal: u64) -> ExternalObservation {
    ExternalObservation {
        delivery: delivery.to_owned(),
        repository: "repo-a".to_owned(),
        engine: "scanner".to_owned(),
        rule: "rule-1".to_owned(),
        fingerprint: None,
        path: path.to_owned(),
        previous_path: None,
        range: Some(ByteRange {
            start,
            end: start + 10,
        }),
        ordinal: Some(ordinal),
        invocation: Some("run-1".to_owned()),
        output: Some(DigestRef::new("sha256.raw-bytes", "out-1")),
        derived_from_engine: None,
    }
}

fn resolve(observations: &[ExternalObservation]) -> IdentityResolution {
    resolve_observation_identity(observations).expect("resolve")
}

fn relations(resolution: &IdentityResolution) -> Vec<RelationKind> {
    let mut found = resolution
        .proposals
        .iter()
        .map(|proposal| proposal.relation)
        .collect::<Vec<_>>();
    found.sort();
    found.dedup();
    found
}

#[test]
fn one_emission_delivered_twice_is_one_occurrence_with_both_deliveries() {
    let resolution = resolve(&[
        observation("export-a", "src/a.rs", 10, 0),
        observation("export-b", "src/a.rs", 10, 0),
    ]);
    assert_eq!(resolution.occurrences.len(), 1);
    assert_eq!(
        resolution.occurrences[0].deliveries,
        vec!["export-a".to_owned(), "export-b".to_owned()]
    );
    assert!(resolution.proposals.is_empty());
}

#[test]
fn same_placeholder_in_two_matches_never_merges() {
    let mut first = observation("d-1", "src/a.rs", 10, 0);
    let mut second = observation("d-2", "src/a.rs", 50, 1);
    first.fingerprint = Some("0000".to_owned());
    second.fingerprint = Some("0000".to_owned());
    let resolution = resolve(&[first, second]);
    assert_eq!(resolution.occurrences.len(), 2);
    assert_eq!(
        relations(&resolution),
        vec![RelationKind::PlaceholderFingerprint]
    );
}

#[test]
fn file_rename_is_a_proposal_with_both_paths_kept() {
    let mut before = observation("d-1", "src/old.rs", 10, 0);
    let mut after = observation("d-2", "src/new.rs", 10, 0);
    after.previous_path = Some("src/old.rs".to_owned());
    after.invocation = Some("run-2".to_owned());
    before.fingerprint = Some("fp-7c1".to_owned());
    after.fingerprint = Some("fp-7c1".to_owned());
    let resolution = resolve(&[before, after]);
    assert_eq!(resolution.occurrences.len(), 2);
    assert_eq!(
        relations(&resolution),
        vec![
            RelationKind::SharedFingerprint,
            RelationKind::PossibleRename
        ]
    );
}

#[test]
fn changed_ordinal_is_a_separate_occurrence() {
    let resolution = resolve(&[
        observation("d-1", "src/a.rs", 10, 0),
        observation("d-2", "src/a.rs", 10, 3),
    ]);
    assert_eq!(resolution.occurrences.len(), 2);
    assert_eq!(relations(&resolution), vec![RelationKind::OrdinalChanged]);
}

#[test]
fn multi_engine_derivation_is_related_not_merged() {
    let base = observation("d-1", "src/a.rs", 10, 0);
    let mut derived = observation("d-2", "src/a.rs", 10, 0);
    derived.engine = "wrapper".to_owned();
    derived.derived_from_engine = Some("scanner".to_owned());
    let resolution = resolve(&[base, derived]);
    assert_eq!(resolution.occurrences.len(), 2);
    assert_eq!(
        relations(&resolution),
        vec![RelationKind::MultiEngineDerivation]
    );
}

#[test]
fn overlapping_or_missing_ranges_are_ambiguous_and_unbound() {
    let mut missing = observation("d-3", "src/a.rs", 0, 2);
    missing.range = None;
    let resolution = resolve(&[
        observation("d-1", "src/a.rs", 10, 0),
        observation("d-2", "src/a.rs", 15, 1),
        missing,
    ]);
    assert_eq!(resolution.occurrences.len(), 3);
    assert!(relations(&resolution).contains(&RelationKind::AmbiguousRange));
    let unbound = resolution
        .occurrences
        .iter()
        .find(|occurrence| occurrence.deliveries == vec!["d-3".to_owned()])
        .expect("d-3");
    assert_eq!(unbound.missing_key_fields, vec![KeyField::Range]);
    assert!(unbound.id.starts_with("unbound:"));
}

#[test]
fn incomplete_keys_never_merge_even_when_otherwise_equal() {
    let mut first = observation("d-1", "src/a.rs", 10, 0);
    let mut second = observation("d-2", "src/a.rs", 10, 0);
    first.invocation = None;
    second.invocation = None;
    let resolution = resolve(&[first, second]);
    assert_eq!(resolution.occurrences.len(), 2);
}

#[test]
fn reused_fingerprint_across_repositories_stays_separate() {
    let mut first = observation("d-1", "src/a.rs", 10, 0);
    let mut second = observation("d-2", "src/a.rs", 10, 0);
    second.repository = "repo-b".to_owned();
    first.fingerprint = Some("fp-shared".to_owned());
    second.fingerprint = Some("fp-shared".to_owned());
    let resolution = resolve(&[first, second]);
    assert_eq!(resolution.occurrences.len(), 2);
    assert_eq!(
        relations(&resolution),
        vec![RelationKind::CrossScopeFingerprint]
    );
    assert_eq!(resolution.occurrences[0].fingerprint_hints.len(), 1);
}

#[test]
fn resolution_is_independent_of_input_order() {
    let mut renamed = observation("d-4", "src/new.rs", 10, 0);
    renamed.previous_path = Some("src/a.rs".to_owned());
    let forward = [
        observation("d-1", "src/a.rs", 10, 0),
        observation("d-2", "src/a.rs", 15, 1),
        observation("d-3", "src/a.rs", 10, 0),
        renamed,
    ];
    let mut backward = forward.clone();
    backward.reverse();
    assert_eq!(resolve(&forward), resolve(&backward));
}

#[test]
fn placeholder_detection_is_conservative() {
    for value in [
        "",
        "  ",
        "0",
        "0000",
        "xxxxxx",
        "N/A",
        "None",
        "placeholder",
        "TODO",
    ] {
        assert!(is_placeholder_fingerprint(value), "{value:?}");
    }
    for value in ["fp-7c1", "a1b2c3", "00ff"] {
        assert!(!is_placeholder_fingerprint(value), "{value:?}");
    }
}

#[test]
fn oversized_inputs_mark_relation_detection_truncated() {
    let many = (0..=MAX_COMPARED_OBSERVATIONS as u64)
        .map(|index| observation(&format!("d-{index:04}"), "src/a.rs", index * 100, index))
        .collect::<Vec<_>>();
    let resolution = resolve(&many);
    assert!(resolution.truncated);
    assert_eq!(resolution.occurrences.len(), many.len());
}
