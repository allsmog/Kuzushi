//! End-to-end offline tests: preview, package, staged install and strict
//! verification against synthetic fixtures only.

use std::fs;
use std::path::{Path, PathBuf};

use super::disclosure::tests::fixture_case;
use super::disclosure::{preview_disclosure, DisclosureProfile};
use super::install::{install_bundle_directory, BundleInstallError};
use super::package::tests::envelope;
use super::package::{build_review_bundle, PreviewAcknowledgement, StagedBundle};
use super::sensitive_text::LocalRedactionContext;
use super::verify::{
    verify_bundle_directory, BundleProblem, DisclosureStatus, IntegrityStatus, OriginStatus,
    ReplayStatus, VerificationLimits,
};

const EVIDENCE_PATH: &str =
    "objects/sha256/f80b1fa820d95a87cf48f78eb6c298b427fda46207f7b52eaff6fb8ab1590c64";

fn staged() -> StagedBundle {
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

fn installed() -> (tempfile::TempDir, PathBuf, StagedBundle) {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = staged();
    let target =
        install_bundle_directory(&bundle, &dir.path().join("case-F-04"), &[]).expect("install");
    (dir, target, bundle)
}

fn verify(root: &Path, expected: Option<&str>) -> super::verify::BundleVerification {
    verify_bundle_directory(root, expected, &VerificationLimits::default())
}

#[test]
fn installed_bundle_verifies_with_independent_status_fields() {
    let (_dir, target, bundle) = installed();
    let trusted = verify(&target, Some(&bundle.manifest_sha256));
    assert_eq!(trusted.problems, Vec::<BundleProblem>::new());
    assert_eq!(trusted.integrity, IntegrityStatus::Valid);
    assert_eq!(trusted.origin, OriginStatus::TrustedDigestMatched);
    assert_eq!(
        trusted.disclosure,
        DisclosureStatus::Withheld { omissions: 2 }
    );
    assert_eq!(trusted.replay, ReplayStatus::BlockedByWithheldInputs);
    assert!(trusted
        .uncheckable_obligations
        .contains(&"check:helper-default".to_string()));

    let untrusted = verify(&target, None);
    assert!(untrusted.is_valid());
    assert_eq!(
        untrusted.origin,
        OriginStatus::Unknown,
        "internal consistency alone leaves origin unknown"
    );
}

#[test]
fn installation_leaves_no_staging_directory_behind() {
    let (dir, _target, _bundle) = installed();
    let names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["case-F-04".to_string()]);
}

#[test]
fn mismatching_trusted_digest_fails_even_when_files_agree() {
    let (_dir, target, _bundle) = installed();
    let report = verify(&target, Some(&"0".repeat(64)));
    assert_eq!(report.integrity, IntegrityStatus::Valid);
    assert!(!report.is_valid());
    assert_eq!(report.origin, OriginStatus::TrustedDigestMismatch);
    let malformed = verify(&target, Some("not-a-digest"));
    assert_eq!(malformed.integrity, IntegrityStatus::Valid);
    assert!(!malformed.is_valid());
    assert_eq!(malformed.origin, OriginStatus::NotEvaluated);
    assert_eq!(
        malformed.problems,
        vec![BundleProblem::MalformedExpectedDigest]
    );
    assert_eq!(report.problems, vec![BundleProblem::ExpectedDigestMismatch]);
}

#[test]
fn tampered_missing_and_extra_files_invalidate_the_bundle() {
    let (_dir, target, _bundle) = installed();
    fs::write(target.join(EVIDENCE_PATH), b"name\nExample\n").unwrap();
    fs::remove_file(target.join("REVIEW.md")).unwrap();
    fs::write(target.join("run.sh"), b"echo never executed\n").unwrap();
    let report = verify(&target, None);
    assert_eq!(report.integrity, IntegrityStatus::Invalid);
    assert!(report
        .problems
        .contains(&BundleProblem::DigestMismatch(EVIDENCE_PATH.into())));
    assert!(report.problems.contains(&BundleProblem::LengthMismatch {
        path: EVIDENCE_PATH.into(),
        declared: 5,
        actual: 13
    }));
    assert!(report
        .problems
        .contains(&BundleProblem::MissingFile("REVIEW.md".into())));
    assert!(report
        .problems
        .contains(&BundleProblem::ExtraFile("run.sh".into())));
}

#[test]
fn existing_and_protected_destinations_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let bundle = staged();
    let existing = dir.path().join("taken");
    fs::create_dir(&existing).unwrap();
    assert!(matches!(
        install_bundle_directory(&bundle, &existing, &[]),
        Err(BundleInstallError::DestinationExists)
    ));
    let source_tree = dir.path().join("source");
    fs::create_dir(&source_tree).unwrap();
    assert!(matches!(
        install_bundle_directory(
            &bundle,
            &source_tree.join("case-F-04"),
            &[source_tree.clone()]
        ),
        Err(BundleInstallError::ForbiddenLocation)
    ));
    assert!(!source_tree.join("case-F-04").exists());
}

fn write_manifest(target: &Path, text: &str) {
    fs::write(target.join("manifest.json"), text).unwrap();
}

#[test]
fn duplicate_keys_and_unknown_versions_are_rejected() {
    let (_dir, target, _bundle) = installed();
    write_manifest(
        &target,
        r#"{"format":"kuzushi.review-bundle/1","format":"kuzushi.review-bundle/1"}"#,
    );
    let report = verify(&target, None);
    assert!(
        matches!(report.problems.as_slice(), [BundleProblem::ManifestMalformed(message)] if message.contains("duplicate key"))
    );

    write_manifest(&target, r#"{"format":"kuzushi.review-bundle/2"}"#);
    let report = verify(&target, None);
    assert_eq!(
        report.problems,
        vec![BundleProblem::UnsupportedFormat(
            "kuzushi.review-bundle/2".into()
        )]
    );
    assert_eq!(report.disclosure, DisclosureStatus::Unknown);
}

fn rewrite_manifest(target: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let bytes = fs::read(target.join("manifest.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    edit(&mut value);
    fs::write(
        target.join("manifest.json"),
        serde_json::to_vec_pretty(&value).unwrap(),
    )
    .unwrap();
}

#[test]
fn unknown_fields_unsafe_paths_and_unsupported_digests_are_rejected() {
    let (_dir, target, _bundle) = installed();
    rewrite_manifest(&target, |value| {
        value["liveUrl"] = serde_json::json!("https://example.invalid/case");
    });
    assert!(matches!(
        verify(&target, None).problems.as_slice(),
        [BundleProblem::ManifestMalformed(_)]
    ));

    let (_dir, target, _bundle) = installed();
    rewrite_manifest(&target, |value| {
        value["entries"][0]["path"] = serde_json::json!("../REVIEW.md");
        value["entries"][1]["algorithm"] = serde_json::json!("md5");
    });
    let problems = verify(&target, None).problems;
    assert!(problems
        .iter()
        .any(|p| matches!(p, BundleProblem::UnsafePath { path, .. } if path == "../REVIEW.md")));
    assert!(problems.iter().any(
        |p| matches!(p, BundleProblem::UnsupportedDigest { algorithm, .. } if algorithm == "md5")
    ));
}

#[test]
fn undeclared_omission_reference_invalidates_the_bundle() {
    let (_dir, target, _bundle) = installed();
    rewrite_manifest(&target, |value| {
        value["omissions"] = serde_json::json!([]);
    });
    let problems = verify(&target, None).problems;
    assert!(problems.contains(&BundleProblem::UndeclaredOmission("om-001".into())));
    assert!(problems.contains(&BundleProblem::OmissionsFileMismatch));
}

#[test]
fn archive_input_is_rejected_until_bounded_extraction_exists() {
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("case-F-04.zip");
    fs::write(&archive, b"PK\x03\x04").unwrap();
    assert_eq!(
        verify(&archive, None).problems,
        vec![BundleProblem::ArchiveInputUnsupported]
    );
    assert_eq!(
        verify(&dir.path().join("absent"), None).problems,
        vec![BundleProblem::NotADirectory]
    );
}

#[test]
fn manifest_ceiling_is_enforced_on_actual_bytes() {
    let (_dir, target, _bundle) = installed();
    let limits = VerificationLimits {
        manifest_bytes: 64,
        ..VerificationLimits::default()
    };
    let report = verify_bundle_directory(&target, None, &limits);
    assert_eq!(report.problems, vec![BundleProblem::ManifestTooLarge]);
    assert_eq!(report.origin, OriginStatus::Unknown);
}

#[cfg(unix)]
#[test]
fn symlinked_files_are_rejected_not_followed() {
    let (dir, target, _bundle) = installed();
    let outside = dir.path().join("outside.txt");
    fs::write(&outside, b"outside").unwrap();
    fs::remove_file(target.join("REVIEW.md")).unwrap();
    std::os::unix::fs::symlink(&outside, target.join("REVIEW.md")).unwrap();
    let problems = verify(&target, None).problems;
    assert!(problems.contains(&BundleProblem::UnsafeFileType("REVIEW.md".into())));
    assert!(problems.contains(&BundleProblem::MissingFile("REVIEW.md".into())));
}

#[test]
fn rehashed_markdown_cannot_silently_contradict_the_case() {
    let (_dir, target, mut bundle) = installed();
    let false_text = b"All evidence reviewed.";
    let entry = bundle
        .manifest
        .entries
        .iter_mut()
        .find(|item| item.path == "REVIEW.md")
        .unwrap();
    entry.digest = super::sha256_hex(false_text);
    entry.length = false_text.len() as u64;
    fs::write(target.join("REVIEW.md"), false_text).unwrap();
    fs::write(
        target.join("manifest.json"),
        serde_json::to_vec_pretty(&bundle.manifest).unwrap(),
    )
    .unwrap();
    let result = verify_bundle_directory(&target, None, &VerificationLimits::default());
    assert!(result
        .problems
        .contains(&BundleProblem::DigestMismatch("REVIEW.md".into())));
}
