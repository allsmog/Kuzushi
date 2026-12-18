//! Task 28: strict offline reader for `kuzushi.review-bundle/1` directories.
//!
//! The verifier reads bytes only. It never executes bundled content, opens
//! plugins, calls a provider, resolves URLs or imports a decision. It reports
//! integrity, origin, disclosure and replay as independent fields: internal
//! consistency alone leaves origin unknown, a declared omission keeps the
//! package valid while disabling the claims it supports, and an undeclared
//! missing file invalidates the package.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

use serde_json::Value;

use super::bundle_path::{case_fold_key, validate_bundle_relative_path, UnsafePathReason};
use super::digest::{
    is_sha256_hex, parse_sha256_reference, sha256_hex, stream_sha256, StreamFailure,
    SHA256_ALGORITHM,
};
use super::disclosure::{object_bundle_path, CaseReference, Omission};
use super::package::{
    BundleManifest, EntryRole, ManifestEntry, CASE_CORE_DOMAIN, CASE_PATH, MANIFEST_PATH,
    OMISSIONS_PATH, REVIEW_BUNDLE_FORMAT,
};
use super::strict_json::parse_strict_json;

const MAX_WALK_DEPTH: usize = 16;
const ARCHIVE_SUFFIXES: [&str; 8] = [".zip", ".tar", ".tgz", ".gz", ".xz", ".zst", ".7z", ".bz2"];

/// Starting ceilings from the handoff design.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationLimits {
    pub manifest_bytes: u64,
    pub max_entries: usize,
    pub json_depth: usize,
    pub object_bytes: u64,
    pub total_bytes: u64,
}

impl Default for VerificationLimits {
    fn default() -> Self {
        Self {
            manifest_bytes: 4 * 1024 * 1024,
            max_entries: 10_000,
            json_depth: 64,
            object_bytes: 128 * 1024 * 1024,
            total_bytes: 512 * 1024 * 1024,
        }
    }
}

/// One concrete reason a bundle is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleProblem {
    ArchiveInputUnsupported,
    NotADirectory,
    ManifestMissing,
    ManifestTooLarge,
    ManifestMalformed(String),
    UnsupportedFormat(String),
    TooManyEntries(usize),
    TooManyFiles,
    UnsafePath {
        path: String,
        reason: UnsafePathReason,
    },
    ReservedPath(String),
    DuplicatePath(String),
    CaseCollision {
        first: String,
        second: String,
    },
    UnsupportedDigest {
        path: String,
        algorithm: String,
    },
    MalformedDigest(String),
    ObjectPathDigestMismatch(String),
    RoleAtWrongPath(String),
    MissingRequiredEntry(&'static str),
    MissingFile(String),
    ExtraFile(String),
    UnsafeFileType(String),
    ObjectTooLarge(String),
    TotalTooLarge,
    LengthMismatch {
        path: String,
        declared: u64,
        actual: u64,
    },
    DigestMismatch(String),
    ReadFailed {
        path: String,
        message: String,
    },
    CaseCoreMismatch,
    StructuredFileMalformed {
        path: String,
        message: String,
    },
    MalformedReference(String),
    UnresolvedReference(String),
    UndeclaredOmission(String),
    DuplicateOmissionId(String),
    OmissionsFileMismatch,
    MalformedExpectedDigest,
    ExpectedDigestMismatch,
}

impl BundleProblem {
    pub fn describe(&self) -> String {
        match self {
            Self::UnsafePath { path, reason } => {
                format!("unsafe path {path:?}: {}", reason.label())
            }
            Self::LengthMismatch {
                path,
                declared,
                actual,
            } => {
                format!("length mismatch for {path}: declared {declared}, actual {actual}")
            }
            other => format!("{other:?}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntegrityStatus {
    Valid,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginStatus {
    /// The manifest bytes match a digest received through a trusted route.
    TrustedDigestMatched,
    /// No trusted digest supplied; internal consistency does not establish origin.
    Unknown,
    TrustedDigestMismatch,
    /// The manifest could not be read, so no comparison was possible.
    NotEvaluated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisclosureStatus {
    Complete,
    Withheld { omissions: usize },
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayStatus {
    /// The package format never claims independent replay.
    NotClaimed,
    /// Declared omissions also block replay of the claims they support.
    BlockedByWithheldInputs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVerification {
    pub integrity: IntegrityStatus,
    pub origin: OriginStatus,
    pub disclosure: DisclosureStatus,
    pub replay: ReplayStatus,
    pub manifest_sha256: Option<String>,
    pub problems: Vec<BundleProblem>,
    pub uncheckable_obligations: Vec<String>,
}

impl BundleVerification {
    pub fn is_valid(&self) -> bool {
        self.integrity == IntegrityStatus::Valid && self.problems.is_empty()
    }

    /// Plain status lines with one independent field per line.
    pub fn status_lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("integrity: {:?}", self.integrity),
            format!("origin: {:?}", self.origin),
            format!("disclosure: {:?}", self.disclosure),
            format!("replay: {:?}", self.replay),
        ];
        if let Some(digest) = &self.manifest_sha256 {
            lines.push(format!("manifest sha256: {digest}"));
        }
        lines.extend(
            self.uncheckable_obligations
                .iter()
                .map(|item| format!("cannot check: {item}")),
        );
        lines.extend(
            self.problems
                .iter()
                .map(|problem| format!("problem: {}", problem.describe())),
        );
        lines
    }
}

/// Verify an ordinary bundle directory. `expected_manifest_sha256` is the
/// digest received through a separately trusted route, if any.
pub fn verify_bundle_directory(
    root: &Path,
    expected_manifest_sha256: Option<&str>,
    limits: &VerificationLimits,
) -> BundleVerification {
    let mut problems = Vec::new();
    let Some(manifest_bytes) = read_manifest(root, limits, &mut problems) else {
        return finish(problems, None, None, expected_manifest_sha256);
    };
    let manifest_sha256 = sha256_hex(&manifest_bytes);
    let Some(manifest) = parse_manifest(&manifest_bytes, limits, &mut problems) else {
        return finish(
            problems,
            Some(manifest_sha256),
            None,
            expected_manifest_sha256,
        );
    };
    check_declared_entries(&manifest, limits, &mut problems);
    let present = walk_bundle(root, limits, &mut problems);
    let retained = check_files(root, &manifest, &present, limits, &mut problems);
    check_structured_files(&manifest, &retained, limits, &mut problems);
    finish(
        problems,
        Some(manifest_sha256),
        Some(&manifest),
        expected_manifest_sha256,
    )
}

fn read_manifest(
    root: &Path,
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) -> Option<Vec<u8>> {
    if let Err(problem) = check_root(root) {
        problems.push(problem);
        return None;
    }
    let path = root.join(MANIFEST_PATH);
    match read_bounded(&path, limits.manifest_bytes) {
        Ok(bytes) => Some(bytes),
        Err(problem) => {
            problems.push(problem);
            None
        }
    }
}

fn check_root(root: &Path) -> Result<(), BundleProblem> {
    let metadata = fs::symlink_metadata(root).map_err(|_| BundleProblem::NotADirectory)?;
    if metadata.is_dir() {
        return Ok(());
    }
    let name = root.to_string_lossy().to_ascii_lowercase();
    if metadata.is_file() && ARCHIVE_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)) {
        return Err(BundleProblem::ArchiveInputUnsupported);
    }
    Err(BundleProblem::NotADirectory)
}

pub(super) fn read_bounded(path: &Path, ceiling: u64) -> Result<Vec<u8>, BundleProblem> {
    let file = open_regular_file(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => BundleProblem::ManifestMissing,
        _ => BundleProblem::UnsafeFileType(MANIFEST_PATH.into()),
    })?;
    match stream_sha256(file, ceiling, true) {
        Ok(streamed) => Ok(streamed.retained.unwrap_or_default()),
        Err(StreamFailure::ExceedsCeiling) => Err(BundleProblem::ManifestTooLarge),
        Err(StreamFailure::Io(error)) => Err(read_failed(MANIFEST_PATH, &error)),
    }
}

/// Open without following a final symlink and require a regular file.
fn open_regular_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "symlink"));
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

fn read_failed(path: &str, error: &io::Error) -> BundleProblem {
    BundleProblem::ReadFailed {
        path: path.to_string(),
        message: error.to_string(),
    }
}

fn parse_manifest(
    bytes: &[u8],
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) -> Option<BundleManifest> {
    let value = match parse_strict_json(bytes, limits.json_depth) {
        Ok(value) => value,
        Err(error) => {
            problems.push(BundleProblem::ManifestMalformed(error.to_string()));
            return None;
        }
    };
    if let Err(problem) = check_format(&value) {
        problems.push(problem);
        return None;
    }
    serde_json::from_value(value)
        .map_err(|error| problems.push(BundleProblem::ManifestMalformed(error.to_string())))
        .ok()
}

fn check_format(value: &Value) -> Result<(), BundleProblem> {
    match value.get("format").and_then(Value::as_str) {
        Some(REVIEW_BUNDLE_FORMAT) => Ok(()),
        Some(other) => Err(BundleProblem::UnsupportedFormat(other.to_string())),
        None => Err(BundleProblem::ManifestMalformed("missing `format`".into())),
    }
}

fn check_declared_entries(
    manifest: &BundleManifest,
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) {
    if manifest.entries.len() > limits.max_entries {
        problems.push(BundleProblem::TooManyEntries(manifest.entries.len()));
        return;
    }
    let mut seen_paths = BTreeSet::new();
    let mut folded: BTreeMap<String, String> = BTreeMap::new();
    for entry in &manifest.entries {
        problems.extend(entry_problems(entry));
        if !seen_paths.insert(entry.path.as_str()) {
            problems.push(BundleProblem::DuplicatePath(entry.path.clone()));
            continue;
        }
        if let Some(first) = folded.insert(case_fold_key(&entry.path), entry.path.clone()) {
            problems.push(BundleProblem::CaseCollision {
                first,
                second: entry.path.clone(),
            });
        }
    }
    check_required_roles(manifest, problems);
    check_omission_ids(&manifest.omissions, problems);
}

fn entry_problems(entry: &ManifestEntry) -> Vec<BundleProblem> {
    let mut problems = Vec::new();
    if let Err(reason) = validate_bundle_relative_path(&entry.path) {
        problems.push(BundleProblem::UnsafePath {
            path: entry.path.clone(),
            reason,
        });
    }
    if case_fold_key(&entry.path) == MANIFEST_PATH {
        problems.push(BundleProblem::ReservedPath(entry.path.clone()));
    }
    if entry.algorithm != SHA256_ALGORITHM {
        problems.push(BundleProblem::UnsupportedDigest {
            path: entry.path.clone(),
            algorithm: entry.algorithm.clone(),
        });
    } else if !is_sha256_hex(&entry.digest) {
        problems.push(BundleProblem::MalformedDigest(entry.path.clone()));
    }
    problems.extend(role_path_problem(entry));
    problems
}

fn role_path_problem(entry: &ManifestEntry) -> Option<BundleProblem> {
    let expected_path = match entry.role {
        EntryRole::Evidence => {
            let matches = entry.path == object_bundle_path(&entry.digest);
            return (!matches).then(|| BundleProblem::ObjectPathDigestMismatch(entry.path.clone()));
        }
        EntryRole::Case => CASE_PATH,
        EntryRole::Omissions => OMISSIONS_PATH,
        EntryRole::ReviewText => super::package::REVIEW_TEXT_PATH,
    };
    (entry.path != expected_path).then(|| BundleProblem::RoleAtWrongPath(entry.path.clone()))
}

fn check_required_roles(manifest: &BundleManifest, problems: &mut Vec<BundleProblem>) {
    let required = [
        (EntryRole::Case, CASE_PATH),
        (EntryRole::Omissions, OMISSIONS_PATH),
        (EntryRole::ReviewText, super::package::REVIEW_TEXT_PATH),
    ];
    for (role, path) in required {
        if !manifest.entries.iter().any(|entry| entry.role == role) {
            problems.push(BundleProblem::MissingRequiredEntry(path));
        }
    }
}

fn check_omission_ids(omissions: &[Omission], problems: &mut Vec<BundleProblem>) {
    let mut ids = BTreeSet::new();
    for omission in omissions {
        if !ids.insert(omission.id.as_str()) {
            problems.push(BundleProblem::DuplicateOmissionId(omission.id.clone()));
        }
    }
}

/// Regular files actually present, by bundle-relative path.
fn walk_bundle(
    root: &Path,
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) -> BTreeSet<String> {
    let mut walker = BundleWalker {
        present: BTreeSet::new(),
        file_ceiling: limits.max_entries.saturating_add(2),
        problems,
    };
    walker.walk(root, "", 0);
    walker.present
}

struct BundleWalker<'a> {
    present: BTreeSet<String>,
    file_ceiling: usize,
    problems: &'a mut Vec<BundleProblem>,
}

impl BundleWalker<'_> {
    fn walk(&mut self, directory: &Path, prefix: &str, depth: usize) {
        if depth > MAX_WALK_DEPTH {
            self.problems
                .push(BundleProblem::UnsafeFileType(prefix.to_string()));
            return;
        }
        let entries = match fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(error) => return self.problems.push(read_failed(prefix, &error)),
        };
        for item in entries {
            let entry = match item {
                Ok(entry) => entry,
                Err(error) => return self.problems.push(read_failed(prefix, &error)),
            };
            if self.present.len() > self.file_ceiling {
                return self.problems.push(BundleProblem::TooManyFiles);
            }
            self.visit(&entry, prefix, depth);
        }
    }

    fn visit(&mut self, entry: &fs::DirEntry, prefix: &str, depth: usize) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let relative = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let Ok(file_type) = entry.file_type() else {
            return self.problems.push(BundleProblem::UnsafeFileType(relative));
        };
        if file_type.is_dir() {
            self.walk(&entry.path(), &relative, depth + 1);
        } else if file_type.is_file() {
            self.present.insert(relative);
        } else {
            self.problems.push(BundleProblem::UnsafeFileType(relative));
        }
    }
}

/// Bytes kept for structured parsing, keyed by role.
#[derive(Default)]
struct RetainedStructured {
    case: Option<Vec<u8>>,
    omissions: Option<Vec<u8>>,
}

fn check_files(
    root: &Path,
    manifest: &BundleManifest,
    present: &BTreeSet<String>,
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) -> RetainedStructured {
    let declared: BTreeSet<&str> = manifest
        .entries
        .iter()
        .map(|entry| entry.path.as_str())
        .collect();
    problems.extend(
        present
            .iter()
            .filter(|path| path.as_str() != MANIFEST_PATH && !declared.contains(path.as_str()))
            .map(|path| BundleProblem::ExtraFile(path.clone())),
    );
    let mut retained = RetainedStructured::default();
    let mut total = 0_u64;
    for entry in &manifest.entries {
        if !present.contains(&entry.path) {
            problems.push(BundleProblem::MissingFile(entry.path.clone()));
            continue;
        }
        let Some(length) = check_one_file(root, entry, limits, problems, &mut retained) else {
            continue;
        };
        total = total.saturating_add(length);
        if total > limits.total_bytes {
            problems.push(BundleProblem::TotalTooLarge);
            break;
        }
    }
    retained
}

fn check_one_file(
    root: &Path,
    entry: &ManifestEntry,
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
    retained: &mut RetainedStructured,
) -> Option<u64> {
    if validate_bundle_relative_path(&entry.path).is_err() {
        return None;
    }
    let structured = matches!(entry.role, EntryRole::Case | EntryRole::Omissions);
    let ceiling = if structured {
        limits.manifest_bytes
    } else {
        limits.object_bytes
    };
    let streamed = open_regular_file(&root.join(&entry.path))
        .map_err(|error| read_failed(&entry.path, &error))
        .and_then(|file| {
            stream_sha256(file, ceiling, structured)
                .map_err(|failure| stream_problem(&entry.path, failure))
        });
    let streamed = match streamed {
        Ok(streamed) => streamed,
        Err(problem) => {
            problems.push(problem);
            return None;
        }
    };
    record_stream_problems(entry, streamed.length, &streamed.sha256, problems);
    keep_structured(entry, streamed.retained, retained);
    Some(streamed.length)
}

fn stream_problem(path: &str, failure: StreamFailure) -> BundleProblem {
    match failure {
        StreamFailure::ExceedsCeiling => BundleProblem::ObjectTooLarge(path.to_string()),
        StreamFailure::Io(error) => read_failed(path, &error),
    }
}

fn record_stream_problems(
    entry: &ManifestEntry,
    length: u64,
    sha256: &str,
    problems: &mut Vec<BundleProblem>,
) {
    if length != entry.length {
        problems.push(BundleProblem::LengthMismatch {
            path: entry.path.clone(),
            declared: entry.length,
            actual: length,
        });
    }
    if sha256 != entry.digest {
        problems.push(BundleProblem::DigestMismatch(entry.path.clone()));
    }
}

fn keep_structured(
    entry: &ManifestEntry,
    bytes: Option<Vec<u8>>,
    retained: &mut RetainedStructured,
) {
    match entry.role {
        EntryRole::Case => retained.case = bytes,
        EntryRole::Omissions => retained.omissions = bytes,
        EntryRole::ReviewText | EntryRole::Evidence => {}
    }
}

fn check_structured_files(
    manifest: &BundleManifest,
    retained: &RetainedStructured,
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) {
    check_case_core(manifest, problems);
    if let Some(bytes) = &retained.case {
        check_case_references(manifest, bytes, limits, problems);
    }
    if let Some(bytes) = &retained.omissions {
        check_omissions_file(manifest, bytes, limits, problems);
    }
}

fn check_case_core(manifest: &BundleManifest, problems: &mut Vec<BundleProblem>) {
    let case_digest = manifest
        .entries
        .iter()
        .find(|entry| entry.role == EntryRole::Case)
        .map(|entry| entry.digest.as_str());
    let core = &manifest.case_core;
    let consistent = core.domain == CASE_CORE_DOMAIN
        && core.algorithm == SHA256_ALGORITHM
        && case_digest == Some(core.digest.as_str());
    if !consistent {
        problems.push(BundleProblem::CaseCoreMismatch);
    }
}

fn check_case_references(
    manifest: &BundleManifest,
    bytes: &[u8],
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) {
    let value = match parse_strict_json(bytes, limits.json_depth) {
        Ok(value) => value,
        Err(error) => return problems.push(structured_malformed(CASE_PATH, error.to_string())),
    };
    // The human handoff must be exactly the rendering of the disclosed case.
    // Matching hashes alone would let an inconsistent package pass inspection.
    match serde_json::from_value::<super::disclosure::DisclosedCase>(value.clone()) {
        Ok(case) => {
            let text = super::package::render_review_markdown(&case, &manifest.omissions);
            let digest = sha256_hex(text.as_bytes());
            if !manifest
                .entries
                .iter()
                .any(|e| e.role == EntryRole::ReviewText && e.digest == digest)
            {
                problems.push(BundleProblem::DigestMismatch(
                    super::package::REVIEW_TEXT_PATH.into(),
                ));
            }
        }
        Err(error) => problems.push(structured_malformed(CASE_PATH, error.to_string())),
    }
    let resolver = ReferenceResolver {
        objects: manifest
            .entries
            .iter()
            .filter(|entry| entry.role == EntryRole::Evidence)
            .map(|entry| entry.path.as_str())
            .collect(),
        omissions: manifest
            .omissions
            .iter()
            .map(|omission| omission.id.as_str())
            .collect(),
    };
    resolver.check_value(&value, problems);
}

struct ReferenceResolver<'a> {
    objects: BTreeSet<&'a str>,
    omissions: BTreeSet<&'a str>,
}

impl ReferenceResolver<'_> {
    fn check_value(&self, value: &Value, problems: &mut Vec<BundleProblem>) {
        match value {
            Value::Object(map) => {
                if let Some(reference) = map.get("ref") {
                    self.check_reference(reference, problems);
                }
                map.values()
                    .for_each(|child| self.check_value(child, problems));
            }
            Value::Array(items) => items
                .iter()
                .for_each(|child| self.check_value(child, problems)),
            _ => {}
        }
    }

    fn check_reference(&self, reference: &Value, problems: &mut Vec<BundleProblem>) {
        match serde_json::from_value::<CaseReference>(reference.clone()) {
            Ok(CaseReference::Object(path)) if !self.objects.contains(path.as_str()) => {
                problems.push(BundleProblem::UnresolvedReference(path));
            }
            Ok(CaseReference::Omission(id)) if !self.omissions.contains(id.as_str()) => {
                problems.push(BundleProblem::UndeclaredOmission(id));
            }
            Ok(_) => {}
            Err(_) => problems.push(BundleProblem::MalformedReference(reference.to_string())),
        }
    }
}

fn check_omissions_file(
    manifest: &BundleManifest,
    bytes: &[u8],
    limits: &VerificationLimits,
    problems: &mut Vec<BundleProblem>,
) {
    let parsed = parse_strict_json(bytes, limits.json_depth)
        .map_err(|error| error.to_string())
        .and_then(|value| {
            serde_json::from_value::<Vec<Omission>>(value).map_err(|error| error.to_string())
        });
    match parsed {
        Ok(omissions) if omissions == manifest.omissions => {}
        Ok(_) => problems.push(BundleProblem::OmissionsFileMismatch),
        Err(message) => problems.push(structured_malformed(OMISSIONS_PATH, message)),
    }
}

fn structured_malformed(path: &str, message: String) -> BundleProblem {
    BundleProblem::StructuredFileMalformed {
        path: path.to_string(),
        message,
    }
}

fn finish(
    mut problems: Vec<BundleProblem>,
    manifest_sha256: Option<String>,
    manifest: Option<&BundleManifest>,
    expected: Option<&str>,
) -> BundleVerification {
    let internally_consistent = problems.is_empty();
    let origin = origin_status(manifest_sha256.as_deref(), expected, &mut problems);
    let uncheckable_obligations = uncheckable_obligations(manifest);
    let replay = if uncheckable_obligations.is_empty() {
        ReplayStatus::NotClaimed
    } else {
        ReplayStatus::BlockedByWithheldInputs
    };
    BundleVerification {
        integrity: if internally_consistent {
            IntegrityStatus::Valid
        } else {
            IntegrityStatus::Invalid
        },
        origin,
        disclosure: disclosure_status(manifest),
        replay,
        manifest_sha256,
        problems,
        uncheckable_obligations,
    }
}

fn origin_status(
    actual: Option<&str>,
    expected: Option<&str>,
    problems: &mut Vec<BundleProblem>,
) -> OriginStatus {
    let Some(expected) = expected else {
        return OriginStatus::Unknown;
    };
    let Some(expected) = parse_sha256_reference(expected) else {
        problems.push(BundleProblem::MalformedExpectedDigest);
        return OriginStatus::NotEvaluated;
    };
    match actual {
        None => OriginStatus::NotEvaluated,
        Some(actual) if actual == expected => OriginStatus::TrustedDigestMatched,
        Some(_) => {
            problems.push(BundleProblem::ExpectedDigestMismatch);
            OriginStatus::TrustedDigestMismatch
        }
    }
}

fn disclosure_status(manifest: Option<&BundleManifest>) -> DisclosureStatus {
    match manifest {
        None => DisclosureStatus::Unknown,
        Some(manifest) if manifest.omissions.is_empty() => DisclosureStatus::Complete,
        Some(manifest) => DisclosureStatus::Withheld {
            omissions: manifest.omissions.len(),
        },
    }
}

fn uncheckable_obligations(manifest: Option<&BundleManifest>) -> Vec<String> {
    let set: BTreeSet<String> = manifest
        .map(|manifest| {
            manifest
                .omissions
                .iter()
                .flat_map(|omission| omission.disables.iter().cloned())
                .collect()
        })
        .unwrap_or_default();
    set.into_iter().collect()
}
