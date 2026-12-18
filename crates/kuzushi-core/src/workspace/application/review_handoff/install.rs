//! Task 27 edge adapter: install a `StagedBundle` as an ordinary directory.
//!
//! Files are written to a private sibling staging directory with
//! create-new semantics, the staged inventory is verified against the
//! manifest digest, and only then is the directory renamed into place. Any
//! failure removes the staging directory, so cancellation never leaves a
//! published partial package.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::bundle_path::validate_bundle_relative_path;
use super::package::StagedBundle;
use super::verify::{verify_bundle_directory, OriginStatus, VerificationLimits};

#[derive(Debug, thiserror::Error)]
pub enum BundleInstallError {
    #[error("destination already exists")]
    DestinationExists,
    #[error("destination needs an existing parent directory and a plain final name")]
    InvalidDestination,
    #[error("destination is inside a protected source or state directory")]
    ForbiddenLocation,
    #[error("bundle contains an unsafe path {0:?}")]
    UnsafePath(String),
    #[error("staged bundle failed verification: {0}")]
    VerificationFailed(String),
    #[error("bundle write failed: {0}")]
    Io(#[from] io::Error),
}

/// Write `bundle` to `destination`, which must not exist. `protected_roots`
/// names the source tree and state directories the bundle must stay out of.
pub fn install_bundle_directory(
    bundle: &StagedBundle,
    destination: &Path,
    protected_roots: &[PathBuf],
) -> Result<PathBuf, BundleInstallError> {
    let target = resolve_destination(destination)?;
    reject_protected_location(&target, protected_roots)?;
    for file in &bundle.files {
        validate_bundle_relative_path(&file.path)
            .map_err(|_| BundleInstallError::UnsafePath(file.path.clone()))?;
    }
    let staging = StagingDirectory::create(&target)?;
    write_files(bundle, staging.path())?;
    verify_staged(bundle, staging.path())?;
    if fs::symlink_metadata(&target).is_ok() {
        return Err(BundleInstallError::DestinationExists);
    }
    install_exclusive(staging.path(), &target)?;
    staging.disarm();
    Ok(target)
}

fn resolve_destination(destination: &Path) -> Result<PathBuf, BundleInstallError> {
    if fs::symlink_metadata(destination).is_ok() {
        return Err(BundleInstallError::DestinationExists);
    }
    let name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| validate_bundle_relative_path(name).is_ok())
        .ok_or(BundleInstallError::InvalidDestination)?;
    let parent = match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = fs::canonicalize(parent).map_err(|_| BundleInstallError::InvalidDestination)?;
    Ok(parent.join(name))
}

fn reject_protected_location(
    target: &Path,
    protected_roots: &[PathBuf],
) -> Result<(), BundleInstallError> {
    let inside = protected_roots
        .iter()
        .filter_map(|root| fs::canonicalize(root).ok())
        .any(|root| target.starts_with(&root));
    if inside {
        return Err(BundleInstallError::ForbiddenLocation);
    }
    Ok(())
}

fn write_files(bundle: &StagedBundle, staging: &Path) -> Result<(), BundleInstallError> {
    for file in &bundle.files {
        let path = staging.join(&file.path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut handle = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        handle.write_all(&file.bytes)?;
        handle.sync_all()?;
    }
    Ok(())
}

fn verify_staged(bundle: &StagedBundle, staging: &Path) -> Result<(), BundleInstallError> {
    let report = verify_bundle_directory(
        staging,
        Some(&bundle.manifest_sha256),
        &VerificationLimits::default(),
    );
    if report.is_valid() && report.origin == OriginStatus::TrustedDigestMatched {
        return Ok(());
    }
    Err(BundleInstallError::VerificationFailed(
        report.status_lines().join("; "),
    ))
}

/// Private sibling staging directory removed on drop unless disarmed.
struct StagingDirectory {
    path: PathBuf,
    armed: bool,
}

impl StagingDirectory {
    fn create(target: &Path) -> Result<Self, BundleInstallError> {
        let name = target
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(BundleInstallError::InvalidDestination)?;
        let parent = target
            .parent()
            .ok_or(BundleInstallError::InvalidDestination)?;
        let path = parent.join(format!(".{name}.kuzushi-staging-{}", std::process::id()));
        create_private_dir(&path)?;
        Ok(Self { path, armed: true })
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

// Make the no-replace condition part of the rename itself. A second writer
// may have created even an empty directory after the last existence check.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn install_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{renameat_with, RenameFlags, CWD};
    renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(io::Error::from)
}

#[cfg(windows)]
fn install_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    // Windows does not replace a directory with another directory.
    fs::rename(from, to)
}

#[cfg(not(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    windows
)))]
fn install_exclusive(_: &Path, _: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "exclusive directory install unavailable",
    ))
}

#[test]
fn concurrent_empty_destination_is_never_replaced() {
    let temp = tempfile::tempdir().unwrap();
    let src = temp.path().join("staged");
    let dst = temp.path().join("new-owner");
    fs::create_dir(&src).unwrap();
    fs::create_dir(&dst).unwrap();
    fs::write(src.join("marker"), b"private").unwrap();
    assert!(install_exclusive(&src, &dst).is_err());
    assert!(src.join("marker").exists());
    assert!(!dst.join("marker").exists());
}
