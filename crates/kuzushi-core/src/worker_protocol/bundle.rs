use super::*;

pub fn sha256_digest(bytes: &[u8]) -> Digest {
    Digest(format!("sha256:{}", sha256_hex(bytes)))
}

pub fn descriptor_hash_from_value(value: &Value) -> Result<String, TrustError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| TrustError::LockfileInvalid(error.to_string()))?;
    Ok(format!("sha256:{}", sha256_hex(&bytes)))
}

pub fn resolve_file_worker_bundle(specifier: &str) -> Result<ResolvedWorkerBundle, TrustError> {
    let path = local_bundle_path(specifier)?;
    let canonical = fs::canonicalize(&path).map_err(|error| TrustError::BundleIo {
        path: path.clone(),
        error: error.to_string(),
    })?;
    let metadata = fs::symlink_metadata(&canonical).map_err(|error| TrustError::BundleIo {
        path: canonical.clone(),
        error: error.to_string(),
    })?;
    if metadata.file_type().is_symlink() {
        return Err(TrustError::BundleSymlink(canonical));
    }
    if metadata.is_file() {
        return resolved_file_bundle(specifier, canonical);
    }
    if metadata.is_dir() {
        return resolved_directory_bundle(specifier, canonical);
    }
    Err(TrustError::BundlePathInvalid(format!(
        "{} is neither a regular file nor a directory",
        canonical.display()
    )))
}

fn local_bundle_path(specifier: &str) -> Result<PathBuf, TrustError> {
    if let Some(raw) = specifier.strip_prefix("file://") {
        return percent_decode_file_path(raw);
    }
    let path = PathBuf::from(specifier);
    if path.is_absolute() || specifier.starts_with("./") || specifier.starts_with("../") {
        return Ok(path);
    }
    Err(TrustError::UnsupportedSpecifier(specifier.to_string()))
}

fn percent_decode_file_path(raw: &str) -> Result<PathBuf, TrustError> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut iter = raw.as_bytes().iter().copied();
    while let Some(byte) = iter.next() {
        if byte != b'%' {
            bytes.push(byte);
            continue;
        }
        let Some(high) = iter.next() else {
            return Err(TrustError::BundlePathInvalid(raw.to_string()));
        };
        let Some(low) = iter.next() else {
            return Err(TrustError::BundlePathInvalid(raw.to_string()));
        };
        let decoded = (hex_value(high)? << 4) | hex_value(low)?;
        bytes.push(decoded);
    }
    String::from_utf8(bytes)
        .map(PathBuf::from)
        .map_err(|error| TrustError::BundlePathInvalid(error.to_string()))
}

fn hex_value(byte: u8) -> Result<u8, TrustError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(TrustError::BundlePathInvalid(format!(
            "invalid percent-escape byte 0x{byte:02x}"
        ))),
    }
}

fn resolved_file_bundle(
    specifier: &str,
    file: PathBuf,
) -> Result<ResolvedWorkerBundle, TrustError> {
    let root = file
        .parent()
        .ok_or_else(|| TrustError::BundlePathInvalid(format!("{} has no parent", file.display())))?
        .to_path_buf();
    let entry = file
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            TrustError::BundlePathInvalid(format!("{} has no UTF-8 file name", file.display()))
        })?
        .to_string();
    let digest = hash_file_bundle(&root, &file)?;
    Ok(ResolvedWorkerBundle {
        specifier: specifier.to_string(),
        module_root: root,
        entry,
        tier: ExecutorTier::Node,
        digest,
    })
}

fn resolved_directory_bundle(
    specifier: &str,
    root: PathBuf,
) -> Result<ResolvedWorkerBundle, TrustError> {
    let digest = hash_directory_bundle(&root)?;
    Ok(ResolvedWorkerBundle {
        specifier: specifier.to_string(),
        module_root: root,
        entry: ".".to_string(),
        tier: ExecutorTier::Node,
        digest,
    })
}

fn hash_file_bundle(root: &Path, file: &Path) -> Result<Digest, TrustError> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"kwp-file-bundle-v1\0");
    hash_one_bundle_file(root, file, &mut hasher)?;
    Ok(Digest(format!("sha256:{}", sha256_hasher_hex(hasher))))
}

fn hash_directory_bundle(root: &Path) -> Result<Digest, TrustError> {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"kwp-directory-bundle-v1\0");
    hash_directory_entries(root, root, &mut hasher)?;
    Ok(Digest(format!("sha256:{}", sha256_hasher_hex(hasher))))
}

fn hash_directory_entries(
    root: &Path,
    dir: &Path,
    hasher: &mut sha2::Sha256,
) -> Result<(), TrustError> {
    let mut entries = fs::read_dir(dir)
        .map_err(|error| TrustError::BundleIo {
            path: dir.to_path_buf(),
            error: error.to_string(),
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TrustError::BundleIo {
            path: dir.to_path_buf(),
            error: error.to_string(),
        })?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|error| TrustError::BundleIo {
            path: path.clone(),
            error: error.to_string(),
        })?;
        if metadata.file_type().is_symlink() {
            return Err(TrustError::BundleSymlink(path));
        }
        if metadata.is_dir() {
            hash_directory_entries(root, &path, hasher)?;
        } else if metadata.is_file() {
            hash_one_bundle_file(root, &path, hasher)?;
        }
    }
    Ok(())
}

fn hash_one_bundle_file(
    root: &Path,
    file: &Path,
    hasher: &mut sha2::Sha256,
) -> Result<(), TrustError> {
    let relative = file
        .strip_prefix(root)
        .map_err(|error| TrustError::BundlePathInvalid(error.to_string()))?;
    let relative = relative.to_str().ok_or_else(|| {
        TrustError::BundlePathInvalid(format!("{} is not UTF-8", relative.display()))
    })?;
    let bytes = fs::read(file).map_err(|error| TrustError::BundleIo {
        path: file.to_path_buf(),
        error: error.to_string(),
    })?;
    hasher.update(relative.as_bytes());
    hasher.update(b"\0");
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(b"\0");
    hasher.update(&bytes);
    hasher.update(b"\0");
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest as _, Sha256};

    let digest = Sha256::digest(bytes);
    digest_hex(digest.as_slice())
}

fn sha256_hasher_hex(hasher: sha2::Sha256) -> String {
    use sha2::Digest as _;

    let digest = hasher.finalize();
    digest_hex(digest.as_slice())
}

fn digest_hex(digest: &[u8]) -> String {
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(nibble_to_hex(byte >> 4));
        out.push(nibble_to_hex(byte & 0x0f));
    }
    out
}

fn nibble_to_hex(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'a' + (nibble - 10)) as char,
        _ => unreachable!("nibble is always <= 15"),
    }
}
