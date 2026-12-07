use super::*;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutorTier {
    Node,
    Wasm,
    Container,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedWorkerBundle {
    pub specifier: String,
    pub module_root: PathBuf,
    pub entry: String,
    pub tier: ExecutorTier,
    pub digest: Digest,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LockfileEntry {
    pub module_id: ModuleId,
    pub digest: Digest,
    pub version: String,
    pub descriptor_hash: String,
    pub grant: Grant,
    #[serde(default)]
    pub signature_chain: Vec<String>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KuzushiLockfile {
    #[serde(default)]
    pub modules: BTreeMap<String, LockfileEntry>,
}

impl KuzushiLockfile {
    pub fn entry_for_digest(&self, digest: &Digest) -> Option<&LockfileEntry> {
        self.modules.get(&digest.0)
    }

    pub fn read_json(path: impl AsRef<Path>) -> Result<Self, TrustError> {
        let path = path.as_ref();
        let bytes = fs::read(path).map_err(|error| TrustError::LockfileIo {
            path: path.to_path_buf(),
            error: error.to_string(),
        })?;
        let lockfile: Self =
            serde_json::from_slice(&bytes).map_err(|error| TrustError::LockfileParse {
                path: path.to_path_buf(),
                error: error.to_string(),
            })?;
        lockfile.validate_keys()?;
        Ok(lockfile)
    }

    pub fn read_json_or_default(path: impl AsRef<Path>) -> Result<Self, TrustError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::read_json(path)
    }

    pub fn write_json(&self, path: impl AsRef<Path>) -> Result<(), TrustError> {
        self.validate_keys()?;
        let path = path.as_ref();
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|error| TrustError::LockfileSerialize(error.to_string()))?;
        crate::fs_atomic::write_atomic_bytes(path, &bytes).map_err(|error| TrustError::LockfileIo {
            path: path.to_path_buf(),
            error: error.to_string(),
        })
    }

    pub fn approve(&mut self, entry: LockfileEntry) -> Result<(), TrustError> {
        if entry.digest.0.trim().is_empty() {
            return Err(TrustError::LockfileInvalid(
                "module digest must not be empty".to_string(),
            ));
        }
        self.modules.insert(entry.digest.0.clone(), entry);
        self.validate_keys()
    }

    fn validate_keys(&self) -> Result<(), TrustError> {
        for (digest, entry) in &self.modules {
            if digest != &entry.digest.0 {
                return Err(TrustError::LockfileDigestKeyMismatch {
                    key: digest.clone(),
                    entry_digest: entry.digest.0.clone(),
                });
            }
            entry.grant.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug)]
pub struct VerifiedModule {
    pub module_id: ModuleId,
    pub digest: Digest,
    pub descriptor_hash: String,
    pub module_root: PathBuf,
    pub entry: String,
    pub tier: ExecutorTier,
    pub grant: Arc<Grant>,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum TrustError {
    #[error("lockfile digest key {key:?} differs from entry digest {entry_digest:?}")]
    LockfileDigestKeyMismatch { key: String, entry_digest: String },
    #[error("invalid lockfile: {0}")]
    LockfileInvalid(String),
    #[error("could not read or write lockfile {path}: {error}")]
    LockfileIo { path: PathBuf, error: String },
    #[error("could not parse lockfile {path}: {error}")]
    LockfileParse { path: PathBuf, error: String },
    #[error("could not serialize lockfile: {0}")]
    LockfileSerialize(String),
    #[error("unsupported worker bundle specifier: {0}")]
    UnsupportedSpecifier(String),
    #[error("worker bundle path is invalid: {0}")]
    BundlePathInvalid(String),
    #[error("worker bundle contains a symlink: {0}")]
    BundleSymlink(PathBuf),
    #[error("could not hash worker bundle {path}: {error}")]
    BundleIo { path: PathBuf, error: String },
}
