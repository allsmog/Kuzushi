use super::*;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactRef {
    pub path: String,
    pub media_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

pub fn validate_relative_path(path: &str) -> Result<(), PathValidationError> {
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') {
        return Err(PathValidationError);
    }
    if path.split('/').any(|segment| {
        segment.is_empty() || segment == "." || segment == ".." || segment.contains('\\')
    }) {
        return Err(PathValidationError);
    }
    Ok(())
}

pub(super) fn validate_broker_fs_path(scope: FsScope, path: &str) -> Result<(), KwpError> {
    validate_relative_path(path).map_err(|_| KwpError::denied("fs.path"))?;
    if scope == FsScope::Workspace
        && (path == "kuzushi.lock" || path == ".kuzushi" || path.starts_with(".kuzushi/"))
    {
        return Err(KwpError::denied("fs.control_path"));
    }
    Ok(())
}

pub fn validate_artifact_refs(artifacts: &[ArtifactRef]) -> Result<(), KwpError> {
    for artifact in artifacts {
        validate_relative_path(&artifact.path).map_err(|_| KwpError::denied("artifact.path"))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathValidationError;
