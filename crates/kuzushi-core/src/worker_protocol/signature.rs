use super::*;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SignatureAlgorithm {
    #[default]
    Ed25519,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields, rename_all = "snake_case")]
pub struct SignatureTrustKey {
    pub key_id: String,
    pub algorithm: SignatureAlgorithm,
    pub public_key: String,
}

impl SignatureTrustKey {
    pub fn validate(&self) -> Result<(), SignatureVerificationError> {
        if self.key_id.trim().is_empty() || self.key_id.contains(':') {
            return Err(SignatureVerificationError::InvalidKeyId);
        }
        match self.algorithm {
            SignatureAlgorithm::Ed25519 => decode_ed25519_public_key(self).map(|_| ()),
        }
    }
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum SignatureVerificationError {
    #[error("signatureChain is present but no trusted signature keys are configured")]
    MissingTrustedKeys,
    #[error("signatureChain entry must have form ed25519:v1:<keyId>:<base64Signature>")]
    BadEntryFormat,
    #[error("signatureChain key id is invalid")]
    InvalidKeyId,
    #[error("signatureChain references unknown key id {0:?}")]
    UnknownKey(String),
    #[error("signatureChain public key is invalid")]
    InvalidPublicKey,
    #[error("signatureChain signature is invalid")]
    InvalidSignature,
    #[error("could not build signature payload: {0}")]
    Payload(String),
}

#[derive(Clone, Debug, Default)]
pub struct ConfiguredSignatureVerifier {
    keys: BTreeMap<String, SignatureTrustKey>,
}

impl ConfiguredSignatureVerifier {
    pub fn new(keys: Vec<SignatureTrustKey>) -> Self {
        Self {
            keys: keys
                .into_iter()
                .map(|key| (key.key_id.clone(), key))
                .collect(),
        }
    }

    pub fn verify_lockfile_entry(
        &self,
        entry: &LockfileEntry,
    ) -> Result<(), SignatureVerificationError> {
        if entry.signature_chain.is_empty() {
            return Ok(());
        }
        if self.keys.is_empty() {
            return Err(SignatureVerificationError::MissingTrustedKeys);
        }
        let payload = signature_payload_bytes(entry)?;
        for signature in &entry.signature_chain {
            self.verify_signature_entry(signature, &payload)?;
        }
        Ok(())
    }

    fn verify_signature_entry(
        &self,
        raw: &str,
        payload: &[u8],
    ) -> Result<(), SignatureVerificationError> {
        let entry = ParsedSignatureChainEntry::parse(raw)?;
        let key = self
            .keys
            .get(entry.key_id)
            .ok_or_else(|| SignatureVerificationError::UnknownKey(entry.key_id.to_string()))?;
        match key.algorithm {
            SignatureAlgorithm::Ed25519 => verify_ed25519_signature(key, entry.signature, payload),
        }
    }
}

struct ParsedSignatureChainEntry<'a> {
    key_id: &'a str,
    signature: &'a str,
}

impl<'a> ParsedSignatureChainEntry<'a> {
    fn parse(raw: &'a str) -> Result<Self, SignatureVerificationError> {
        let mut parts = raw.splitn(4, ':');
        let algorithm = parts.next();
        let version = parts.next();
        let key_id = parts.next();
        let signature = parts.next();
        let (Some("ed25519"), Some("v1"), Some(key_id), Some(signature)) =
            (algorithm, version, key_id, signature)
        else {
            return Err(SignatureVerificationError::BadEntryFormat);
        };
        if key_id.trim().is_empty()
            || key_id.contains(':')
            || signature.trim().is_empty()
            || signature.contains(':')
        {
            return Err(SignatureVerificationError::BadEntryFormat);
        }
        Ok(Self { key_id, signature })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignaturePayload<'a> {
    domain: &'static str,
    module_id: &'a ModuleId,
    digest: &'a Digest,
    descriptor_hash: &'a str,
    version: &'a str,
    grant: &'a Grant,
}

pub(super) fn signature_payload_bytes(entry: &LockfileEntry) -> Result<Vec<u8>, SignatureVerificationError> {
    serde_json::to_vec(&SignaturePayload {
        domain: "kuzushi-kwp-signature-v1",
        module_id: &entry.module_id,
        digest: &entry.digest,
        descriptor_hash: &entry.descriptor_hash,
        version: &entry.version,
        grant: &entry.grant,
    })
    .map_err(|error| SignatureVerificationError::Payload(error.to_string()))
}

fn verify_ed25519_signature(
    key: &SignatureTrustKey,
    signature: &str,
    payload: &[u8],
) -> Result<(), SignatureVerificationError> {
    let verifying_key = decode_ed25519_public_key(key)?;
    let signature = BASE64
        .decode(signature.as_bytes())
        .map_err(|_| SignatureVerificationError::InvalidSignature)?;
    let signature = ed25519_dalek::Signature::from_slice(&signature)
        .map_err(|_| SignatureVerificationError::InvalidSignature)?;
    ed25519_dalek::Verifier::verify(&verifying_key, payload, &signature)
        .map_err(|_| SignatureVerificationError::InvalidSignature)
}

fn decode_ed25519_public_key(
    key: &SignatureTrustKey,
) -> Result<ed25519_dalek::VerifyingKey, SignatureVerificationError> {
    let public_key = BASE64
        .decode(key.public_key.as_bytes())
        .map_err(|_| SignatureVerificationError::InvalidPublicKey)?;
    let public_key: [u8; 32] = public_key
        .as_slice()
        .try_into()
        .map_err(|_| SignatureVerificationError::InvalidPublicKey)?;
    ed25519_dalek::VerifyingKey::from_bytes(&public_key)
        .map_err(|_| SignatureVerificationError::InvalidPublicKey)
}
