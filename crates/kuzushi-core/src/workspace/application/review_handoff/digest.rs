//! SHA-256 helpers shared by the handoff writer, the offline verifier and the
//! FVA reader. Every digest is lowercase hex of raw bytes unless a caller names
//! another domain explicitly (see `fva_domains`).

use std::io::{self, Read};

use sha2::{Digest, Sha256};

/// The only digest algorithm accepted by `kuzushi.review-bundle/1`.
pub const SHA256_ALGORITHM: &str = "sha256";

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Lowercase hex SHA-256 of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// True when `value` is exactly 64 lowercase hex characters.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Accept `sha256:<hex>` or bare lowercase hex and return the bare hex.
pub fn parse_sha256_reference(value: &str) -> Option<String> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    is_sha256_hex(hex).then(|| hex.to_string())
}

/// Result of hashing a stream that stayed within its ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedDigest {
    pub length: u64,
    pub sha256: String,
    /// Bytes kept for structured parsing when the caller asked for them.
    pub retained: Option<Vec<u8>>,
}

/// Why a stream could not be hashed.
#[derive(Debug)]
pub enum StreamFailure {
    Io(io::Error),
    ExceedsCeiling,
}

/// Hash actual bytes from `reader`, failing once more than `ceiling` bytes
/// arrive. The declared length of a file is never trusted.
pub fn stream_sha256(
    reader: impl Read,
    ceiling: u64,
    retain: bool,
) -> Result<StreamedDigest, StreamFailure> {
    let mut limited = reader.take(ceiling.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut retained = retain.then(Vec::new);
    let mut buffer = vec![0_u8; STREAM_CHUNK_BYTES];
    let mut length = 0_u64;
    while let Some(read) = read_chunk(&mut limited, &mut buffer)? {
        length = length.saturating_add(read as u64);
        if length > ceiling {
            return Err(StreamFailure::ExceedsCeiling);
        }
        hasher.update(&buffer[..read]);
        if let Some(bytes) = retained.as_mut() {
            bytes.extend_from_slice(&buffer[..read]);
        }
    }
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(StreamedDigest {
        length,
        sha256,
        retained,
    })
}

fn read_chunk(reader: &mut impl Read, buffer: &mut [u8]) -> Result<Option<usize>, StreamFailure> {
    loop {
        match reader.read(buffer) {
            Ok(0) => return Ok(None),
            Ok(read) => return Ok(Some(read)),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(StreamFailure::Io(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors_match_raw_byte_sha256() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Synthetic design fixture `files.zero` from review-vectors.json.
        assert_eq!(
            sha256_hex(b"name\n"),
            "f80b1fa820d95a87cf48f78eb6c298b427fda46207f7b52eaff6fb8ab1590c64"
        );
    }

    #[test]
    fn streamed_digest_matches_in_memory_digest_and_retains_bytes() {
        let streamed = stream_sha256(&b"Export guide\n"[..], 64, true).expect("stream");
        assert_eq!(streamed.length, 13);
        assert_eq!(
            streamed.sha256,
            "3da9161c942fe17b325f6f8fe1ba3978e6746107d0fd18187b31b99afa41e124"
        );
        assert_eq!(streamed.retained.as_deref(), Some(&b"Export guide\n"[..]));
    }

    #[test]
    fn stream_over_ceiling_fails_instead_of_truncating() {
        let result = stream_sha256(&b"0123456789"[..], 9, false);
        assert!(matches!(result, Err(StreamFailure::ExceedsCeiling)));
        assert!(stream_sha256(&b"0123456789"[..], 10, false).is_ok());
    }

    #[test]
    fn digest_references_require_lowercase_hex() {
        let hex = sha256_hex(b"abc");
        assert_eq!(
            parse_sha256_reference(&format!("sha256:{hex}")),
            Some(hex.clone())
        );
        assert_eq!(parse_sha256_reference(&hex), Some(hex.clone()));
        assert_eq!(parse_sha256_reference(&hex.to_uppercase()), None);
        assert_eq!(parse_sha256_reference("sha1:abc"), None);
        assert_eq!(parse_sha256_reference(&hex[..63]), None);
    }
}
