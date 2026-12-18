//! Domain-separated SHA-256 digests over canonical JSON.
//!
//! `domain_digest(domain, value)` computes
//! `SHA256(UTF8(domain) || 0x00 || canonical_json(value))` and labels the
//! result with its domain. The canonical form follows RFC 8785 for the value
//! domain used here: strings, booleans, null, arrays, objects and integers in
//! the IEEE-754 safe range. Object keys sort by UTF-16 code units. Floating
//! point and unsafe integers are rejected instead of rounded.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

/// Largest integer every JSON consumer represents exactly (2^53 - 1).
pub const SAFE_INTEGER_MAX: u64 = (1 << 53) - 1;

/// A digest value with its native domain label. Values from different
/// domains are never compared, and a native hash is never relabeled.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DigestRef {
    pub domain: String,
    pub value: String,
}

impl DigestRef {
    pub fn new(domain: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            domain: domain.into(),
            value: value.into(),
        }
    }

    /// Both the domain label and the value are non-blank.
    pub fn is_well_formed(&self) -> bool {
        !self.domain.trim().is_empty() && !self.value.trim().is_empty()
    }

    /// True only for two well-formed digests in the same domain.
    pub fn comparable_with(&self, other: &Self) -> bool {
        self.is_well_formed() && other.is_well_formed() && self.domain == other.domain
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    #[error("number {0} is not a safe integer")]
    UnsafeNumber(String),
    #[error("value cannot be serialized: {0}")]
    Serialize(String),
}

/// Canonical JSON text for one value. Rejects non-integer and unsafe numbers.
pub fn canonical_json(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Domain-separated digest of a serializable value.
pub fn domain_digest<T: Serialize>(domain: &str, value: &T) -> Result<DigestRef, CanonicalError> {
    let value = serde_json::to_value(value)
        .map_err(|error| CanonicalError::Serialize(error.to_string()))?;
    let canonical = canonical_json(&value)?;
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update([0_u8]);
    hasher.update(canonical.as_bytes());
    let digest = hasher.finalize();
    Ok(DigestRef::new(domain, lower_hex(digest.iter())))
}

fn lower_hex<'a>(bytes: impl Iterator<Item = &'a u8>) -> String {
    bytes.map(|byte| format!("{byte:02x}")).collect()
}

fn write_value(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Number(number) => write_number(number, out),
        Value::Array(items) => write_array(items, out),
        Value::Object(map) => write_object(map, out),
        scalar => {
            out.push_str(&scalar.to_string());
            Ok(())
        }
    }
}

fn write_number(number: &Number, out: &mut String) -> Result<(), CanonicalError> {
    let safe = number
        .as_i64()
        .is_some_and(|value| value.unsigned_abs() <= SAFE_INTEGER_MAX)
        || number
            .as_u64()
            .is_some_and(|value| value <= SAFE_INTEGER_MAX);
    if !safe {
        return Err(CanonicalError::UnsafeNumber(number.to_string()));
    }
    out.push_str(&number.to_string());
    Ok(())
}

fn write_array(items: &[Value], out: &mut String) -> Result<(), CanonicalError> {
    out.push('[');
    for (index, item) in items.iter().enumerate() {
        out.push_str(if index == 0 { "" } else { "," });
        write_value(item, out)?;
    }
    out.push(']');
    Ok(())
}

fn write_object(map: &Map<String, Value>, out: &mut String) -> Result<(), CanonicalError> {
    let mut entries = map.iter().collect::<Vec<_>>();
    entries.sort_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
    out.push('{');
    for (index, (key, item)) in entries.into_iter().enumerate() {
        out.push_str(if index == 0 { "" } else { "," });
        out.push_str(&Value::String(key.clone()).to_string());
        out.push(':');
        write_value(item, out)?;
    }
    out.push('}');
    Ok(())
}
