//! Strict JSON reader for untrusted handoff and FVA input. It rejects
//! duplicate keys at any depth, nesting beyond a ceiling and trailing data.
//! `serde_json::Value` alone silently keeps the last duplicate key.

use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

/// Starting nesting ceiling from the handoff design.
pub const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("strict JSON rejected: {0}")]
pub struct StrictJsonError(pub String);

/// Parse `bytes` as one JSON value, rejecting duplicate keys and containers
/// nested deeper than `max_depth`.
pub fn parse_strict_json(bytes: &[u8], max_depth: usize) -> Result<Value, StrictJsonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let seed = StrictSeed {
        depth: 0,
        max_depth,
    };
    let value = seed
        .deserialize(&mut deserializer)
        .map_err(|error| StrictJsonError(error.to_string()))?;
    deserializer
        .end()
        .map_err(|error| StrictJsonError(error.to_string()))?;
    Ok(value)
}

#[derive(Clone, Copy)]
struct StrictSeed {
    depth: usize,
    max_depth: usize,
}

impl StrictSeed {
    fn nested<E: de::Error>(self) -> Result<Self, E> {
        if self.depth >= self.max_depth {
            return Err(E::custom("JSON nesting exceeds the ceiling"));
        }
        Ok(Self {
            depth: self.depth + 1,
            max_depth: self.max_depth,
        })
    }
}

impl<'de> DeserializeSeed<'de> for StrictSeed {
    type Value = Value;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let child = self.nested::<A::Error>()?;
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(child)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let child = self.nested::<A::Error>()?;
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate key `{key}`")));
            }
            let value = map.next_value_seed(child)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested_arrays(depth: usize) -> String {
        format!("{}{}", "[".repeat(depth), "]".repeat(depth))
    }

    #[test]
    fn duplicate_keys_are_rejected_at_any_depth() {
        assert!(parse_strict_json(br#"{"a":1,"a":2}"#, MAX_JSON_DEPTH).is_err());
        let nested = br#"{"outer":[{"k":"x","k":"y"}]}"#;
        let error = parse_strict_json(nested, MAX_JSON_DEPTH).unwrap_err();
        assert!(error.0.contains("duplicate key"), "{error}");
    }

    #[test]
    fn nesting_ceiling_is_inclusive() {
        assert!(parse_strict_json(nested_arrays(64).as_bytes(), 64).is_ok());
        assert!(parse_strict_json(nested_arrays(65).as_bytes(), 64).is_err());
    }

    #[test]
    fn trailing_data_and_non_json_are_rejected() {
        assert!(parse_strict_json(br#"{"a":1} {"b":2}"#, MAX_JSON_DEPTH).is_err());
        assert!(parse_strict_json(b"NaN", MAX_JSON_DEPTH).is_err());
    }

    #[test]
    fn ordinary_values_round_trip() {
        let value = parse_strict_json(br#"{"a":[1,-2,3.5,true,null,"t"]}"#, 4).unwrap();
        assert_eq!(value["a"][1], Value::from(-2));
        assert_eq!(value["a"][5], Value::from("t"));
    }
}
