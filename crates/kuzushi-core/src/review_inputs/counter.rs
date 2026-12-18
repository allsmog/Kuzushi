//! A numerator over an explicit denominator, or an honest non-number.
use serde::Serialize;

/// `NotApplicable` means the denominator is known to be empty. `Unknown`
/// means the denominator itself is missing. Neither is a real zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Counter {
    Known {
        numerator: usize,
        denominator: usize,
    },
    NotApplicable,
    Unknown,
}

impl Counter {
    /// A known denominator of zero is `NotApplicable`. Callers derive the
    /// numerator from a subset of the denominator; it is never clamped.
    pub fn of(numerator: usize, denominator: usize) -> Self {
        match denominator {
            0 => Self::NotApplicable,
            _ => Self::Known {
                numerator,
                denominator,
            },
        }
    }

    /// `of` when the denominator is known, `Unknown` otherwise.
    pub fn from_optional(numerator: usize, denominator: Option<usize>) -> Self {
        denominator.map_or(Self::Unknown, |denominator| {
            Self::of(numerator, denominator)
        })
    }

    /// Display label: `3 of 4`, `not applicable` or `unknown`.
    pub fn label(self) -> String {
        match self {
            Self::Known {
                numerator,
                denominator,
            } => format!("{numerator} of {denominator}"),
            Self::NotApplicable => "not applicable".to_owned(),
            Self::Unknown => "unknown".to_owned(),
        }
    }

    /// `3 of 4 questions reviewed`, or `questions reviewed: unknown`.
    pub fn phrase(self, noun: &str) -> String {
        match self {
            Self::Known { .. } => format!("{} {noun}", self.label()),
            _ => format!("{noun}: {}", self.label()),
        }
    }
}
