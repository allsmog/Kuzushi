//! Portable relative paths for review bundle entries. The grammar is
//! deliberately narrow so the same inventory is safe on Linux, macOS and
//! Windows: ASCII letters, digits, `.`, `_` and `-` in `/`-separated
//! components, no traversal and no reserved device names.

const MAX_PATH_BYTES: usize = 512;
const MAX_COMPONENT_BYTES: usize = 128;
const RESERVED_WINDOWS_NAMES: [&str; 4] = ["con", "prn", "aux", "nul"];

/// Why a bundle-relative path is unsafe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsafePathReason {
    Empty,
    TooLong,
    Absolute,
    EmptyComponent,
    Traversal,
    DisallowedCharacter,
    TrailingDotOrSpace,
    ReservedDeviceName,
}

impl UnsafePathReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Empty => "empty path",
            Self::TooLong => "path or component too long",
            Self::Absolute => "absolute path",
            Self::EmptyComponent => "empty path component",
            Self::Traversal => "path traversal component",
            Self::DisallowedCharacter => "character outside the portable set",
            Self::TrailingDotOrSpace => "component ends with a dot",
            Self::ReservedDeviceName => "reserved device name",
        }
    }
}

/// Validate one `/`-separated bundle-relative path.
pub fn validate_bundle_relative_path(path: &str) -> Result<(), UnsafePathReason> {
    if path.is_empty() {
        return Err(UnsafePathReason::Empty);
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(UnsafePathReason::TooLong);
    }
    if path.starts_with('/') {
        return Err(UnsafePathReason::Absolute);
    }
    path.split('/').try_for_each(validate_component)
}

fn validate_component(component: &str) -> Result<(), UnsafePathReason> {
    if component.is_empty() {
        return Err(UnsafePathReason::EmptyComponent);
    }
    if component == "." || component == ".." {
        return Err(UnsafePathReason::Traversal);
    }
    if component.len() > MAX_COMPONENT_BYTES {
        return Err(UnsafePathReason::TooLong);
    }
    if !component.bytes().all(is_portable_byte) {
        return Err(UnsafePathReason::DisallowedCharacter);
    }
    validate_component_suffix_and_name(component)
}

fn validate_component_suffix_and_name(component: &str) -> Result<(), UnsafePathReason> {
    if component.ends_with('.') {
        return Err(UnsafePathReason::TrailingDotOrSpace);
    }
    if is_reserved_device_name(component) {
        return Err(UnsafePathReason::ReservedDeviceName);
    }
    Ok(())
}

fn is_portable_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn is_reserved_device_name(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if RESERVED_WINDOWS_NAMES.contains(&stem.as_str()) {
        return true;
    }
    let numbered = stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"));
    matches!(numbered, Some(digit) if digit.len() == 1 && digit.as_bytes()[0].is_ascii_digit())
}

/// Key used to detect entries that collide on case-insensitive filesystems.
pub fn case_fold_key(path: &str) -> String {
    path.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_bundle_paths_are_accepted() {
        for path in [
            "case.json",
            "REVIEW.md",
            "omissions.json",
            "objects/sha256/f80b1fa820d95a87cf48f78eb6c298b427fda46207f7b52eaff6fb8ab1590c64",
        ] {
            assert_eq!(validate_bundle_relative_path(path), Ok(()), "{path}");
        }
    }

    #[test]
    fn traversal_absolute_and_platform_hazards_are_rejected() {
        let cases = [
            ("", UnsafePathReason::Empty),
            ("/etc/passwd", UnsafePathReason::Absolute),
            ("objects/../case.json", UnsafePathReason::Traversal),
            ("./case.json", UnsafePathReason::Traversal),
            ("objects//x", UnsafePathReason::EmptyComponent),
            ("objects\\x", UnsafePathReason::DisallowedCharacter),
            ("C:x", UnsafePathReason::DisallowedCharacter),
            ("caf\u{e9}.md", UnsafePathReason::DisallowedCharacter),
            ("a\u{1b}[31m", UnsafePathReason::DisallowedCharacter),
            ("notes.", UnsafePathReason::TrailingDotOrSpace),
            ("NUL.txt", UnsafePathReason::ReservedDeviceName),
            ("objects/com1", UnsafePathReason::ReservedDeviceName),
            ("lpt9.json", UnsafePathReason::ReservedDeviceName),
        ];
        for (path, expected) in cases {
            assert_eq!(
                validate_bundle_relative_path(path),
                Err(expected),
                "{path:?}"
            );
        }
        assert_eq!(validate_bundle_relative_path("computer.json"), Ok(()));
    }

    #[test]
    fn case_fold_key_detects_collisions() {
        assert_eq!(case_fold_key("Review.md"), case_fold_key("REVIEW.md"));
    }
}
