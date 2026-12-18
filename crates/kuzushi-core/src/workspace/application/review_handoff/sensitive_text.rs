//! Conservative screening for text that must not leave the workspace by
//! default: absolute paths, local usernames and credential-like values. A
//! match withholds the whole field behind a declared omission. Over-withholding
//! is visible in the preview; under-withholding is not, so the rules lean
//! toward withholding.

use serde::{Deserialize, Serialize};

/// Explicit local facts the projection must redact. The caller supplies them
/// from the operator environment at an adapter boundary; this module never
/// reads the environment itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalRedactionContext {
    pub local_usernames: Vec<String>,
    pub absolute_roots: Vec<String>,
}

/// Category of a sensitive match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SensitiveTextKind {
    CredentialLike,
    AbsolutePath,
    LocalUsername,
}

const CREDENTIAL_MARKERS: [&str; 14] = [
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "private key",
    "private_key",
    "token=",
    "token:",
    "bearer ",
    "authorization:",
    "-----begin",
];

const CREDENTIAL_TOKEN_PREFIXES: [&str; 6] =
    ["akia", "ghp_", "github_pat_", "sk-", "xoxb-", "xoxp-"];

const ABSOLUTE_PATH_MARKERS: [&str; 6] =
    ["/users/", "/home/", "/root/", "/private/", "/var/", "/tmp/"];

/// Return the first sensitive category found in `text`, if any.
pub fn screen_sensitive_text(
    text: &str,
    context: &LocalRedactionContext,
) -> Option<SensitiveTextKind> {
    let lowered = text.to_lowercase();
    if looks_credential_like(&lowered) {
        return Some(SensitiveTextKind::CredentialLike);
    }
    if looks_like_absolute_path(text, &lowered, context) {
        return Some(SensitiveTextKind::AbsolutePath);
    }
    mentions_local_username(&lowered, context).then_some(SensitiveTextKind::LocalUsername)
}

fn looks_credential_like(lowered: &str) -> bool {
    CREDENTIAL_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
        || words(lowered).any(|word| {
            CREDENTIAL_TOKEN_PREFIXES
                .iter()
                .any(|prefix| word.starts_with(prefix) && word.len() >= 16)
        })
}

fn looks_like_absolute_path(text: &str, lowered: &str, context: &LocalRedactionContext) -> bool {
    ABSOLUTE_PATH_MARKERS
        .iter()
        .any(|marker| lowered.contains(marker))
        || context
            .absolute_roots
            .iter()
            .any(|root| !root.is_empty() && text.contains(root.as_str()))
        || words(text).any(is_absolute_path_token)
}

fn is_absolute_path_token(word: &str) -> bool {
    let unix_like = word.starts_with('/') && word[1..].contains('/');
    let home_relative = word.starts_with("~/");
    let bytes = word.as_bytes();
    let windows_drive = bytes.len() > 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    unix_like || home_relative || windows_drive || word.starts_with("\\\\")
}

fn mentions_local_username(lowered: &str, context: &LocalRedactionContext) -> bool {
    context
        .local_usernames
        .iter()
        .map(|name| name.to_lowercase())
        .filter(|name| !name.is_empty())
        .any(|name| identifier_words(lowered).any(|word| word == name))
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|ch: char| {
        ch.is_whitespace() || matches!(ch, '"' | '\'' | '`' | '(' | ')' | ',' | ';')
    })
    .filter(|word| !word.is_empty())
}

fn identifier_words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|ch: char| !(ch.is_alphanumeric() || ch == '_' || ch == '-' || ch == '.'))
        .filter(|word| !word.is_empty())
}

/// Replace terminal controls and other control characters so disclosed text
/// stays inert when printed. Newlines and tabs are kept.
pub fn inert_text(text: &str) -> String {
    text.chars()
        .map(|ch| match ch {
            '\n' | '\t' => ch,
            ch if ch.is_control() => '\u{FFFD}',
            ch => ch,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> LocalRedactionContext {
        LocalRedactionContext {
            local_usernames: vec!["devuser".into()],
            absolute_roots: vec!["D:\\work".into()],
        }
    }

    #[test]
    fn benign_review_text_passes() {
        for text in [
            "Empty selection still writes only the header row.",
            "token_authorization_at_most_once holds for the abstract model.",
            "See src/export.rs and src/defaults.rs.",
        ] {
            assert_eq!(screen_sensitive_text(text, &context()), None, "{text}");
        }
    }

    #[test]
    fn credential_like_values_are_flagged() {
        for text in [
            "set password=hunter2 before running",
            "Authorization: Bearer abc",
            "key AKIAEXAMPLEEXAMPLE00 leaked",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
        ] {
            assert_eq!(
                screen_sensitive_text(text, &context()),
                Some(SensitiveTextKind::CredentialLike),
                "{text}"
            );
        }
    }

    #[test]
    fn absolute_paths_and_usernames_are_flagged() {
        let ctx = context();
        assert_eq!(
            screen_sensitive_text("checked /opt/app/src/export.rs", &ctx),
            Some(SensitiveTextKind::AbsolutePath)
        );
        assert_eq!(
            screen_sensitive_text("see ~/notes.md", &ctx),
            Some(SensitiveTextKind::AbsolutePath)
        );
        assert_eq!(
            screen_sensitive_text("copied from C:\\repo\\x", &ctx),
            Some(SensitiveTextKind::AbsolutePath)
        );
        assert_eq!(
            screen_sensitive_text("under D:\\work today", &ctx),
            Some(SensitiveTextKind::AbsolutePath)
        );
        assert_eq!(
            screen_sensitive_text("reviewed by DevUser yesterday", &ctx),
            Some(SensitiveTextKind::LocalUsername)
        );
        assert_eq!(screen_sensitive_text("a devusers group", &ctx), None);
    }

    #[test]
    fn inert_text_neutralizes_terminal_controls() {
        assert_eq!(
            inert_text("ok\u{1b}[2Jx\nnext\u{7}"),
            "ok\u{FFFD}[2Jx\nnext\u{FFFD}"
        );
    }
}
