//! Pure-Rust parser for discovering driver sections and include directives in
//! repository-local Git configuration files.

use std::collections::BTreeSet;

/// Relevant entries extracted from a single Git config file.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ParsedConfigFile {
    pub(super) filter_drivers: BTreeSet<String>,
    pub(super) diff_drivers: BTreeSet<String>,
    pub(super) include_paths: Vec<String>,
}

/// Extract `filter.<driver>`, `diff.<driver>`, and `include`/`includeIf` paths
/// from the text of a Git configuration file.
pub(super) fn parse_git_config(contents: &str) -> ParsedConfigFile {
    let mut parsed = ParsedConfigFile::default();
    let mut in_include_section = false;
    for raw_line in contents.lines() {
        process_config_line(raw_line, &mut in_include_section, &mut parsed);
    }
    parsed
}

fn process_config_line(
    raw_line: &str,
    in_include_section: &mut bool,
    parsed: &mut ParsedConfigFile,
) {
    let trimmed = raw_line.trim_start();
    if is_blank_or_comment(trimmed) {
        return;
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        process_section_line(after_bracket, in_include_section, parsed);
        return;
    }
    if *in_include_section {
        record_include_path(trimmed, parsed);
    }
}

fn process_section_line(
    after_bracket: &str,
    in_include_section: &mut bool,
    parsed: &mut ParsedConfigFile,
) {
    let Some((header, trailing)) = split_section_header(after_bracket) else {
        return;
    };
    let Some((section, subsection)) = parse_section_header(header) else {
        return;
    };
    record_section(&section, subsection, in_include_section, parsed);
    if *in_include_section {
        record_include_path(trailing.trim_start(), parsed);
    }
}

fn record_section(
    section: &str,
    subsection: Option<String>,
    in_include_section: &mut bool,
    parsed: &mut ParsedConfigFile,
) {
    *in_include_section = matches!(section, "include" | "includeif");
    let Some(driver) = subsection.filter(|name| is_usable_driver_name(name)) else {
        return;
    };
    match section {
        "filter" => {
            parsed.filter_drivers.insert(driver);
        }
        "diff" => {
            parsed.diff_drivers.insert(driver);
        }
        _ => {}
    }
}

fn split_section_header(after_bracket: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, ch) in after_bracket.char_indices() {
        if step_header_quote_state(ch, &mut in_quotes, &mut escaped) {
            continue;
        }
        if !in_quotes && ch == ']' {
            return Some((&after_bracket[..index], &after_bracket[index + 1..]));
        }
    }
    None
}

fn step_header_quote_state(ch: char, in_quotes: &mut bool, escaped: &mut bool) -> bool {
    if *escaped {
        *escaped = false;
        return true;
    }
    if *in_quotes && ch == '\\' {
        *escaped = true;
        return true;
    }
    if ch == '"' {
        *in_quotes = !*in_quotes;
        return true;
    }
    false
}

fn parse_section_header(header: &str) -> Option<(String, Option<String>)> {
    let trimmed = header.trim();
    let split = trimmed
        .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '-'))
        .unwrap_or(trimmed.len());
    let section = trimmed[..split].to_ascii_lowercase();
    if section.is_empty() {
        return None;
    }
    parse_subsection(&trimmed[split..]).map(|subsection| (section, subsection))
}

fn parse_subsection(rest: &str) -> Option<Option<String>> {
    if rest.is_empty() {
        return Some(None);
    }
    if let Some(legacy) = rest.strip_prefix('.') {
        return Some(Some(legacy.to_ascii_lowercase()));
    }
    let quoted = rest.trim_start();
    if quoted.is_empty() {
        return Some(None);
    }
    parse_quoted_value(quoted).map(Some)
}

fn parse_quoted_value(input: &str) -> Option<String> {
    let body = input.strip_prefix('"')?.strip_suffix('"')?;
    Some(unescape_quoted_body(body))
}

fn unescape_quoted_body(body: &str) -> String {
    let mut output = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                output.push(next);
            }
            continue;
        }
        output.push(ch);
    }
    output
}

fn record_include_path(line: &str, parsed: &mut ParsedConfigFile) {
    if let Some(path) = extract_include_path(line) {
        parsed.include_paths.push(path);
    }
}

fn extract_include_path(line: &str) -> Option<String> {
    let (key, raw_value) = line.split_once('=')?;
    if !key.trim().eq_ignore_ascii_case("path") {
        return None;
    }
    let value = parse_config_value(raw_value);
    (!value.is_empty()).then_some(value)
}

fn parse_config_value(raw: &str) -> String {
    let mut output = String::new();
    let mut in_quotes = false;
    let mut chars = raw.trim().chars();
    while let Some(ch) = chars.next() {
        if !step_value_char(ch, &mut chars, &mut in_quotes, &mut output) {
            break;
        }
    }
    output.trim_end().to_string()
}

fn step_value_char(
    ch: char,
    chars: &mut std::str::Chars<'_>,
    in_quotes: &mut bool,
    output: &mut String,
) -> bool {
    if !*in_quotes && matches!(ch, '#' | ';') {
        return false;
    }
    if ch == '"' {
        *in_quotes = !*in_quotes;
        return true;
    }
    if ch == '\\' {
        append_escaped_value_char(chars, output);
        return true;
    }
    output.push(ch);
    true
}

fn append_escaped_value_char(chars: &mut std::str::Chars<'_>, output: &mut String) {
    if let Some(next) = chars.next() {
        let decoded = match next {
            'n' => '\n',
            't' => '\t',
            'b' => '\x08',
            other => other,
        };
        output.push(decoded);
    }
}

fn is_usable_driver_name(name: &str) -> bool {
    !name.is_empty() && !name.contains(['\0', '\r', '\n'])
}

fn is_blank_or_comment(trimmed: &str) -> bool {
    trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';')
}
