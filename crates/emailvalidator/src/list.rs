//! Parsing of domain lists: plain text (one domain per line) or JSON.

use std::collections::HashSet;
use std::io;
use std::path::Path;

use crate::domain;

/// The outcome of [`parse_with_stats`]: the domains found, deduplicated in their original
/// order, and the number of entries rejected as invalid.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedList {
    /// The valid, normalized domains.
    pub domains: Vec<String>,
    /// How many non-comment entries were not valid domains.
    pub invalid: usize,
}

/// Parses a domain list.
///
/// Accepted formats: one domain per line (`#`, `;` and `//` comments, inline `# notes` and
/// `*.` wildcard prefixes are allowed), or a JSON array/object whose string values are
/// domains. Entries are normalized (lowercase, IDN to ASCII) and invalid entries are skipped.
///
/// ```
/// let domains = emailvalidator::list::parse("# temp mail\nMailinator.com\n*.yopmail.com # wildcard\nnot a domain\n");
/// assert_eq!(domains, ["mailinator.com", "yopmail.com"]);
/// ```
#[must_use]
pub fn parse(content: &str) -> Vec<String> {
    parse_with_stats(content).domains
}

/// Like [`parse`], also counting the rejected entries.
#[must_use]
pub fn parse_with_stats(content: &str) -> ParsedList {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let trimmed = content.trim_start();

    let json_values = if trimmed.starts_with('[') || trimmed.starts_with('{') {
        json_strings(trimmed)
    } else {
        None
    };

    let values: Box<dyn Iterator<Item = &str>> = match &json_values {
        Some(values) => Box::new(values.iter().map(String::as_str)),
        None => Box::new(content.lines()),
    };

    let mut seen = HashSet::new();
    let mut parsed = ParsedList::default();

    for value in values {
        let value = value.trim();
        if value.is_empty() || value.starts_with('#') || value.starts_with(';') || value.starts_with("//") {
            continue;
        }

        // Strip inline comments ("domain.com # note") and wildcard prefixes ("*.domain.com").
        let value = strip_inline_comment(value);
        let value = value.strip_prefix("*.").unwrap_or(value);

        match domain::normalize(value) {
            Some(domain) if domain::is_valid(&domain) => {
                if seen.insert(domain.clone()) {
                    parsed.domains.push(domain);
                }
            }
            _ => parsed.invalid += 1,
        }
    }

    parsed
}

/// Reads and parses a list file.
///
/// # Errors
///
/// Returns the I/O error when the file can't be read.
pub fn parse_file(path: impl AsRef<Path>) -> io::Result<Vec<String>> {
    Ok(parse(&std::fs::read_to_string(path)?))
}

/// Whether a downloaded body looks like an HTML page rather than a list (an error page or
/// a login wall served with status 200).
#[must_use]
pub fn looks_like_html(content: &str) -> bool {
    let head: String = content
        .trim_start()
        .chars()
        .take(512)
        .collect::<String>()
        .to_lowercase();
    head.starts_with("<!doctype") || head.starts_with("<html") || head.contains("<head") || head.contains("<body")
}

fn strip_inline_comment(value: &str) -> &str {
    let bytes = value.as_bytes();
    for (index, window) in bytes.windows(2).enumerate() {
        if window[0].is_ascii_whitespace() && (window[1] == b'#' || window[1] == b';') {
            return value[..index].trim_end();
        }
    }
    value
}

/// Extracts every string from a JSON document, without a JSON dependency: the list
/// formats in the wild are flat arrays or objects of strings.
fn json_strings(content: &str) -> Option<Vec<String>> {
    let mut values = Vec::new();
    let mut chars = content.chars();
    let mut depth = 0i32;

    while let Some(c) = chars.next() {
        match c {
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            '"' => {
                let mut value = String::new();
                loop {
                    match chars.next()? {
                        '"' => break,
                        '\\' => match chars.next()? {
                            'n' => value.push('\n'),
                            't' => value.push('\t'),
                            'u' => {
                                let hex: String = chars.by_ref().take(4).collect();
                                value.push(char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?);
                            }
                            other => value.push(other),
                        },
                        other => value.push(other),
                    }
                }
                values.push(value);
            }
            _ => {}
        }
    }

    (depth == 0).then_some(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_lists() {
        let parsed = parse_with_stats("\u{feff}a.com\r\nB.com ; note\n\n// c\nbad\na.com\n");
        assert_eq!(parsed.domains, ["a.com", "b.com"]);
        assert_eq!(parsed.invalid, 1);
    }

    #[test]
    fn parses_json_lists() {
        assert_eq!(parse(r#"["a.com", "b.org"]"#), ["a.com", "b.org"]);
        assert_eq!(
            parse(r#"{"domains": ["a.com"], "x": {"y": "b.net"}}"#),
            ["a.com", "b.net"]
        );
    }

    #[test]
    fn detects_html() {
        assert!(looks_like_html("  <!DOCTYPE html><html>"));
        assert!(!looks_like_html("mailinator.com\n"));
    }
}
