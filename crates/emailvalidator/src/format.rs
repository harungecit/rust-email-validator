//! Syntax validation of email addresses.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// How strictly the address syntax is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum FormatMode {
    /// The rules of PHP's `FILTER_VALIDATE_EMAIL` (the PHP package's default): an ASCII
    /// dot-atom or quoted local part of at most 64 characters, and a domain of two or more
    /// labels with an alphabetic (or punycode) TLD, or an IP literal. 254 characters at most.
    #[default]
    Filter,
    /// [`Filter`](Self::Filter), also allowing UTF-8 in the local part
    /// (`FILTER_FLAG_EMAIL_UNICODE`).
    FilterUnicode,
    /// RFC 5322 / RFC 6531: Unicode local parts and domains, quoted local parts, IP literals
    /// and single-label domains (`user@localhost`).
    Rfc,
    /// [`Rfc`](Self::Rfc) without the forms that produce RFC warnings and that real
    /// mailboxes practically never use: quoted local parts, IP literals and single-label
    /// domains.
    Strict,
}

impl FormatMode {
    /// The mode's configuration name: `filter`, `filter_unicode`, `rfc` or `strict`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Filter => "filter",
            Self::FilterUnicode => "filter_unicode",
            Self::Rfc => "rfc",
            Self::Strict => "strict",
        }
    }
}

impl FromStr for FormatMode {
    type Err = crate::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "filter" => Ok(Self::Filter),
            "filter_unicode" => Ok(Self::FilterUnicode),
            "rfc" => Ok(Self::Rfc),
            "strict" => Ok(Self::Strict),
            other => Err(crate::Error::Config(format!(
                "format mode `{other}` is not one of filter|filter_unicode|rfc|strict"
            ))),
        }
    }
}

impl std::fmt::Display for FormatMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Checks the syntax of an email address.
///
/// ```
/// use emailvalidator::format::{is_valid, FormatMode};
///
/// assert!(is_valid("user.name+tag@example.com", FormatMode::Filter));
/// assert!(!is_valid("user@localhost", FormatMode::Filter));
/// assert!(is_valid("user@localhost", FormatMode::Rfc));
/// assert!(is_valid("иван@example.com", FormatMode::FilterUnicode));
/// ```
#[must_use]
pub fn is_valid(email: &str, mode: FormatMode) -> bool {
    if email.is_empty() || email.chars().count() > 254 {
        return false;
    }

    let Some(at) = email.rfind('@') else {
        return false;
    };
    let (local, domain) = (&email[..at], &email[at + 1..]);

    let unicode_local = !matches!(mode, FormatMode::Filter);
    let allow_quoted = !matches!(mode, FormatMode::Strict);

    if !valid_local_part(local, unicode_local, allow_quoted) {
        return false;
    }

    if domain.starts_with('[') {
        return !matches!(mode, FormatMode::Strict) && valid_ip_literal(domain);
    }

    match mode {
        FormatMode::Filter | FormatMode::FilterUnicode => valid_filter_domain(domain),
        FormatMode::Rfc => valid_rfc_domain(domain, true),
        FormatMode::Strict => valid_rfc_domain(domain, false),
    }
}

fn valid_local_part(local: &str, unicode: bool, allow_quoted: bool) -> bool {
    if local.is_empty() || local.chars().count() > 64 {
        return false;
    }

    let bytes = local.as_bytes();
    let mut i = 0;

    loop {
        // One word: an atom or a quoted string.
        if bytes.get(i) == Some(&b'"') {
            if !allow_quoted {
                return false;
            }
            i += 1;
            loop {
                match bytes.get(i) {
                    None => return false,
                    Some(b'"') => {
                        i += 1;
                        break;
                    }
                    Some(b'\\') => {
                        // A quoted pair: backslash and any ASCII character.
                        match bytes.get(i + 1) {
                            Some(next) if next.is_ascii() => i += 2,
                            _ => return false,
                        }
                    }
                    Some(&b) if is_qtext(b) || (unicode && b >= 0x80) => i += 1,
                    Some(_) => return false,
                }
            }
        } else {
            let start = i;
            while let Some(&b) = bytes.get(i) {
                if is_atext(b) || (unicode && b >= 0x80) {
                    i += 1;
                } else {
                    break;
                }
            }
            if i == start {
                return false;
            }
        }

        match bytes.get(i) {
            None => return true,
            Some(b'.') if i + 1 < bytes.len() => i += 1,
            Some(_) => return false,
        }
    }
}

/// RFC 5322 `atext`.
const fn is_atext(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

/// The characters PHP's filter allows unescaped inside a quoted string.
const fn is_qtext(b: u8) -> bool {
    matches!(b, 0x01..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x21 | 0x23..=0x5B | 0x5D..=0x7F)
}

/// PHP filter domain: two or more labels, each `[a-z0-9]+(-+[a-z0-9]+)*` (optionally
/// `xn--` prefixed), under 64 characters, with a TLD starting with a letter or `xn--`.
fn valid_filter_domain(domain: &str) -> bool {
    if domain.len() > 253 || !domain.is_ascii() {
        return false;
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }

    let last = labels.len() - 1;
    labels.iter().enumerate().all(|(index, label)| {
        let lower = label.to_ascii_lowercase();
        if lower.is_empty() || lower.len() > 63 || !hyphenated_alnum(&lower) {
            return false;
        }
        if index == last {
            lower.starts_with("xn--") || lower.as_bytes()[0].is_ascii_alphabetic()
        } else {
            true
        }
    })
}

/// Letters and digits with single or repeated hyphens between them (never at an edge).
fn hyphenated_alnum(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// RFC 1035/5890 hostname, Unicode labels allowed (converted to ASCII when the `idna`
/// feature is on).
fn valid_rfc_domain(domain: &str, allow_single_label: bool) -> bool {
    let ascii = if domain.is_ascii() {
        domain.to_ascii_lowercase()
    } else {
        match crate::domain::to_ascii(domain) {
            Some(ascii) => ascii,
            // Without IDNA support, accept letters of any script in each label.
            None => return unicode_hostname(domain, allow_single_label),
        }
    };

    if ascii.is_empty() || ascii.len() > 253 {
        return false;
    }

    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 && !allow_single_label {
        return false;
    }

    labels.iter().all(|label| label.len() <= 63 && hyphenated_alnum(label))
        && labels
            .last()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()))
}

fn unicode_hostname(domain: &str, allow_single_label: bool) -> bool {
    let labels: Vec<&str> = domain.split('.').collect();
    (labels.len() >= 2 || allow_single_label)
        && labels.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
}

/// `[192.0.2.1]` or `[IPv6:2001:db8::1]`.
fn valid_ip_literal(domain: &str) -> bool {
    let Some(inner) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) else {
        return false;
    };

    match inner.get(..5) {
        Some(prefix) if prefix.eq_ignore_ascii_case("IPv6:") => Ipv6Addr::from_str(&inner[5..]).is_ok(),
        _ => Ipv4Addr::from_str(inner).is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::FormatMode::{Filter, FilterUnicode, Rfc, Strict};
    use super::*;

    /// Every case below was checked against PHP 8's `filter_var($email, FILTER_VALIDATE_EMAIL)`.
    #[test]
    fn filter_mode_matches_php() {
        for valid in [
            "user@example.com",
            "first.last@sub.example.co.uk",
            "user+tag@example.com",
            "x@a-b.io",
            "\"quotedname\"@example.com",
            "\"a\\\"b\"@example.com",
            "user@[192.168.0.1]",
            "user@[IPv6:2001:db8::1]",
            "o'reilly@example.com",
            "user@xn--bcher-kva.de",
            "USER@EXAMPLE.COM",
            "a@b.c1",
            "a@b--c.com",
            "a@b.c-d",
            "a@1.com",
        ] {
            assert!(is_valid(valid, Filter), "{valid} should be valid");
        }

        for invalid in [
            "",
            "plainaddress",
            "@example.com",
            "user@",
            "user@localhost",
            "user@example.123",
            ".user@example.com",
            "user.@example.com",
            "us..er@example.com",
            "user@-example.com",
            "user@example-.com",
            "user@exa_mple.com",
            "user name@example.com",
            "иван@example.com",
            "user@[300.1.1.1]",
            "user@example..com",
            "\"quoted name\"@example.com",
        ] {
            assert!(!is_valid(invalid, Filter), "{invalid} should be invalid");
        }

        let long_local = format!("{}@example.com", "a".repeat(65));
        assert!(!is_valid(&long_local, Filter));
        let long_label = format!("a@{}.com", "b".repeat(64));
        assert!(!is_valid(&long_label, Filter));
        let max_label = format!("a@{}.com", "b".repeat(63));
        assert!(is_valid(&max_label, Filter));
    }

    #[test]
    fn unicode_and_rfc_modes() {
        assert!(is_valid("иван@example.com", FilterUnicode));
        assert!(!is_valid("иван@почта.рф", FilterUnicode));
        assert!(is_valid("иван@почта.рф", Rfc));
        assert!(is_valid("user@localhost", Rfc));
        assert!(!is_valid("user@localhost", Strict));
        assert!(!is_valid("\"q\"@example.com", Strict));
        assert!(!is_valid("user@[192.168.0.1]", Strict));
        assert!(is_valid("user@example.com", Strict));
        assert!(!is_valid("user@123", Rfc));
    }

    #[test]
    fn parses_modes() {
        assert_eq!("STRICT".parse::<FormatMode>().unwrap(), Strict);
        assert!("nope".parse::<FormatMode>().is_err());
    }
}
