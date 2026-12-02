//! Domain helpers shared by the checks and the list loader.

/// Returns the part after the last `@`, or the whole input when it has none.
#[must_use]
pub fn extract(email_or_domain: &str) -> &str {
    match email_or_domain.rfind('@') {
        Some(at) => &email_or_domain[at + 1..],
        None => email_or_domain,
    }
}

/// Normalizes an email address or bare domain to the domain used for list lookups:
/// trimmed, lowercase, without a trailing dot and, with the `idna` feature, in its
/// ASCII (punycode) form. Returns `None` when nothing is left.
///
/// ```
/// assert_eq!(emailvalidator::domain::normalize(" User@Mailinator.COM. "), Some("mailinator.com".into()));
/// assert_eq!(emailvalidator::domain::normalize("user@"), None);
/// ```
#[must_use]
pub fn normalize(email_or_domain: &str) -> Option<String> {
    let domain = extract(email_or_domain.trim()).trim().trim_end_matches('.');

    if domain.is_empty() {
        return None;
    }

    if !domain.is_ascii()
        && let Some(ascii) = to_ascii(domain)
    {
        return Some(ascii);
    }

    Some(domain.to_lowercase())
}

/// Converts an internationalized domain to its ASCII form (UTS #46).
#[cfg(feature = "idna")]
#[must_use]
pub fn to_ascii(domain: &str) -> Option<String> {
    idna::domain_to_ascii(domain).ok().filter(|ascii| !ascii.is_empty())
}

/// Converts an internationalized domain to its ASCII form. Without the `idna` feature the
/// domain is returned unchanged (`None`).
#[cfg(not(feature = "idna"))]
#[must_use]
pub fn to_ascii(_domain: &str) -> Option<String> {
    None
}

/// Converts a punycode label or domain (`xn--...`) to Unicode, when the `idna` feature is on.
#[cfg(feature = "idna")]
#[must_use]
pub fn to_unicode(domain: &str) -> String {
    let (unicode, result) = idna::domain_to_unicode(domain);
    if result.is_ok() { unicode } else { domain.to_owned() }
}

/// Without the `idna` feature the domain is returned unchanged.
#[cfg(not(feature = "idna"))]
#[must_use]
pub fn to_unicode(domain: &str) -> String {
    domain.to_owned()
}

/// Whether `domain` is a syntactically valid, lowercase, ASCII hostname with at least two
/// labels and a TLD of two or more characters (the rule list entries must follow).
#[must_use]
pub fn is_valid(domain: &str) -> bool {
    if !(4..=253).contains(&domain.len()) {
        return false;
    }

    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }

    let valid_label = |label: &str| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && bytes[0] != b'-'
            && bytes[bytes.len() - 1] != b'-'
    };

    labels.iter().all(|label| valid_label(label)) && labels.last().is_some_and(|tld| tld.len() >= 2)
}

/// Returns the domain followed by each of its parent domains that still has a dot, from
/// most to least specific.
///
/// ```
/// assert_eq!(
///     emailvalidator::domain::with_parents("a.b.mailinator.com"),
///     ["a.b.mailinator.com", "b.mailinator.com", "mailinator.com"]
/// );
/// ```
#[must_use]
pub fn with_parents(domain: &str) -> Vec<&str> {
    let mut candidates = Vec::new();
    let mut rest = domain;
    while let Some(dot) = rest.find('.') {
        candidates.push(rest);
        rest = &rest[dot + 1..];
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_domains() {
        assert!(is_valid("mailinator.com"));
        assert!(is_valid("a-b.co"));
        assert!(is_valid("xn--80ak6aa92e.com"));
        assert!(!is_valid("localhost"));
        assert!(!is_valid("-bad.com"));
        assert!(!is_valid("bad-.com"));
        assert!(!is_valid("a.c"));
        assert!(!is_valid("Upper.com"));
        assert!(!is_valid("a..com"));
    }

    #[test]
    fn lists_parents() {
        assert_eq!(with_parents("mailinator.com"), ["mailinator.com"]);
        assert!(with_parents("localhost").is_empty());
    }

    #[cfg(feature = "idna")]
    #[test]
    fn normalizes_unicode_domains() {
        assert_eq!(normalize("user@BÜCHER.de").as_deref(), Some("xn--bcher-kva.de"));
        assert_eq!(to_unicode("xn--bcher-kva.de"), "bücher.de");
    }
}
