//! Offline checks on the local part and domain: role accounts, plus addressing and typos.

use crate::result::{Suggestion, SuggestionReason};

fn split(email: &str) -> Option<(&str, &str)> {
    email.rfind('@').map(|at| (&email[..at], &email[at + 1..]))
}

/// Returns the role prefix an address uses, such as `admin` for `admin@`, `admin.eu@` or
/// `admin+x@`, or `None` for a personal address.
///
/// ```
/// let prefixes = ["admin".to_string(), "noreply".to_string()];
/// assert_eq!(emailvalidator::checks::role_prefix("Admin-EU+x@example.com", &prefixes), Some("admin"));
/// assert_eq!(emailvalidator::checks::role_prefix("adminton@example.com", &prefixes), None);
/// ```
#[must_use]
pub fn role_prefix<'p>(email: &str, prefixes: &'p [String]) -> Option<&'p str> {
    let (local, _) = split(email)?;
    let local = local.to_lowercase();
    let local = local.split('+').next().unwrap_or_default();

    prefixes
        .iter()
        .find(|prefix| local == prefix.as_str())
        .or_else(|| {
            prefixes.iter().find(|prefix| {
                local
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with(['.', '-', '_']))
            })
        })
        .map(String::as_str)
}

/// The domains known to support plus addressing.
pub const SUBADDRESS_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "yahoo.com",
    "yahoo.co.uk",
    "yahoo.fr",
    "yahoo.de",
    "protonmail.com",
    "proton.me",
    "pm.me",
    "fastmail.com",
    "fastmail.fm",
    "icloud.com",
    "me.com",
    "mac.com",
    "zoho.com",
    "zohomail.com",
    "hey.com",
    "tutanota.com",
    "tutanota.de",
    "tutamail.com",
    "tuta.com",
    "tuta.io",
];

/// Whether the local part contains a `+tag`.
#[must_use]
pub fn is_subaddressed(email: &str) -> bool {
    split(email).is_some_and(|(local, _)| local.contains('+'))
}

/// The address without its `+tag` (`user+news@x.com` → `user@x.com`).
#[must_use]
pub fn base_email(email: &str) -> String {
    match split(email) {
        Some((local, domain)) if local.contains('+') => {
            format!("{}@{domain}", local.split('+').next().unwrap_or_default())
        }
        _ => email.to_owned(),
    }
}

/// The `+tag` of an address, without the plus.
#[must_use]
pub fn subaddress_tag(email: &str) -> Option<&str> {
    let (local, _) = split(email)?;
    local.split_once('+').map(|(_, tag)| tag)
}

/// Whether the domain is known to deliver `user+tag@` to `user@`.
#[must_use]
pub fn supports_subaddressing(email: &str) -> bool {
    split(email).is_some_and(|(_, domain)| SUBADDRESS_DOMAINS.contains(&domain.to_lowercase().as_str()))
}

/// Suggests a correction for a mistyped domain: a known typo first, otherwise the closest
/// common domain within `max_distance` edits. Common domains are never reported.
#[must_use]
pub fn suggest(
    email: &str,
    common_domains: &[String],
    typo_mappings: &[(String, String)],
    max_distance: usize,
) -> Option<Suggestion> {
    let (local, domain) = split(email)?;
    let domain = domain.to_lowercase();

    if common_domains.contains(&domain) {
        return None;
    }

    let make = |suggested: &str, reason, confidence| Suggestion {
        original_email: email.to_owned(),
        suggested_email: format!("{local}@{suggested}"),
        original_domain: domain.clone(),
        suggested_domain: suggested.to_owned(),
        reason,
        confidence,
    };

    if let Some((_, correct)) = typo_mappings.iter().find(|(typo, _)| *typo == domain) {
        return Some(make(correct, SuggestionReason::KnownTypo, 100));
    }

    let max_distance = max_distance.clamp(1, 5);
    let mut best: Option<(&str, usize)> = None;

    for common in common_domains {
        if domain.len().abs_diff(common.len()) > max_distance {
            continue;
        }
        let distance = levenshtein(&domain, common);
        if distance > 0 && distance <= max_distance && best.is_none_or(|(_, d)| distance < d) {
            best = Some((common, distance));
        }
    }

    best.map(|(suggested, distance)| {
        #[allow(
            clippy::cast_precision_loss,
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss
        )]
        let confidence = ((1.0 - distance as f64 / domain.len().max(1) as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u8;
        make(suggested, SuggestionReason::SimilarDomain, confidence)
    })
}

/// Byte-wise Levenshtein distance, as PHP's `levenshtein()`.
#[must_use]
pub fn levenshtein(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0; b.len() + 1];

    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            current[j + 1] = substitution.min(previous[j + 1] + 1).min(current[j] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }

    previous[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    #[test]
    fn detects_roles() {
        let config = Config::default();
        let prefixes = &config.role_based_prefixes;
        assert!(role_prefix("admin@x.com", prefixes).is_some());
        assert!(role_prefix("no-reply@x.com", prefixes).is_some());
        assert!(role_prefix("support_team@x.com", prefixes).is_some());
        assert!(role_prefix("info+tag@x.com", prefixes).is_some());
        assert!(role_prefix("john@x.com", prefixes).is_none());
        assert!(role_prefix("information@x.com", prefixes).is_none());
        assert!(role_prefix("noat", prefixes).is_none());
    }

    #[test]
    fn handles_subaddresses() {
        assert!(is_subaddressed("user+news@gmail.com"));
        assert_eq!(base_email("user+news+x@gmail.com"), "user@gmail.com");
        assert_eq!(subaddress_tag("user+news@gmail.com"), Some("news"));
        assert_eq!(base_email("user@gmail.com"), "user@gmail.com");
        assert!(supports_subaddressing("a@GMAIL.com"));
    }

    #[test]
    fn suggests_corrections() {
        let config = Config::default();
        let suggest = |email| suggest(email, &config.common_domains, &config.typo_mappings, 2);

        let known = suggest("john@gmial.com").unwrap();
        assert_eq!(known.suggested_email, "john@gmail.com");
        assert_eq!(known.reason, SuggestionReason::KnownTypo);
        assert_eq!(known.confidence, 100);

        let similar = suggest("john@gmaik.com").unwrap();
        assert_eq!(similar.suggested_domain, "gmail.com");
        assert_eq!(similar.reason, SuggestionReason::SimilarDomain);
        assert_eq!(similar.confidence, 89);

        assert!(suggest("john@gmail.com").is_none());
        assert!(suggest("john@my-company.com").is_none());
    }

    #[test]
    fn levenshtein_matches_php() {
        assert_eq!(levenshtein("kitten", "sitting"), 3);
        assert_eq!(levenshtein("", "abc"), 3);
        assert_eq!(levenshtein("gmail.com", "gmail.com"), 0);
    }
}
