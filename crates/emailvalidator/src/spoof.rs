//! Homograph detection: mixed scripts and invisible characters.
//!
//! The PHP package uses ICU's `Spoofchecker` with the `SINGLE_SCRIPT | INVISIBLE` checks. This
//! module implements the same idea without ICU: the local part and each domain label must
//! resolve to a single script (UTS #39 "resolved script set", using script extensions and
//! the Han augmentation for Japanese, Korean and Chinese), and must not contain default-
//! ignorable or bidi control characters.

use unicode_script::{Script, ScriptExtension, UnicodeScript};

/// Whether an address mixes scripts inside its local part or one of its domain labels, or
/// contains invisible characters. Single-script addresses in any script pass.
///
/// ```
/// use emailvalidator::spoof::is_spoofed;
///
/// assert!(is_spoofed("user@gm\u{0430}il.com"));   // Cyrillic "а" inside a Latin label
/// assert!(is_spoofed("pay\u{200B}pal@example.com")); // zero-width space
/// assert!(!is_spoofed("иван@почта.рф"));
/// assert!(!is_spoofed("田中さん@例え.jp"));
/// assert!(!is_spoofed("john.doe@example.com"));
/// ```
#[must_use]
pub fn is_spoofed(email: &str) -> bool {
    let (local, domain) = match email.rfind('@') {
        Some(at) => (&email[..at], Some(&email[at + 1..])),
        None => (email, None),
    };

    if is_suspicious(local) {
        return true;
    }

    domain.is_some_and(|domain| {
        domain.split('.').any(|label| {
            if label.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("xn--")) {
                is_suspicious(&crate::domain::to_unicode(label))
            } else {
                is_suspicious(label)
            }
        })
    })
}

/// Whether one part (a local part or a label) is suspicious.
#[must_use]
pub fn is_suspicious(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }

    if part.chars().any(is_invisible) {
        return true;
    }

    if part.is_ascii() {
        return false;
    }

    // The resolved script set: the intersection of every character's augmented script
    // extensions. Common and Inherited characters (digits, punctuation, combining marks)
    // belong to every script and don't narrow the set.
    let mut resolved: Option<Vec<&'static str>> = None;

    for c in part.chars() {
        if matches!(c.script(), Script::Common | Script::Inherited | Script::Unknown) {
            continue;
        }

        let scripts = augmented(ScriptExtension::from(c));
        resolved = Some(match resolved {
            None => scripts,
            Some(current) => current.into_iter().filter(|s| scripts.contains(s)).collect(),
        });

        if resolved.as_ref().is_some_and(Vec::is_empty) {
            return true;
        }
    }

    false
}

/// A character's script extensions, augmented as UTS #39 describes: Han also counts as
/// Japanese, Korean and Han-with-Bopomofo; Hiragana and Katakana as Japanese; Hangul as
/// Korean; Bopomofo as Han-with-Bopomofo.
fn augmented(extension: ScriptExtension) -> Vec<&'static str> {
    let mut scripts: Vec<&'static str> = extension.iter().map(Script::short_name).collect();

    let add = |name: &'static str, scripts: &mut Vec<&'static str>| {
        if !scripts.contains(&name) {
            scripts.push(name);
        }
    };

    let snapshot = scripts.clone();
    for script in snapshot {
        match script {
            "Hani" => {
                add("Jpan", &mut scripts);
                add("Kore", &mut scripts);
                add("Hanb", &mut scripts);
            }
            "Hira" | "Kana" => add("Jpan", &mut scripts),
            "Hang" => add("Kore", &mut scripts),
            "Bopo" => add("Hanb", &mut scripts),
            _ => {}
        }
    }

    scripts
}

/// Default-ignorable code points and bidi controls: they render as nothing, so they can
/// make two different addresses look the same.
const fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_mixed_scripts() {
        assert!(is_spoofed("\u{0430}pple@example.com"));
        assert!(is_spoofed("ab\u{03B1}@example.com")); // Greek alpha
    }

    #[cfg(feature = "idna")]
    #[test]
    fn decodes_punycode_labels() {
        // "аpple" with a Cyrillic "а", in punycode.
        assert!(is_spoofed("user@xn--pple-43d.com"));
    }

    #[test]
    fn accepts_single_scripts() {
        for ok in [
            "user@example.com",
            "müller@bücher.de",
            "ελένη@παράδειγμα.gr",
            "김철수@예시.kr",
            "user123@例子.中国",
        ] {
            assert!(!is_spoofed(ok), "{ok}");
        }
    }

    #[test]
    fn flags_invisible_characters() {
        assert!(is_spoofed("user\u{200D}@example.com"));
        assert!(is_spoofed("user@exa\u{00AD}mple.com"));
    }
}
