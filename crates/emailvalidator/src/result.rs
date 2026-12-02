//! Results returned by the validator.

use std::fmt;

/// A check that can pass or fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Check {
    /// Address syntax.
    Format,
    /// Mixed-script or invisible characters.
    Spoof,
    /// Disposable provider.
    Disposable,
    /// MX records.
    Mx,
    /// Role account.
    RoleBased,
    /// SMTP mailbox verification.
    Smtp,
    /// Catch-all domain.
    CatchAll,
}

impl Check {
    /// The check's name, as in the PHP package: `format`, `spoof`, `disposable`, `mx`,
    /// `role_based`, `smtp` or `catch_all`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Format => "format",
            Self::Spoof => "spoof",
            Self::Disposable => "disposable",
            Self::Mx => "mx",
            Self::RoleBased => "role_based",
            Self::Smtp => "smtp",
            Self::CatchAll => "catch_all",
        }
    }

    /// The error message recorded when the check fails.
    #[must_use]
    pub const fn error_message(self) -> &'static str {
        match self {
            Self::Format => "Invalid email format",
            Self::Spoof => "Email contains mixed-script or invisible characters",
            Self::Disposable => "Disposable email address",
            Self::Mx => "No valid MX record found",
            Self::RoleBased => "Role-based email address",
            Self::Smtp => "SMTP verification failed",
            Self::CatchAll => "Catch-all domain detected",
        }
    }
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which list decided a disposable lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum ListSource {
    /// The bundled (or [replaced](crate::Config::blocklist_path)) blocklist.
    Blocklist,
    /// The application's own blocklist.
    Custom,
    /// The synced blocklist file.
    Synced,
    /// An allowlist: the bundled one or the application's.
    Allowlist,
}

impl ListSource {
    /// `blocklist`, `custom`, `synced` or `allowlist`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocklist => "blocklist",
            Self::Custom => "custom",
            Self::Synced => "synced",
            Self::Allowlist => "allowlist",
        }
    }
}

impl fmt::Display for ListSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The explanation of a disposable-domain lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct DisposableCheck {
    /// The email address or domain that was checked.
    pub input: String,
    /// The normalized domain, or `None` when the input has none.
    pub domain: Option<String>,
    /// Whether the domain is disposable.
    pub disposable: bool,
    /// The list entry that decided the result: the domain itself or one of its parents.
    #[cfg_attr(feature = "serde", serde(rename = "matched_domain"))]
    pub matched: Option<String>,
    /// The list the entry came from.
    pub source: Option<ListSource>,
}

impl DisposableCheck {
    /// Whether an allowlist decided the lookup.
    #[must_use]
    pub fn is_allowlisted(&self) -> bool {
        self.source == Some(ListSource::Allowlist)
    }

    /// Whether a parent domain matched rather than the domain itself.
    #[must_use]
    pub fn is_subdomain_match(&self) -> bool {
        self.matched.is_some() && self.matched != self.domain
    }
}

/// Why a suggestion was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum SuggestionReason {
    /// The domain is a known misspelling.
    KnownTypo,
    /// The domain is close to a well-known domain.
    SimilarDomain,
}

impl SuggestionReason {
    /// `known_typo` or `similar_domain`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KnownTypo => "known_typo",
            Self::SimilarDomain => "similar_domain",
        }
    }
}

/// A suggested correction for a mistyped domain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Suggestion {
    /// The address as entered.
    pub original_email: String,
    /// The address with the corrected domain.
    pub suggested_email: String,
    /// The domain as entered.
    pub original_domain: String,
    /// The corrected domain.
    pub suggested_domain: String,
    /// Why the suggestion was made.
    pub reason: SuggestionReason,
    /// Confidence from 0 to 100.
    pub confidence: u8,
}

impl Suggestion {
    /// Whether the confidence reaches `threshold` (80 is a good default).
    #[must_use]
    pub const fn is_high_confidence(&self, threshold: u8) -> bool {
        self.confidence >= threshold
    }
}

/// Extra information gathered while validating.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Metadata {
    /// The list entry a disposable domain matched.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub disposable_match: Option<String>,
    /// The list the matched entry came from.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub disposable_source: Option<ListSource>,
    /// Whether the address uses plus addressing (when the subaddress check ran).
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub subaddressed: Option<bool>,
    /// The address without its `+tag`.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub base_email: Option<String>,
}

/// The outcome of [`EmailValidator::validate`](crate::EmailValidator::validate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationResult {
    email: String,
    valid: bool,
    checks: Vec<(Check, bool)>,
    errors: Vec<String>,
    warnings: Vec<String>,
    suggestion: Option<Suggestion>,
    metadata: Metadata,
}

impl ValidationResult {
    /// Starts a valid result for `email`.
    #[must_use]
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
            valid: true,
            checks: Vec::new(),
            errors: Vec::new(),
            warnings: Vec::new(),
            suggestion: None,
            metadata: Metadata::default(),
        }
    }

    /// Records a check; a failed check makes the result invalid and records its error.
    pub fn add_check(&mut self, check: Check, passed: bool) -> &mut Self {
        self.checks.retain(|(existing, _)| *existing != check);
        self.checks.push((check, passed));
        if !passed {
            self.valid = false;
            self.errors.push(check.error_message().to_owned());
        }
        self
    }

    /// Records a warning, which doesn't affect validity.
    pub fn add_warning(&mut self, warning: impl Into<String>) -> &mut Self {
        self.warnings.push(warning.into());
        self
    }

    /// Sets the typo suggestion.
    pub fn set_suggestion(&mut self, suggestion: Suggestion) -> &mut Self {
        self.suggestion = Some(suggestion);
        self
    }

    /// The metadata, mutably.
    pub fn metadata_mut(&mut self) -> &mut Metadata {
        &mut self.metadata
    }

    /// The validated address.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Whether every check that ran passed.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.valid
    }

    /// The checks that ran, in order, with whether each passed.
    #[must_use]
    pub fn checks(&self) -> &[(Check, bool)] {
        &self.checks
    }

    /// Whether `check` passed, or `None` when it didn't run.
    #[must_use]
    pub fn passed(&self, check: Check) -> Option<bool> {
        self.checks.iter().find(|(c, _)| *c == check).map(|(_, passed)| *passed)
    }

    /// The first check that failed.
    #[must_use]
    pub fn first_failed(&self) -> Option<Check> {
        self.checks.iter().find(|(_, passed)| !passed).map(|(check, _)| *check)
    }

    /// The error messages, in order.
    #[must_use]
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// The first error message.
    #[must_use]
    pub fn first_error(&self) -> Option<&str> {
        self.errors.first().map(String::as_str)
    }

    /// The warnings, such as skipped checks.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The typo suggestion, if any.
    #[must_use]
    pub const fn suggestion(&self) -> Option<&Suggestion> {
        self.suggestion.as_ref()
    }

    /// The metadata.
    #[must_use]
    pub const fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// The lowercase domain, if the address has an `@`.
    #[must_use]
    pub fn domain(&self) -> Option<String> {
        self.email.rfind('@').map(|at| self.email[at + 1..].to_lowercase())
    }

    /// The local part, if the address has an `@`.
    #[must_use]
    pub fn local_part(&self) -> Option<&str> {
        self.email.rfind('@').map(|at| &self.email[..at])
    }

    /// Whether the address is disposable, or `None` when the check didn't run.
    #[must_use]
    pub fn is_disposable(&self) -> Option<bool> {
        self.passed(Check::Disposable).map(|passed| !passed)
    }

    /// Whether the address is a role account, or `None` when the check didn't run.
    #[must_use]
    pub fn is_role_based(&self) -> Option<bool> {
        self.passed(Check::RoleBased).map(|passed| !passed)
    }

    /// Whether the address uses plus addressing, or `None` when the check didn't run.
    #[must_use]
    pub const fn is_subaddressed(&self) -> Option<bool> {
        self.metadata.subaddressed
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for ValidationResult {
    /// The same shape as the PHP package's `ValidationResult::toArray()`.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeStruct};

        struct Checks<'a>(&'a [(Check, bool)]);
        impl serde::Serialize for Checks<'_> {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_map(Some(self.0.len()))?;
                for (check, passed) in self.0 {
                    map.serialize_entry(check.as_str(), passed)?;
                }
                map.end()
            }
        }

        let mut s = serializer.serialize_struct("ValidationResult", 9)?;
        s.serialize_field("email", &self.email)?;
        s.serialize_field("valid", &self.valid)?;
        s.serialize_field("checks", &Checks(&self.checks))?;
        s.serialize_field("errors", &self.errors)?;
        s.serialize_field("warnings", &self.warnings)?;
        s.serialize_field("domain", &self.domain())?;
        s.serialize_field("local_part", &self.local_part())?;
        s.serialize_field("suggestion", &self.suggestion)?;
        s.serialize_field("metadata", &self.metadata)?;
        s.end()
    }
}

/// Counts and provenance of the loaded lists.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ListStatistics {
    /// Entries of the base blocklist (bundled or replaced), minus runtime removals.
    pub blocklist: usize,
    /// The application's own blocked domains.
    pub custom: usize,
    /// Domains from the synced list file.
    pub synced: usize,
    /// Every blocked domain.
    pub total_blocked: usize,
    /// Every allowed domain.
    pub allowlist: usize,
    /// Whether parent domains are matched.
    pub block_subdomains: bool,
    /// The synced list file, if configured.
    pub synced_path: Option<String>,
    /// When the synced list file was last written (seconds since the Unix epoch).
    pub last_synced: Option<u64>,
    /// When the bundled list was built.
    pub bundled_generated_at: Option<&'static str>,
    /// The upstream sources of the bundled list.
    pub bundled_sources: &'static [&'static str],
}
