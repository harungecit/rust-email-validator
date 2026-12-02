//! Validator configuration.

use std::path::PathBuf;
use std::time::Duration;

use crate::format::FormatMode;

/// The default remote list for [`Config::sync_urls`]: this project's daily rebuilt blocklist.
pub const DEFAULT_SYNC_URL: &str =
    "https://raw.githubusercontent.com/harungecit/php-email-validator/main/data/blocklist.conf";

/// Which checks run and how. The defaults match the PHP package: format, MX and disposable
/// checks on, everything else off.
///
/// Every field is public; the chainable setters are shorthand for the common ones:
///
/// ```
/// use emailvalidator::{Config, FormatMode};
///
/// let config = Config::default()
///     .check_mx(false)
///     .check_role_based(true)
///     .format_mode(FormatMode::Strict)
///     .custom_blocklist(["competitor-trial.com"]);
/// assert!(config.check_role_based);
/// ```
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(default))]
#[non_exhaustive]
pub struct Config {
    /// Check the address syntax. A failed format check stops the other checks.
    pub check_format: bool,
    /// Require MX records on the domain (needs a DNS resolver, see the `dns` feature).
    pub check_mx: bool,
    /// Reject disposable (temporary) email providers.
    pub check_disposable: bool,
    /// Reject role accounts such as `admin@` or `noreply@`.
    pub check_role_based: bool,
    /// Verify the mailbox over SMTP (`smtp` feature). Slow, and often blocked on port 25.
    pub check_smtp: bool,
    /// Suggest corrections for likely typos (`gmial.com` → `gmail.com`). Never fails.
    pub check_typos: bool,
    /// Report plus addressing (`user+tag@`). Informational, never fails.
    pub check_subaddress: bool,
    /// Reject domains that accept every address (`smtp` feature).
    pub check_catch_all: bool,
    /// Reject mixed-script (homograph) addresses and invisible characters (`spoof` feature).
    pub check_spoof: bool,

    /// How strictly the syntax is checked.
    pub format_mode: FormatMode,

    /// How long DNS and catch-all results are cached. Zero disables caching.
    pub cache_ttl: Duration,

    /// Replace the bundled blocklist with this file.
    pub blocklist_path: Option<PathBuf>,
    /// Replace the bundled allowlist with this file.
    pub allowlist_path: Option<PathBuf>,
    /// Domains the application blocks on top of the lists (they beat the bundled allowlist).
    pub custom_blocklist: Vec<String>,
    /// Domains the application allows (they beat every blocklist).
    pub custom_allowlist: Vec<String>,
    /// Files with more domains to block. Missing files are skipped.
    pub custom_blocklist_paths: Vec<PathBuf>,
    /// Files with more domains to allow. Missing files are skipped.
    pub custom_allowlist_paths: Vec<PathBuf>,
    /// The file the [synchronizer](crate::sync) writes; loaded as an extra blocklist.
    pub synced_blocklist_path: Option<PathBuf>,
    /// How often a long-running process looks for a newer synced list file (written by
    /// another process, such as a scheduled sync command) and reloads it. `None` disables.
    pub synced_reload_interval: Option<Duration>,
    /// Match parent domains too, so `x.mailinator.com` is disposable because
    /// `mailinator.com` is.
    pub block_subdomains: bool,

    /// The lists the synchronizer downloads.
    pub sync_urls: Vec<String>,
    /// HTTP timeout for each sync download.
    pub sync_timeout: Duration,

    /// Local parts (or prefixes before `.`, `-`, `_`) that count as role accounts.
    pub role_based_prefixes: Vec<String>,
    /// Well-known domains: never reported as typos, and the candidates for suggestions.
    pub common_domains: Vec<String>,
    /// Known misspellings and their corrections.
    pub typo_mappings: Vec<(String, String)>,
    /// The largest edit distance a typo suggestion may have (1–5).
    pub typo_max_distance: usize,

    /// Connection and read timeout for SMTP verification.
    pub smtp_timeout: Duration,
    /// The SMTP port (25).
    pub smtp_port: u16,
    /// The `MAIL FROM` address used for SMTP verification.
    pub smtp_from_email: String,
    /// The `EHLO` name; the host name when `None`.
    pub smtp_from_domain: Option<String>,
    /// Timeout of each DNS query.
    pub dns_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            check_format: true,
            check_mx: true,
            check_disposable: true,
            check_role_based: false,
            check_smtp: false,
            check_typos: false,
            check_subaddress: false,
            check_catch_all: false,
            check_spoof: false,
            format_mode: FormatMode::Filter,
            cache_ttl: Duration::from_secs(3600),
            blocklist_path: None,
            allowlist_path: None,
            custom_blocklist: Vec::new(),
            custom_allowlist: Vec::new(),
            custom_blocklist_paths: Vec::new(),
            custom_allowlist_paths: Vec::new(),
            synced_blocklist_path: None,
            synced_reload_interval: Some(Duration::from_secs(60)),
            block_subdomains: true,
            sync_urls: vec![DEFAULT_SYNC_URL.to_owned()],
            sync_timeout: Duration::from_secs(30),
            role_based_prefixes: strings(DEFAULT_ROLE_PREFIXES),
            common_domains: strings(DEFAULT_COMMON_DOMAINS),
            typo_mappings: DEFAULT_TYPO_MAPPINGS
                .iter()
                .map(|(typo, correct)| ((*typo).to_owned(), (*correct).to_owned()))
                .collect(),
            typo_max_distance: 2,
            smtp_timeout: Duration::from_secs(10),
            smtp_port: 25,
            smtp_from_email: "verify@example.com".to_owned(),
            smtp_from_domain: None,
            dns_timeout: Duration::from_secs(5),
        }
    }
}

macro_rules! setters {
    ($($(#[$doc:meta])* $name:ident: $ty:ty),* $(,)?) => {
        $(
            $(#[$doc])*
            #[must_use]
            pub fn $name(mut self, value: $ty) -> Self {
                self.$name = value;
                self
            }
        )*
    };
}

impl Config {
    /// Format and disposable checks only: fast, offline, no false negatives from DNS.
    #[must_use]
    pub fn basic() -> Self {
        Self::default().check_mx(false)
    }

    /// Format, MX and disposable checks (the default).
    #[must_use]
    pub fn standard() -> Self {
        Self::default()
    }

    /// Every check, including SMTP and catch-all detection.
    #[must_use]
    pub fn strict() -> Self {
        Self::default()
            .check_role_based(true)
            .check_smtp(true)
            .check_typos(true)
            .check_subaddress(true)
            .check_catch_all(true)
    }

    setters! {
        /// Sets [`check_format`](Self::check_format).
        check_format: bool,
        /// Sets [`check_mx`](Self::check_mx).
        check_mx: bool,
        /// Sets [`check_disposable`](Self::check_disposable).
        check_disposable: bool,
        /// Sets [`check_role_based`](Self::check_role_based).
        check_role_based: bool,
        /// Sets [`check_smtp`](Self::check_smtp).
        check_smtp: bool,
        /// Sets [`check_typos`](Self::check_typos).
        check_typos: bool,
        /// Sets [`check_subaddress`](Self::check_subaddress).
        check_subaddress: bool,
        /// Sets [`check_catch_all`](Self::check_catch_all).
        check_catch_all: bool,
        /// Sets [`check_spoof`](Self::check_spoof).
        check_spoof: bool,
        /// Sets [`format_mode`](Self::format_mode).
        format_mode: FormatMode,
        /// Sets [`cache_ttl`](Self::cache_ttl).
        cache_ttl: Duration,
        /// Sets [`block_subdomains`](Self::block_subdomains).
        block_subdomains: bool,
        /// Sets [`sync_timeout`](Self::sync_timeout).
        sync_timeout: Duration,
        /// Sets [`smtp_timeout`](Self::smtp_timeout).
        smtp_timeout: Duration,
        /// Sets [`smtp_port`](Self::smtp_port).
        smtp_port: u16,
        /// Sets [`dns_timeout`](Self::dns_timeout).
        dns_timeout: Duration,
        /// Sets [`synced_reload_interval`](Self::synced_reload_interval).
        synced_reload_interval: Option<Duration>,
    }

    /// Replaces the bundled blocklist with a file.
    #[must_use]
    pub fn blocklist_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.blocklist_path = Some(path.into());
        self
    }

    /// Replaces the bundled allowlist with a file.
    #[must_use]
    pub fn allowlist_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.allowlist_path = Some(path.into());
        self
    }

    /// Sets the file the synchronizer writes and the validator loads as an extra blocklist.
    #[must_use]
    pub fn synced_blocklist_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.synced_blocklist_path = Some(path.into());
        self
    }

    /// Adds domains to block.
    #[must_use]
    pub fn custom_blocklist<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.custom_blocklist.extend(domains.into_iter().map(Into::into));
        self
    }

    /// Adds domains to allow.
    #[must_use]
    pub fn custom_allowlist<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.custom_allowlist.extend(domains.into_iter().map(Into::into));
        self
    }

    /// Adds a file of domains to block.
    #[must_use]
    pub fn custom_blocklist_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.custom_blocklist_paths.push(path.into());
        self
    }

    /// Adds a file of domains to allow.
    #[must_use]
    pub fn custom_allowlist_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.custom_allowlist_paths.push(path.into());
        self
    }

    /// Replaces the sync URLs.
    #[must_use]
    pub fn sync_urls<I, S>(mut self, urls: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.sync_urls = urls.into_iter().map(Into::into).collect();
        self
    }

    /// Replaces the role-based prefixes.
    #[must_use]
    pub fn role_based_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.role_based_prefixes = prefixes.into_iter().map(|p| p.into().trim().to_lowercase()).collect();
        self
    }

    /// Adds a known typo and its correction.
    #[must_use]
    pub fn typo_mapping(mut self, typo: impl Into<String>, correct: impl Into<String>) -> Self {
        self.typo_mappings
            .push((typo.into().to_lowercase(), correct.into().to_lowercase()));
        self
    }

    /// Sets the SMTP `MAIL FROM` address.
    #[must_use]
    pub fn smtp_from_email(mut self, email: impl Into<String>) -> Self {
        self.smtp_from_email = email.into();
        self
    }

    /// Sets the SMTP `EHLO` name.
    #[must_use]
    pub fn smtp_from_domain(mut self, domain: impl Into<String>) -> Self {
        self.smtp_from_domain = Some(domain.into());
        self
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

/// The default role-based prefixes.
pub const DEFAULT_ROLE_PREFIXES: &[&str] = &[
    "admin",
    "administrator",
    "info",
    "support",
    "sales",
    "contact",
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "help",
    "webmaster",
    "postmaster",
    "hostmaster",
    "abuse",
    "billing",
    "marketing",
    "hr",
    "jobs",
    "careers",
    "press",
    "media",
    "office",
    "team",
    "hello",
    "enquiries",
    "enquiry",
    "feedback",
    "newsletter",
    "subscribe",
    "unsubscribe",
    "security",
    "privacy",
    "legal",
    "compliance",
    "notifications",
];

/// The default well-known domains used by the typo suggester.
pub const DEFAULT_COMMON_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "hotmail.com",
    "outlook.com",
    "icloud.com",
    "aol.com",
    "protonmail.com",
    "proton.me",
    "pm.me",
    "mail.com",
    "yandex.com",
    "yandex.ru",
    "zoho.com",
    "zohomail.com",
    "gmx.com",
    "gmx.de",
    "gmx.net",
    "fastmail.com",
    "live.com",
    "msn.com",
    "me.com",
    "mac.com",
    "hey.com",
    "tuta.com",
    "tutanota.com",
    "yahoo.co.uk",
    "hotmail.co.uk",
    "btinternet.com",
    "yahoo.fr",
    "orange.fr",
    "free.fr",
    "web.de",
    "t-online.de",
    "yahoo.de",
    "yahoo.es",
    "yahoo.it",
    "hotmail.fr",
    "hotmail.de",
    "hotmail.es",
    "hotmail.it",
    "outlook.fr",
    "outlook.de",
    "outlook.es",
    "outlook.it",
];

/// The default known typos.
pub const DEFAULT_TYPO_MAPPINGS: &[(&str, &str)] = &[
    ("gmial.com", "gmail.com"),
    ("gmal.com", "gmail.com"),
    ("gmali.com", "gmail.com"),
    ("gmaill.com", "gmail.com"),
    ("gmail.co", "gmail.com"),
    ("gmail.cm", "gmail.com"),
    ("gmail.om", "gmail.com"),
    ("gmail.con", "gmail.com"),
    ("gamil.com", "gmail.com"),
    ("gnail.com", "gmail.com"),
    ("gmai.com", "gmail.com"),
    ("gmailc.om", "gmail.com"),
    ("gmaul.com", "gmail.com"),
    ("gmsil.com", "gmail.com"),
    ("gemail.com", "gmail.com"),
    ("gimail.com", "gmail.com"),
    ("yaho.com", "yahoo.com"),
    ("yahooo.com", "yahoo.com"),
    ("yhoo.com", "yahoo.com"),
    ("yahoo.co", "yahoo.com"),
    ("yahoo.con", "yahoo.com"),
    ("yhaoo.com", "yahoo.com"),
    ("yaoo.com", "yahoo.com"),
    ("yajoo.com", "yahoo.com"),
    ("uahoo.com", "yahoo.com"),
    ("hotmal.com", "hotmail.com"),
    ("hotmial.com", "hotmail.com"),
    ("hotmil.com", "hotmail.com"),
    ("hotamil.com", "hotmail.com"),
    ("hotmail.co", "hotmail.com"),
    ("hotmail.con", "hotmail.com"),
    ("hotmain.com", "hotmail.com"),
    ("hotmaol.com", "hotmail.com"),
    ("hoymail.com", "hotmail.com"),
    ("jotmail.com", "hotmail.com"),
    ("outlok.com", "outlook.com"),
    ("outloo.com", "outlook.com"),
    ("outlook.co", "outlook.com"),
    ("outlook.con", "outlook.com"),
    ("outloook.com", "outlook.com"),
    ("outlool.com", "outlook.com"),
    ("oitlook.com", "outlook.com"),
    ("putlook.com", "outlook.com"),
    ("icoud.com", "icloud.com"),
    ("iclod.com", "icloud.com"),
    ("icloud.co", "icloud.com"),
    ("icloud.con", "icloud.com"),
    ("aol.co", "aol.com"),
    ("aol.con", "aol.com"),
    ("alo.com", "aol.com"),
    ("aoll.com", "aol.com"),
    ("protonmal.com", "protonmail.com"),
    ("protonmai.com", "protonmail.com"),
    ("protonmail.co", "protonmail.com"),
    ("protonmail.con", "protonmail.com"),
    ("protonmaill.com", "protonmail.com"),
    ("porton.me", "proton.me"),
    ("protom.me", "proton.me"),
    ("live.co", "live.com"),
    ("live.con", "live.com"),
];
