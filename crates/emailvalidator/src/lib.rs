//! # emailvalidator
//!
//! Email validation and disposable email detection for Rust, ported from
//! [harungecit/php-email-validator](https://github.com/harungecit/php-email-validator):
//!
//! - **148,000+ disposable domains**, embedded at compile time, rebuilt daily from several
//!   sources and filtered for false positives, with subdomain matching and an allowlist;
//! - **format** checks (PHP `FILTER_VALIDATE_EMAIL` rules, Unicode, RFC and strict modes);
//! - **MX** lookups (async, cached, null-MX aware), **SMTP** verification and **catch-all**
//!   detection;
//! - **role-based**, **plus addressing**, **typo suggestion** (`gmial.com` → `gmail.com`) and
//!   **homograph** (mixed-script) checks;
//! - runtime **list sync**, a **CLI**, and integrations for `validator`, `garde` and
//!   [Laravel for Rust](https://crates.io/crates/laravel-rust-email-validator).
//!
//! ```
//! # async fn run() {
//! use emailvalidator::{Config, EmailValidator};
//!
//! // Offline, no runtime needed:
//! assert!(emailvalidator::is_disposable("someone@mailinator.com"));
//!
//! // Every configured check (MX lookups need a Tokio runtime):
//! let validator = EmailValidator::from_config(Config::default().check_role_based(true)).unwrap();
//! let result = validator.validate("admin@example.com").await;
//! if !result.is_valid() {
//!     println!("{:?}", result.errors());
//! }
//! # }
//! ```
//!
//! ## Features
//!
//! | Feature | Default | Enables |
//! | --- | --- | --- |
//! | `dns` | yes | MX/A lookups with hickory-resolver (Tokio) |
//! | `idna` | yes | Internationalized domain names |
//! | `spoof` | yes | Mixed-script and invisible character detection |
//! | `smtp` | | SMTP verification and catch-all detection |
//! | `sync` | | Downloading remote lists (`sync` module) |
//! | `serde` | | `Serialize` for results, `Serialize`/`Deserialize` for [`Config`] |
//! | `validator`, `garde` | | Custom functions for those crates (`integrations` module) |
//! | `cli` | | The `email-validator` binary |

#![cfg_attr(docsrs, feature(doc_cfg))]

mod cache;
pub mod checks;
mod config;
pub mod dns;
pub mod domain;
mod error;
pub mod format;
pub mod integrations;
pub mod list;
pub mod lists;
mod result;
#[cfg(feature = "smtp")]
pub mod smtp;
#[cfg(feature = "spoof")]
pub mod spoof;
#[cfg(feature = "sync")]
pub mod sync;
mod validator;

use std::sync::OnceLock;

pub use config::{Config, DEFAULT_COMMON_DOMAINS, DEFAULT_ROLE_PREFIXES, DEFAULT_SYNC_URL, DEFAULT_TYPO_MAPPINGS};
pub use error::Error;
pub use format::FormatMode;
pub use result::{
    Check, DisposableCheck, ListSource, ListStatistics, Metadata, Suggestion, SuggestionReason, ValidationResult,
};
pub use validator::{CheckOverrides, EmailValidator};

/// A shared validator with the default configuration, built on first use.
#[must_use]
pub fn global() -> &'static EmailValidator {
    static GLOBAL: OnceLock<EmailValidator> = OnceLock::new();
    GLOBAL.get_or_init(EmailValidator::new)
}

/// Whether the address belongs to a disposable provider (bundled lists, subdomains included).
///
/// ```
/// assert!(emailvalidator::is_disposable("x@mailinator.com"));
/// assert!(emailvalidator::is_disposable("x@eu.mailinator.com"));
/// assert!(!emailvalidator::is_disposable("x@gmail.com"));
/// ```
#[must_use]
pub fn is_disposable(email: &str) -> bool {
    global().is_disposable(email)
}

/// Whether a bare domain is disposable.
#[must_use]
pub fn is_disposable_domain(domain: &str) -> bool {
    global().is_disposable_domain(domain)
}

/// Explains a disposable lookup with the default configuration.
#[must_use]
pub fn check_disposable(email_or_domain: &str) -> DisposableCheck {
    global().check_disposable(email_or_domain)
}

/// Whether the address syntax is valid ([`FormatMode::Filter`]).
#[must_use]
pub fn is_valid_format(email: &str) -> bool {
    format::is_valid(email, FormatMode::Filter)
}
