//! Validation rules for `#[validate(...)]`.
//!
//! Every rule is a [`ValidationRule`], so it goes straight into the attribute, in any
//! position, with the framework's `.message("...")` override:
//!
//! ```no_run
//! use laravel_rust_email_validator::rules::{NotDisposableEmail, NotRoleBasedEmail, ValidEmail};
//!
//! #[laravel::input]
//! #[validate(anyone)]
//! pub struct Register {
//!     #[validate(required, email, NotDisposableEmail, NotRoleBasedEmail)]
//!     email: String,
//!
//!     #[validate(required, ValidEmail::without_mx().message("Use your work address."))]
//!     work_email: String,
//! }
//! ```
//!
//! The rules use the [`EmailValidator`] the
//! [`EmailValidatorServiceProvider`](crate::EmailValidatorServiceProvider) registers; without
//! the provider they fall back to [`emailvalidator::global`] (default configuration). Like
//! built-in rules, they skip missing and blank values: combine them with `required`.

use std::ops::Deref;

use emailvalidator::{Check, CheckOverrides, EmailValidator};
use laravel::container::Inject;
use laravel::context::Context;
use laravel::validation::{Field, InputValue, Message, RuleError, ValidationRule};

/// The default messages, the same as the PHP package's `lang/en/validation.php`.
pub mod messages {
    /// [`ValidEmail`](super::ValidEmail) when the format check (or an unnamed check) fails.
    /// `:reason` and `:suggestion` are available.
    pub const VALID_EMAIL: &str = "The :attribute must be a valid email address.";
    /// [`NotDisposableEmail`](super::NotDisposableEmail). `:domain` and `:matched` are available.
    pub const NOT_DISPOSABLE: &str = "The :attribute must not be a disposable email address.";
    /// [`NotRoleBasedEmail`](super::NotRoleBasedEmail). `:prefix` is available.
    pub const NOT_ROLE_BASED: &str = "The :attribute must not be a role-based email address.";
    /// [`HasMx`](super::HasMx).
    pub const HAS_MX: &str = "The :attribute domain must have valid MX records.";
    /// [`NotSubaddressed`](super::NotSubaddressed).
    pub const NOT_SUBADDRESSED: &str = "The :attribute must not contain a plus sign (+).";
    /// [`NotSpoofed`](super::NotSpoofed).
    pub const NOT_SPOOFED: &str = "The :attribute must not contain mixed-script or invisible characters.";
    /// [`ValidEmail`](super::ValidEmail) when SMTP verification fails.
    pub const SMTP: &str = "The :attribute mailbox could not be verified.";
    /// [`ValidEmail`](super::ValidEmail) when the domain is a catch-all.
    pub const CATCH_ALL: &str = "The :attribute domain accepts every address (catch-all) and cannot be verified.";
}

/// The validator the rules use: the container's, or the global one.
pub enum ValidatorHandle {
    /// Registered by the service provider.
    Container(Inject<EmailValidator>),
    /// [`emailvalidator::global`], when nothing is registered or outside the application.
    Global(&'static EmailValidator),
}

impl Deref for ValidatorHandle {
    type Target = EmailValidator;

    fn deref(&self) -> &EmailValidator {
        match self {
            Self::Container(validator) => validator,
            Self::Global(validator) => validator,
        }
    }
}

/// Returns the application's validator, falling back to [`emailvalidator::global`].
pub async fn validator() -> ValidatorHandle {
    if Context::current().is_some()
        && let Ok(validator) = laravel::resolve::<EmailValidator>().await
    {
        return ValidatorHandle::Container(validator);
    }
    ValidatorHandle::Global(emailvalidator::global())
}

fn text<'a>(field: &Field<'a>) -> Option<&'a str> {
    field.value.and_then(InputValue::as_str)
}

/// Rejects addresses of disposable (temporary) email providers, including subdomains of
/// listed providers.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotDisposableEmail;

impl ValidationRule for NotDisposableEmail {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(value) = text(field).filter(|v| v.contains('@')) else {
            return Ok(());
        };

        let check = validator().await.check_disposable(value);
        if check.disposable {
            return Err(field.reject(
                Message::new(messages::NOT_DISPOSABLE)
                    .with("domain", check.domain.unwrap_or_default())
                    .with("matched", check.matched.unwrap_or_default()),
            ));
        }
        Ok(())
    }
}

/// Rejects role accounts such as `admin@`, `noreply@` or `support.eu@`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotRoleBasedEmail;

impl ValidationRule for NotRoleBasedEmail {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(value) = text(field) else {
            return Ok(());
        };

        let validator = validator().await;
        if let Some(prefix) = validator.role_prefix(value) {
            return Err(field.reject(Message::new(messages::NOT_ROLE_BASED).with("prefix", prefix.to_owned())));
        }
        Ok(())
    }
}

/// Requires MX records that accept mail. A DNS failure (timeout) doesn't reject the field.
#[derive(Debug, Clone, Copy, Default)]
pub struct HasMx;

impl ValidationRule for HasMx {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(value) = text(field).filter(|v| v.contains('@')) else {
            return Ok(());
        };

        match validator().await.check_mx(value).await {
            Ok(false) => Err(field.reject(messages::HAS_MX)),
            Ok(true) | Err(_) => Ok(()),
        }
    }
}

/// Rejects plus addressing (`user+tag@`).
#[derive(Debug, Clone, Copy, Default)]
pub struct NotSubaddressed;

impl ValidationRule for NotSubaddressed {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match text(field) {
            Some(value) if emailvalidator::checks::is_subaddressed(value) => {
                Err(field.reject(messages::NOT_SUBADDRESSED))
            }
            _ => Ok(()),
        }
    }
}

/// Rejects addresses that mix scripts (`gmаil` with a Cyrillic `а`) or contain invisible
/// characters.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotSpoofed;

impl ValidationRule for NotSpoofed {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        match text(field) {
            Some(value) if validator().await.is_spoofed(value) == Some(true) => {
                Err(field.reject(messages::NOT_SPOOFED))
            }
            _ => Ok(()),
        }
    }
}

/// Runs every check the configuration enables (`EMAIL_VALIDATOR_CHECK_*`) and rejects the
/// field with the message of the first failed check.
///
/// Messages can use `:reason` (the failed check's English description) and `:suggestion`
/// (the typo correction, such as `john@gmail.com`, or empty).
///
/// ```no_run
/// use laravel_rust_email_validator::rules::ValidEmail;
///
/// #[laravel::input]
/// #[validate(anyone)]
/// pub struct Subscribe {
///     #[validate(required, ValidEmail::new().message("Check the address. Did you mean :suggestion?"))]
///     email: String,
/// }
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct ValidEmail {
    overrides: CheckOverrides,
}

impl ValidEmail {
    /// The configured checks.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            overrides: CheckOverrides {
                format: None,
                mx: None,
                disposable: None,
                role_based: None,
                smtp: None,
                typos: None,
                subaddress: None,
                catch_all: None,
                spoof: None,
            },
        }
    }

    /// The configured checks, without MX, SMTP and catch-all: no network, no latency.
    #[must_use]
    pub const fn without_mx() -> Self {
        Self {
            overrides: CheckOverrides::offline(),
        }
    }

    /// Turns the MX check on or off for this rule.
    #[must_use]
    pub const fn check_mx(mut self, enabled: bool) -> Self {
        self.overrides.mx = Some(enabled);
        self
    }

    /// Turns the role-based check on or off for this rule.
    #[must_use]
    pub const fn check_role_based(mut self, enabled: bool) -> Self {
        self.overrides.role_based = Some(enabled);
        self
    }

    /// Turns the spoof check on or off for this rule.
    #[must_use]
    pub const fn check_spoof(mut self, enabled: bool) -> Self {
        self.overrides.spoof = Some(enabled);
        self
    }

    /// Sets every override at once.
    #[must_use]
    pub const fn with_overrides(overrides: CheckOverrides) -> Self {
        Self { overrides }
    }
}

impl ValidationRule for ValidEmail {
    async fn validate(&self, field: &Field<'_>) -> Result<(), RuleError> {
        let Some(value) = text(field) else {
            return Err(field.reject(
                Message::new(messages::VALID_EMAIL)
                    .with("reason", "Invalid email format")
                    .with("suggestion", ""),
            ));
        };

        let result = validator().await.validate_with(value, self.overrides).await;
        let Some(failed) = result.first_failed() else {
            return Ok(());
        };

        let template = match failed {
            Check::Format => messages::VALID_EMAIL,
            Check::Disposable => messages::NOT_DISPOSABLE,
            Check::Mx => messages::HAS_MX,
            Check::RoleBased => messages::NOT_ROLE_BASED,
            Check::Spoof => messages::NOT_SPOOFED,
            Check::Smtp => messages::SMTP,
            Check::CatchAll => messages::CATCH_ALL,
        };

        Err(field.reject(
            Message::new(template)
                .with(
                    "reason",
                    result.first_error().unwrap_or("Invalid email address").to_owned(),
                )
                .with(
                    "suggestion",
                    result
                        .suggestion()
                        .map(|s| s.suggested_email.clone())
                        .unwrap_or_default(),
                ),
        ))
    }
}
