//! Custom functions for the [`validator`](https://docs.rs/validator) crate.
//!
//! ```
//! use validator::Validate;
//!
//! #[derive(Validate)]
//! struct Signup {
//!     #[validate(email, custom(function = "emailvalidator::integrations::validator::not_disposable"))]
//!     email: String,
//! }
//!
//! assert!(Signup { email: "a@mailinator.com".into() }.validate().is_err());
//! assert!(Signup { email: "a@example.com".into() }.validate().is_ok());
//! ```

use std::borrow::Cow;

use validator::ValidationError;

fn error(code: &'static str, message: &'static str) -> ValidationError {
    ValidationError::new(code).with_message(Cow::Borrowed(message))
}

/// Rejects addresses of disposable providers (code `not_disposable`).
///
/// # Errors
///
/// Returns a validation error for a disposable address.
pub fn not_disposable(email: &str) -> Result<(), ValidationError> {
    let check = crate::global().check_disposable(email);
    if email.contains('@') && check.disposable {
        let mut error = error("not_disposable", "must not be a disposable email address");
        if let Some(matched) = &check.matched {
            error.add_param(Cow::Borrowed("matched"), matched);
        }
        return Err(error);
    }
    Ok(())
}

/// Rejects role accounts such as `admin@` (code `not_role_based`).
///
/// # Errors
///
/// Returns a validation error for a role account.
pub fn not_role_based(email: &str) -> Result<(), ValidationError> {
    if crate::global().is_role_based(email) {
        return Err(error("not_role_based", "must not be a role-based email address"));
    }
    Ok(())
}

/// Rejects mixed-script and invisible-character addresses (code `not_spoofed`).
///
/// # Errors
///
/// Returns a validation error for a spoofed address.
pub fn not_spoofed(email: &str) -> Result<(), ValidationError> {
    if crate::global().is_spoofed(email) == Some(true) {
        return Err(error(
            "not_spoofed",
            "must not contain mixed-script or invisible characters",
        ));
    }
    Ok(())
}

/// Runs the global validator's offline checks: format, disposable, and any other offline
/// check its configuration enables (code `valid_email`, or the failed check's name).
///
/// # Errors
///
/// Returns a validation error naming the first failed check.
pub fn valid_email(email: &str) -> Result<(), ValidationError> {
    let result = crate::global().validate_offline(email);
    match result.first_failed() {
        None => Ok(()),
        Some(check) => Err(ValidationError::new(check.as_str()).with_message(Cow::Owned(
            result.first_error().unwrap_or("invalid email address").to_owned(),
        ))),
    }
}
