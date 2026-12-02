//! Custom rules for the [`garde`](https://docs.rs/garde) crate. They take any context type.
//!
//! ```
//! use garde::Validate;
//!
//! #[derive(Validate)]
//! struct Signup {
//!     #[garde(custom(emailvalidator::integrations::garde::not_disposable))]
//!     email: String,
//! }
//!
//! assert!(Signup { email: "a@mailinator.com".into() }.validate().is_err());
//! assert!(Signup { email: "a@example.com".into() }.validate().is_ok());
//! ```

/// Rejects addresses of disposable providers.
///
/// # Errors
///
/// Returns a garde error for a disposable address.
pub fn not_disposable<C>(email: &str, _context: &C) -> garde::Result {
    if crate::global().is_disposable(email) {
        return Err(garde::Error::new("must not be a disposable email address"));
    }
    Ok(())
}

/// Rejects role accounts such as `admin@`.
///
/// # Errors
///
/// Returns a garde error for a role account.
pub fn not_role_based<C>(email: &str, _context: &C) -> garde::Result {
    if crate::global().is_role_based(email) {
        return Err(garde::Error::new("must not be a role-based email address"));
    }
    Ok(())
}

/// Rejects mixed-script and invisible-character addresses.
///
/// # Errors
///
/// Returns a garde error for a spoofed address.
pub fn not_spoofed<C>(email: &str, _context: &C) -> garde::Result {
    if crate::global().is_spoofed(email) == Some(true) {
        return Err(garde::Error::new(
            "must not contain mixed-script or invisible characters",
        ));
    }
    Ok(())
}

/// Runs the global validator's offline checks.
///
/// # Errors
///
/// Returns a garde error with the first failed check's message.
pub fn valid_email<C>(email: &str, _context: &C) -> garde::Result {
    let result = crate::global().validate_offline(email);
    match result.first_error() {
        None => Ok(()),
        Some(message) => Err(garde::Error::new(message.to_owned())),
    }
}
