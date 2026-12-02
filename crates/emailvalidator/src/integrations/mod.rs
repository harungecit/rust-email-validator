//! Ready-made validation functions for popular validation crates.
//!
//! They run the offline checks (format, disposable, role-based, spoof) with the
//! [global validator](crate::global), synchronously, because those crates' custom
//! validators are synchronous. For MX/SMTP checks, call
//! [`EmailValidator::validate`](crate::EmailValidator::validate) in your handler.

#[cfg(feature = "garde")]
pub mod garde;
#[cfg(feature = "validator")]
pub mod validator;
