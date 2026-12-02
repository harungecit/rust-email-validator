//! # laravel-rust-email-validator
//!
//! Email validation and disposable email detection for
//! [Laravel for Rust](https://laravel.com/rust), built on the
//! [`emailvalidator`] crate (148,000+ disposable domains, MX, role-based, typo and homograph
//! checks).
//!
//! 1. Add the provider in `src/app.rs`:
//!
//!    ```no_run
//!    # use std::process::ExitCode;
//!    use laravel_rust_email_validator::EmailValidatorServiceProvider;
//!
//!    # fn main() -> ExitCode {
//!    laravel::Application::configure()
//!        .with_providers(|providers| {
//!            providers.add(EmailValidatorServiceProvider);
//!        })
//!        .run()
//!    # }
//!    ```
//!
//! 2. Use the rules in `#[validate(...)]`:
//!
//!    ```no_run
//!    use laravel_rust_email_validator::rules::{NotDisposableEmail, ValidEmail};
//!
//!    #[laravel::input]
//!    #[validate(anyone)]
//!    pub struct Register {
//!        #[validate(required, email, NotDisposableEmail)]
//!        email: String,
//!    }
//!    ```
//!
//! 3. Or inject the validator anywhere: `Inject<EmailValidator>` in handlers and commands,
//!    `laravel::resolve::<EmailValidator>()` elsewhere.
//!
//! Configuration comes from `EMAIL_VALIDATOR_*` variables ([`EmailValidatorConfig`]). The
//! provider adds `email-validator:check`, `email-validator:validate`, `email-validator:sync`
//! and `email-validator:stats`, and schedules the sync when
//! `EMAIL_VALIDATOR_SYNC_SCHEDULE` is set.

pub mod commands;
mod config;
mod provider;
pub mod rules;

pub use config::EmailValidatorConfig;
pub use emailvalidator::{self, CheckOverrides, EmailValidator, ValidationResult};
pub use provider::{EmailValidatorServiceProvider, validator_config};
