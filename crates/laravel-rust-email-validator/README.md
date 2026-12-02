# laravel-rust-email-validator

[![crates.io](https://img.shields.io/crates/v/laravel-rust-email-validator.svg)](https://crates.io/crates/laravel-rust-email-validator)
[![docs.rs](https://docs.rs/laravel-rust-email-validator/badge.svg)](https://docs.rs/laravel-rust-email-validator)

Email validation and disposable email detection for
[Laravel for Rust](https://laravel.com/rust). The Rust edition of
[harungecit/php-email-validator](https://github.com/harungecit/php-email-validator)'s
Laravel integration, built on the [`emailvalidator`](https://crates.io/crates/emailvalidator)
crate:

- async validation rules for `#[validate(...)]`: `NotDisposableEmail`, `ValidEmail`,
  `NotRoleBasedEmail`, `HasMx`, `NotSubaddressed`, `NotSpoofed`;
- a service provider that registers a shared `EmailValidator` in the container, configured
  from the same `EMAIL_VALIDATOR_*` variables as the PHP package;
- `email-validator:check`, `:validate`, `:sync` and `:stats` commands;
- a scheduled list sync from your `.env`.

It covers 148,000+ disposable domains with subdomain matching, an allowlist against false
positives, and MX, role-based, typo and homograph checks.

```sh
cargo add laravel-rust-email-validator
```

Requires `laravel-rust` 0.1 (Rust 1.99+).

## Setup

Add the provider in `src/app.rs`:

```rust
use laravel_rust_email_validator::EmailValidatorServiceProvider;

laravel::Application::configure()
    // ...
    .with_providers(|providers| {
        providers.add(EmailValidatorServiceProvider);
    })
```

## Validation rules

The rules are ordinary `ValidationRule`s. Put them in `#[validate(...)]` next to the built-in
rules, and override their messages with `.message(..)`:

```rust
use laravel::prelude::*;
use laravel_rust_email_validator::rules::{NotDisposableEmail, NotRoleBasedEmail, ValidEmail};

#[laravel::input]
#[validate(anyone)]
pub struct Register {
    #[validate(required, email, NotDisposableEmail)]
    email: String,

    // Every check enabled in the configuration, without network lookups:
    #[validate(required, ValidEmail::without_mx(), NotRoleBasedEmail)]
    work_email: String,

    #[validate(required, ValidEmail::new().message("Check :attribute. Did you mean :suggestion?"))]
    newsletter_email: String,
}

async fn register(Valid(input): Valid<Register>) -> laravel::Result<&'static str> {
    // `input.email` isn't disposable here.
    Ok("Welcome!")
}
```

| Rule | Rejects | Placeholders |
| --- | --- | --- |
| `NotDisposableEmail` | disposable providers and their subdomains | `:domain`, `:matched` |
| `ValidEmail::new()` | anything the configured checks reject | `:reason`, `:suggestion` |
| `ValidEmail::without_mx()` | the same, without MX/SMTP/catch-all | `:reason`, `:suggestion` |
| `NotRoleBasedEmail` | `admin@`, `noreply@`, `support.eu@` … | `:prefix` |
| `HasMx` | domains without mail servers (a DNS timeout passes) | |
| `NotSubaddressed` | `user+tag@` | |
| `NotSpoofed` | mixed scripts (`gmаil` with a Cyrillic `а`), invisible characters | |

`ValidEmail` can also switch single checks: `ValidEmail::new().check_role_based(true)`,
`.check_mx(false)`, `.check_spoof(true)`, or `ValidEmail::with_overrides(CheckOverrides { .. })`.
Like the built-in rules, they skip missing and blank values, so combine them with `required`.
They work the same in `Valid<T>` extractors, in `request.validate()` and in
`#[derive(Validate)]` structs validated with `.validate().await`.

## Using the validator directly

The provider registers one `EmailValidator` for the application. It is built at boot, and
its list index is shared:

```rust
use laravel::container::Inject;
use laravel_rust_email_validator::EmailValidator;

async fn check(validator: Inject<EmailValidator>) -> String {
    let result = validator.validate("jane@example.com").await;
    format!("{}", result.is_valid())
}

// Anywhere else:
let validator = laravel::resolve::<EmailValidator>().await?;
validator.add_to_blocklist("burner.example");
```

## Configuration

Everything comes from the environment. The variable names match the PHP package, so an
existing Laravel `.env` keeps working.

| Variable | Default |
| --- | --- |
| `EMAIL_VALIDATOR_CHECK_FORMAT` | `true` |
| `EMAIL_VALIDATOR_CHECK_MX` | `true` |
| `EMAIL_VALIDATOR_CHECK_DISPOSABLE` | `true` |
| `EMAIL_VALIDATOR_CHECK_ROLE_BASED` | `false` |
| `EMAIL_VALIDATOR_CHECK_TYPO` | `true` |
| `EMAIL_VALIDATOR_CHECK_SUBADDRESS` | `false` |
| `EMAIL_VALIDATOR_CHECK_SPOOF` | `false` |
| `EMAIL_VALIDATOR_CHECK_SMTP` / `_CATCH_ALL` | `false` (needs the `smtp` feature) |
| `EMAIL_VALIDATOR_FORMAT_MODE` | `filter` (`filter_unicode`, `rfc`, `strict`) |
| `EMAIL_VALIDATOR_CACHE_TTL` | `3600` seconds |
| `EMAIL_VALIDATOR_BLOCK_SUBDOMAINS` | `true` |
| `EMAIL_VALIDATOR_BLOCKLIST` / `_ALLOWLIST` | comma-separated domains |
| `EMAIL_VALIDATOR_BLOCKLIST_PATH` / `_ALLOWLIST_PATH` | files that replace the bundled lists |
| `EMAIL_VALIDATOR_SYNCED_BLOCKLIST_PATH` | `storage/app/email-validator/synced-blocklist.txt` |
| `EMAIL_VALIDATOR_SYNC_URLS` | the daily list of php-email-validator |
| `EMAIL_VALIDATOR_SYNC_TIMEOUT` | `30` seconds |
| `EMAIL_VALIDATOR_SYNC_SCHEDULE` | unset; `hourly`, `daily`, `weekly` or a cron expression |
| `EMAIL_VALIDATOR_SMTP_TIMEOUT` | `10` seconds |
| `MAIL_FROM_ADDRESS` | `verify@example.com` (SMTP `MAIL FROM`) |
| `EMAIL_VALIDATOR_SMTP_FROM_DOMAIN` | the host name |
| `EMAIL_VALIDATOR_DNS_TIMEOUT` | `5` seconds |
| `EMAIL_VALIDATOR_WARM_ON_BOOT` | `true` (build the list index at boot) |

To change anything in code:

```rust
use laravel_rust_email_validator::EmailValidatorConfig;

laravel::Application::configure().with_config(|config, _env| {
    let section = config.section_mut::<EmailValidatorConfig>();
    section.validator.check_role_based = true;
    section.validator.custom_allowlist.push("partner-relay.example".into());
});
```

## Commands

```sh
cargo run -- email-validator:check someone@eu.mailinator.com      # exit 1: DISPOSABLE … (matched mailinator.com)
cargo run -- email-validator:validate jane@example.com --no-mx --json
cargo run -- email-validator:sync            # --replace, --url=…, --json
cargo run -- email-validator:stats           # --json
```

Set `EMAIL_VALIDATOR_SYNC_SCHEDULE=daily` and the scheduler downloads the latest list each
day. The command runs with `without_overlapping`. Every running server reloads the synced
file within a minute, with no restart.

## Testing

The rules resolve the container's validator inside the application, and fall back to the
default configuration outside it. A test application only needs the provider:

```rust
fn create() -> laravel::Application {
    laravel::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("EMAIL_VALIDATOR_CHECK_MX", "false")])
        .with_providers(|providers| {
            providers.add(EmailValidatorServiceProvider);
        })
        .create()
}

#[laravel::test(app = create)]
async fn flags_disposable_addresses(app: laravel::Application) {
    app.command("email-validator:check a@mailinator.com").await.assert_exit_code(1);
}
```

## Links

- **crates.io:** [laravel-rust-email-validator](https://crates.io/crates/laravel-rust-email-validator)
- **API docs:** [docs.rs/laravel-rust-email-validator](https://docs.rs/laravel-rust-email-validator):
  [`rules`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/rules/index.html),
  [`EmailValidatorConfig`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/struct.EmailValidatorConfig.html),
  [`EmailValidatorServiceProvider`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/struct.EmailValidatorServiceProvider.html),
  [`commands`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/commands/index.html)
- **Core crate:** [emailvalidator](https://crates.io/crates/emailvalidator) ([docs](https://docs.rs/emailvalidator)),
  for checks outside Laravel and the full configuration
- **Laravel for Rust:** [laravel.com/rust](https://laravel.com/rust)
- **Source and issues:** [https://github.com/harungecit/rust-email-validator](https://github.com/harungecit/rust-email-validator)
- **PHP / Laravel version:** [php-email-validator](https://github.com/harungecit/php-email-validator)
  ([Packagist](https://packagist.org/packages/harungecit/php-email-validator))

## License

Copyright (c) 2026 [Harun Geçit](https://github.com/harungecit).

Licensed under either of the
[Apache License, Version 2.0](https://github.com/harungecit/rust-email-validator/blob/main/LICENSE-APACHE)
or the [MIT license](https://github.com/harungecit/rust-email-validator/blob/main/LICENSE-MIT),
at your option. You are free to use it in open-source and commercial projects, and to fork,
modify and redistribute it. Forks and modified versions must keep the copyright notice and
the [NOTICE](https://github.com/harungecit/rust-email-validator/blob/main/NOTICE) file that
credits the original author.
