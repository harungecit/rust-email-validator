# rust-email-validator

[![emailvalidator on crates.io](https://img.shields.io/crates/v/emailvalidator.svg?label=emailvalidator)](https://crates.io/crates/emailvalidator)
[![laravel-rust-email-validator on crates.io](https://img.shields.io/crates/v/laravel-rust-email-validator.svg?label=laravel-rust-email-validator)](https://crates.io/crates/laravel-rust-email-validator)
[![docs.rs](https://img.shields.io/docsrs/emailvalidator?label=docs.rs)](https://docs.rs/emailvalidator)
[![CI](https://github.com/harungecit/rust-email-validator/actions/workflows/ci.yml/badge.svg)](https://github.com/harungecit/rust-email-validator/actions/workflows/ci.yml)
[![Downloads](https://img.shields.io/crates/d/emailvalidator.svg)](https://crates.io/crates/emailvalidator)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Email validation and disposable email detection for Rust and
[Laravel for Rust](https://laravel.com/rust). This is the Rust edition of
[harungecit/php-email-validator](https://github.com/harungecit/php-email-validator), with the
same daily-updated list of **148,000+ disposable domains**. It also checks format, MX/DNS,
SMTP, catch-all, role-based addresses, plus addressing, typos and homographs.

## Packages

| Package | Use it for | crates.io | Documentation |
| --- | --- | --- | --- |
| [`emailvalidator`](crates/emailvalidator) | Any Rust project: library, `validator`/`garde` rules, `email-validator` CLI | [crates.io/crates/emailvalidator](https://crates.io/crates/emailvalidator) | [docs.rs/emailvalidator](https://docs.rs/emailvalidator) |
| [`laravel-rust-email-validator`](crates/laravel-rust-email-validator) | Laravel for Rust: validation rules, service provider, `email-validator:*` commands, scheduled sync | [crates.io/crates/laravel-rust-email-validator](https://crates.io/crates/laravel-rust-email-validator) | [docs.rs/laravel-rust-email-validator](https://docs.rs/laravel-rust-email-validator) |

---

## Any Rust project: `emailvalidator`

### 1. Install

```sh
cargo add emailvalidator
```

or in `Cargo.toml`:

```toml
[dependencies]
emailvalidator = "0.1"

# Optional features:
# emailvalidator = { version = "0.1", features = ["smtp", "sync", "serde"] }
# Offline only (format, lists, typos; no network or async dependencies):
# emailvalidator = { version = "0.1", default-features = false }
```

| Feature | Default | Enables |
| --- | --- | --- |
| `dns` | ✓ | MX/A lookups (hickory-resolver, Tokio) |
| `idna` | ✓ | Internationalized domain names |
| `spoof` | ✓ | Mixed-script and invisible character detection |
| `smtp` | | SMTP mailbox verification and catch-all detection |
| `sync` | | Downloading the daily list at runtime |
| `serde` | | `Serialize` for results, `Serialize`/`Deserialize` for `Config` |
| `validator`, `garde` | | Rules for those crates |
| `cli` | | The `email-validator` binary |

### 2. Use

```rust
// Offline lookups against the bundled lists: no setup needed.
assert!(emailvalidator::is_disposable("someone@mailinator.com"));
assert!(emailvalidator::is_disposable("someone@eu.mailinator.com")); // subdomains match too
assert!(!emailvalidator::is_disposable("someone@gmail.com"));
```

```rust
use emailvalidator::{Config, EmailValidator};

// Every configured check (MX lookups need a Tokio runtime).
let validator = EmailValidator::from_config(Config::standard().check_role_based(true))?;
let result = validator.validate("john@gmial.com").await;

if !result.is_valid() {
    println!("{:?}", result.errors());
}
if let Some(suggestion) = result.suggestion() {
    println!("Did you mean {}?", suggestion.suggested_email); // john@gmail.com
}
```

With [`validator`](https://crates.io/crates/validator) or [`garde`](https://crates.io/crates/garde):

```rust
#[derive(validator::Validate)]
struct Signup {
    #[validate(email, custom(function = "emailvalidator::integrations::validator::not_disposable"))]
    email: String,
}
```

### 3. CLI (optional)

```sh
cargo install emailvalidator --features cli

email-validator check someone@eu.mailinator.com   # DISPOSABLE … (matched mailinator.com in blocklist)
email-validator validate jane@example.com --json
email-validator sync --path ./synced-blocklist.txt
email-validator stats
```

**Documentation:**
- [Crate overview](https://docs.rs/emailvalidator)
- [`EmailValidator`](https://docs.rs/emailvalidator/latest/emailvalidator/struct.EmailValidator.html), every check and the list management
- [`Config`](https://docs.rs/emailvalidator/latest/emailvalidator/struct.Config.html), presets and every option
- [`integrations`](https://docs.rs/emailvalidator/latest/emailvalidator/integrations/index.html), the `validator` and `garde` rules
- [`sync`](https://docs.rs/emailvalidator/latest/emailvalidator/sync/index.html), list sync
- [Crate README](crates/emailvalidator/README.md)

---

## Laravel for Rust: `laravel-rust-email-validator`

### 1. Install

```sh
cargo add laravel-rust-email-validator
```

Requires `laravel-rust` 0.1 and Rust 1.99+. Add the `smtp` feature for SMTP and catch-all
checks.

### 2. Register the provider in `src/app.rs`

```rust
use laravel_rust_email_validator::EmailValidatorServiceProvider;

laravel::Application::configure()
    // ...
    .with_providers(|providers| {
        providers.add(EmailValidatorServiceProvider);
    })
```

### 3. Validate input

```rust
use laravel::prelude::*;
use laravel_rust_email_validator::rules::{NotDisposableEmail, NotRoleBasedEmail, ValidEmail};

#[laravel::input]
#[validate(anyone)]
pub struct Register {
    #[validate(required, email, NotDisposableEmail)]
    email: String,

    #[validate(required, ValidEmail::without_mx(), NotRoleBasedEmail)]
    work_email: String,
}
```

The rules are `NotDisposableEmail`, `ValidEmail`, `NotRoleBasedEmail`, `HasMx`,
`NotSubaddressed` and `NotSpoofed`. Each takes `.message("...")` with placeholders such as
`:domain` and `:suggestion`.

### 4. Configure in `.env` (optional)

The variable names are the PHP package's, so an existing Laravel `.env` keeps working:

```dotenv
EMAIL_VALIDATOR_CHECK_MX=true
EMAIL_VALIDATOR_CHECK_ROLE_BASED=false
EMAIL_VALIDATOR_BLOCKLIST=competitor-trial.example
EMAIL_VALIDATOR_ALLOWLIST=partner.mailinator.com
EMAIL_VALIDATOR_SYNC_SCHEDULE=daily   # download the latest list every day
```

### 5. Commands

```sh
cargo run -- email-validator:check someone@eu.mailinator.com
cargo run -- email-validator:validate jane@example.com --no-mx
cargo run -- email-validator:sync
cargo run -- email-validator:stats
```

**Documentation:**
- [Crate overview](https://docs.rs/laravel-rust-email-validator)
- [`rules`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/rules/index.html), the validation rules and their messages
- [`EmailValidatorConfig`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/struct.EmailValidatorConfig.html), every `EMAIL_VALIDATOR_*` variable
- [`EmailValidatorServiceProvider`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/struct.EmailValidatorServiceProvider.html)
- [`commands`](https://docs.rs/laravel-rust-email-validator/latest/laravel_rust_email_validator/commands/index.html)
- [Crate README](crates/laravel-rust-email-validator/README.md)

---

## Disposable domain lists

`crates/emailvalidator/data/` is a copy of the lists
[php-email-validator](https://github.com/harungecit/php-email-validator) builds every day
from several sources, filtered for false positives. The
[update-lists](.github/workflows/update-lists.yml) workflow copies them here daily. Every
Monday it publishes a patch release to crates.io when they changed. `emailvalidator` and
`laravel-rust-email-validator` are released in lockstep, with the same version, and the
Laravel crate requires the `emailvalidator` release carrying the new lists. `cargo update`
picks the release up. For updates between releases without
a rebuild, use the runtime sync: `ListSynchronizer`, `email-validator sync` or
`email-validator:sync`.

## Related

- [php-email-validator](https://github.com/harungecit/php-email-validator), the PHP and
  Laravel package these crates are ported from
  ([Packagist](https://packagist.org/packages/harungecit/php-email-validator))
- [Laravel for Rust](https://laravel.com/rust)

## Development

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

`emailvalidator` builds with Rust 1.89+. `laravel-rust-email-validator` needs Rust 1.99+.

## License

Copyright (c) 2026 [Harun Geçit](https://github.com/harungecit).

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or https://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or https://opensource.org/licenses/MIT)

at your option.

You are free to use these crates in open-source and commercial projects, and to fork,
modify and redistribute them. Forks and modified versions must keep the copyright notice
and the [NOTICE](NOTICE) file that credits the original author.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed
as above, without any additional terms or conditions.
