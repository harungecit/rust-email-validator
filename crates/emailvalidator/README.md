# emailvalidator

[![crates.io](https://img.shields.io/crates/v/emailvalidator.svg)](https://crates.io/crates/emailvalidator)
[![docs.rs](https://docs.rs/emailvalidator/badge.svg)](https://docs.rs/emailvalidator)
[![CI](https://github.com/harungecit/rust-email-validator/actions/workflows/ci.yml/badge.svg)](https://github.com/harungecit/rust-email-validator/actions/workflows/ci.yml)

Email validation and disposable email detection for Rust. A port of
[harungecit/php-email-validator](https://github.com/harungecit/php-email-validator) with the
same lists, checks and precedence rules.

- **148,000+ disposable domains**, embedded at compile time. The list is rebuilt daily from
  several sources and filtered for false positives. Subdomains of listed providers match too
  (`x.mailinator.com`), and an allowlist keeps real providers out.
- **Format** checks: PHP `FILTER_VALIDATE_EMAIL` rules, plus Unicode, RFC and strict modes.
- **MX** lookups: async, cached and null-MX aware. **SMTP** mailbox verification and
  **catch-all** detection are optional.
- **Role-based** (`admin@`), **plus addressing** (`user+tag@`), **typo suggestions**
  (`gmial.com` → `gmail.com`) and **homograph** (mixed-script, invisible character) checks.
- Runtime **list sync** with hot reload, a **CLI**, and rules for `validator`, `garde` and
  [Laravel for Rust](https://crates.io/crates/laravel-rust-email-validator).

```toml
[dependencies]
emailvalidator = "0.1"
```

## Quick start

```rust
// Offline lookups against the bundled lists, no setup needed:
assert!(emailvalidator::is_disposable("someone@mailinator.com"));
assert!(emailvalidator::is_disposable("someone@eu.mailinator.com"));
assert!(!emailvalidator::is_disposable("someone@gmail.com"));

let check = emailvalidator::check_disposable("someone@eu.mailinator.com");
assert_eq!(check.matched.as_deref(), Some("mailinator.com"));
```

Run every configured check. MX lookups need a Tokio runtime:

```rust
use emailvalidator::{Config, EmailValidator};

let validator = EmailValidator::from_config(
    Config::standard().check_role_based(true),
)?;

let result = validator.validate("john@gmial.com").await;
if !result.is_valid() {
    println!("{:?}", result.errors()); // e.g. ["Disposable email address"]
}
if let Some(suggestion) = result.suggestion() {
    println!("Did you mean {}?", suggestion.suggested_email);
}
```

`validate_offline` runs the same pipeline without network checks, from synchronous code.
`validate_with(email, CheckOverrides { .. })` switches checks on or off for a single call.

## Presets and configuration

| Preset | Checks |
| --- | --- |
| `Config::basic()` | format, disposable |
| `Config::standard()` / `Config::default()` | format, disposable, MX |
| `Config::strict()` | standard + role-based, typos, plus addressing, SMTP and catch-all (the last two need the `smtp` feature) |

Every field of `Config` is public, and each has a chainable setter:

```rust
use std::time::Duration;
use emailvalidator::{Config, FormatMode};

let config = Config::default()
    .format_mode(FormatMode::FilterUnicode)
    .custom_blocklist(["competitor-trial.example"])
    .custom_allowlist(["partner.mailinator.com"])
    .synced_blocklist_path("/var/lib/myapp/synced-blocklist.txt")
    .dns_timeout(Duration::from_secs(3))
    .check_typos(true);
```

List precedence follows the PHP package. At each level, from the full domain up to its
parents, the order is: custom allowlist, then custom blocklist, then bundled allowlist, then
synced/bundled blocklist.

## Lists at runtime

```rust
let validator = emailvalidator::EmailValidator::new();
validator.add_to_blocklist("new-burner.example").add_to_allowlist("partner.mailinator.com");
validator.remove_from_blocklist("false-positive.example");
println!("{:?}", validator.list_statistics());
```

With the `sync` feature, `emailvalidator::sync::ListSynchronizer` downloads the daily list
(or your own URLs) into `synced_blocklist_path`. Running validators pick up the file within
`synced_reload_interval` (60 s by default). Downloads that look like HTML are rejected, and
`replace` rebuilds the file only if every source succeeds.

## Integrations

```rust
// validator
#[derive(validator::Validate)]
struct Signup {
    #[validate(email, custom(function = "emailvalidator::integrations::validator::not_disposable"))]
    email: String,
}

// garde
#[derive(garde::Validate)]
struct Invite {
    #[garde(custom(emailvalidator::integrations::garde::not_disposable))]
    email: String,
}
```

Each crate gets `not_disposable`, `not_role_based`, `not_spoofed` and `valid_email`. For
Laravel for Rust, use [`laravel-rust-email-validator`](https://crates.io/crates/laravel-rust-email-validator).

## CLI

```sh
cargo install emailvalidator --features cli

email-validator check someone@eu.mailinator.com   # DISPOSABLE … (matched mailinator.com in blocklist)
email-validator validate jane@example.com --json
email-validator sync --path ./synced-blocklist.txt
email-validator stats
```

The exit codes are `0` for OK, `1` when an input is flagged or invalid, and `2` for a usage or
runtime error.

## Features

| Feature | Default | Enables |
| --- | --- | --- |
| `dns` | yes | MX/A lookups with hickory-resolver (Tokio) |
| `idna` | yes | Internationalized domain names |
| `spoof` | yes | Mixed-script and invisible character detection |
| `smtp` | | SMTP verification and catch-all detection |
| `sync` | | Downloading remote lists (rustls) |
| `serde` | | `Serialize` for results, `Serialize`/`Deserialize` for `Config` |
| `validator`, `garde` | | Rules for those crates |
| `cli` | | The `email-validator` binary |

With `default-features = false` you get format, list and typo checks with no network or
async dependencies.

## Differences from the PHP package

- Network checks (MX, SMTP, catch-all) **fail open**. A DNS timeout adds a warning to the
  result instead of rejecting the address. A domain with no MX records is still rejected.
- Rate limiting and PSR-3 logging aren't ported. Use your framework's middleware and
  `tracing` instead.
- The bundled list is embedded in the binary instead of read from disk. Set
  `EMAILVALIDATOR_DATA_DIR` at build time to embed your own `blocklist.conf` and
  `allowlist.conf`.

## Links

- **crates.io:** [emailvalidator](https://crates.io/crates/emailvalidator)
- **API docs:** [docs.rs/emailvalidator](https://docs.rs/emailvalidator):
  [`EmailValidator`](https://docs.rs/emailvalidator/latest/emailvalidator/struct.EmailValidator.html),
  [`Config`](https://docs.rs/emailvalidator/latest/emailvalidator/struct.Config.html),
  [`integrations`](https://docs.rs/emailvalidator/latest/emailvalidator/integrations/index.html),
  [`sync`](https://docs.rs/emailvalidator/latest/emailvalidator/sync/index.html)
- **Laravel for Rust:** [laravel-rust-email-validator](https://crates.io/crates/laravel-rust-email-validator)
  ([docs](https://docs.rs/laravel-rust-email-validator))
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
