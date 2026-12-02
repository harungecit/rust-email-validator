# rust-email-validator

Email validation and disposable email detection for Rust. This is the Rust edition of
[harungecit/php-email-validator](https://github.com/harungecit/php-email-validator), with the
same daily-updated list of 148,000+ disposable domains.

| Crate | For |
| --- | --- |
| [`emailvalidator`](crates/emailvalidator) | Any Rust project: a library, `validator`/`garde` rules and the `email-validator` CLI |
| [`laravel-rust-email-validator`](crates/laravel-rust-email-validator) | [Laravel for Rust](https://laravel.com/rust): validation rules, a service provider, `email-validator:*` commands and a scheduled sync |

```rust
assert!(emailvalidator::is_disposable("someone@eu.mailinator.com"));
```

```rust
#[laravel::input]
#[validate(anyone)]
pub struct Register {
    #[validate(required, email, NotDisposableEmail)]
    email: String,
}
```

## Lists

`crates/emailvalidator/data/` holds a copy of the PHP repository's generated `blocklist.conf`,
`allowlist.conf` and `metadata.json`. The [update-lists](.github/workflows/update-lists.yml)
workflow refreshes it every day. Applications can also pick up new domains between releases
with the sync (`ListSynchronizer`, `email-validator sync` or `email-validator:sync`).

## Development

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
```

`laravel-rust-email-validator` needs Rust 1.99 or later. `emailvalidator` builds with 1.89.

## License

MIT
