//! The package's config section, read from `EMAIL_VALIDATOR_*` environment variables.

use std::path::PathBuf;
use std::time::Duration;

use emailvalidator::{Config, FormatMode};
use laravel::config::Env;

/// The config section the provider sets. The variable names match the PHP package, so a
/// Laravel PHP application's `.env` keeps working.
///
/// | Variable | Default |
/// | --- | --- |
/// | `EMAIL_VALIDATOR_CHECK_FORMAT` | `true` |
/// | `EMAIL_VALIDATOR_CHECK_MX` | `true` |
/// | `EMAIL_VALIDATOR_CHECK_DISPOSABLE` | `true` |
/// | `EMAIL_VALIDATOR_CHECK_ROLE_BASED` | `false` |
/// | `EMAIL_VALIDATOR_CHECK_TYPO` | `true` |
/// | `EMAIL_VALIDATOR_CHECK_SUBADDRESS` | `false` |
/// | `EMAIL_VALIDATOR_CHECK_SPOOF` | `false` |
/// | `EMAIL_VALIDATOR_CHECK_SMTP` | `false` (needs the `smtp` feature) |
/// | `EMAIL_VALIDATOR_CHECK_CATCH_ALL` | `false` (needs the `smtp` feature) |
/// | `EMAIL_VALIDATOR_FORMAT_MODE` | `filter` (`filter_unicode`, `rfc`, `strict`) |
/// | `EMAIL_VALIDATOR_CACHE_TTL` | `3600` seconds |
/// | `EMAIL_VALIDATOR_BLOCK_SUBDOMAINS` | `true` |
/// | `EMAIL_VALIDATOR_BLOCKLIST` / `_ALLOWLIST` | comma-separated domains |
/// | `EMAIL_VALIDATOR_BLOCKLIST_PATH` / `_ALLOWLIST_PATH` | replace the bundled lists |
/// | `EMAIL_VALIDATOR_SYNCED_BLOCKLIST_PATH` | `storage/app/email-validator/synced-blocklist.txt` |
/// | `EMAIL_VALIDATOR_SYNC_URLS` | this project's daily list (comma-separated) |
/// | `EMAIL_VALIDATOR_SYNC_TIMEOUT` | `30` seconds |
/// | `EMAIL_VALIDATOR_SYNC_SCHEDULE` | unset; a cron expression or `daily`, `hourly`, `weekly` |
/// | `EMAIL_VALIDATOR_SMTP_TIMEOUT` | `10` seconds |
/// | `MAIL_FROM_ADDRESS` | `verify@example.com` (SMTP `MAIL FROM`) |
/// | `EMAIL_VALIDATOR_SMTP_FROM_DOMAIN` | the host name |
/// | `EMAIL_VALIDATOR_DNS_TIMEOUT` | `5` seconds |
///
/// Override anything in code with `with_config`:
///
/// ```no_run
/// use laravel_rust_email_validator::EmailValidatorConfig;
///
/// laravel::Application::configure().with_config(|config, _env| {
///     let section = config.section_mut::<EmailValidatorConfig>();
///     section.validator.check_role_based = true;
///     section.validator.custom_allowlist.push("partner-relay.example".into());
/// });
/// ```
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EmailValidatorConfig {
    /// The validator's configuration.
    pub validator: Config,
    /// When the `email-validator:sync` command runs in the scheduler: a cron expression,
    /// or `hourly`, `daily`, `weekly`. `None` doesn't schedule it.
    pub sync_schedule: Option<String>,
    /// Whether to build the validator (and its 150k-domain index) when the application
    /// boots, so the first request doesn't pay for it. Defaults to `true`.
    pub warm_on_boot: bool,
}

impl EmailValidatorConfig {
    /// Reads the section from the environment.
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let flag = |key: &str, default: bool| env.get::<bool>(key).unwrap_or(default);
        let seconds = |key: &str, default: u64| Duration::from_secs(env.get::<u64>(key).unwrap_or(default));
        let list = |key: &str| -> Vec<String> {
            env.get::<String>(key)
                .map(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };

        let mut validator = Config::default();
        validator.check_format = flag("EMAIL_VALIDATOR_CHECK_FORMAT", true);
        validator.check_mx = flag("EMAIL_VALIDATOR_CHECK_MX", true);
        validator.check_disposable = flag("EMAIL_VALIDATOR_CHECK_DISPOSABLE", true);
        validator.check_role_based = flag("EMAIL_VALIDATOR_CHECK_ROLE_BASED", false);
        validator.check_typos = flag("EMAIL_VALIDATOR_CHECK_TYPO", true);
        validator.check_subaddress = flag("EMAIL_VALIDATOR_CHECK_SUBADDRESS", false);
        validator.check_spoof = flag("EMAIL_VALIDATOR_CHECK_SPOOF", false);
        validator.check_smtp = flag("EMAIL_VALIDATOR_CHECK_SMTP", false);
        validator.check_catch_all = flag("EMAIL_VALIDATOR_CHECK_CATCH_ALL", false);
        validator.format_mode = env.get::<FormatMode>("EMAIL_VALIDATOR_FORMAT_MODE").unwrap_or_default();
        validator.cache_ttl = seconds("EMAIL_VALIDATOR_CACHE_TTL", 3600);
        validator.block_subdomains = flag("EMAIL_VALIDATOR_BLOCK_SUBDOMAINS", true);
        validator.custom_blocklist = list("EMAIL_VALIDATOR_BLOCKLIST");
        validator.custom_allowlist = list("EMAIL_VALIDATOR_ALLOWLIST");
        validator.blocklist_path = env.get::<String>("EMAIL_VALIDATOR_BLOCKLIST_PATH").map(PathBuf::from);
        validator.allowlist_path = env.get::<String>("EMAIL_VALIDATOR_ALLOWLIST_PATH").map(PathBuf::from);
        validator.synced_blocklist_path = env
            .get::<String>("EMAIL_VALIDATOR_SYNCED_BLOCKLIST_PATH")
            .map(PathBuf::from);

        let urls = list("EMAIL_VALIDATOR_SYNC_URLS");
        if !urls.is_empty() {
            validator.sync_urls = urls;
        }
        validator.sync_timeout = seconds("EMAIL_VALIDATOR_SYNC_TIMEOUT", 30);
        validator.smtp_timeout = seconds("EMAIL_VALIDATOR_SMTP_TIMEOUT", 10);
        if let Some(from) = env.get::<String>("MAIL_FROM_ADDRESS") {
            validator.smtp_from_email = from;
        }
        validator.smtp_from_domain = env.get::<String>("EMAIL_VALIDATOR_SMTP_FROM_DOMAIN");
        validator.dns_timeout = seconds("EMAIL_VALIDATOR_DNS_TIMEOUT", 5);

        Self {
            validator,
            sync_schedule: env.get::<String>("EMAIL_VALIDATOR_SYNC_SCHEDULE"),
            warm_on_boot: flag("EMAIL_VALIDATOR_WARM_ON_BOOT", true),
        }
    }
}
