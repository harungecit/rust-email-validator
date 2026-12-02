use emailvalidator::EmailValidator;
use laravel::config::app::App;
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::EmailValidatorConfig;
use crate::commands::{CheckCommand, StatsCommand, SyncCommand, ValidateCommand};

/// Registers the validator, its config section, the `email-validator:*` commands and, when
/// `EMAIL_VALIDATOR_SYNC_SCHEDULE` is set, the scheduled list sync.
///
/// ```no_run
/// use std::process::ExitCode;
/// use laravel_rust_email_validator::EmailValidatorServiceProvider;
///
/// fn main() -> ExitCode {
///     laravel::Application::configure()
///         .with_providers(|providers| {
///             providers.add(EmailValidatorServiceProvider);
///         })
///         .run()
/// }
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct EmailValidatorServiceProvider;

impl ServiceProvider for EmailValidatorServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(EmailValidatorConfig::from_env(env));
    }

    fn register(&self, app: &mut Registrar) {
        let section = app.config().section::<EmailValidatorConfig>().clone();
        let validator_config = validator_config(app.config());

        app.singleton(move |_app| {
            let config = validator_config.clone();
            async move { Ok(EmailValidator::from_config(config)?) }
        });

        app.commands()
            .add::<CheckCommand>()
            .add::<ValidateCommand>()
            .add::<SyncCommand>()
            .add::<StatsCommand>();

        if let Some(schedule) = section
            .sync_schedule
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let task = app.schedule().command("email-validator:sync");
            match schedule {
                "hourly" => task.hourly(),
                "daily" => task.daily(),
                "weekly" => task.weekly(),
                cron => task.cron(cron),
            };
            task.name("email-validator:sync").without_overlapping();
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        if app.config().section::<EmailValidatorConfig>().warm_on_boot {
            // Builds the validator and the bundled 150k-domain index now, not on the
            // first request.
            app.resolve::<EmailValidator>().await?;
        }
        Ok(())
    }
}

/// The validator configuration of an application: the section's, with the synced list
/// defaulting to `storage/app/email-validator/synced-blocklist.txt` under the base path.
#[must_use]
pub fn validator_config(config: &Config) -> emailvalidator::Config {
    let mut validator = config.section::<EmailValidatorConfig>().validator.clone();
    if validator.synced_blocklist_path.is_none() {
        let path = config.get::<App>().map_or_else(
            || std::path::PathBuf::from("storage/app/email-validator/synced-blocklist.txt"),
            |app| app.storage_path("app/email-validator/synced-blocklist.txt"),
        );
        validator.synced_blocklist_path = Some(path);
    }
    validator
}
