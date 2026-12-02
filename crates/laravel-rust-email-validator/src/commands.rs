//! The `email-validator:*` Artisan-style commands.

use emailvalidator::EmailValidator;
use emailvalidator::sync::ListSynchronizer;
use laravel::console::{Console, clap, escape_markup};
use laravel::container::Inject;

const FLAGGED: u8 = 1;

fn json(value: &impl serde::Serialize) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".into())
}

/// Writes a result line to stdout with a colored status word, so the results can be piped
/// (`console.success` and friends write to stderr).
fn status(console: &mut Console, color: &str, word: &str, rest: &str) {
    console.markup(format!("<fg={color};options=bold>{word}</> {}", escape_markup(rest)));
}

/// Explain disposable lookups for email addresses or domains (exit 1 if any is disposable).
#[derive(clap::Parser)]
#[command(name = "email-validator:check")]
pub struct CheckCommand {
    /// Email addresses or domains.
    #[arg(required = true)]
    targets: Vec<String>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl CheckCommand {
    async fn handle(self, validator: Inject<EmailValidator>, console: &mut Console) -> laravel::Result<u8> {
        let checks: Vec<_> = self.targets.iter().map(|t| validator.check_disposable(t)).collect();
        let flagged = checks.iter().any(|c| c.disposable);

        if self.json {
            console.line(json(&checks));
        } else {
            for check in &checks {
                let detail = match (&check.matched, check.source) {
                    (Some(matched), Some(source)) => format!(" (matched {matched} in {source})"),
                    _ => String::new(),
                };
                if check.disposable {
                    status(console, "red", "DISPOSABLE", &format!("{}{detail}", check.input));
                } else if check.is_allowlisted() {
                    status(console, "cyan", "ALLOWED", &format!("{}{detail}", check.input));
                } else {
                    status(console, "green", "OK", &check.input);
                }
            }
        }

        Ok(if flagged { FLAGGED } else { 0 })
    }
}

/// Run the configured checks on email addresses (exit 1 if any is invalid).
#[derive(clap::Parser)]
#[command(name = "email-validator:validate")]
pub struct ValidateCommand {
    /// Email addresses.
    #[arg(required = true)]
    emails: Vec<String>,
    /// Skip the MX record check.
    #[arg(long)]
    no_mx: bool,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl ValidateCommand {
    async fn handle(self, validator: Inject<EmailValidator>, console: &mut Console) -> laravel::Result<u8> {
        let overrides = emailvalidator::CheckOverrides {
            mx: self.no_mx.then_some(false),
            ..Default::default()
        };

        let mut results = Vec::new();
        for email in &self.emails {
            results.push(validator.validate_with(email, overrides).await);
        }
        let flagged = results.iter().any(|r| !r.is_valid());

        if self.json {
            console.line(json(&results));
        } else {
            for result in &results {
                let mut line = result.email().to_owned();
                if !result.is_valid() {
                    line.push_str(&format!(" — {}", result.errors().join("; ")));
                }
                if let Some(suggestion) = result.suggestion() {
                    line.push_str(&format!(" (did you mean {}?)", suggestion.suggested_email));
                }
                if result.is_valid() {
                    status(console, "green", "VALID", &line);
                } else {
                    status(console, "red", "INVALID", &line);
                }
                for warning in result.warnings() {
                    console.warn(warning);
                }
            }
        }

        Ok(if flagged { FLAGGED } else { 0 })
    }
}

/// Download the remote disposable lists into the synced list file.
#[derive(clap::Parser)]
#[command(name = "email-validator:sync")]
pub struct SyncCommand {
    /// Rebuild the file from the downloads instead of appending (only if every source succeeds).
    #[arg(long)]
    replace: bool,
    /// Download this list instead of the configured ones (repeatable).
    #[arg(long = "url")]
    urls: Vec<String>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl SyncCommand {
    async fn handle(self, validator: Inject<EmailValidator>, console: &mut Console) -> laravel::Result<u8> {
        let mut config = validator.config().clone();
        if !self.urls.is_empty() {
            config.sync_urls = self.urls;
        }

        let result = ListSynchronizer::new(config).sync(self.replace).await?;

        if result.success {
            // This process's validator picks the file up now; long-running servers within
            // `synced_reload_interval` (60 s by default).
            validator.reload_lists()?;
        }

        if self.json {
            console.line(json(&result));
            return Ok(if result.success { 0 } else { FLAGGED });
        }

        for source in &result.sources {
            match &source.error {
                None => console.line(format!("  ✔ {} ({} domains)", source.url, source.domains)),
                Some(error) => console.warn(format!("  ✘ {} — {error}", source.url)),
            }
        }

        if !result.success {
            console.error("Sync failed: no source could be downloaded. The existing list was left untouched.");
            return Ok(FLAGGED);
        }

        let summary = format!(
            "{}: +{} / -{}, {} domains on top of the bundled list.",
            result.path.display(),
            result.added,
            result.removed,
            result.total
        );
        status(
            console,
            "green",
            if result.changed { "Updated" } else { "Unchanged" },
            &summary,
        );
        Ok(0)
    }
}

/// Show disposable list counts and provenance.
#[derive(clap::Parser)]
#[command(name = "email-validator:stats")]
pub struct StatsCommand {
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[laravel::console::command]
impl StatsCommand {
    async fn handle(self, validator: Inject<EmailValidator>, console: &mut Console) -> laravel::Result<()> {
        let stats = validator.list_statistics();

        if self.json {
            console.line(json(&stats));
            return Ok(());
        }

        console.table(
            ["Setting", "Value"],
            [
                ["Bundled / base blocklist".to_owned(), stats.blocklist.to_string()],
                ["Custom blocklist".to_owned(), stats.custom.to_string()],
                ["Synced blocklist".to_owned(), stats.synced.to_string()],
                ["Total blocked domains".to_owned(), stats.total_blocked.to_string()],
                ["Allowlist".to_owned(), stats.allowlist.to_string()],
                [
                    "Subdomain matching".to_owned(),
                    if stats.block_subdomains { "yes" } else { "no" }.to_owned(),
                ],
                [
                    "Synced list file".to_owned(),
                    stats.synced_path.clone().unwrap_or_else(|| "(not configured)".into()),
                ],
                [
                    "Last synced".to_owned(),
                    stats
                        .last_synced
                        .map_or_else(|| "never".into(), |s| format!("{s} (unix time)")),
                ],
                [
                    "Bundled list built".to_owned(),
                    stats.bundled_generated_at.unwrap_or("unknown").to_owned(),
                ],
                ["Bundled list sources".to_owned(), stats.bundled_sources.join(", ")],
            ],
        );
        Ok(())
    }
}
