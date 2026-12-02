//! The `email-validator` command: check, validate, sync and stats, as in the PHP package.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use emailvalidator::sync::ListSynchronizer;
use emailvalidator::{Config, EmailValidator};

const EXIT_OK: u8 = 0;
const EXIT_FLAGGED: u8 = 1;
const EXIT_USAGE: u8 = 2;

const HELP: &str = "\
email-validator — email validation and disposable email detection

Usage:
  email-validator check <email|domain>...   Explain disposable lookups (exit 1 if any is disposable)
  email-validator validate <email>...       Run the configured checks (exit 1 if any is invalid)
  email-validator sync                      Download remote lists into the synced list file
  email-validator stats                     Show list counts and provenance

Options:
  --config=FILE             Load a JSON configuration file (fields of emailvalidator::Config)
  --path=FILE               Synced blocklist file (overrides synced_blocklist_path)
  --url=URL                 Remote list to sync (repeatable; default: this project's daily list)
  --timeout=SECONDS         HTTP timeout for sync (default: 30)
  --replace                 sync: rebuild the list instead of appending (only if every source succeeds)
  --no-mx                   validate: skip the MX record check
  --no-subdomains           Match list entries exactly (no parent-domain matching)
  --json                    Machine-readable output
  -h, --help                Show help
  -V, --version             Show the version
";

#[derive(Default)]
struct Options {
    flags: BTreeMap<String, Vec<String>>,
    positional: Vec<String>,
}

impl Options {
    fn parse(args: impl Iterator<Item = String>) -> Self {
        let mut options = Self::default();
        for arg in args {
            if let Some(flag) = arg.strip_prefix("--") {
                let (name, value) = flag.split_once('=').unwrap_or((flag, ""));
                options.flags.entry(name.to_owned()).or_default().push(value.to_owned());
            } else if arg == "-h" {
                options.flags.entry("help".into()).or_default();
            } else if arg == "-V" {
                options.flags.entry("version".into()).or_default();
            } else {
                options.positional.push(arg);
            }
        }
        options
    }

    fn has(&self, name: &str) -> bool {
        self.flags.contains_key(name)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.flags
            .get(name)
            .and_then(|v| v.last())
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    fn values(&self, name: &str) -> Vec<String> {
        self.flags
            .get(name)
            .map(|v| v.iter().filter(|v| !v.is_empty()).cloned().collect())
            .unwrap_or_default()
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let options = Options::parse(std::env::args().skip(1));

    if options.has("version") {
        println!("email-validator {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let mut positional = options.positional.clone();
    if options.has("help") || positional.is_empty() {
        print!("{HELP}");
        return ExitCode::from(if options.has("help") { EXIT_OK } else { EXIT_USAGE });
    }
    let command = positional.remove(0);

    let config = match configuration(&options) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    let json = options.has("json");
    let code = match command.as_str() {
        "check" => check(config, &positional, json),
        "validate" => validate(config, &positional, &options).await,
        "sync" => sync(config, &options).await,
        "stats" => stats(config, json),
        other => {
            eprintln!("Unknown command `{other}`.\n\n{HELP}");
            Ok(EXIT_USAGE)
        }
    };

    match code {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::from(EXIT_FLAGGED)
        }
    }
}

fn configuration(options: &Options) -> Result<Config, String> {
    let mut config = match options.value("config") {
        Some(path) => {
            let content = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            serde_json::from_str::<Config>(&content).map_err(|e| format!("invalid configuration {path}: {e}"))?
        }
        None => Config::default(),
    };

    if let Some(path) = options.value("path") {
        config.synced_blocklist_path = Some(PathBuf::from(path));
    }
    let urls = options.values("url");
    if !urls.is_empty() {
        config.sync_urls = urls;
    }
    if let Some(timeout) = options.value("timeout") {
        let seconds = timeout
            .parse::<u64>()
            .map_err(|_| format!("--timeout must be a number of seconds, got `{timeout}`"))?;
        config.sync_timeout = Duration::from_secs(seconds);
    }
    if options.has("no-subdomains") {
        config.block_subdomains = false;
    }
    Ok(config)
}

fn check(config: Config, inputs: &[String], json: bool) -> Result<u8, emailvalidator::Error> {
    if inputs.is_empty() {
        eprintln!("Usage: email-validator check <email|domain>...");
        return Ok(EXIT_USAGE);
    }

    let validator = EmailValidator::from_config(config)?;
    let mut results = Vec::new();
    let mut flagged = false;

    for input in inputs {
        let check = validator.check_disposable(input);
        flagged |= check.disposable;

        if !json {
            let label = if check.disposable {
                "DISPOSABLE"
            } else if check.is_allowlisted() {
                "ALLOWED   "
            } else {
                "OK        "
            };
            let detail = match (&check.matched, check.source) {
                (Some(matched), Some(source)) => format!(" (matched {matched} in {source})"),
                _ => String::new(),
            };
            println!("{label} {input}{detail}");
        }
        results.push(check);
    }

    if json {
        print_json(&results);
    }
    Ok(if flagged { EXIT_FLAGGED } else { EXIT_OK })
}

async fn validate(mut config: Config, emails: &[String], options: &Options) -> Result<u8, emailvalidator::Error> {
    if emails.is_empty() {
        eprintln!("Usage: email-validator validate <email>... [--no-mx] [--json]");
        return Ok(EXIT_USAGE);
    }
    if options.has("no-mx") {
        config.check_mx = false;
    }

    let validator = EmailValidator::from_config(config)?;
    let mut results = Vec::new();
    let mut flagged = false;

    for email in emails {
        let result = validator.validate(email).await;
        flagged |= !result.is_valid();

        if !options.has("json") {
            let mut line = format!("{} {email}", if result.is_valid() { "VALID  " } else { "INVALID" });
            if !result.is_valid() {
                line.push_str(&format!(" — {}", result.errors().join("; ")));
            }
            if let Some(suggestion) = result.suggestion() {
                line.push_str(&format!(" (did you mean {}?)", suggestion.suggested_email));
            }
            for warning in result.warnings() {
                line.push_str(&format!(" [{warning}]"));
            }
            println!("{line}");
        }
        results.push(result);
    }

    if options.has("json") {
        print_json(&results);
    }
    Ok(if flagged { EXIT_FLAGGED } else { EXIT_OK })
}

async fn sync(config: Config, options: &Options) -> Result<u8, emailvalidator::Error> {
    if config.synced_blocklist_path.is_none() {
        eprintln!("No target file: pass --path=FILE or set synced_blocklist_path in the --config file.");
        return Ok(EXIT_USAGE);
    }

    let result = ListSynchronizer::new(config).sync(options.has("replace")).await?;

    if options.has("json") {
        print_json(&result);
        return Ok(if result.success { EXIT_OK } else { EXIT_FLAGGED });
    }

    for source in &result.sources {
        match &source.error {
            None => println!("  ✔ {} ({} domains)", source.url, thousands(source.domains)),
            Some(error) => println!("  ✘ {} — {error}", source.url),
        }
    }

    if !result.success {
        eprintln!("Sync failed: no source could be downloaded. The existing list was left untouched.");
        return Ok(EXIT_FLAGGED);
    }

    println!(
        "{} {}: +{} / -{}, {} domains on top of the bundled list.",
        if result.changed { "Updated" } else { "Unchanged" },
        result.path.display(),
        result.added,
        result.removed,
        thousands(result.total)
    );
    Ok(EXIT_OK)
}

fn stats(config: Config, json: bool) -> Result<u8, emailvalidator::Error> {
    let stats = EmailValidator::from_config(config)?.list_statistics();

    if json {
        print_json(&stats);
        return Ok(EXIT_OK);
    }

    let rows = [
        ("Bundled / base blocklist", thousands(stats.blocklist)),
        ("Custom blocklist", thousands(stats.custom)),
        ("Synced blocklist", thousands(stats.synced)),
        ("Total blocked domains", thousands(stats.total_blocked)),
        ("Allowlist", thousands(stats.allowlist)),
        (
            "Subdomain matching",
            if stats.block_subdomains { "yes" } else { "no" }.to_owned(),
        ),
        (
            "Synced list file",
            stats.synced_path.clone().unwrap_or_else(|| "(not configured)".into()),
        ),
        (
            "Last synced",
            stats
                .last_synced
                .map_or_else(|| "never".into(), |s| format!("{s} (unix time)")),
        ),
        (
            "Bundled list built",
            stats.bundled_generated_at.unwrap_or("unknown").to_owned(),
        ),
        (
            "Bundled list sources",
            if stats.bundled_sources.is_empty() {
                "unknown".into()
            } else {
                stats.bundled_sources.join(", ")
            },
        ),
        ("Package version", env!("CARGO_PKG_VERSION").to_owned()),
    ];

    let width = rows.iter().map(|(label, _)| label.len()).max().unwrap_or_default();
    for (label, value) in rows {
        println!("{label:width$}  {value}");
    }
    Ok(EXIT_OK)
}

fn print_json(value: &impl serde::Serialize) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".into())
    );
}

fn thousands(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}
