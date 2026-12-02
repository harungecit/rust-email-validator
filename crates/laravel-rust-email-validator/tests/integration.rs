//! Runs the provider, rules and commands inside a real Laravel for Rust application.

use laravel::Application;
use laravel::testing::prelude::*;
use laravel::validation::{Validate, ValidationError};
use laravel_rust_email_validator::rules::{NotDisposableEmail, NotRoleBasedEmail, NotSubaddressed, ValidEmail};
use laravel_rust_email_validator::{EmailValidator, EmailValidatorServiceProvider};
use serde::Deserialize;

fn create() -> Application {
    let synced = std::env::temp_dir().join(format!("laravel-email-validator-test-{}.txt", std::process::id()));
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("EMAIL_VALIDATOR_CHECK_MX", "false".to_owned()),
            ("EMAIL_VALIDATOR_BLOCKLIST", "blocked.example".to_owned()),
            ("EMAIL_VALIDATOR_ALLOWLIST", "trusted.mailinator.com".to_owned()),
            (
                "EMAIL_VALIDATOR_SYNCED_BLOCKLIST_PATH",
                synced.to_string_lossy().into_owned(),
            ),
        ])
        .with_providers(|providers| {
            providers.add(EmailValidatorServiceProvider);
        })
        .create()
}

#[derive(Deserialize, Validate)]
struct Signup {
    #[validate(required, NotDisposableEmail)]
    email: String,
}

#[derive(Deserialize, Validate)]
struct Contact {
    #[validate(required, ValidEmail::without_mx(), NotRoleBasedEmail, NotSubaddressed)]
    email: String,
}

#[derive(Deserialize, Validate)]
struct Custom {
    #[validate(required, ValidEmail::without_mx().message("Use a real inbox for :attribute (:reason)."))]
    email: String,
}

/// The messages of a failed validation, by field.
fn errors(result: Result<(), ValidationError>) -> serde_json::Value {
    match result {
        Ok(()) => serde_json::Value::Null,
        Err(ValidationError::Invalid(invalid)) => serde_json::to_value(invalid).unwrap(),
        Err(error) => panic!("validation did not run: {error}"),
    }
}

fn signup(email: &str) -> Signup {
    Signup { email: email.into() }
}

fn contact(email: &str) -> Contact {
    Contact { email: email.into() }
}

#[laravel::test(app = create)]
async fn the_provider_registers_a_configured_validator(_app: Application) {
    let validator = laravel::resolve::<EmailValidator>().await.unwrap();
    assert!(!validator.config().check_mx);
    assert!(validator.is_disposable("a@blocked.example"));
    assert!(!validator.is_disposable("a@trusted.mailinator.com"));
    assert!(validator.config().synced_blocklist_path.is_some());
}

#[laravel::test(app = create)]
async fn not_disposable_rejects_listed_providers_and_their_subdomains(_app: Application) {
    let rejected = errors(signup("someone@mailinator.com").validate().await);
    assert_eq!(
        rejected["email"][0],
        "The email must not be a disposable email address."
    );

    assert!(errors(signup("someone@eu.mailinator.com").validate().await).is_object());
    assert!(errors(signup("someone@example.com").validate().await).is_null());
}

#[laravel::test(app = create)]
async fn rules_use_the_applications_lists(_app: Application) {
    // EMAIL_VALIDATOR_BLOCKLIST and _ALLOWLIST reach the rules through the container.
    assert!(errors(signup("someone@blocked.example").validate().await).is_object());
    assert!(errors(signup("someone@trusted.mailinator.com").validate().await).is_null());
}

#[laravel::test(app = create)]
async fn valid_email_and_the_address_rules(_app: Application) {
    assert!(errors(contact("jane.doe@example.com").validate().await).is_null());

    let invalid = errors(contact("not-an-email").validate().await);
    assert_eq!(invalid["email"][0], "The email must be a valid email address.");

    let role = errors(contact("admin@example.com").validate().await);
    assert_eq!(role["email"][0], "The email must not be a role-based email address.");

    let tagged = errors(contact("jane+news@example.com").validate().await);
    assert_eq!(tagged["email"][0], "The email must not contain a plus sign (+).");

    let disposable = errors(contact("jane@mailinator.com").validate().await);
    assert_eq!(
        disposable["email"][0],
        "The email must not be a disposable email address."
    );
}

#[laravel::test(app = create)]
async fn messages_can_be_overridden_with_placeholders(_app: Application) {
    let custom = errors(
        Custom {
            email: "jane@mailinator.com".into(),
        }
        .validate()
        .await,
    );
    assert_eq!(
        custom["email"][0],
        "Use a real inbox for email (Disposable email address)."
    );
}

#[laravel::test(app = create)]
async fn the_check_command_explains_lookups(app: Application) {
    app.command("email-validator:check jane@eu.mailinator.com")
        .await
        .assert_exit_code(1)
        .assert_output_contains("DISPOSABLE jane@eu.mailinator.com")
        .assert_output_contains("matched mailinator.com");

    app.command("email-validator:check trusted.mailinator.com example.com")
        .await
        .assert_successful()
        .assert_output_contains("ALLOWED trusted.mailinator.com")
        .assert_output_contains("OK example.com");
}

#[laravel::test(app = create)]
async fn the_validate_command_runs_the_configured_checks(app: Application) {
    app.command("email-validator:validate jane@example.com --no-mx")
        .await
        .assert_successful()
        .assert_output_contains("VALID jane@example.com");

    app.command("email-validator:validate jane@mailinator.com --no-mx --json")
        .await
        .assert_exit_code(1)
        .assert_output_contains("\"valid\": false");
}

#[laravel::test(app = create)]
async fn the_stats_command_reports_the_lists(app: Application) {
    app.command("email-validator:stats --json")
        .await
        .assert_successful()
        .assert_output_contains("\"custom\": 1")
        .assert_output_contains("\"block_subdomains\": true");
}

#[tokio::test]
async fn rules_fall_back_to_the_global_validator_outside_an_application() {
    assert!(errors(signup("someone@mailinator.com").validate().await).is_object());
    assert!(errors(signup("someone@example.com").validate().await).is_null());
}
