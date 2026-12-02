use std::future::Future;
use std::pin::pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::{Context, Poll, Waker};
use std::time::{Instant, SystemTime};

use crate::cache::TtlCache;
use crate::dns::{self, DnsError, DnsResolver};
use crate::lists::{self, Lists};
use crate::result::{Check, DisposableCheck, ListSource, ListStatistics, Suggestion, ValidationResult};
use crate::{Config, Error, checks, domain, format};

/// Per-call overrides of the configured checks: `Some(true)` forces a check on,
/// `Some(false)` off, `None` keeps the configuration.
///
/// ```
/// # async fn run() {
/// use emailvalidator::{EmailValidator, CheckOverrides};
///
/// let validator = EmailValidator::new();
/// let result = validator
///     .validate_with("user@example.com", CheckOverrides { mx: Some(false), ..Default::default() })
///     .await;
/// # }
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(missing_docs)]
pub struct CheckOverrides {
    pub format: Option<bool>,
    pub mx: Option<bool>,
    pub disposable: Option<bool>,
    pub role_based: Option<bool>,
    pub smtp: Option<bool>,
    pub typos: Option<bool>,
    pub subaddress: Option<bool>,
    pub catch_all: Option<bool>,
    pub spoof: Option<bool>,
}

impl CheckOverrides {
    /// Turns off every check that needs the network (MX, SMTP, catch-all).
    #[must_use]
    pub const fn offline() -> Self {
        Self {
            format: None,
            mx: Some(false),
            disposable: None,
            role_based: None,
            smtp: Some(false),
            typos: None,
            subaddress: None,
            catch_all: Some(false),
            spoof: None,
        }
    }
}

#[derive(Debug)]
struct ReloadState {
    checked: Instant,
    modified: Option<SystemTime>,
}

/// Validates email addresses.
///
/// The validator is `Send + Sync` and cheap to share behind an `Arc`; the bundled
/// lists are loaded once per process. Build one per configuration and reuse it.
///
/// ```
/// # async fn run() {
/// use emailvalidator::{Config, EmailValidator};
///
/// let validator = EmailValidator::from_config(Config::basic().check_typos(true)).unwrap();
///
/// assert!(validator.is_disposable("someone@mailinator.com"));
///
/// let result = validator.validate("john@gmial.com").await;
/// assert!(result.is_valid());
/// assert_eq!(result.suggestion().unwrap().suggested_email, "john@gmail.com");
/// # }
/// ```
pub struct EmailValidator {
    config: Config,
    lists: RwLock<Lists>,
    resolver: OnceLock<Option<Arc<dyn DnsResolver>>>,
    cache: TtlCache,
    reload: Mutex<ReloadState>,
}

impl std::fmt::Debug for EmailValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailValidator")
            .field("config", &self.config)
            .field("blocklist", &self.blocklist_count())
            .field("allowlist", &self.allowlist_count())
            .finish_non_exhaustive()
    }
}

impl Default for EmailValidator {
    fn default() -> Self {
        Self::new()
    }
}

impl EmailValidator {
    /// A validator with the default configuration and the bundled lists.
    #[must_use]
    pub fn new() -> Self {
        Self::from_config(Config::default()).expect("the default configuration loads no files")
    }

    /// A validator for a configuration.
    ///
    /// # Errors
    ///
    /// Fails when a replacement base list ([`Config::blocklist_path`],
    /// [`Config::allowlist_path`]) can't be read. Missing custom and synced list files are
    /// skipped.
    pub fn from_config(config: Config) -> Result<Self, Error> {
        let lists = Lists::load(&config)?;
        let modified = config.synced_blocklist_path.as_deref().and_then(modified);
        Ok(Self {
            cache: TtlCache::new(config.cache_ttl),
            config,
            lists: RwLock::new(lists),
            resolver: OnceLock::new(),
            reload: Mutex::new(ReloadState {
                checked: Instant::now(),
                modified,
            }),
        })
    }

    /// Format and disposable checks only ([`Config::basic`]).
    #[must_use]
    pub fn basic() -> Self {
        Self::from_config(Config::basic()).expect("the basic configuration loads no files")
    }

    /// Every check ([`Config::strict`]).
    #[must_use]
    pub fn strict() -> Self {
        Self::from_config(Config::strict()).expect("the strict configuration loads no files")
    }

    /// Uses `resolver` for DNS instead of the system resolver.
    #[must_use]
    pub fn with_resolver(self, resolver: impl DnsResolver) -> Self {
        let _ = self.resolver.set(Some(Arc::new(resolver)));
        self
    }

    /// Uses a shared resolver for DNS.
    #[must_use]
    pub fn with_shared_resolver(self, resolver: Arc<dyn DnsResolver>) -> Self {
        let _ = self.resolver.set(Some(resolver));
        self
    }

    /// The configuration.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    fn resolver(&self) -> Option<&Arc<dyn DnsResolver>> {
        self.resolver
            .get_or_init(|| {
                #[cfg(feature = "dns")]
                {
                    dns::SystemResolver::new(self.config.dns_timeout)
                        .ok()
                        .map(|r| Arc::new(r) as Arc<dyn DnsResolver>)
                }
                #[cfg(not(feature = "dns"))]
                {
                    None
                }
            })
            .as_ref()
    }

    fn lists(&self) -> RwLockReadGuard<'_, Lists> {
        self.maybe_reload();
        self.lists.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn lists_mut(&self) -> RwLockWriteGuard<'_, Lists> {
        self.lists.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Picks up a synced list file written by another process.
    fn maybe_reload(&self) {
        let (Some(path), Some(interval)) = (&self.config.synced_blocklist_path, self.config.synced_reload_interval)
        else {
            return;
        };

        let Ok(mut state) = self.reload.try_lock() else {
            return;
        };
        if state.checked.elapsed() < interval {
            return;
        }
        state.checked = Instant::now();

        let current = modified(path);
        if current != state.modified {
            state.modified = current;
            self.lists_mut().load_synced(path);
        }
    }

    /// Reloads every list from the configuration, for example after a sync in this process.
    ///
    /// # Errors
    ///
    /// Fails like [`from_config`](Self::from_config). Runtime additions and removals are
    /// discarded.
    pub fn reload_lists(&self) -> Result<(), Error> {
        let lists = Lists::load(&self.config)?;
        *self.lists_mut() = lists;
        Ok(())
    }

    // ==================== Validation ====================

    /// Runs every configured check.
    ///
    /// Network checks (MX, SMTP, catch-all) need a DNS resolver and a Tokio runtime. When a
    /// network check can't give an answer (no resolver, a timeout, port 25 blocked), it is
    /// skipped with a warning rather than failing the address.
    pub async fn validate(&self, email: &str) -> ValidationResult {
        self.validate_with(email, CheckOverrides::default()).await
    }

    /// Like [`validate`](Self::validate), with per-call overrides.
    pub async fn validate_with(&self, email: &str, overrides: CheckOverrides) -> ValidationResult {
        let c = &self.config;
        let enabled = |o: Option<bool>, configured: bool| o.unwrap_or(configured);
        let mut result = ValidationResult::new(email);

        if enabled(overrides.format, c.check_format)
            && !result.add_check(Check::Format, self.is_valid_format(email)).is_valid()
        {
            return result;
        }

        if enabled(overrides.spoof, c.check_spoof) {
            match self.is_spoofed(email) {
                Some(spoofed) => {
                    result.add_check(Check::Spoof, !spoofed);
                }
                None => {
                    result.add_warning("Spoof check skipped: built without the `spoof` feature");
                }
            }
        }

        if enabled(overrides.disposable, c.check_disposable) {
            let check = email.contains('@').then(|| self.check_disposable(email));
            let disposable = check.as_ref().is_some_and(|c| c.disposable);
            result.add_check(Check::Disposable, !disposable);
            if let Some(check) = check.filter(|c| c.matched.is_some()) {
                let metadata = result.metadata_mut();
                metadata.disposable_match = check.matched;
                metadata.disposable_source = check.source;
            }
        }

        if enabled(overrides.mx, c.check_mx) {
            match self.check_mx(email).await {
                Ok(has_mx) => {
                    result.add_check(Check::Mx, has_mx);
                }
                Err(error) => {
                    result.add_warning(format!("MX check skipped: {error}"));
                }
            }
        }

        if enabled(overrides.role_based, c.check_role_based) {
            result.add_check(Check::RoleBased, !self.is_role_based(email));
        }

        if enabled(overrides.subaddress, c.check_subaddress) {
            let subaddressed = checks::is_subaddressed(email);
            let metadata = result.metadata_mut();
            metadata.subaddressed = Some(subaddressed);
            if subaddressed {
                metadata.base_email = Some(checks::base_email(email));
                result.add_warning("Email contains plus addressing");
            }
        }

        if enabled(overrides.smtp, c.check_smtp) {
            self.run_smtp(email, &mut result).await;
        }

        if enabled(overrides.catch_all, c.check_catch_all) {
            self.run_catch_all(email, &mut result).await;
        }

        if enabled(overrides.typos, c.check_typos)
            && let Some(suggestion) = self.suggestion(email)
        {
            result.set_suggestion(suggestion);
        }

        result
    }

    /// Runs the checks that don't need the network, synchronously; MX, SMTP and catch-all
    /// are skipped. Usable without an async runtime.
    #[must_use]
    pub fn validate_offline(&self, email: &str) -> ValidationResult {
        now_or_never(self.validate_with(email, CheckOverrides::offline()))
            .expect("validation without network checks never waits")
    }

    /// Whether every configured check passes.
    pub async fn is_valid(&self, email: &str) -> bool {
        self.validate(email).await.is_valid()
    }

    /// Validates several addresses, one after another.
    pub async fn validate_batch<I, S>(&self, emails: I) -> Vec<ValidationResult>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut results = Vec::new();
        for email in emails {
            results.push(self.validate(email.as_ref()).await);
        }
        results
    }

    // ==================== Individual checks ====================

    /// Whether the address syntax is valid in the configured [`FormatMode`](crate::FormatMode).
    #[must_use]
    pub fn is_valid_format(&self, email: &str) -> bool {
        format::is_valid(email, self.config.format_mode)
    }

    /// Whether the address belongs to a disposable provider. Subdomains of disposable
    /// providers match too, unless [`Config::block_subdomains`] is off.
    #[must_use]
    pub fn is_disposable(&self, email: &str) -> bool {
        email.contains('@') && self.check_disposable(email).disposable
    }

    /// Whether a bare domain is disposable.
    #[must_use]
    pub fn is_disposable_domain(&self, domain: &str) -> bool {
        self.check_disposable(domain).disposable
    }

    /// Explains a disposable lookup for an address or a bare domain: the verdict, the list
    /// entry that matched (the domain or a parent) and the list it came from.
    ///
    /// ```
    /// use emailvalidator::{EmailValidator, ListSource};
    ///
    /// let check = EmailValidator::new().check_disposable("user@eu.mailinator.com");
    /// assert!(check.disposable);
    /// assert_eq!(check.matched.as_deref(), Some("mailinator.com"));
    /// assert_eq!(check.source, Some(ListSource::Blocklist));
    /// ```
    #[must_use]
    pub fn check_disposable(&self, email_or_domain: &str) -> DisposableCheck {
        self.lists().check(email_or_domain, self.config.block_subdomains)
    }

    /// Whether the address mixes scripts or contains invisible characters; `None` when the
    /// crate is built without the `spoof` feature.
    #[must_use]
    pub fn is_spoofed(&self, email: &str) -> Option<bool> {
        #[cfg(feature = "spoof")]
        {
            Some(crate::spoof::is_spoofed(email))
        }
        #[cfg(not(feature = "spoof"))]
        {
            let _ = email;
            None
        }
    }

    /// Whether the address is a role account (`admin@`, `noreply@`, `support.eu@`, ...).
    #[must_use]
    pub fn is_role_based(&self, email: &str) -> bool {
        self.role_prefix(email).is_some()
    }

    /// The role prefix the address uses, if any.
    #[must_use]
    pub fn role_prefix(&self, email: &str) -> Option<&str> {
        checks::role_prefix(email, &self.config.role_based_prefixes)
    }

    /// Whether the address uses plus addressing.
    #[must_use]
    pub fn is_subaddressed(&self, email: &str) -> bool {
        checks::is_subaddressed(email)
    }

    /// The address without its `+tag`.
    #[must_use]
    pub fn base_email(&self, email: &str) -> String {
        checks::base_email(email)
    }

    /// A correction for a mistyped domain, if the domain looks like a typo.
    #[must_use]
    pub fn suggestion(&self, email: &str) -> Option<Suggestion> {
        checks::suggest(
            email,
            &self.config.common_domains,
            &self.config.typo_mappings,
            self.config.typo_max_distance,
        )
    }

    /// Whether the domain has MX records that accept mail (a null MX doesn't). DNS failures
    /// count as `false`; use [`check_mx`](Self::check_mx) to tell them apart.
    pub async fn has_valid_mx(&self, email: &str) -> bool {
        self.check_mx(email).await.unwrap_or(false)
    }

    /// Looks up the domain's MX records, cached for [`Config::cache_ttl`].
    ///
    /// # Errors
    ///
    /// Fails when no resolver is available or the lookup fails (timeouts aren't cached).
    pub async fn check_mx(&self, email: &str) -> Result<bool, DnsError> {
        let domain = self
            .lookup_domain(email)
            .ok_or_else(|| DnsError("the address has no domain".into()))?;
        let key = format!("mx:{domain}");
        if let Some(cached) = self.cache.get(&key) {
            return Ok(cached);
        }

        let resolver = self.resolver().ok_or_else(no_resolver)?;
        let accepts = dns::accepts_mail(&resolver.mx_hosts(&domain).await?);
        self.cache.put(key, accepts);
        Ok(accepts)
    }

    /// Whether the domain has an A or AAAA record.
    pub async fn has_valid_dns(&self, email: &str) -> bool {
        let Some(domain) = self.lookup_domain(email) else {
            return false;
        };
        match self.resolver() {
            Some(resolver) => resolver.has_address(&domain).await.unwrap_or(false),
            None => false,
        }
    }

    /// Probes the mailbox over SMTP.
    #[cfg(feature = "smtp")]
    pub async fn verify_smtp(&self, email: &str) -> crate::smtp::SmtpOutcome {
        match self.resolver() {
            Some(resolver) => {
                crate::smtp::SmtpVerifier::from_config(&self.config)
                    .verify(email, resolver.as_ref())
                    .await
            }
            None => crate::smtp::SmtpOutcome::Unknown {
                reason: no_resolver().0,
            },
        }
    }

    /// Whether the domain accepts mail for any address (probes a random mailbox), cached
    /// for [`Config::cache_ttl`]. `None` when the probe gave no definite answer.
    #[cfg(feature = "smtp")]
    pub async fn is_catch_all(&self, email: &str) -> Option<bool> {
        let domain = self.lookup_domain(email)?;
        let key = format!("catch_all:{domain}");
        if let Some(cached) = self.cache.get(&key) {
            return Some(cached);
        }

        let probe = format!("{}@{domain}", crate::smtp::random_local_part());
        let outcome = self.verify_smtp(&probe).await;
        let catch_all = match outcome {
            crate::smtp::SmtpOutcome::Accepted => true,
            crate::smtp::SmtpOutcome::Rejected { .. } => false,
            crate::smtp::SmtpOutcome::Unknown { .. } => return None,
        };
        self.cache.put(key, catch_all);
        Some(catch_all)
    }

    #[cfg(feature = "smtp")]
    async fn run_smtp(&self, email: &str, result: &mut ValidationResult) {
        match self.verify_smtp(email).await {
            crate::smtp::SmtpOutcome::Accepted => {
                result.add_check(Check::Smtp, true);
            }
            crate::smtp::SmtpOutcome::Rejected { .. } => {
                result.add_check(Check::Smtp, false);
            }
            crate::smtp::SmtpOutcome::Unknown { reason } => {
                result.add_warning(format!("SMTP check skipped: {reason}"));
            }
        }
    }

    #[cfg(not(feature = "smtp"))]
    #[allow(clippy::unused_async)]
    async fn run_smtp(&self, _email: &str, result: &mut ValidationResult) {
        result.add_warning("SMTP check skipped: built without the `smtp` feature");
    }

    #[cfg(feature = "smtp")]
    async fn run_catch_all(&self, email: &str, result: &mut ValidationResult) {
        match self.is_catch_all(email).await {
            Some(catch_all) => {
                result.add_check(Check::CatchAll, !catch_all);
            }
            None => {
                result.add_warning("Catch-all check skipped: the mail server gave no definite answer");
            }
        }
    }

    #[cfg(not(feature = "smtp"))]
    #[allow(clippy::unused_async)]
    async fn run_catch_all(&self, _email: &str, result: &mut ValidationResult) {
        result.add_warning("Catch-all check skipped: built without the `smtp` feature");
    }

    /// Clears cached DNS and catch-all results.
    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    // ==================== Utilities ====================

    /// The lowercase domain of an address, or `None` without an `@`.
    #[must_use]
    pub fn extract_domain(&self, email: &str) -> Option<String> {
        email.rfind('@').map(|at| email[at + 1..].to_lowercase())
    }

    /// The local part of an address, or `None` without an `@`.
    #[must_use]
    pub fn extract_local_part<'a>(&self, email: &'a str) -> Option<&'a str> {
        email.rfind('@').map(|at| &email[..at])
    }

    /// Trims and lowercases an address.
    #[must_use]
    pub fn normalize(&self, email: &str) -> String {
        email.trim().to_lowercase()
    }

    fn lookup_domain(&self, email: &str) -> Option<String> {
        email.contains('@').then(|| domain::normalize(email)).flatten()
    }

    // ==================== Lists ====================

    /// Whether the address's domain is on an allowlist (exact match).
    #[must_use]
    pub fn is_allowlisted(&self, email: &str) -> bool {
        self.lookup_domain(email)
            .is_some_and(|d| self.lists().is_allowlisted(&d))
    }

    /// Whether the address's domain is on a blocklist (exact match; use
    /// [`is_disposable`](Self::is_disposable) to include parent domains).
    #[must_use]
    pub fn is_blocklisted(&self, email: &str) -> bool {
        self.lookup_domain(email)
            .is_some_and(|d| self.lists().is_blocklisted(&d))
    }

    /// Blocks a domain at runtime.
    pub fn add_to_blocklist(&self, domain: &str) -> &Self {
        self.lists_mut().add_to_blocklist(domain);
        self
    }

    /// Allows a domain at runtime; allowed domains beat every blocklist.
    pub fn add_to_allowlist(&self, domain: &str) -> &Self {
        self.lists_mut().add_to_allowlist(domain);
        self
    }

    /// Unblocks a domain at runtime.
    pub fn remove_from_blocklist(&self, domain: &str) -> &Self {
        self.lists_mut().remove_from_blocklist(domain);
        self
    }

    /// Removes a domain from the allowlists at runtime.
    pub fn remove_from_allowlist(&self, domain: &str) -> &Self {
        self.lists_mut().remove_from_allowlist(domain);
        self
    }

    /// Every blocked domain.
    #[must_use]
    pub fn blocklist(&self) -> Vec<String> {
        self.lists().blocklist()
    }

    /// Every allowed domain.
    #[must_use]
    pub fn allowlist(&self) -> Vec<String> {
        self.lists().allowlist()
    }

    /// The number of blocked domains.
    #[must_use]
    pub fn blocklist_count(&self) -> usize {
        self.lists().blocklist_count()
    }

    /// The number of allowed domains.
    #[must_use]
    pub fn allowlist_count(&self) -> usize {
        self.lists().allowlist_count()
    }

    /// Counts and provenance of the loaded lists, for a status page or the `stats` command.
    #[must_use]
    pub fn list_statistics(&self) -> ListStatistics {
        let lists = self.lists();
        let synced_path = self.config.synced_blocklist_path.as_deref();
        ListStatistics {
            blocklist: lists.base_blocklist_count(),
            custom: lists.count_extra(ListSource::Custom),
            synced: lists.count_extra(ListSource::Synced),
            total_blocked: lists.blocklist_count(),
            allowlist: lists.allowlist_count(),
            block_subdomains: self.config.block_subdomains,
            synced_path: synced_path.map(|p| p.display().to_string()),
            last_synced: synced_path
                .and_then(modified)
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs()),
            bundled_generated_at: lists::GENERATED_AT,
            bundled_sources: lists::SOURCES,
        }
    }
}

fn modified(path: &std::path::Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn no_resolver() -> DnsError {
    DnsError("no DNS resolver (enable the `dns` feature or call `with_resolver`)".into())
}

/// Polls a future once; `Some` if it finished without waiting.
fn now_or_never<F: Future>(future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}
