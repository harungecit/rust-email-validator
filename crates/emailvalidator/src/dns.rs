//! DNS lookups for the MX, SMTP and catch-all checks.
//!
//! The validator talks to DNS through the [`DnsResolver`] trait, so any resolver can be
//! plugged in with [`EmailValidator::with_resolver`](crate::EmailValidator::with_resolver),
//! for example a mock in tests. With the `dns` feature, [`SystemResolver`] (hickory-resolver
//! with the system configuration) is used by default.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

/// A boxed future, as returned by [`DnsResolver`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A mail exchanger of a domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxHost {
    /// Lower values are preferred.
    pub preference: u16,
    /// The host name, without a trailing dot. Empty for a null MX (RFC 7505).
    pub exchange: String,
}

/// A DNS failure other than "the domain has no such records".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsError(pub String);

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DNS lookup failed: {}", self.0)
    }
}

impl std::error::Error for DnsError {}

/// Resolves the records the validator needs.
///
/// Return `Ok(vec![])` / `Ok(false)` when the domain exists but has no such records, or
/// doesn't exist; return `Err` only for failures such as timeouts, which are not cached.
pub trait DnsResolver: Send + Sync + 'static {
    /// The domain's MX records, sorted by preference.
    fn mx_hosts<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<MxHost>, DnsError>>;

    /// Whether the domain has an A or AAAA record.
    fn has_address<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<bool, DnsError>>;
}

/// Whether a set of MX records accepts mail: at least one record that isn't a null MX.
#[must_use]
pub fn accepts_mail(hosts: &[MxHost]) -> bool {
    hosts.iter().any(|host| !host.exchange.is_empty())
}

#[cfg(feature = "dns")]
pub use system::SystemResolver;

#[cfg(feature = "dns")]
mod system {
    use std::time::Duration;

    use hickory_resolver::TokioResolver;
    use hickory_resolver::proto::rr::RData;

    use super::{BoxFuture, DnsError, DnsResolver, MxHost};

    /// hickory-resolver with the system DNS configuration (`/etc/resolv.conf`, or the
    /// registry on Windows). Needs a Tokio runtime.
    pub struct SystemResolver {
        resolver: TokioResolver,
    }

    impl std::fmt::Debug for SystemResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("SystemResolver").finish_non_exhaustive()
        }
    }

    impl SystemResolver {
        /// Builds a resolver from the system configuration with a per-query timeout.
        ///
        /// # Errors
        ///
        /// Fails when the system configuration can't be read.
        pub fn new(timeout: Duration) -> Result<Self, DnsError> {
            let mut builder = TokioResolver::builder_tokio().map_err(|e| DnsError(e.to_string()))?;
            builder.options_mut().timeout = timeout;
            builder.options_mut().attempts = 2;
            let resolver = builder.build().map_err(|e| DnsError(e.to_string()))?;
            Ok(Self { resolver })
        }
    }

    impl DnsResolver for SystemResolver {
        fn mx_hosts<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<MxHost>, DnsError>> {
            Box::pin(async move {
                let fqdn = format!("{}.", domain.trim_end_matches('.'));
                match self.resolver.mx_lookup(fqdn.as_str()).await {
                    Ok(lookup) => {
                        let mut hosts: Vec<MxHost> = lookup
                            .answers()
                            .iter()
                            .filter_map(|record| match &record.data {
                                RData::MX(mx) => Some(MxHost {
                                    preference: mx.preference,
                                    exchange: mx.exchange.to_ascii().trim_end_matches('.').to_owned(),
                                }),
                                _ => None,
                            })
                            .collect();
                        hosts.sort_by_key(|host| host.preference);
                        Ok(hosts)
                    }
                    Err(error) if error.is_no_records_found() || error.is_nx_domain() => Ok(Vec::new()),
                    Err(error) => Err(DnsError(error.to_string())),
                }
            })
        }

        fn has_address<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
            Box::pin(async move {
                let fqdn = format!("{}.", domain.trim_end_matches('.'));
                match self.resolver.lookup_ip(fqdn.as_str()).await {
                    Ok(lookup) => Ok(lookup.iter().next().is_some()),
                    Err(error) if error.is_no_records_found() || error.is_nx_domain() => Ok(false),
                    Err(error) => Err(DnsError(error.to_string())),
                }
            })
        }
    }
}

/// A [`DnsResolver`] with fixed answers, for tests and offline environments.
///
/// ```
/// use emailvalidator::dns::StaticResolver;
///
/// let resolver = StaticResolver::new().with_mx("example.com", ["mx1.example.com"]);
/// ```
#[derive(Debug, Clone, Default)]
pub struct StaticResolver {
    mx: std::collections::HashMap<String, Vec<MxHost>>,
    addresses: std::collections::HashSet<String>,
    failing: std::collections::HashSet<String>,
}

impl StaticResolver {
    /// An empty resolver: no domain has records.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Gives `domain` MX records (preference 10, 20, ...) and an address.
    #[must_use]
    pub fn with_mx<I, S>(mut self, domain: &str, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let hosts = hosts
            .into_iter()
            .enumerate()
            .map(|(i, exchange)| MxHost {
                preference: u16::try_from((i + 1) * 10).unwrap_or(u16::MAX),
                exchange: exchange.into(),
            })
            .collect();
        self.mx.insert(domain.to_lowercase(), hosts);
        self.addresses.insert(domain.to_lowercase());
        self
    }

    /// Gives `domain` an A record but no MX records.
    #[must_use]
    pub fn with_address(mut self, domain: &str) -> Self {
        self.addresses.insert(domain.to_lowercase());
        self
    }

    /// Makes every lookup of `domain` fail, like a timeout.
    #[must_use]
    pub fn failing(mut self, domain: &str) -> Self {
        self.failing.insert(domain.to_lowercase());
        self
    }
}

impl DnsResolver for StaticResolver {
    fn mx_hosts<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<MxHost>, DnsError>> {
        let domain = domain.to_lowercase();
        let result = if self.failing.contains(&domain) {
            Err(DnsError(format!("{domain}: timed out")))
        } else {
            Ok(self.mx.get(&domain).cloned().unwrap_or_default())
        };
        Box::pin(std::future::ready(result))
    }

    fn has_address<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
        let domain = domain.to_lowercase();
        let result = if self.failing.contains(&domain) {
            Err(DnsError(format!("{domain}: timed out")))
        } else {
            Ok(self.addresses.contains(&domain))
        };
        Box::pin(std::future::ready(result))
    }
}
