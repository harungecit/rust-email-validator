//! Runtime list synchronization: download remote blocklists into a local file that the
//! validator loads as an extra blocklist ([`Config::synced_blocklist_path`]).
//!
//! The bundled list is refreshed with each crate release. Syncing lets a deployed
//! application pick up new disposable domains between releases, typically from a daily
//! scheduled job:
//!
//! ```no_run
//! # async fn run() -> Result<(), emailvalidator::Error> {
//! use emailvalidator::{Config, sync::ListSynchronizer};
//!
//! let config = Config::default().synced_blocklist_path("storage/email-validator/synced-blocklist.txt");
//! let result = ListSynchronizer::new(config).sync(false).await?;
//! println!("+{} / -{} ({} domains)", result.added, result.removed, result.total);
//! # Ok(()) }
//! ```

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::dns::BoxFuture;
use crate::lists::Lists;
use crate::{Config, Error, list};

/// Fetches a remote list.
pub trait Downloader: Send + Sync + 'static {
    /// Returns the body of `url`, or an error message.
    fn get<'a>(&'a self, url: &'a str, timeout: Duration) -> BoxFuture<'a, Result<String, String>>;
}

/// The default [`Downloader`], built on reqwest with rustls.
#[derive(Debug, Clone, Default)]
pub struct HttpDownloader {
    client: reqwest::Client,
}

impl Downloader for HttpDownloader {
    fn get<'a>(&'a self, url: &'a str, timeout: Duration) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let response = self
                .client
                .get(url)
                .timeout(timeout)
                .header(
                    reqwest::header::USER_AGENT,
                    concat!("emailvalidator-rs/", env!("CARGO_PKG_VERSION")),
                )
                .send()
                .await
                .map_err(|e| e.to_string())?;

            let status = response.status();
            if !status.is_success() {
                return Err(format!("HTTP {status}"));
            }

            response.text().await.map_err(|e| e.to_string())
        })
    }
}

/// How one source fared.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct SourceResult {
    /// The source URL.
    pub url: String,
    /// The valid domains it contained.
    pub domains: usize,
    /// Why it failed, if it did.
    pub error: Option<String>,
}

/// The outcome of a sync.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct SyncResult {
    /// The synced list file.
    pub path: PathBuf,
    /// Whether at least one source was downloaded.
    pub success: bool,
    /// Whether the file was written.
    pub changed: bool,
    /// Domains added to the file.
    pub added: usize,
    /// Domains removed from the file.
    pub removed: usize,
    /// Domains in the file now.
    pub total: usize,
    /// Whether the file was rebuilt rather than appended to.
    pub replaced: bool,
    /// Each source's result.
    pub sources: Vec<SourceResult>,
}

/// Downloads the configured sources and merges them into the synced list file.
pub struct ListSynchronizer {
    config: Config,
    downloader: Arc<dyn Downloader>,
}

impl std::fmt::Debug for ListSynchronizer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListSynchronizer")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ListSynchronizer {
    /// A synchronizer using HTTP.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self::with_downloader(config, HttpDownloader::default())
    }

    /// A synchronizer using another downloader, for example a fake in tests.
    #[must_use]
    pub fn with_downloader(config: Config, downloader: impl Downloader) -> Self {
        Self {
            config,
            downloader: Arc::new(downloader),
        }
    }

    /// Downloads every source and updates the synced list file.
    ///
    /// By default new domains are added to the file and nothing is removed. With `replace`,
    /// the file is rebuilt from the downloads, but only when every source succeeded, so a
    /// failing mirror never empties the list. Domains already in the base blocklist, and
    /// domains (or subdomains of domains) on any allowlist, are left out.
    ///
    /// # Errors
    ///
    /// Fails when no synced path or URL is configured, or the file can't be written. Download
    /// failures are reported per source in the result instead.
    pub async fn sync(&self, replace: bool) -> Result<SyncResult, Error> {
        let path = self
            .config
            .synced_blocklist_path
            .clone()
            .ok_or_else(|| Error::Config("`synced_blocklist_path` is required to sync".into()))?;

        if self.config.sync_urls.is_empty() {
            return Err(Error::Config("`sync_urls` is empty".into()));
        }

        let mut sources = Vec::new();
        let mut downloaded = BTreeSet::new();

        for url in &self.config.sync_urls {
            match self.download(url).await {
                Ok(domains) => {
                    sources.push(SourceResult {
                        url: url.clone(),
                        domains: domains.len(),
                        error: None,
                    });
                    downloaded.extend(domains);
                }
                Err(error) => sources.push(SourceResult {
                    url: url.clone(),
                    domains: 0,
                    error: Some(error),
                }),
            }
        }

        let succeeded = sources.iter().filter(|s| s.error.is_none()).count();
        if succeeded == 0 {
            let existing = read_existing(&path).len();
            return Ok(SyncResult {
                path,
                success: false,
                changed: false,
                added: 0,
                removed: 0,
                total: existing,
                replaced: false,
                sources,
            });
        }

        let replace = replace && succeeded == self.config.sync_urls.len();

        // The base lists decide what's redundant; they don't include the synced file itself.
        let mut base_config = self.config.clone();
        base_config.synced_blocklist_path = None;
        base_config.custom_blocklist.clear();
        base_config.custom_blocklist_paths.clear();
        let lists = Lists::load(&base_config)?;

        let write_path = path.clone();
        let (changed, added, removed, total) =
            tokio::task::spawn_blocking(move || write_list(&write_path, &downloaded, replace, &lists))
                .await
                .map_err(|e| Error::Io {
                    path: path.clone(),
                    source: std::io::Error::other(e),
                })??;

        Ok(SyncResult {
            path,
            success: true,
            changed,
            added,
            removed,
            total,
            replaced: replace,
            sources,
        })
    }

    async fn download(&self, url: &str) -> Result<Vec<String>, String> {
        let body = self.downloader.get(url, self.config.sync_timeout).await?;

        if body.trim().is_empty() {
            return Err("Empty response".into());
        }
        if list::looks_like_html(&body) {
            return Err("Response is an HTML page, not a domain list".into());
        }

        let domains = list::parse(&body);
        if domains.is_empty() {
            return Err("Response does not contain any valid domain".into());
        }
        Ok(domains)
    }
}

fn read_existing(path: &Path) -> BTreeSet<String> {
    list::parse_file(path)
        .map(|d| d.into_iter().collect())
        .unwrap_or_default()
}

fn write_list(
    path: &Path,
    downloaded: &BTreeSet<String>,
    replace: bool,
    lists: &Lists,
) -> Result<(bool, usize, usize, usize), Error> {
    let io = |source| Error::Io {
        path: path.to_path_buf(),
        source,
    };

    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(io)?;
    }

    let lock_path = path.with_extension("lock");
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(io)?;
    lock.lock().map_err(io)?;

    let existing = read_existing(path);
    let candidates: Box<dyn Iterator<Item = &String>> = if replace {
        Box::new(downloaded.iter())
    } else {
        Box::new(existing.iter().chain(downloaded.iter()))
    };

    let fresh: BTreeSet<String> = candidates
        .filter(|domain| !lists.base_contains(domain) && !lists.allows(domain))
        .cloned()
        .collect();

    let added = fresh.difference(&existing).count();
    let removed = existing.difference(&fresh).count();
    let changed = added > 0 || removed > 0 || !path.is_file();

    if changed {
        let mut content = String::with_capacity(fresh.len() * 16);
        for domain in &fresh {
            content.push_str(domain);
            content.push('\n');
        }
        atomic_write(path, content.as_bytes()).map_err(io)?;
    }

    let _ = lock.unlock();
    Ok((changed, added, removed, fresh.len()))
}

fn atomic_write(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    {
        let mut file = File::create(&temporary)?;
        file.write_all(content)?;
        file.sync_all()?;
    }
    fs::rename(&temporary, path).or_else(|_| {
        fs::copy(&temporary, path)?;
        fs::remove_file(&temporary)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake(HashMap<&'static str, Result<&'static str, &'static str>>);

    impl Downloader for Fake {
        fn get<'a>(&'a self, url: &'a str, _: Duration) -> BoxFuture<'a, Result<String, String>> {
            let result = match self.0.get(url) {
                Some(Ok(body)) => Ok((*body).to_owned()),
                Some(Err(e)) => Err((*e).to_owned()),
                None => Err("404".to_owned()),
            };
            Box::pin(std::future::ready(result))
        }
    }

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("emailvalidator-sync-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir.join("synced.txt")
    }

    #[tokio::test]
    async fn merges_and_filters() {
        let path = temp_path("merge");
        let config = Config::default()
            .synced_blocklist_path(&path)
            .sync_urls(["a", "b", "html"]);
        let fake = Fake(HashMap::from([
            ("a", Ok("new-temp-mail.test\nmailinator.com\ngmail.com\n")),
            ("b", Err("timeout")),
            ("html", Ok("<!DOCTYPE html><html></html>")),
        ]));

        let result = ListSynchronizer::with_downloader(config.clone(), fake)
            .sync(false)
            .await
            .unwrap();
        assert!(result.success);
        assert!(result.changed);
        // mailinator.com is already bundled; gmail.com is not in the bundled allowlist,
        // so only the genuinely new domain and gmail.com could remain. gmail.com is a
        // well-known provider but the synchronizer only filters by allowlist.
        assert!(fs::read_to_string(&path).unwrap().contains("new-temp-mail.test\n"));
        assert!(!fs::read_to_string(&path).unwrap().contains("mailinator.com"));
        assert_eq!(result.sources[1].error.as_deref(), Some("timeout"));
        assert!(result.sources[2].error.as_deref().unwrap().contains("HTML"));
        assert!(!result.replaced);

        let validator = crate::EmailValidator::from_config(config.check_mx(false)).unwrap();
        assert!(validator.is_disposable("x@new-temp-mail.test"));
    }

    #[tokio::test]
    async fn keeps_file_when_every_source_fails() {
        let path = temp_path("fail");
        let config = Config::default().synced_blocklist_path(&path).sync_urls(["x"]);
        let result = ListSynchronizer::with_downloader(config, Fake(HashMap::new()))
            .sync(true)
            .await
            .unwrap();
        assert!(!result.success);
        assert!(!path.exists());
    }
}
