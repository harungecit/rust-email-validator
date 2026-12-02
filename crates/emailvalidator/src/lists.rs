//! The bundled lists and the lookup index built from the configuration.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;

use crate::result::{DisposableCheck, ListSource};
use crate::{Config, Error, domain, list};

mod bundled {
    include!(concat!(env!("OUT_DIR"), "/metadata.rs"));

    pub(super) const BLOCKLIST: &str = include_str!(concat!(env!("OUT_DIR"), "/blocklist.txt"));
    pub(super) const ALLOWLIST: &str = include_str!(concat!(env!("OUT_DIR"), "/allowlist.txt"));
}

pub use bundled::{GENERATED_AT, SOURCES};

/// The bundled blocklist, built once on first use (about 150,000 domains).
#[must_use]
pub fn bundled_blocklist() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| bundled::BLOCKLIST.lines().collect())
}

/// The bundled allowlist: legitimate domains that aggregators mislabel.
#[must_use]
pub fn bundled_allowlist() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| bundled::ALLOWLIST.lines().collect())
}

/// A base list: the bundled one or a replacement loaded from a file.
#[derive(Debug, Clone)]
enum Base {
    Bundled(&'static HashSet<&'static str>),
    Owned(HashSet<String>),
}

impl Base {
    fn contains(&self, domain: &str) -> bool {
        match self {
            Self::Bundled(set) => set.contains(domain),
            Self::Owned(set) => set.contains(domain),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Bundled(set) => set.len(),
            Self::Owned(set) => set.len(),
        }
    }

    fn iter(&self) -> Box<dyn Iterator<Item = &str> + '_> {
        match self {
            Self::Bundled(set) => Box::new(set.iter().copied()),
            Self::Owned(set) => Box::new(set.iter().map(String::as_str)),
        }
    }
}

/// The lookup index. The base blocklist is never modified: runtime additions go to `extra`
/// and removals to `removed`, so the bundled set can stay shared and immutable.
#[derive(Debug, Clone)]
pub(crate) struct Lists {
    blocklist: Base,
    extra: HashMap<String, ListSource>,
    removed: HashSet<String>,
    allowlist: Base,
    removed_allowlist: HashSet<String>,
    custom_allowlist: HashSet<String>,
}

impl Lists {
    /// Loads the lists the configuration names. Missing custom or synced files are skipped
    /// (a synced list doesn't exist before the first sync); a missing base list is an error.
    pub(crate) fn load(config: &Config) -> Result<Self, Error> {
        let blocklist = match &config.blocklist_path {
            Some(path) => Base::Owned(load_required(path)?),
            None => Base::Bundled(bundled_blocklist()),
        };
        let allowlist = match &config.allowlist_path {
            Some(path) => Base::Owned(load_required(path)?),
            None => Base::Bundled(bundled_allowlist()),
        };

        let mut lists = Self {
            blocklist,
            extra: HashMap::new(),
            removed: HashSet::new(),
            allowlist,
            removed_allowlist: HashSet::new(),
            custom_allowlist: HashSet::new(),
        };

        for domain in config
            .custom_allowlist
            .iter()
            .cloned()
            .chain(load_optional(&config.custom_allowlist_paths))
        {
            lists.custom_allowlist.insert(clean(&domain));
        }

        if let Some(path) = &config.synced_blocklist_path {
            lists.load_synced(path);
        }

        let custom = load_optional(&config.custom_blocklist_paths)
            .into_iter()
            .chain(config.custom_blocklist.iter().cloned());
        for domain in custom {
            lists.add_extra(clean(&domain), ListSource::Custom);
        }

        Ok(lists)
    }

    /// Replaces the synced entries with the file's current content.
    pub(crate) fn load_synced(&mut self, path: &Path) {
        self.extra.retain(|_, source| *source != ListSource::Synced);
        for domain in load_optional(std::slice::from_ref(&path.to_path_buf())) {
            self.add_extra(domain, ListSource::Synced);
        }
    }

    fn add_extra(&mut self, domain: String, source: ListSource) {
        if domain.is_empty() || self.blocklist.contains(&domain) {
            return;
        }
        // An application's own entry beats a synced one.
        match self.extra.get(&domain) {
            Some(ListSource::Custom) => {}
            _ => {
                self.extra.insert(domain, source);
            }
        }
    }

    pub(crate) fn check(&self, input: &str, block_subdomains: bool) -> DisposableCheck {
        let Some(domain) = domain::normalize(input) else {
            return DisposableCheck {
                input: input.to_owned(),
                domain: None,
                disposable: false,
                matched: None,
                source: None,
            };
        };

        let result = |disposable: bool, matched: Option<&str>, source: Option<ListSource>| DisposableCheck {
            input: input.to_owned(),
            domain: Some(domain.clone()),
            disposable,
            matched: matched.map(str::to_owned),
            source,
        };

        let candidates = if block_subdomains {
            domain::with_parents(&domain)
        } else {
            vec![domain.as_str()]
        };

        // Precedence on each level: the application's own lists first (allow, then block),
        // then the bundled allowlist, then the bundled and synced blocklists.
        for candidate in candidates {
            if self.custom_allowlist.contains(candidate) {
                return result(false, Some(candidate), Some(ListSource::Allowlist));
            }

            let extra = self.extra.get(candidate).copied();
            if extra == Some(ListSource::Custom) {
                return result(true, Some(candidate), extra);
            }

            if self.base_allows(candidate) {
                return result(false, Some(candidate), Some(ListSource::Allowlist));
            }

            if extra.is_some() {
                return result(true, Some(candidate), extra);
            }

            if self.blocklist.contains(candidate) && !self.removed.contains(candidate) {
                return result(true, Some(candidate), Some(ListSource::Blocklist));
            }
        }

        result(false, None, None)
    }

    pub(crate) fn is_blocklisted(&self, domain: &str) -> bool {
        self.extra.contains_key(domain) || (self.blocklist.contains(domain) && !self.removed.contains(domain))
    }

    pub(crate) fn is_allowlisted(&self, domain: &str) -> bool {
        self.custom_allowlist.contains(domain) || self.base_allows(domain)
    }

    fn base_allows(&self, domain: &str) -> bool {
        self.allowlist.contains(domain) && !self.removed_allowlist.contains(domain)
    }

    pub(crate) fn add_to_blocklist(&mut self, domain: &str) {
        let domain = clean(domain);
        if !self.removed.remove(&domain) && !self.blocklist.contains(&domain) {
            self.extra.entry(domain).or_insert(ListSource::Custom);
        }
    }

    pub(crate) fn remove_from_blocklist(&mut self, domain: &str) {
        let domain = clean(domain);
        self.extra.remove(&domain);
        if self.blocklist.contains(&domain) {
            self.removed.insert(domain);
        }
    }

    pub(crate) fn add_to_allowlist(&mut self, domain: &str) {
        let domain = clean(domain);
        self.removed_allowlist.remove(&domain);
        self.custom_allowlist.insert(domain);
    }

    pub(crate) fn remove_from_allowlist(&mut self, domain: &str) {
        let domain = clean(domain);
        self.custom_allowlist.remove(&domain);
        if self.allowlist.contains(&domain) {
            self.removed_allowlist.insert(domain);
        }
    }

    pub(crate) fn blocklist_count(&self) -> usize {
        self.blocklist.len() - self.removed.len() + self.extra.len()
    }

    pub(crate) fn base_blocklist_count(&self) -> usize {
        self.blocklist.len() - self.removed.len()
    }

    pub(crate) fn allowlist_count(&self) -> usize {
        self.allowlist.len() - self.removed_allowlist.len()
            + self.custom_allowlist.iter().filter(|d| !self.base_allows(d)).count()
    }

    pub(crate) fn count_extra(&self, source: ListSource) -> usize {
        self.extra.values().filter(|s| **s == source).count()
    }

    pub(crate) fn blocklist(&self) -> Vec<String> {
        self.blocklist
            .iter()
            .filter(|d| !self.removed.contains(*d))
            .map(str::to_owned)
            .chain(self.extra.keys().cloned())
            .collect()
    }

    pub(crate) fn allowlist(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .allowlist
            .iter()
            .filter(|d| self.base_allows(d))
            .map(str::to_owned)
            .collect();
        all.extend(self.custom_allowlist.iter().filter(|d| !self.base_allows(d)).cloned());
        all
    }

    /// Whether `domain` or a parent is allowed by any allowlist (used to filter synced lists).
    #[cfg(feature = "sync")]
    pub(crate) fn allows(&self, domain: &str) -> bool {
        domain::with_parents(domain)
            .into_iter()
            .any(|candidate| self.is_allowlisted(candidate))
    }

    #[cfg(feature = "sync")]
    pub(crate) fn base_contains(&self, domain: &str) -> bool {
        self.blocklist.contains(domain)
    }
}

fn clean(domain: &str) -> String {
    domain.trim().to_lowercase()
}

fn load_required(path: &Path) -> Result<HashSet<String>, Error> {
    list::parse_file(path)
        .map(|domains| domains.into_iter().collect())
        .map_err(|source| Error::List {
            path: path.to_path_buf(),
            source,
        })
}

fn load_optional(paths: &[std::path::PathBuf]) -> Vec<String> {
    paths
        .iter()
        .filter(|path| path.is_file())
        .filter_map(|path| list::parse_file(path).ok())
        .flatten()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_lists_are_embedded() {
        assert!(bundled_blocklist().len() > 100_000);
        assert!(bundled_blocklist().contains("mailinator.com"));
        assert!(bundled_allowlist().contains("163.com"));
        assert!(!bundled_blocklist().contains("gmail.com"));
    }

    #[test]
    fn precedence_matches_php() {
        let config = Config::default()
            .custom_blocklist(["bad.example"])
            .custom_allowlist(["ok.mailinator.com"]);
        let lists = Lists::load(&config).unwrap();

        let check = lists.check("x@eu.mailinator.com", true);
        assert!(check.disposable);
        assert_eq!(check.matched.as_deref(), Some("mailinator.com"));
        assert_eq!(check.source, Some(ListSource::Blocklist));

        let check = lists.check("x@ok.mailinator.com", true);
        assert!(!check.disposable);
        assert!(check.is_allowlisted());

        let check = lists.check("x@sub.bad.example", true);
        assert!(check.disposable);
        assert_eq!(check.source, Some(ListSource::Custom));

        assert!(!lists.check("x@eu.mailinator.com", false).disposable);
        assert!(!lists.check("nodomain", true).disposable);
    }

    #[test]
    fn runtime_changes() {
        let mut lists = Lists::load(&Config::default()).unwrap();
        lists.remove_from_blocklist("mailinator.com");
        assert!(!lists.check("a@mailinator.com", true).disposable);
        lists.add_to_blocklist("mailinator.com");
        assert!(lists.check("a@mailinator.com", true).disposable);
        lists.add_to_blocklist("New-Temp.io");
        assert_eq!(lists.check("a@new-temp.io", true).source, Some(ListSource::Custom));
        lists.add_to_allowlist("mailinator.com");
        assert!(!lists.check("a@mailinator.com", true).disposable);
    }
}
