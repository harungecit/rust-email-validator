use std::path::PathBuf;

/// Errors from building a validator or syncing lists. Validation itself never fails: a
/// check that can't run is reported as a warning on the result.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The configuration is invalid.
    Config(String),
    /// A list file named in the configuration can't be read.
    List {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A file can't be written.
    Io {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The DNS resolver can't be created.
    Dns(crate::dns::DnsError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(message) => write!(f, "invalid email validator configuration: {message}"),
            Self::List { path, source } => write!(f, "cannot read list {}: {source}", path.display()),
            Self::Io { path, source } => write!(f, "cannot write {}: {source}", path.display()),
            Self::Dns(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::List { source, .. } | Self::Io { source, .. } => Some(source),
            Self::Dns(error) => Some(error),
            Self::Config(_) => None,
        }
    }
}
