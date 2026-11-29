use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid pack: {0}")]
    InvalidPack(String),
    #[error("integrity verification failed: {0}")]
    Integrity(String),
    #[error("authentication failed: wrong key or damaged encrypted data")]
    Authentication,
    #[error("unsupported format: {0}")]
    Unsupported(String),
    #[error("content is not archived: {0}")]
    NotArchived(String),
    #[error("Glacier restore is pending for pack {0}")]
    RestorePending(uuid::Uuid),
    #[error("refusing unsafe operation: {0}")]
    UnsafeOperation(String),
    #[error("configuration error: {0}")]
    Configuration(String),
    #[error("path is outside the logical namespace: {0}")]
    InvalidPath(PathBuf),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("price unavailable: {0}")]
    PriceUnknown(String),
    #[error("I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    IoDirect(#[from] std::io::Error),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl Error {
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidPack(_) => "invalid-pack",
            Self::Integrity(_) => "integrity",
            Self::Authentication => "authentication",
            Self::Unsupported(_) => "unsupported",
            Self::NotArchived(_) => "not-archived",
            Self::RestorePending(_) => "restore-pending",
            Self::UnsafeOperation(_) => "unsafe-operation",
            Self::Configuration(_) => "configuration",
            Self::InvalidPath(_) => "invalid-path",
            Self::Storage(_) => "storage",
            Self::PriceUnknown(_) => "price-unknown",
            Self::Io { .. } | Self::IoDirect(_) => "io",
            Self::Sqlite(_) => "sqlite",
            Self::Json(_) => "json",
            Self::Other(_) => "other",
        }
    }

    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
