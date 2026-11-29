use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

pub const GPK_FORMAT_VERSION: u16 = 1;
pub const CATALOG_FORMAT_VERSION: u16 = 1;
pub const CAPSULE_FORMAT_VERSION: u16 = 1;
pub const MAX_S3_OBJECT_SIZE: u64 = 10_000 * 5 * 1024 * 1024 * 1024;
pub const MAX_S3_MULTIPART_PARTS: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageClass {
    GlacierFlexibleRetrieval,
    GlacierDeepArchive,
    GlacierInstantRetrieval,
}

impl StorageClass {
    #[must_use]
    pub const fn minimum_storage_days(self) -> u16 {
        match self {
            Self::GlacierFlexibleRetrieval => 90,
            Self::GlacierDeepArchive => 180,
            Self::GlacierInstantRetrieval => 90,
        }
    }

    #[must_use]
    pub const fn s3_name(self) -> &'static str {
        match self {
            Self::GlacierFlexibleRetrieval => "GLACIER",
            Self::GlacierDeepArchive => "DEEP_ARCHIVE",
            Self::GlacierInstantRetrieval => "GLACIER_IR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProtectionMode {
    Single,
    Protected,
    Mirror,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompressionAlgorithm {
    None,
    Zstd,
    ZstdDictionary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SimilarityPolicy {
    SizeOnly,
    TypeAndSize,
    ContentSimhash,
}

impl SimilarityPolicy {
    pub fn parse(value: &str) -> crate::Result<Self> {
        match value {
            "size-only" => Ok(Self::SizeOnly),
            "type-and-size" => Ok(Self::TypeAndSize),
            "content-simhash" => Ok(Self::ContentSimhash),
            _ => Err(crate::Error::Configuration(format!(
                "unknown similarity policy {value:?}"
            ))),
        }
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SizeOnly => "size-only",
            Self::TypeAndSize => "type-and-size",
            Self::ContentSimhash => "content-simhash",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EncryptionAlgorithm {
    XChaCha20Poly1305,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileMetadata {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub modified_unix: i64,
    pub modified_nanos: u32,
    pub created_unix: Option<i64>,
    #[serde(default, with = "crate::path_encoding::pathbuf_option_serde")]
    pub symlink_target: Option<PathBuf>,
    pub extended_attributes: Vec<(String, Vec<u8>)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogicalFile {
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub path: PathBuf,
    pub metadata: FileMetadata,
    pub plaintext_sha256: [u8; 32],
    pub original_size: u64,
    pub content_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordLocation {
    pub pack_id: Uuid,
    pub record_id: Uuid,
    pub record_offset: u64,
    pub record_length: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Durability {
    LocalOnly,
    S3Staged,
    BackupPending,
    ArchivedAndVerified,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StageTimestamps {
    pub scan_completed_unix: Option<i64>,
    pub packs_verified_unix: Option<i64>,
    pub catalog_published_unix: Option<i64>,
}

fn default_archived_durability() -> Durability {
    Durability::ArchivedAndVerified
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReport {
    pub snapshot_id: Uuid,
    #[serde(default = "default_archived_durability")]
    pub durability: Durability,
    #[serde(default)]
    pub stage_timestamps: StageTimestamps,
    pub original_total_bytes: u64,
    pub logical_files: u64,
    pub unique_contents: u64,
    pub duplicate_files_eliminated: u64,
    pub physical_data_written: u64,
    pub plaintext_new_bytes: u64,
    pub compression_savings_bytes: u64,
    pub new_packs: u64,
    pub reused_content_references: u64,
    pub pack_overhead_bytes: u64,
    pub cache_upload_volume: u64,
    pub skipped_files: u64,
    pub skipped_bytes: u64,
    pub dictionary_compressed_files: u64,
    #[serde(default)]
    pub shared_compression_files: u64,
    #[serde(default)]
    pub scan_reused_files: u64,
    #[serde(default)]
    pub xl_files_split: u64,
}
