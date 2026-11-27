use crate::model::{ProtectionMode, SimilarityPolicy, StorageClass};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub vault: VaultConfig,
    pub buckets: BucketConfig,
    pub packing: PackingConfig,
    pub encryption: EncryptionConfig,
    pub cache: CacheConfig,
    pub restore: RestoreConfig,
    pub retention: RetentionConfig,
    pub network: NetworkConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    pub id: Uuid,
    pub storage_class: StorageClass,
    pub protection_mode: ProtectionMode,
    pub object_lock_enabled: bool,
    pub object_lock_retention_days: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BucketConfig {
    pub archive: String,
    pub cache: String,
    pub catalog: String,
    pub archive_prefix: String,
    pub cache_prefix: String,
    pub catalog_prefix: String,
    pub mirror_archive: Option<String>,
    pub mirror_catalog: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackingConfig {
    pub target_pack_size: u64,
    pub max_pack_size: u64,
    pub compression_level: i32,
    pub compression_frame_size: usize,
    #[serde(default = "default_similarity_policy")]
    pub similarity_policy: SimilarityPolicy,
    #[serde(default)]
    pub dictionary_enabled: bool,
    pub provisional_target: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig {
    pub algorithm: String,
    pub recovery_bundle: PathBuf,
    pub local_catalog: PathBuf,
    pub scratch_directory: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    pub local_directory: PathBuf,
    pub maximum_bytes: u64,
    pub maximum_age_days: u32,
    pub hot_cache_enabled: bool,
    pub populate_hot_on_restore: bool,
    pub cold_read_policy: ColdReadPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ColdReadPolicy {
    Wait,
    FailFast,
    PendingError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreConfig {
    pub tier: String,
    pub poll_seconds: u64,
    pub maximum_wait_seconds: u64,
    pub restored_copy_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    pub minimum_snapshots: u32,
    pub deleted_pack_grace_days: u32,
    pub allow_gc_execute: bool,
    pub gc_approval_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub region: String,
    pub pricing_region: String,
    pub aws_profile: Option<String>,
    pub max_concurrent_uploads: usize,
    pub multipart_part_size: usize,
    pub multipart_threshold: u64,
    pub rate_limit_bytes_per_second: Option<u64>,
}

fn default_similarity_policy() -> SimilarityPolicy {
    SimilarityPolicy::TypeAndSize
}

impl Config {
    pub fn new(home: &Path, vault_id: Uuid) -> Self {
        Self {
            vault: VaultConfig {
                id: vault_id,
                storage_class: StorageClass::GlacierDeepArchive,
                protection_mode: ProtectionMode::Protected,
                object_lock_enabled: false,
                object_lock_retention_days: None,
            },
            buckets: BucketConfig {
                archive: String::new(),
                cache: String::new(),
                catalog: String::new(),
                archive_prefix: "packs".into(),
                cache_prefix: "cache".into(),
                catalog_prefix: "metadata".into(),
                mirror_archive: None,
                mirror_catalog: None,
            },
            packing: PackingConfig {
                target_pack_size: 2 * 1024 * 1024 * 1024,
                max_pack_size: crate::model::MAX_S3_OBJECT_SIZE,
                compression_level: 3,
                compression_frame_size: 1024 * 1024,
                similarity_policy: SimilarityPolicy::TypeAndSize,
                dictionary_enabled: false,
                provisional_target: true,
            },
            encryption: EncryptionConfig {
                algorithm: "xchacha20-poly1305".into(),
                recovery_bundle: home.join("offline-recovery-bundle.json"),
                local_catalog: home.join("catalog.db"),
                scratch_directory: home.join("scratch"),
            },
            cache: CacheConfig {
                local_directory: home.join("cache"),
                maximum_bytes: 20 * 1024 * 1024 * 1024,
                maximum_age_days: 30,
                hot_cache_enabled: true,
                populate_hot_on_restore: false,
                cold_read_policy: ColdReadPolicy::PendingError,
            },
            restore: RestoreConfig {
                tier: "Bulk".into(),
                poll_seconds: 30,
                maximum_wait_seconds: 43_200,
                restored_copy_days: 7,
            },
            retention: RetentionConfig {
                minimum_snapshots: 1,
                deleted_pack_grace_days: 30,
                allow_gc_execute: false,
                gc_approval_token: None,
            },
            network: NetworkConfig {
                region: "us-east-1".into(),
                pricing_region: "us-east-1".into(),
                aws_profile: None,
                max_concurrent_uploads: 4,
                multipart_part_size: 64 * 1024 * 1024,
                multipart_threshold: 64 * 1024 * 1024,
                rate_limit_bytes_per_second: None,
            },
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.encryption.algorithm != "xchacha20-poly1305" {
            return Err(Error::Configuration(
                "unsupported encryption algorithm".into(),
            ));
        }
        if self.packing.target_pack_size == 0
            || self.packing.target_pack_size > self.packing.max_pack_size
        {
            return Err(Error::Configuration("invalid target/max pack size".into()));
        }
        if self.packing.max_pack_size == 0
            || self.packing.max_pack_size > crate::model::MAX_S3_OBJECT_SIZE
        {
            return Err(Error::Configuration(
                "maximum pack size must fit one S3 object (48.8 TiB)".into(),
            ));
        }
        if !(-7..=22).contains(&self.packing.compression_level) {
            return Err(Error::Configuration(
                "invalid Zstandard compression level".into(),
            ));
        }
        if !(64 * 1024..=16 * 1024 * 1024).contains(&self.packing.compression_frame_size) {
            return Err(Error::Configuration(
                "compression frame size must be 64 KiB–16 MiB".into(),
            ));
        }
        if !(5 * 1024 * 1024..=5 * 1024 * 1024 * 1024).contains(&self.network.multipart_part_size)
            || self.network.multipart_threshold == 0
            || self.network.max_concurrent_uploads == 0
        {
            return Err(Error::Configuration(
                "invalid multipart or concurrency configuration".into(),
            ));
        }
        if self.vault.object_lock_retention_days == Some(0) {
            return Err(Error::Configuration(
                "Object Lock retention must be at least one day".into(),
            ));
        }
        if self.retention.allow_gc_execute && self.retention.gc_approval_token.is_none() {
            return Err(Error::Configuration(
                "GC execution requires an explicit approval token".into(),
            ));
        }
        if !matches!(
            self.restore.tier.to_ascii_lowercase().as_str(),
            "bulk" | "standard" | "expedited"
        ) {
            return Err(Error::Configuration("invalid Glacier restore tier".into()));
        }
        if self.vault.storage_class == StorageClass::GlacierDeepArchive
            && self.restore.tier.eq_ignore_ascii_case("expedited")
        {
            return Err(Error::Configuration(
                "Deep Archive does not support Expedited retrieval".into(),
            ));
        }
        if self.vault.object_lock_enabled && self.vault.object_lock_retention_days.is_none() {
            return Err(Error::Configuration(
                "Object Lock requires an explicit retention period".into(),
            ));
        }
        Ok(())
    }

    pub fn save_new(&self, path: &Path) -> Result<()> {
        self.validate()?;
        if path.exists() {
            return Err(Error::UnsafeOperation(format!(
                "refusing to overwrite configuration {}",
                path.display()
            )));
        }
        let text = toml::to_string_pretty(self)
            .map_err(|e| Error::Configuration(format!("cannot serialize configuration: {e}")))?;
        let text = format!(
            "# GlacierPack configuration. Never place AWS secret keys or the vault master key here.\n\
             # The default 2 GiB target is provisional until `profile` + `optimize-packing` are run.\n\
             # Archive packs are immutable. Object Lock and GC execution are deliberately opt-in.\n\
             # [buckets] contains bucket names and opaque prefixes, never source paths or filenames.\n\
             # [packing] controls whole-file targets and streaming Zstandard compression.\n\
             # [encryption] contains local paths only; the recovery bundle is passphrase-wrapped.\n\
             # [cache] is replaceable; the archive remains the committed durability source.\n\
             # [restore] controls whole-pack Glacier restores and temporary-copy expiration.\n\
             # [retention] requires explicit retention review before any physical reclamation.\n\
             # [network] uses the standard AWS credential provider chain and regional pricing.\n\
             {text}"
        );
        crate::keys::write_private_new(path, text.as_bytes())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        let config: Self = toml::from_str(&text)
            .map_err(|e| Error::Configuration(format!("cannot parse {}: {e}", path.display())))?;
        config.validate()?;
        Ok(config)
    }
}
