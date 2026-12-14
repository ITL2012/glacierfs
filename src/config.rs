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
    #[serde(default)]
    pub performance: PerformanceConfig,
    #[serde(default)]
    pub integrity: IntegrityConfig,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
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
    #[serde(default = "default_compress_binary_index")]
    pub compress_binary_index: bool,
    #[serde(default = "default_sqlite_page_size")]
    pub sqlite_page_size: u32,
    #[serde(default = "default_max_records_per_pack")]
    pub max_records_per_pack: usize,
    pub provisional_target: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptionConfig {
    pub algorithm: String,
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub recovery_bundle: PathBuf,
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub local_catalog: PathBuf,
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub scratch_directory: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub local_directory: PathBuf,
    pub maximum_bytes: u64,
    pub maximum_age_days: u32,
    pub hot_cache_enabled: bool,
    pub populate_hot_on_restore: bool,
    pub cold_read_policy: ColdReadPolicy,
    #[serde(default)]
    pub pin_new_content: bool,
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
    #[serde(default = "default_coalesce_gap_bytes")]
    pub coalesce_gap_bytes: u64,
    #[serde(default = "default_coalesce_max_bytes")]
    pub coalesce_max_bytes: u64,
    #[serde(default = "default_bulk_recovery_concurrency")]
    pub bulk_recovery_concurrency: usize,
    #[serde(default)]
    pub allow_recovery_execute: bool,
    #[serde(default)]
    pub cold_read_policy: Option<ColdReadPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    pub minimum_snapshots: u32,
    #[serde(default)]
    pub maximum_snapshots: Option<u32>,
    #[serde(default = "default_compaction_obsolete_fraction")]
    pub compaction_minimum_obsolete_fraction: f64,
    #[serde(default = "default_compaction_obsolete_bytes")]
    pub compaction_minimum_obsolete_bytes: u64,
    pub deleted_pack_grace_days: u32,
    pub allow_gc_execute: bool,
    pub gc_approval_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceConfig {
    #[serde(default)]
    pub hash_workers: usize,
    #[serde(default = "default_pack_workers")]
    pub pack_workers: usize,
    #[serde(default = "default_hot_upload_concurrency")]
    pub hot_upload_concurrency: usize,
    #[serde(default = "default_archive_upload_concurrency")]
    pub archive_upload_concurrency: usize,
    #[serde(default)]
    pub adaptive_io: bool,
    #[serde(default = "default_source_io_profile")]
    pub source_io_profile: String,
    #[serde(default)]
    pub source_read_limit_bytes_per_second: Option<u64>,
    #[serde(default)]
    pub scratch_write_limit_bytes_per_second: Option<u64>,
    #[serde(default = "default_source_latency_target_ms")]
    pub source_latency_target_ms: u64,
    #[serde(default = "default_network_latency_target_ms")]
    pub network_latency_target_ms: u64,
    #[serde(default = "default_minimum_io_workers")]
    pub minimum_io_workers: usize,
    #[serde(default = "default_shared_spool_budget")]
    pub shared_spool_plaintext_budget: u64,
    #[serde(default)]
    pub scan_reuse_enabled: bool,
    #[serde(default = "default_scan_reuse_full_hash_seconds")]
    pub scan_reuse_full_hash_seconds: u64,
}

impl Default for PerformanceConfig {
    fn default() -> Self {
        Self {
            hash_workers: 0,
            pack_workers: 1,
            hot_upload_concurrency: 4,
            archive_upload_concurrency: 1,
            adaptive_io: false,
            source_io_profile: "auto".into(),
            source_read_limit_bytes_per_second: None,
            scratch_write_limit_bytes_per_second: None,
            source_latency_target_ms: 20,
            network_latency_target_ms: 250,
            minimum_io_workers: 1,
            shared_spool_plaintext_budget: 256 * 1024 * 1024,
            scan_reuse_enabled: false,
            scan_reuse_full_hash_seconds: 24 * 60 * 60,
        }
    }
}

fn default_pack_workers() -> usize {
    1
}

fn default_hot_upload_concurrency() -> usize {
    4
}

fn default_archive_upload_concurrency() -> usize {
    1
}

fn default_telemetry_service_name() -> String {
    "glacierfs".into()
}

fn default_backend_label() -> String {
    "amazon-s3".into()
}

fn default_compaction_obsolete_fraction() -> f64 {
    0.25
}

fn default_compaction_obsolete_bytes() -> u64 {
    64 * 1024 * 1024
}

fn default_metadata_audit_interval() -> u64 {
    86_400
}

fn default_sample_audit_interval() -> u64 {
    7 * 86_400
}

fn default_integrity_sample_ppm() -> u32 {
    10_000
}

fn default_integrity_download_budget() -> u64 {
    64 * 1024 * 1024
}

fn default_integrity_request_budget() -> u32 {
    100
}

fn default_source_io_profile() -> String {
    "auto".into()
}

fn default_source_latency_target_ms() -> u64 {
    20
}

fn default_network_latency_target_ms() -> u64 {
    250
}

fn default_minimum_io_workers() -> usize {
    1
}

fn default_shared_spool_budget() -> u64 {
    256 * 1024 * 1024
}

fn default_scan_reuse_full_hash_seconds() -> u64 {
    24 * 60 * 60
}

fn default_coalesce_gap_bytes() -> u64 {
    64 * 1024
}

fn default_coalesce_max_bytes() -> u64 {
    16 * 1024 * 1024
}

fn default_bulk_recovery_concurrency() -> usize {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityConfig {
    #[serde(default = "default_metadata_audit_interval")]
    pub metadata_interval_seconds: u64,
    #[serde(default = "default_sample_audit_interval")]
    pub sample_interval_seconds: u64,
    #[serde(default)]
    pub full_interval_seconds: u64,
    #[serde(default = "default_integrity_sample_ppm")]
    pub sample_ppm: u32,
    #[serde(default)]
    pub restore_budget_bytes: u64,
    #[serde(default = "default_integrity_download_budget")]
    pub download_budget_bytes: u64,
    #[serde(default = "default_integrity_request_budget")]
    pub request_budget: u32,
}

impl Default for IntegrityConfig {
    fn default() -> Self {
        Self {
            metadata_interval_seconds: 86_400,
            sample_interval_seconds: 7 * 86_400,
            full_interval_seconds: 0,
            sample_ppm: 10_000,
            restore_budget_bytes: 0,
            download_budget_bytes: 64 * 1024 * 1024,
            request_budget: 100,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
    #[serde(default)]
    pub allow_insecure_tls: bool,
    #[serde(default = "default_telemetry_service_name")]
    pub service_name: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            otlp_endpoint: None,
            allow_insecure_tls: false,
            service_name: "glacierfs".into(),
        }
    }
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
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub force_path_style: bool,
    #[serde(default)]
    pub allow_insecure_tls: bool,
    #[serde(default)]
    pub signing_region: Option<String>,
    #[serde(default = "default_backend_label")]
    pub backend_label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DatasetProfile {
    pub target_pack_size: Option<u64>,
    pub max_pack_size: Option<u64>,
    pub storage_class: Option<StorageClass>,
    pub protection_mode: Option<ProtectionMode>,
    pub mirror_archive: Option<String>,
    pub minimum_snapshots: Option<u32>,
    pub maximum_snapshots: Option<u32>,
    pub cache_pinning: Option<bool>,
    pub cold_read_policy: Option<ColdReadPolicy>,
    pub restore_tier: Option<String>,
    pub restored_copy_days: Option<u32>,
    pub compaction_minimum_obsolete_fraction: Option<f64>,
    pub compaction_minimum_obsolete_bytes: Option<u64>,
    pub integrity: Option<IntegrityConfig>,
}

fn default_similarity_policy() -> SimilarityPolicy {
    SimilarityPolicy::TypeAndSize
}

fn default_compress_binary_index() -> bool {
    true
}

fn default_sqlite_page_size() -> u32 {
    4096
}

fn default_max_records_per_pack() -> usize {
    100_000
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
                target_pack_size: 20 * 1024 * 1024 * 1024,
                max_pack_size: crate::model::MAX_S3_OBJECT_SIZE,
                compression_level: 3,
                compression_frame_size: 1024 * 1024,
                similarity_policy: SimilarityPolicy::TypeAndSize,
                dictionary_enabled: false,
                compress_binary_index: true,
                sqlite_page_size: 4096,
                max_records_per_pack: 100_000,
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
                pin_new_content: false,
            },
            restore: RestoreConfig {
                tier: "Bulk".into(),
                poll_seconds: 30,
                maximum_wait_seconds: 43_200,
                restored_copy_days: 7,
                coalesce_gap_bytes: 64 * 1024,
                coalesce_max_bytes: 16 * 1024 * 1024,
                bulk_recovery_concurrency: 2,
                allow_recovery_execute: false,
                cold_read_policy: None,
            },
            retention: RetentionConfig {
                minimum_snapshots: 1,
                maximum_snapshots: None,
                compaction_minimum_obsolete_fraction: 0.25,
                compaction_minimum_obsolete_bytes: 64 * 1024 * 1024,
                deleted_pack_grace_days: 30,
                allow_gc_execute: false,
                gc_approval_token: None,
            },
            performance: PerformanceConfig::default(),
            integrity: IntegrityConfig::default(),
            telemetry: TelemetryConfig::default(),
            network: NetworkConfig {
                region: "us-east-1".into(),
                pricing_region: "us-east-1".into(),
                aws_profile: None,
                max_concurrent_uploads: 4,
                multipart_part_size: 64 * 1024 * 1024,
                multipart_threshold: 64 * 1024 * 1024,
                rate_limit_bytes_per_second: None,
                endpoint_url: None,
                force_path_style: false,
                allow_insecure_tls: false,
                signing_region: None,
                backend_label: "amazon-s3".into(),
            },
        }
    }

    pub fn for_dataset(&self, catalog: &crate::catalog::Catalog, dataset_id: Uuid) -> Result<Self> {
        let mut resolved = self.clone();
        if let Some(record) = catalog.dataset_profile(dataset_id)? {
            let profile = record.profile;
            if let Some(value) = profile.target_pack_size {
                resolved.packing.target_pack_size = value;
            }
            if let Some(value) = profile.max_pack_size {
                resolved.packing.max_pack_size = value;
            }
            if let Some(value) = profile.storage_class {
                resolved.vault.storage_class = value;
            }
            if let Some(value) = profile.protection_mode {
                resolved.vault.protection_mode = value;
            }
            if let Some(value) = profile.mirror_archive {
                resolved.buckets.mirror_archive = Some(value);
            }
            if let Some(value) = profile.minimum_snapshots {
                resolved.retention.minimum_snapshots = value;
            }
            if let Some(value) = profile.maximum_snapshots {
                resolved.retention.maximum_snapshots = Some(value);
            }
            if let Some(value) = profile.cache_pinning {
                resolved.cache.pin_new_content = value;
            }
            if let Some(value) = profile.cold_read_policy {
                resolved.cache.cold_read_policy = value;
                resolved.restore.cold_read_policy = Some(value);
            }
            if let Some(value) = profile.restore_tier {
                resolved.restore.tier = value;
            }
            if let Some(value) = profile.restored_copy_days {
                resolved.restore.restored_copy_days = value;
            }
            if let Some(value) = profile.compaction_minimum_obsolete_fraction {
                resolved.retention.compaction_minimum_obsolete_fraction = value;
            }
            if let Some(value) = profile.compaction_minimum_obsolete_bytes {
                resolved.retention.compaction_minimum_obsolete_bytes = value;
            }
            if let Some(value) = profile.integrity {
                resolved.integrity = value;
            }
        }
        resolved.validate()?;
        Ok(resolved)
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
        if !matches!(
            self.packing.sqlite_page_size,
            512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768 | 65536
        ) {
            return Err(Error::Configuration(
                "sqlite_page_size must be a supported power of two from 512 to 65536".into(),
            ));
        }
        if self.packing.max_records_per_pack == 0
            || self.packing.max_records_per_pack > crate::packing::MAX_FILES_PER_PACK
        {
            return Err(Error::Configuration(format!(
                "max_records_per_pack must be between 1 and {}",
                crate::packing::MAX_FILES_PER_PACK
            )));
        }
        if !(5 * 1024 * 1024..=5 * 1024 * 1024 * 1024).contains(&self.network.multipart_part_size)
            || self.network.multipart_threshold == 0
            || self.network.max_concurrent_uploads == 0
        {
            return Err(Error::Configuration(
                "invalid multipart or concurrency configuration".into(),
            ));
        }
        if self.retention.maximum_snapshots == Some(0)
            || self
                .retention
                .maximum_snapshots
                .is_some_and(|maximum| maximum < self.retention.minimum_snapshots)
        {
            return Err(Error::Configuration(
                "maximum_snapshots must be at least the minimum and nonzero".into(),
            ));
        }
        if !self
            .retention
            .compaction_minimum_obsolete_fraction
            .is_finite()
            || !(0.0..=1.0).contains(&self.retention.compaction_minimum_obsolete_fraction)
        {
            return Err(Error::Configuration(
                "compaction_minimum_obsolete_fraction must be between zero and one".into(),
            ));
        }
        if self.vault.protection_mode == ProtectionMode::Mirror
            && self
                .buckets
                .mirror_archive
                .as_deref()
                .is_none_or(str::is_empty)
        {
            return Err(Error::Configuration(
                "mirror protection requires a mirror archive bucket".into(),
            ));
        }
        let tier = crate::restore::parse_tier(&self.restore.tier)?;
        if self.vault.storage_class != StorageClass::GlacierInstantRetrieval {
            crate::restore::validate_retrieval_tier(self.vault.storage_class, tier)?;
        }
        if self.telemetry.enabled {
            let endpoint = self.telemetry.otlp_endpoint.as_deref().ok_or_else(|| {
                Error::Configuration("telemetry requires an explicit OTLP endpoint".into())
            })?;
            let https = endpoint.starts_with("https://");
            let http = endpoint.starts_with("http://");
            if (!https && !http)
                || (http && !self.telemetry.allow_insecure_tls)
                || endpoint.contains(['?', '#', '@'])
                || endpoint.chars().any(char::is_whitespace)
            {
                return Err(Error::Configuration(
                    "telemetry OTLP endpoint must be HTTPS without userinfo/query/fragment".into(),
                ));
            }
            if self.telemetry.service_name.trim().is_empty() {
                return Err(Error::Configuration(
                    "telemetry service_name must not be empty".into(),
                ));
            }
        }
        if self.network.backend_label.trim().is_empty() {
            return Err(Error::Configuration(
                "backend_label must not be empty".into(),
            ));
        }
        if let Some(endpoint) = &self.network.endpoint_url {
            let https = endpoint.starts_with("https://");
            let http = endpoint.starts_with("http://");
            if (!https && !http)
                || (http && !self.network.allow_insecure_tls)
                || endpoint.contains(['?', '#', '@'])
                || endpoint.chars().any(char::is_whitespace)
            {
                return Err(Error::Configuration(
                    "endpoint_url must be an HTTPS URL without userinfo/query/fragment; HTTP requires allow_insecure_tls"
                        .into(),
                ));
            }
        }
        if self
            .network
            .signing_region
            .as_deref()
            .is_some_and(|region| region.trim().is_empty())
        {
            return Err(Error::Configuration(
                "signing_region must not be empty when supplied".into(),
            ));
        }
        if self.integrity.sample_ppm > 1_000_000 {
            return Err(Error::Configuration(
                "integrity sample_ppm must be between 0 and 1000000".into(),
            ));
        }
        if self.integrity.full_interval_seconds > 0 && self.integrity.restore_budget_bytes == 0 {
            return Err(Error::Configuration(
                "scheduled full integrity verification requires an explicit restore budget".into(),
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
        if self.performance.pack_workers == 0
            || self.performance.hot_upload_concurrency == 0
            || self.performance.hash_workers > 1024
            || self.performance.pack_workers > 256
            || self.performance.hot_upload_concurrency > 1024
            || self.performance.archive_upload_concurrency == 0
            || self.performance.archive_upload_concurrency > 1024
        {
            return Err(Error::Configuration(
                "invalid performance worker limits".into(),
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
