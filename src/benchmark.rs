use crate::backup::{backup_path, scan_source_with_performance};
use crate::catalog::Catalog;
use crate::config::Config;
use crate::keys::Keyring;
use crate::measurement::{MeasuredStorage, StorageMetrics};
use crate::restore::{RestoreOptions, execute_restore, plan_restore};
use crate::storage::LocalStorage;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BenchmarkProfile {
    TinyFiles,
    LargeFiles,
    Duplicates,
    SimilarJson,
    RandomData,
}

impl BenchmarkProfile {
    pub const ALL: [Self; 5] = [
        Self::TinyFiles,
        Self::LargeFiles,
        Self::Duplicates,
        Self::SimilarJson,
        Self::RandomData,
    ];

    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "tiny-files" => Ok(Self::TinyFiles),
            "large-files" => Ok(Self::LargeFiles),
            "duplicates" => Ok(Self::Duplicates),
            "similar-json" => Ok(Self::SimilarJson),
            "random-data" => Ok(Self::RandomData),
            _ => Err(Error::Configuration(format!(
                "unknown benchmark profile {value:?}"
            ))),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::TinyFiles => "tiny-files",
            Self::LargeFiles => "large-files",
            Self::Duplicates => "duplicates",
            Self::SimilarJson => "similar-json",
            Self::RandomData => "random-data",
        }
    }
}

#[derive(Debug, Clone)]
pub struct BenchmarkConfig {
    pub root: PathBuf,
    pub profile: BenchmarkProfile,
    pub file_count: Option<usize>,
    pub file_size: Option<u64>,
    pub restore_samples: usize,
}

impl BenchmarkConfig {
    pub fn new(root: PathBuf, profile: BenchmarkProfile) -> Self {
        Self {
            root,
            profile,
            file_count: None,
            file_size: None,
            restore_samples: 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetBenchmark {
    pub files: u64,
    pub logical_bytes: u64,
    pub unique_contents: u64,
    pub unique_bytes: u64,
    pub deterministic_sha256: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhaseBenchmark {
    pub executed: bool,
    pub elapsed_ms: u64,
    pub files: u64,
    pub bytes: u64,
    pub bytes_per_second: f64,
    pub requests: u64,
    pub failed_requests: u64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: u16,
    pub profile: BenchmarkProfile,
    pub backend: String,
    pub live_aws_executed: bool,
    pub dataset: DatasetBenchmark,
    pub scan: PhaseBenchmark,
    pub backup: PhaseBenchmark,
    pub restore: PhaseBenchmark,
    pub packs_created: u64,
    pub physical_pack_bytes: u64,
    pub shared_compression_files: u64,
    pub coalesced_restore_requests: u64,
    pub scratch_bytes_remaining: u64,
    pub peak_scratch_bytes: Option<u64>,
    pub peak_scratch_status: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SourceRecord {
    path: String,
    size: u64,
    sha256: [u8; 32],
}

pub async fn run_benchmark_suite(root: &Path) -> Result<Vec<BenchmarkReport>> {
    ensure_empty_root(root)?;
    let mut reports = Vec::new();
    for profile in BenchmarkProfile::ALL {
        reports
            .push(run_benchmark(&BenchmarkConfig::new(root.join(profile.name()), profile)).await?);
    }
    Ok(reports)
}

pub async fn run_benchmark(config: &BenchmarkConfig) -> Result<BenchmarkReport> {
    ensure_empty_root(&config.root)?;
    let (file_count, file_size) = defaults(config.profile, config.file_count, config.file_size);
    if file_count == 0 || file_count > 10_000 || file_size == 0 || file_size > 1024 * 1024 * 1024 {
        return Err(Error::Configuration(
            "benchmark file count must be 1..10000 and size 1 byte..1 GiB".into(),
        ));
    }
    if (file_count as u128) * (file_size as u128) > 10 * 1024 * 1024 * 1024_u128 {
        return Err(Error::UnsafeOperation(
            "benchmark dataset exceeds the 10 GiB safety limit".into(),
        ));
    }
    let source = config.root.join("source");
    let records = generate_dataset(&source, config.profile, file_count, file_size)?;
    let dataset = dataset_metrics(&records)?;
    let vault = Uuid::new_v4();
    let home = config.root.join("home");
    let mut runtime = Config::new(&home, vault);
    runtime.buckets.archive = "archive".into();
    runtime.buckets.cache = "cache".into();
    runtime.buckets.catalog = "catalog".into();
    runtime.packing.target_pack_size =
        (file_size.saturating_mul(4)).clamp(64 * 1024, 16 * 1024 * 1024);
    runtime.packing.max_pack_size = runtime.packing.target_pack_size.saturating_mul(4);
    runtime.packing.compression_frame_size = 64 * 1024;
    runtime.restore.poll_seconds = 0;
    runtime.restore.maximum_wait_seconds = 10;
    fs::create_dir_all(&home).map_err(|e| Error::io(&home, e))?;
    let keys = Keyring::from_master(vault, [161; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[162; 32])?;
    let storage = MeasuredStorage::new(LocalStorage::open(config.root.join("objects"))?);
    let dataset_id = catalog.create_dataset("benchmark", None, None)?;

    let scan_started = Instant::now();
    let scanned = scan_source_with_performance(vault, &source, None, &runtime.performance)?;
    let scan_elapsed = scan_started.elapsed();
    storage.reset_metrics();
    let backup_started = Instant::now();
    let backup = backup_path(&catalog, &keys, &storage, &runtime, dataset_id, &source).await?;
    let backup_elapsed = backup_started.elapsed();
    let backup_metrics = storage.metrics();
    storage.reset_metrics();

    let snapshot = catalog.get_snapshot(backup.snapshot_id)?;
    let mut paths: Vec<String> = records.iter().map(|record| record.path.clone()).collect();
    paths.sort();
    let sample_count = config.restore_samples.min(paths.len());
    let mut restored_files = 0_u64;
    let mut restored_bytes = 0_u64;
    let mut coalesced_restore_requests = 0_u64;
    let restore_started = Instant::now();
    for (position, path) in paths.iter().take(sample_count).enumerate() {
        let plan = plan_restore(&catalog, &storage, backup.snapshot_id, Some(path)).await?;
        let destination = config.root.join(format!("restored-{position}"));
        let options = RestoreOptions::from_config(
            &runtime.restore,
            runtime.encryption.scratch_directory.clone(),
        )?;
        let report =
            execute_restore(&catalog, &storage, &keys, &plan, &destination, &options).await?;
        if fs::read(destination.join(path)).map_err(|e| Error::io(destination.join(path), e))?
            != fs::read(source.join(path)).map_err(|e| Error::io(source.join(path), e))?
        {
            return Err(Error::Integrity(format!(
                "benchmark restored content mismatch for {path}"
            )));
        }
        restored_files += report.files_restored;
        restored_bytes += report.bytes_downloaded;
        coalesced_restore_requests += report.coalesced_range_requests;
    }
    let restore_elapsed = restore_started.elapsed();
    let restore_metrics = storage.metrics();
    let scratch_bytes_remaining = directory_bytes(&runtime.encryption.scratch_directory)?;
    Ok(BenchmarkReport {
        schema_version: 1,
        profile: config.profile,
        backend: "local-test-only".into(),
        live_aws_executed: false,
        dataset,
        scan: phase(scan_elapsed, scanned.logical_files, scanned.total_bytes, &StorageMetrics::default()),
        backup: phase(backup_elapsed, backup.logical_files, backup.plaintext_new_bytes, &backup_metrics),
        restore: phase(restore_elapsed, restored_files, restored_bytes, &restore_metrics),
        packs_created: backup.new_packs,
        physical_pack_bytes: backup.physical_data_written,
        shared_compression_files: backup.shared_compression_files,
        coalesced_restore_requests,
        scratch_bytes_remaining,
        peak_scratch_bytes: None,
        peak_scratch_status: "UNAVAILABLE: instantaneous scratch/RSS peaks are not sampled; remaining and transferred bytes are measured".into(),
        notes: vec![
            "The scan phase and the backup's independent checkpoint scan are timed separately.".into(),
            format!("Snapshot {} has {} namespace entries.", snapshot.snapshot_id, snapshot.entry_count),
            "No wall-clock threshold is part of correctness validation.".into(),
        ],
    })
}

fn defaults(profile: BenchmarkProfile, count: Option<usize>, size: Option<u64>) -> (usize, u64) {
    let (default_count, default_size) = match profile {
        BenchmarkProfile::TinyFiles => (64, 1024),
        BenchmarkProfile::LargeFiles => (4, 16 * 1024 * 1024),
        BenchmarkProfile::Duplicates => (64, 16 * 1024),
        BenchmarkProfile::SimilarJson => (64, 16 * 1024),
        BenchmarkProfile::RandomData => (16, 1024 * 1024),
    };
    (count.unwrap_or(default_count), size.unwrap_or(default_size))
}

fn phase(
    elapsed: std::time::Duration,
    files: u64,
    bytes: u64,
    metrics: &StorageMetrics,
) -> PhaseBenchmark {
    PhaseBenchmark {
        executed: files > 0,
        elapsed_ms: elapsed.as_millis() as u64,
        files,
        bytes,
        bytes_per_second: bytes as f64 / elapsed.as_secs_f64().max(0.000_001),
        requests: metrics.total_requests,
        failed_requests: metrics.failed_requests,
        uploaded_bytes: metrics.uploaded_bytes,
        downloaded_bytes: metrics.downloaded_bytes,
    }
}

fn dataset_metrics(records: &[SourceRecord]) -> Result<DatasetBenchmark> {
    let mut unique = std::collections::BTreeMap::new();
    let mut hasher = Sha256::new();
    for record in records {
        hasher.update(record.path.as_bytes());
        hasher.update(record.sha256);
        hasher.update(record.size.to_le_bytes());
        unique.insert((record.sha256, record.size), ());
    }
    Ok(DatasetBenchmark {
        files: records.len() as u64,
        logical_bytes: records.iter().map(|record| record.size).sum(),
        unique_contents: unique.len() as u64,
        unique_bytes: unique.keys().map(|(_, size)| *size).sum(),
        deterministic_sha256: hasher.finalize().into(),
    })
}

fn generate_dataset(
    source: &Path,
    profile: BenchmarkProfile,
    file_count: usize,
    file_size: u64,
) -> Result<Vec<SourceRecord>> {
    let mut records = Vec::new();
    for index in 0..file_count {
        let path = format!("group-{:02}/file-{index:05}.bin", index % 4);
        let destination = source.join(&path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        }
        let sha256 = write_synthetic(&destination, profile, index, file_size)?;
        records.push(SourceRecord {
            path,
            size: file_size,
            sha256,
        });
    }
    Ok(records)
}

fn write_synthetic(
    path: &Path,
    profile: BenchmarkProfile,
    index: usize,
    size: u64,
) -> Result<[u8; 32]> {
    let mut output =
        std::io::BufWriter::new(fs::File::create(path).map_err(|e| Error::io(path, e))?);
    let mut hasher = Sha256::new();
    let mut remaining = size;
    let unique = match profile {
        BenchmarkProfile::Duplicates => index % 2,
        _ => index,
    };
    let mut state = (unique as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut block = 0_u64;
    while remaining > 0 {
        let length = remaining.min(64 * 1024) as usize;
        let mut buffer = Vec::with_capacity(length);
        while buffer.len() < length {
            match profile {
                BenchmarkProfile::RandomData | BenchmarkProfile::LargeFiles => {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    buffer.extend_from_slice(&state.to_le_bytes());
                }
                BenchmarkProfile::Duplicates => {
                    let text = if unique == 0 {
                        b"shared duplicate alpha payload\n".as_slice()
                    } else {
                        b"shared duplicate beta payload\n".as_slice()
                    };
                    buffer.push(text[(block as usize + buffer.len()) % text.len()]);
                }
                BenchmarkProfile::SimilarJson => {
                    let text = format!(
                        "{{\"common\":\"shared nested structure\",\"item\":{},\"block\":{},\"values\":[1,2,3,4,5]}}\n",
                        unique, block
                    );
                    buffer.extend_from_slice(text.as_bytes());
                    block += 1;
                }
                BenchmarkProfile::TinyFiles => {
                    let text = format!("tiny deterministic file {unique} block {block}\n");
                    buffer.extend_from_slice(text.as_bytes());
                    block += 1;
                }
            }
        }
        buffer.truncate(length);
        output.write_all(&buffer).map_err(|e| Error::io(path, e))?;
        hasher.update(&buffer);
        remaining -= length as u64;
    }
    output.flush().map_err(|e| Error::io(path, e))?;
    Ok(hasher.finalize().into())
}

fn directory_bytes(root: &Path) -> Result<u64> {
    if !root.exists() {
        return Ok(0);
    }
    let mut total = 0_u64;
    for entry in walkdir::WalkDir::new(root) {
        let entry = entry.map_err(|error| Error::Other(error.into()))?;
        if entry.file_type().is_file() {
            total = total.saturating_add(
                entry
                    .metadata()
                    .map_err(|error| Error::Other(error.into()))?
                    .len(),
            );
        }
    }
    Ok(total)
}

fn ensure_empty_root(root: &Path) -> Result<()> {
    if root.exists()
        && fs::read_dir(root)
            .map_err(|e| Error::io(root, e))?
            .next()
            .is_some()
    {
        return Err(Error::UnsafeOperation(
            "benchmark root must be empty; refusing to alter existing files".into(),
        ));
    }
    Ok(())
}
