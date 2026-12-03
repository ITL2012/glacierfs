//! Scanning, whole-file deduplication, immutable packing, and snapshot commit.

use crate::capsule::{CapsuleReplica, CapsuleSpec, seal_capsule};
use crate::catalog::{
    Catalog, LogicalEntry, MAX_PATH_DEPTH, NamespaceEntry, PackInsert, PackState, content_id_for,
};
use crate::config::Config;
use crate::crypto::hash_reader;
use crate::keys::Keyring;
use crate::model::{BackupReport, FileMetadata, ProtectionMode};
use crate::pack::{PackBuildInput, verify_pack};
use crate::storage::{ObjectRef, ObjectStorage, PutOptions};
use crate::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;
use walkdir::WalkDir;

pub use crate::packing::ScannedFile;

#[derive(Debug)]
pub struct ScannedSource {
    pub entries: Vec<LogicalEntry>,
    pub files: BTreeMap<Uuid, ScannedFile>,
    pub logical_files: u64,
    pub total_bytes: u64,
    pub skipped_files: u64,
    pub skipped_bytes: u64,
    pub reused_files: u64,
    pub hashed_files: u64,
}

pub fn scan_source(vault_id: Uuid, source: &Path) -> Result<ScannedSource> {
    scan_source_with_selection(vault_id, source, None)
}

pub fn scan_source_filtered(
    vault_id: Uuid,
    source: &Path,
    decider: Option<&crate::decider::DeciderSelection>,
) -> Result<ScannedSource> {
    let selection = decider.map(crate::selection::Selection::from_decider);
    scan_source_with_selection(vault_id, source, selection.as_ref())
}

pub fn scan_source_with_selection(
    vault_id: Uuid,
    source: &Path,
    selection: Option<&crate::selection::Selection>,
) -> Result<ScannedSource> {
    scan_source_with_performance(
        vault_id,
        source,
        selection,
        &crate::config::PerformanceConfig::default(),
    )
}

pub fn scan_source_with_performance(
    vault_id: Uuid,
    source: &Path,
    selection: Option<&crate::selection::Selection>,
    performance: &crate::config::PerformanceConfig,
) -> Result<ScannedSource> {
    scan_source_with_performance_and_evidence(vault_id, source, selection, performance, None)
}

pub fn scan_source_with_performance_and_evidence(
    vault_id: Uuid,
    source: &Path,
    selection: Option<&crate::selection::Selection>,
    performance: &crate::config::PerformanceConfig,
    evidence_catalog: Option<&Catalog>,
) -> Result<ScannedSource> {
    scan_source_with_performance_and_evidence_and_progress(
        vault_id,
        source,
        selection,
        performance,
        evidence_catalog,
        None,
    )
}

pub fn scan_source_with_performance_and_evidence_and_progress(
    vault_id: Uuid,
    source: &Path,
    selection: Option<&crate::selection::Selection>,
    performance: &crate::config::PerformanceConfig,
    evidence_catalog: Option<&Catalog>,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<ScannedSource> {
    let result = scan_source_with_progress_impl(
        vault_id,
        source,
        selection,
        performance,
        evidence_catalog,
        progress,
    );
    if let Some(progress) = progress
        && let Err(error) = &result
    {
        progress.fail(error.code())?;
    }
    result
}

fn scan_source_with_progress_impl(
    vault_id: Uuid,
    source: &Path,
    selection: Option<&crate::selection::Selection>,
    performance: &crate::config::PerformanceConfig,
    evidence_catalog: Option<&Catalog>,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<ScannedSource> {
    use rayon::prelude::*;
    if let Some(progress) = progress {
        progress.start_stage("scan")?;
    }
    if let Some(selection) = selection {
        selection.validate_root(source)?;
    }
    let root_metadata = fs::symlink_metadata(source).map_err(|error| Error::io(source, error))?;
    if !root_metadata.is_dir() {
        return Err(Error::InvalidPath(source.to_path_buf()));
    }
    let mut entries = Vec::new();
    let mut file_work = Vec::new();
    let mut skipped_files = 0_u64;
    let mut skipped_bytes = 0_u64;
    let walker = WalkDir::new(source)
        .follow_links(false)
        .sort_by_file_name()
        .min_depth(1);
    for item in walker {
        let item = item.map_err(|error| {
            let path = error.path().unwrap_or(source).to_path_buf();
            Error::io(
                path,
                error
                    .into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("filesystem walk failed")),
            )
        })?;
        let relative = item
            .path()
            .strip_prefix(source)
            .map_err(|_| Error::InvalidPath(item.path().to_path_buf()))?;
        let logical_path = crate::path_encoding::encode_logical_path(relative)?;
        let metadata = metadata_for(&item)?;
        if let Some(progress) = progress {
            progress.advance(1, item.metadata().map_or(0, |metadata| metadata.len()))?;
        }
        if item.file_type().is_dir() {
            entries.push(LogicalEntry::directory(logical_path, metadata));
        } else if item.file_type().is_symlink() {
            entries.push(LogicalEntry::symlink(logical_path, metadata));
        } else if item.file_type().is_file() {
            if selection.is_some_and(|selection| !selection.includes(&logical_path)) {
                skipped_files += 1;
                skipped_bytes = skipped_bytes
                    .saturating_add(item.metadata().map_or(0, |metadata| metadata.len()));
                continue;
            }
            file_work.push(FileWork {
                source_path: item.path().to_path_buf(),
                logical_path,
                metadata,
                modified: item
                    .metadata()
                    .ok()
                    .and_then(|metadata| metadata.modified().ok()),
                signature: if performance.scan_reuse_enabled {
                    let metadata = fs::symlink_metadata(item.path())
                        .map_err(|error| Error::io(item.path(), error))?;
                    Some(crate::scan_evidence::SourceSignature::from_metadata(
                        &metadata,
                    )?)
                } else {
                    None
                },
            });
        }
    }
    let mut reused = Vec::new();
    let mut evidence_root = None;
    if performance.scan_reuse_enabled {
        let catalog = evidence_catalog.ok_or_else(|| {
            Error::Configuration("scan-evidence reuse requires a local catalog".into())
        })?;
        let root = source.canonicalize().map_err(|e| Error::io(source, e))?;
        let evidence = crate::scan_evidence::load_evidence(catalog, &root)?;
        let now = crate::storage::now_unix();
        let mut remaining = Vec::new();
        for work in file_work {
            let signature = work.signature.as_ref().expect("reuse captures signatures");
            let reusable = evidence.get(&work.source_path).is_some_and(|record| {
                record.signature == *signature
                    && record.last_full_hash_unix <= now
                    && (now.saturating_sub(record.last_full_hash_unix) as u64)
                        < performance.scan_reuse_full_hash_seconds
            });
            if reusable {
                let record = &evidence[&work.source_path];
                let mut file = record.file.clone();
                file.source_path = work.source_path.clone();
                file.metadata = work.metadata.clone();
                let entry = LogicalEntry::file(
                    work.logical_path.clone(),
                    work.metadata.clone(),
                    file.plaintext_sha256,
                    file.original_size,
                );
                reused.push(HashedFile {
                    entry,
                    file,
                    signature: work.signature.clone(),
                    fresh: false,
                });
            } else {
                remaining.push(work);
            }
        }
        file_work = remaining;
        evidence_root = Some(root);
    }
    let reused_count = reused.len() as u64;
    let fresh_work_count = file_work.len() as u64;
    if let Some(progress) = progress {
        progress.start_stage("hash")?;
        for file in &reused {
            progress.advance(1, file.file.original_size)?;
        }
    }
    let io_controller = crate::io_control::IoController::from_performance(performance, None)?;
    let configured_workers = if performance.hash_workers == 0 {
        std::thread::available_parallelism().map_or(1, usize::from)
    } else {
        performance.hash_workers
    };
    let hash_batch = |batch: Vec<FileWork>, workers: usize| {
        let controller = io_controller.clone();
        let hash = || {
            let results = batch
                .into_par_iter()
                .map(|work| hash_file(vault_id, work, controller.clone(), workers))
                .collect::<Result<Vec<_>>>()?;
            if let Some(progress) = progress {
                for result in &results {
                    progress.advance(1, result.file.original_size)?;
                }
            }
            Ok::<Vec<HashedFile>, Error>(results)
        };
        if performance.hash_workers == 0 && !performance.adaptive_io {
            hash()
        } else {
            rayon::ThreadPoolBuilder::new()
                .num_threads(workers)
                .build()
                .map_err(|error| Error::Other(error.into()))?
                .install(hash)
        }
    };
    let mut hashed = reused;
    if performance.adaptive_io {
        let mut remaining = file_work.into_iter();
        loop {
            let batch: Vec<FileWork> = remaining.by_ref().take(32).collect();
            if batch.is_empty() {
                break;
            }
            let workers = io_controller
                .as_ref()
                .map_or(configured_workers, |controller| {
                    controller
                        .recommended_workers(crate::io_control::IoKind::Source, configured_workers)
                });
            let results = hash_batch(batch, workers)?;
            persist_fresh_evidence(evidence_catalog, evidence_root.as_deref(), &results)?;
            hashed.extend(results);
            #[cfg(test)]
            if TEST_STOP_AFTER_HASH_BATCHES.with(|remaining| match remaining.get() {
                Some(1) => {
                    remaining.set(Some(0));
                    true
                }
                Some(count) => {
                    remaining.set(Some(count - 1));
                    false
                }
                None => false,
            }) {
                return Err(Error::Other(anyhow::anyhow!(
                    "test stop after committed hash batch"
                )));
            }
        }
    } else {
        let results = hash_batch(file_work, configured_workers)?;
        persist_fresh_evidence(evidence_catalog, evidence_root.as_deref(), &results)?;
        hashed = results;
    }
    hashed.sort_by(|left, right| left.entry.path.cmp(&right.entry.path));
    let mut files = BTreeMap::new();
    let mut logical_files = 0_u64;
    let mut total_bytes = 0_u64;
    for result in hashed {
        logical_files = logical_files
            .checked_add(1)
            .ok_or_else(|| Error::Integrity("logical file count overflow".into()))?;
        total_bytes = total_bytes
            .checked_add(result.file.original_size)
            .ok_or_else(|| Error::Integrity("source size overflow".into()))?;
        files.entry(result.file.content_id).or_insert(result.file);
        entries.push(result.entry);
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(ScannedSource {
        entries,
        files,
        logical_files,
        total_bytes,
        skipped_files,
        skipped_bytes,
        reused_files: reused_count,
        hashed_files: fresh_work_count,
    })
}

struct FileWork {
    source_path: std::path::PathBuf,
    logical_path: String,
    metadata: FileMetadata,
    modified: Option<std::time::SystemTime>,
    signature: Option<crate::scan_evidence::SourceSignature>,
}

struct HashedFile {
    entry: LogicalEntry,
    file: ScannedFile,
    signature: Option<crate::scan_evidence::SourceSignature>,
    fresh: bool,
}

#[cfg(test)]
std::thread_local! {
    static TEST_STOP_AFTER_HASH_BATCHES: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

fn persist_fresh_evidence(
    catalog: Option<&Catalog>,
    source_root: Option<&Path>,
    results: &[HashedFile],
) -> Result<()> {
    let (Some(catalog), Some(source_root)) = (catalog, source_root) else {
        return Ok(());
    };
    if results.is_empty() {
        return Ok(());
    }
    let now = crate::storage::now_unix();
    catalog.in_transaction(|| {
        for result in results.iter().filter(|result| result.fresh) {
            crate::scan_evidence::store_evidence(
                catalog,
                source_root,
                &result.file.source_path,
                result.signature.as_ref().expect("fresh evidence signature"),
                &result.file,
                now,
            )?;
        }
        Ok(())
    })
}

fn hash_file(
    vault_id: Uuid,
    work: FileWork,
    io_controller: Option<std::sync::Arc<crate::io_control::IoController>>,
    workers: usize,
) -> Result<HashedFile> {
    let file = File::open(&work.source_path).map_err(|e| Error::io(&work.source_path, e))?;
    let (sha256, original_size) = if let Some(controller) = io_controller {
        let mut reader = crate::io_control::ControlledReader::new(
            file,
            controller,
            crate::io_control::IoKind::Source,
            workers,
        );
        hash_reader(&mut reader).map_err(|e| Error::io(&work.source_path, e))?
    } else {
        let mut file = file;
        hash_reader(&mut file).map_err(|e| Error::io(&work.source_path, e))?
    };
    let after =
        fs::symlink_metadata(&work.source_path).map_err(|e| Error::io(&work.source_path, e))?;
    if after.len() != original_size || after.modified().ok() != work.modified {
        return Err(Error::Integrity(format!(
            "source file changed while it was being hashed: {}",
            work.source_path.display()
        )));
    }
    if original_size > crate::model::MAX_S3_OBJECT_SIZE {
        return Err(Error::Unsupported(format!(
            "file exceeds the single-object recovery limit and requires a separate recovery strategy: {}",
            work.source_path.display()
        )));
    }
    let content_id = content_id_for(vault_id, &sha256, original_size);
    let entry = LogicalEntry::file(
        work.logical_path,
        work.metadata.clone(),
        sha256,
        original_size,
    );
    let file = ScannedFile {
        source_path: work.source_path,
        content_id,
        plaintext_sha256: sha256,
        original_size,
        metadata: work.metadata,
        xl_part: None,
    };
    Ok(HashedFile {
        entry,
        file,
        signature: work.signature,
        fresh: true,
    })
}

fn metadata_for(item: &walkdir::DirEntry) -> Result<FileMetadata> {
    let metadata = item.metadata().map_err(|error| {
        Error::io(
            item.path(),
            error
                .into_io_error()
                .unwrap_or_else(|| std::io::Error::other("metadata failed")),
        )
    })?;
    let modified = metadata.modified().ok();
    let modified_duration =
        modified.and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok());
    let symlink_target = if item.file_type().is_symlink() {
        Some(fs::read_link(item.path()).map_err(|e| Error::io(item.path(), e))?)
    } else {
        None
    };
    #[cfg(unix)]
    let (mode, uid, gid, modified_unix, modified_nanos, created_unix) = {
        use std::os::unix::fs::MetadataExt;
        (
            metadata.mode(),
            metadata.uid(),
            metadata.gid(),
            metadata.mtime(),
            metadata.mtime_nsec().max(0) as u32,
            Some(metadata.ctime()),
        )
    };
    #[cfg(not(unix))]
    let (mode, uid, gid, modified_unix, modified_nanos, created_unix) = (
        u32::from(metadata.permissions().readonly()) << 1,
        0,
        0,
        modified_duration.map_or(0, |value| value.as_secs() as i64),
        modified_duration.map_or(0, |value| value.subsec_nanos()),
        None,
    );
    let _ = modified_duration;
    Ok(FileMetadata {
        mode,
        uid,
        gid,
        modified_unix,
        modified_nanos,
        created_unix,
        symlink_target,
        extended_attributes: Vec::new(),
    })
}

pub async fn backup_path(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
) -> Result<BackupReport> {
    backup_path_inner(
        catalog, keys, storage, config, dataset_id, source, None, None,
    )
    .await
}

pub async fn backup_path_with_decider(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
    manifest_path: &Path,
) -> Result<BackupReport> {
    let decider = crate::decider::load_selection(manifest_path, None)?;
    let selection = crate::selection::Selection::from_decider(&decider);
    backup_path_with_selection(
        catalog, keys, storage, config, dataset_id, source, &selection,
    )
    .await
}

pub async fn backup_path_with_selection(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
    selection: &crate::selection::Selection,
) -> Result<BackupReport> {
    backup_path_inner(
        catalog,
        keys,
        storage,
        config,
        dataset_id,
        source,
        Some(selection),
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn backup_path_with_selection_and_progress(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
    selection: &crate::selection::Selection,
    progress: &crate::progress::ProgressReporter,
) -> Result<BackupReport> {
    let result = backup_path_inner(
        catalog,
        keys,
        storage,
        config,
        dataset_id,
        source,
        Some(selection),
        Some(progress),
    )
    .await;
    if let Err(error) = &result {
        progress.fail(error.code())?;
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn backup_path_inner(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
    selection: Option<&crate::selection::Selection>,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<BackupReport> {
    let resolved_config = config.for_dataset(catalog, dataset_id)?;
    let config = &resolved_config;
    if catalog.vault_id() != config.vault.id || keys.vault_id() != config.vault.id {
        return Err(Error::Configuration(
            "backup vault identity mismatch".into(),
        ));
    }
    if config.vault.protection_mode == ProtectionMode::Mirror
        && config.buckets.mirror_archive.is_none()
    {
        return Err(Error::Configuration(
            "mirror protection requires a separate mirror archive bucket".into(),
        ));
    }
    let expected_root_etag = crate::recovery::catalog_root_etag(
        storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await?;
    let checkpoint = crate::checkpoint::create_or_resume_scan_with_progress(
        catalog,
        config,
        dataset_id,
        source,
        selection,
        expected_root_etag.clone(),
        progress,
    )
    .await?;
    let job = checkpoint.job;
    if job.dataset_id != dataset_id {
        return Err(Error::Integrity(
            "checkpoint job belongs to a different dataset".into(),
        ));
    }
    let scanned = checkpoint.scanned;
    if let Some(progress) = progress {
        progress.scan_completed(
            job.fingerprint.clone(),
            scanned.logical_files,
            scanned.total_bytes,
        )?;
        progress.start_stage("pack")?;
    }
    let prepared = crate::checkpoint::prepare_snapshot_for_job(catalog, &job)?;
    let scan_completed_unix = crate::storage::now_unix();
    crate::cli::status_event("scan-complete", crate::model::Durability::BackupPending);
    let namespace = catalog.list_namespace(prepared.root_directory_id, MAX_PATH_DEPTH)?;
    let required_files: Vec<ScannedFile> = prepared
        .required_contents
        .iter()
        .map(|content| {
            scanned
                .files
                .get(&content.content_id)
                .cloned()
                .ok_or_else(|| Error::Integrity("required content is missing from the scan".into()))
        })
        .collect::<Result<_>>()?;
    let xl_plan = crate::xl::plan_groups(&required_files, config)?;
    let groups = xl_plan.groups;
    let xl_manifests = xl_plan.manifests;
    let xl_part_files = xl_plan.part_files;
    let xl_files_split = xl_plan.files_split;

    let pack_io_controller = crate::io_control::IoController::from_performance(
        &config.performance,
        config.network.rate_limit_bytes_per_second,
    )?;
    let shared_spools =
        crate::spool::build_shared_spools(&required_files, config, pack_io_controller.clone())?;
    let mut cache_upload_volume = 0_u64;
    if config.cache.hot_cache_enabled {
        if let Some(progress) = progress {
            progress.start_stage("hot-cache")?;
            progress.set_totals(
                Some(prepared.required_contents.len() as u64),
                Some(required_files.iter().map(|file| file.original_size).sum()),
            )?;
        }
        use futures::{StreamExt, TryStreamExt};
        let uploads =
            futures::stream::iter(prepared.required_contents.iter().map(|content| async {
                let file = scanned.files.get(&content.content_id).ok_or_else(|| {
                    Error::Integrity("staged content is missing from the scan".into())
                })?;
                crate::cache::stage_hot_file_with_spool(
                    &config.cache,
                    Arc::new(keys.clone()),
                    storage,
                    &config.buckets.cache,
                    &config.buckets.cache_prefix,
                    file.content_id,
                    file.plaintext_sha256,
                    file.original_size,
                    &file.source_path,
                    config.cache.pin_new_content,
                    shared_spools.get(&file.content_id).map(Arc::as_ref),
                    config.packing.compression_level,
                )
                .await
            }))
            .buffer_unordered(config.performance.hot_upload_concurrency)
            .try_collect::<Vec<_>>()
            .await?;
        for size in uploads.into_iter().flatten() {
            cache_upload_volume = cache_upload_volume.saturating_add(size);
            if let Some(progress) = progress {
                progress.advance(1, size)?;
            }
        }
    }

    fs::create_dir_all(&config.encryption.scratch_directory)
        .map_err(|e| Error::io(&config.encryption.scratch_directory, e))?;
    let mut physical_data_written = 0_u64;
    let mut compressed_new_bytes = 0_u64;
    let mut plaintext_new_bytes = 0_u64;
    let mut new_packs = 0_u64;
    let mut dictionary_compressed_files = 0_u64;
    if let Some(progress) = progress {
        progress.start_stage("archive-upload")?;
        progress.set_totals(
            Some(groups.len() as u64),
            Some(
                groups
                    .iter()
                    .flat_map(|group| group.iter().map(|file| file.original_size))
                    .sum(),
            ),
        )?;
    }
    let pending_packs = upload_packs_concurrently(
        catalog,
        dataset_id,
        prepared.snapshot_id,
        groups,
        keys,
        storage,
        config,
        &shared_spools,
        pack_io_controller.clone(),
        &xl_manifests,
        &namespace,
        Some(&job),
        progress,
    )
    .await?;
    for pending in pending_packs {
        plaintext_new_bytes = plaintext_new_bytes.saturating_add(
            pending
                .group
                .iter()
                .map(|file| file.original_size)
                .sum::<u64>(),
        );
        physical_data_written = physical_data_written.saturating_add(pending.built.file_size);
        compressed_new_bytes =
            compressed_new_bytes.saturating_add(pending.built.index.total_compressed_bytes);
        dictionary_compressed_files += pending
            .built
            .index
            .records
            .iter()
            .filter(|record| {
                record.compression_algorithm == crate::model::CompressionAlgorithm::ZstdDictionary
            })
            .count() as u64;
        new_packs = new_packs.saturating_add(1);
        commit_pending_pack(catalog, pending, dataset_id, config, Some(&job))?;
    }

    let packs_verified_unix = crate::storage::now_unix();
    crate::cli::status_event("packs-verified", crate::model::Durability::BackupPending);
    let published = crate::recovery::publish_catalog(
        catalog,
        keys,
        storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
        prepared.snapshot_id,
        config.packing.compression_level,
        expected_root_etag,
    )
    .await?;
    let snapshot = catalog.complete_snapshot(prepared.snapshot_id)?;
    catalog.record_generation_id(
        published.generation_id,
        Some(&published.object.bucket),
        Some(&published.object.key),
        &published.checksum,
    )?;
    crate::checkpoint::complete_job(catalog, job.job_id)?;
    for path in xl_part_files {
        let _ = fs::remove_file(path);
    }
    let catalog_published_unix = crate::storage::now_unix();
    crate::cli::status_event(
        "catalog-published",
        crate::model::Durability::ArchivedAndVerified,
    );
    let unique_contents = catalog
        .snapshot_content_ids(prepared.root_directory_id)?
        .len() as u64;
    if let Some(progress) = progress {
        progress.complete()?;
    }
    Ok(BackupReport {
        snapshot_id: snapshot.snapshot_id,
        durability: crate::model::Durability::ArchivedAndVerified,
        stage_timestamps: crate::model::StageTimestamps {
            scan_completed_unix: Some(scan_completed_unix),
            packs_verified_unix: Some(packs_verified_unix),
            catalog_published_unix: Some(catalog_published_unix),
        },
        original_total_bytes: scanned.total_bytes,
        logical_files: scanned.logical_files,
        unique_contents,
        duplicate_files_eliminated: scanned.logical_files.saturating_sub(unique_contents),
        physical_data_written,
        plaintext_new_bytes,
        compression_savings_bytes: plaintext_new_bytes.saturating_sub(compressed_new_bytes),
        new_packs,
        reused_content_references: scanned
            .logical_files
            .saturating_sub(prepared.required_contents.len() as u64),
        pack_overhead_bytes: physical_data_written.saturating_sub(compressed_new_bytes),
        cache_upload_volume,
        skipped_files: scanned.skipped_files,
        skipped_bytes: scanned.skipped_bytes,
        dictionary_compressed_files,
        shared_compression_files: shared_spools.len() as u64,
        scan_reused_files: scanned.reused_files,
        xl_files_split,
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingArchivePack {
    sequence: usize,
    group: Vec<ScannedFile>,
    built: crate::pack::BuiltPack,
    archive_ref: ObjectRef,
    capsule_id: Uuid,
    capsule_ref: ObjectRef,
    capsule_checksum: [u8; 32],
    verified_replica: Option<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
async fn upload_packs_concurrently(
    catalog: &Catalog,
    dataset_id: Uuid,
    source_snapshot_id: Uuid,
    groups: Vec<Vec<ScannedFile>>,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    shared_spools: &BTreeMap<Uuid, Arc<crate::spool::CompressionSpool>>,
    pack_io_controller: Option<Arc<crate::io_control::IoController>>,
    xl_manifests: &BTreeMap<Uuid, crate::pack::XlPackManifest>,
    namespace: &[NamespaceEntry],
    job: Option<&crate::checkpoint::BackupJob>,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<Vec<PendingArchivePack>> {
    use futures::{StreamExt, TryStreamExt};
    let checkpoints = match job {
        Some(job) => crate::checkpoint::load_pack_checkpoints(catalog, job.job_id)?,
        None => BTreeMap::new(),
    };
    let mut pending = Vec::new();
    let mut to_build = Vec::new();
    for (sequence, group) in groups.into_iter().enumerate() {
        match checkpoints.get(&sequence) {
            Some(checkpoint) if checkpoint.state == "committed" => {
                if let Some(progress) = progress {
                    let built: crate::pack::BuiltPack = serde_json::from_str(
                        checkpoint.built_json.as_deref().ok_or_else(|| {
                            Error::Integrity(
                                "committed pack checkpoint is missing its build".into(),
                            )
                        })?,
                    )?;
                    progress.advance(1, built.file_size)?;
                }
                continue;
            }
            Some(checkpoint) if checkpoint.state == "uploaded" => {
                let json = checkpoint.pending_json.as_ref().ok_or_else(|| {
                    Error::Integrity("uploaded pack checkpoint is missing metadata".into())
                })?;
                let uploaded: PendingArchivePack = serde_json::from_str(json)?;
                if let Some(progress) = progress {
                    progress.advance(1, uploaded.built.file_size)?;
                }
                commit_pending_pack(catalog, uploaded, dataset_id, config, job)?;
            }
            Some(checkpoint) if checkpoint.state == "planned" => {
                let json = checkpoint.built_json.as_ref().ok_or_else(|| {
                    Error::Integrity("planned pack checkpoint is missing its build".into())
                })?;
                let built: crate::pack::BuiltPack = serde_json::from_str(json)?;
                if built.path.exists() {
                    let uploaded = prepare_archive_pack(
                        sequence,
                        source_snapshot_id,
                        group,
                        built,
                        keys,
                        storage,
                        config,
                        namespace,
                    )
                    .await?;
                    if let Some(job) = job {
                        crate::checkpoint::save_uploaded_pack(
                            catalog,
                            job.job_id,
                            sequence,
                            uploaded.built.index.pack_id,
                            &serde_json::to_string(&uploaded)?,
                        )?;
                    }
                    if let Some(progress) = progress {
                        progress.advance(1, uploaded.built.file_size)?;
                    }
                    pending.push(uploaded);
                } else {
                    to_build.push((sequence, group));
                }
            }
            _ => to_build.push((sequence, group)),
        }
    }
    let sequences: Vec<usize> = to_build.iter().map(|(sequence, _)| *sequence).collect();
    let build = build_packs(
        to_build.into_iter().map(|(_, group)| group).collect(),
        keys,
        config,
        shared_spools,
        pack_io_controller.clone(),
        xl_manifests,
    )?;
    let build: Vec<(usize, (Vec<ScannedFile>, crate::pack::BuiltPack))> =
        sequences.into_iter().zip(build).collect();
    let prepare = |sequence, group, built| async move {
        if let Some(job) = job {
            crate::checkpoint::save_planned_pack(catalog, job.job_id, sequence, &built)?;
        }
        let uploaded = prepare_archive_pack(
            sequence,
            source_snapshot_id,
            group,
            built,
            keys,
            storage,
            config,
            namespace,
        )
        .await?;
        if let Some(job) = job {
            crate::checkpoint::save_uploaded_pack(
                catalog,
                job.job_id,
                sequence,
                uploaded.built.index.pack_id,
                &serde_json::to_string(&uploaded)?,
            )?;
        }
        if let Some(progress) = progress {
            progress.advance(1, uploaded.built.file_size)?;
        }
        Ok::<PendingArchivePack, Error>(uploaded)
    };
    if config.performance.archive_upload_concurrency == 1 {
        for (sequence, (group, built)) in build {
            pending.push(prepare(sequence, group, built).await?);
        }
    } else {
        let uploaded = futures::stream::iter(
            build
                .into_iter()
                .map(|(sequence, (group, built))| prepare(sequence, group, built)),
        )
        .buffer_unordered(config.performance.archive_upload_concurrency)
        .try_collect::<Vec<_>>()
        .await?;
        pending.extend(uploaded);
    }
    pending.sort_by_key(|pack| pack.sequence);
    Ok(pending)
}

#[allow(clippy::too_many_arguments)]
async fn prepare_archive_pack(
    sequence: usize,
    source_snapshot_id: Uuid,
    group: Vec<ScannedFile>,
    built: crate::pack::BuiltPack,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    namespace: &[NamespaceEntry],
) -> Result<PendingArchivePack> {
    let object_checksum = file_checksum_b64(&built.path)?;
    let archive_ref = ObjectRef::new(
        config.buckets.archive.clone(),
        format!(
            "{}/{}.gcp",
            config.buckets.archive_prefix, built.index.pack_id
        ),
    );
    let metadata = opaque_pack_metadata(&built.index.pack_id, &built.full_pack_checksum);
    let capsule_id = Uuid::new_v4();
    let multipart_plan = crate::storage::plan_upload(
        built.file_size,
        config.network.multipart_threshold,
        config.network.multipart_part_size,
    )?;
    let multipart_manifest = crate::storage::MultipartManifest::new(
        built.file_size,
        &multipart_plan,
        built.full_pack_checksum,
        capsule_id,
        source_snapshot_id,
    );
    let options = PutOptions::immutable(config.vault.storage_class, metadata)
        .with_multipart(
            config.network.multipart_threshold,
            config.network.multipart_part_size,
        )
        .with_multipart_manifest(multipart_manifest);
    match storage.put_file(&archive_ref, &built.path, &options).await {
        Ok(_) => {}
        Err(error) if crate::storage::is_precondition_failed(&error) => {}
        Err(error) => return Err(error),
    }
    verify_upload(storage, &archive_ref, built.file_size, &object_checksum).await?;
    let mut capsule_replicas = Vec::new();
    let mut verified_replica = None;
    if config.vault.protection_mode == ProtectionMode::Mirror {
        let mirror_bucket = config
            .buckets
            .mirror_archive
            .as_ref()
            .ok_or_else(|| Error::Configuration("mirror bucket is not configured".into()))?;
        let replica_ref = ObjectRef::new(
            mirror_bucket.clone(),
            format!("replicas/{}.gpk", built.index.pack_id),
        );
        match storage.put_file(&replica_ref, &built.path, &options).await {
            Ok(_) => {}
            Err(error) if crate::storage::is_precondition_failed(&error) => {}
            Err(error) => return Err(error),
        }
        verify_upload(storage, &replica_ref, built.file_size, &object_checksum).await?;
        verified_replica = Some((mirror_bucket.clone(), replica_ref.key.clone()));
        capsule_replicas.push(CapsuleReplica {
            object: replica_ref,
            storage_class: config.vault.storage_class,
            verified: true,
        });
    }
    let pack_contents: BTreeSet<Uuid> = built
        .index
        .records
        .iter()
        .map(|record| record.content_id)
        .collect();
    let aliases: Vec<NamespaceEntry> = namespace
        .iter()
        .filter(|entry| {
            entry
                .content_id
                .is_some_and(|id| pack_contents.contains(&id))
        })
        .cloned()
        .collect();
    let capsule_ref = ObjectRef::new(
        config.buckets.catalog.clone(),
        format!(
            "{}/capsules/{capsule_id}.gpc",
            config.buckets.catalog_prefix
        ),
    );
    let sealed = seal_capsule(
        &built.index,
        &CapsuleSpec {
            capsule_id,
            object: archive_ref.clone(),
            storage_class: config.vault.storage_class,
            protection_mode: config.vault.protection_mode,
            pack_file_size: built.file_size,
            pack_checksum: built.full_pack_checksum,
            aliases,
            replicas: capsule_replicas,
        },
        keys,
        config.packing.compression_level,
    )?;
    storage
        .put_bytes(
            &capsule_ref,
            &sealed.bytes,
            &PutOptions::new()
                .with_if_none_match(true)
                .with_metadata(opaque_capsule_metadata(capsule_id, built.index.pack_id)),
        )
        .await?;
    verify_upload(
        storage,
        &capsule_ref,
        sealed.bytes.len() as u64,
        &checksum_b64(&sealed.checksum),
    )
    .await?;
    Ok(PendingArchivePack {
        sequence,
        group,
        built,
        archive_ref,
        capsule_id,
        capsule_ref,
        capsule_checksum: sealed.checksum,
        verified_replica,
    })
}

fn commit_pending_pack(
    catalog: &Catalog,
    pending: PendingArchivePack,
    dataset_id: Uuid,
    config: &Config,
    job: Option<&crate::checkpoint::BackupJob>,
) -> Result<()> {
    if let Ok(existing) = catalog.get_pack(pending.built.index.pack_id) {
        if existing.pack_checksum != pending.built.full_pack_checksum {
            return Err(Error::Integrity(
                "existing pack identity differs from the checkpoint".into(),
            ));
        }
        if catalog.get_capsule(pending.built.index.pack_id)?.is_none() {
            return Err(Error::NotArchived(
                "existing pack has no recovery capsule".into(),
            ));
        }
        if let Some(job) = job {
            crate::checkpoint::save_committed_pack(catalog, job.job_id, pending.sequence)?;
        }
        let _ = fs::remove_file(&pending.built.path);
        return Ok(());
    }
    let mut insert = PackInsert::verified(
        &pending.archive_ref.bucket,
        &pending.archive_ref.key,
        config.vault.storage_class,
        config.vault.protection_mode,
    );
    insert.dataset_id = Some(dataset_id);
    insert.pack_file_size = Some(pending.built.file_size);
    insert.full_pack_checksum = Some(pending.built.full_pack_checksum);
    insert.capsule = Some(crate::catalog::CapsuleInput {
        capsule_id: pending.capsule_id,
        bucket: pending.capsule_ref.bucket,
        object_key: pending.capsule_ref.key,
        checksum: pending.capsule_checksum,
    });
    catalog.insert_pack(&pending.built.index, &insert)?;
    if let Some((bucket, key)) = pending.verified_replica {
        catalog.register_replica(
            pending.built.index.pack_id,
            &bucket,
            &key,
            config.vault.storage_class,
            PackState::Verified,
        )?;
    }
    fs::remove_file(&pending.built.path).map_err(|e| Error::io(&pending.built.path, e))?;
    if let Some(job) = job {
        crate::checkpoint::save_committed_pack(catalog, job.job_id, pending.sequence)?;
    }
    Ok(())
}

fn build_packs(
    groups: Vec<Vec<ScannedFile>>,
    keys: &Keyring,
    config: &Config,
    shared_spools: &BTreeMap<Uuid, Arc<crate::spool::CompressionSpool>>,
    io_controller: Option<Arc<crate::io_control::IoController>>,
    xl_manifests: &BTreeMap<Uuid, crate::pack::XlPackManifest>,
) -> Result<Vec<(Vec<ScannedFile>, crate::pack::BuiltPack)>> {
    use rayon::prelude::*;
    let build = |group: Vec<ScannedFile>| {
        let inputs: Vec<PackBuildInput> = group
            .iter()
            .map(|file| PackBuildInput {
                source_path: file.source_path.clone(),
                content_id: file.content_id,
                plaintext_sha256: file.plaintext_sha256,
                original_size: file.original_size,
                metadata: file.metadata.clone(),
                xl_part: file.xl_part.clone(),
            })
            .collect();
        let staging_path = config
            .encryption
            .scratch_directory
            .join(format!("staging-{}.gpk", Uuid::new_v4()));
        let built = crate::pack::build_pack_with_dictionary_and_spools(
            &staging_path,
            &inputs,
            keys,
            config.packing.compression_level,
            config.packing.compression_frame_size,
            config.packing.dictionary_enabled,
            shared_spools,
            io_controller.clone(),
            config.performance.pack_workers.max(1),
            crate::pack::PackMetadataOptions::from_config(config),
            xl_manifests,
        )?;
        if built.file_size > config.packing.max_pack_size {
            return Err(Error::UnsafeOperation(format!(
                "constructed pack {} exceeds configured maximum size",
                built.index.pack_id
            )));
        }
        verify_pack(&built.path, keys)?;
        Ok((group, built))
    };
    if config.performance.pack_workers == 1 {
        return groups.into_iter().map(build).collect();
    }
    rayon::ThreadPoolBuilder::new()
        .num_threads(config.performance.pack_workers)
        .build()
        .map_err(|error| Error::Other(error.into()))?
        .install(|| groups.into_par_iter().map(build).collect())
}

fn opaque_pack_metadata(pack_id: &Uuid, checksum: &[u8; 32]) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("gp-format".into(), "1".into()),
        ("gp-pack-id".into(), pack_id.to_string()),
        ("gp-checksum".into(), hex::encode(checksum)),
        ("gp-encryption".into(), "1".into()),
    ])
}

fn opaque_capsule_metadata(capsule_id: Uuid, pack_id: Uuid) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("gp-format".into(), "1".into()),
        ("gp-capsule-id".into(), capsule_id.to_string()),
        ("gp-pack-id".into(), pack_id.to_string()),
        ("gp-encryption".into(), "1".into()),
    ])
}

async fn verify_upload(
    storage: &dyn ObjectStorage,
    object: &ObjectRef,
    size: u64,
    expected_checksum: &str,
) -> Result<()> {
    let head = storage.head(object).await?;
    if head.size != size {
        return Err(Error::Integrity(format!(
            "uploaded object size mismatch for pack metadata: expected {size}, got {}",
            head.size
        )));
    }
    if let Some(remote) = head.checksum_sha256
        && !remote.contains('-')
        && remote != expected_checksum
    {
        return Err(Error::Integrity(
            "uploaded object SHA-256 does not match the local file".into(),
        ));
    }
    Ok(())
}

fn file_checksum_b64(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|e| Error::io(path, e))?;
    let (digest, _) = hash_reader(&mut file).map_err(|e| Error::io(path, e))?;
    Ok(checksum_b64(&digest))
}

fn checksum_b64(digest: &[u8; 32]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_hash_batch_resumes_from_saved_evidence() {
        let root = tempfile::TempDir::new().unwrap();
        let source = root.path().join("source");
        fs::create_dir_all(&source).unwrap();
        for index in 0..70 {
            fs::write(
                source.join(format!("file-{index:02}")),
                format!("content-{index}"),
            )
            .unwrap();
        }
        let home = root.path().join("home");
        fs::create_dir_all(&home).unwrap();
        let vault_id = Uuid::new_v4();
        let catalog = Catalog::open(&home.join("catalog.db"), vault_id, &[91; 32]).unwrap();
        let performance = crate::config::PerformanceConfig {
            adaptive_io: true,
            hash_workers: 2,
            minimum_io_workers: 2,
            scan_reuse_enabled: true,
            scan_reuse_full_hash_seconds: 3600,
            ..crate::config::PerformanceConfig::default()
        };

        TEST_STOP_AFTER_HASH_BATCHES.with(|remaining| remaining.set(Some(1)));
        let interrupted = scan_source_with_performance_and_evidence(
            vault_id,
            &source,
            None,
            &performance,
            Some(&catalog),
        );
        TEST_STOP_AFTER_HASH_BATCHES.with(|remaining| remaining.set(None));
        assert!(interrupted.is_err());
        drop(catalog);
        let catalog = Catalog::open(&home.join("catalog.db"), vault_id, &[91; 32]).unwrap();

        let canonical_source = source.canonicalize().unwrap();
        let evidence = crate::scan_evidence::load_evidence(&catalog, &canonical_source).unwrap();
        assert_eq!(evidence.len(), 32);

        let resumed = scan_source_with_performance_and_evidence(
            vault_id,
            &source,
            None,
            &performance,
            Some(&catalog),
        )
        .unwrap();
        assert_eq!(resumed.reused_files, 32);
        assert_eq!(resumed.hashed_files, 38);
        assert_eq!(resumed.logical_files, 70);

        let completed = scan_source_with_performance_and_evidence(
            vault_id,
            &source,
            None,
            &performance,
            Some(&catalog),
        )
        .unwrap();
        assert_eq!(completed.reused_files, 70);
        assert_eq!(completed.hashed_files, 0);
    }
}
