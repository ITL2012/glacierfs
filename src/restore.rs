//! Pack-consolidated restore planning and verified complete-file recovery.

use crate::catalog::{Catalog, EntryKind, NamespaceEntry};
use crate::config::{ColdReadPolicy, RestoreConfig};
use crate::keys::Keyring;
use crate::model::{RecordLocation, StorageClass};
use crate::pack::{PackRecord, extract_record_range};
use crate::storage::{ObjectRef, ObjectStorage, RestoreStatus, RestoreTier, now_unix};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreFilePlan {
    pub entry: NamespaceEntry,
    pub content_id: Uuid,
    pub pack_id: Uuid,
    pub location: RecordLocation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePackPlan {
    pub pack_id: Uuid,
    pub object: ObjectRef,
    pub storage_class: StorageClass,
    pub full_pack_size: u64,
    pub records: Vec<PackRecord>,
    pub dictionary_records: Vec<PackRecord>,
    pub selected_replica_id: Option<Uuid>,
    pub restore_status: String,
    pub new_restore_request: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestorePlan {
    pub snapshot_id: Uuid,
    pub logical_files: u64,
    pub unique_contents: u64,
    pub unique_packs: u64,
    pub already_available_packs: u64,
    pub new_restore_requests: u64,
    pub total_full_pack_bytes: u64,
    pub bytes_requiring_restoration: u64,
    pub download_volume_bytes: u64,
    pub directories: Vec<NamespaceEntry>,
    pub symlinks: Vec<NamespaceEntry>,
    pub files: Vec<RestoreFilePlan>,
    pub packs: Vec<RestorePackPlan>,
    pub expected_time_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub snapshot_id: Uuid,
    pub files_restored: u64,
    pub directories_created: u64,
    pub symlinks_created: u64,
    pub unique_contents_downloaded: u64,
    pub packs_downloaded_from: u64,
    pub bytes_downloaded: u64,
    pub destinations: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub tier: RestoreTier,
    pub restored_copy_days: u32,
    pub cold_read_policy: ColdReadPolicy,
    pub poll_seconds: u64,
    pub maximum_wait_seconds: u64,
    pub scratch_directory: PathBuf,
}

impl RestoreOptions {
    pub fn from_config(config: &RestoreConfig, scratch_directory: PathBuf) -> Result<Self> {
        Ok(Self {
            tier: parse_tier(&config.tier)?,
            restored_copy_days: config.restored_copy_days,
            cold_read_policy: ColdReadPolicy::Wait,
            poll_seconds: config.poll_seconds,
            maximum_wait_seconds: config.maximum_wait_seconds,
            scratch_directory,
        })
    }
}

pub fn dictionary_dependencies(records: &[PackRecord]) -> Vec<PackRecord> {
    let ids: BTreeSet<Uuid> = records
        .iter()
        .filter_map(|record| record.dictionary_record_id)
        .collect();
    records
        .iter()
        .filter(|record| ids.contains(&record.record_id))
        .cloned()
        .collect()
}

pub fn read_dictionary_tail(path: &Path) -> Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let length = file
        .metadata()
        .map_err(|e| Error::io(path, e))?
        .len()
        .min(64 * 1024);
    file.seek(SeekFrom::End(-(length as i64)))
        .map_err(|e| Error::io(path, e))?;
    let mut bytes = vec![0_u8; length as usize];
    file.read_exact(&mut bytes)
        .map_err(|e| Error::io(path, e))?;
    Ok(bytes)
}

pub fn parse_tier(value: &str) -> Result<RestoreTier> {
    match value.to_ascii_lowercase().as_str() {
        "bulk" => Ok(RestoreTier::Bulk),
        "standard" => Ok(RestoreTier::Standard),
        "expedited" => Ok(RestoreTier::Expedited),
        _ => Err(Error::Configuration(format!(
            "unsupported Glacier restore tier {value:?}"
        ))),
    }
}

pub fn validate_retrieval_tier(storage_class: StorageClass, tier: RestoreTier) -> Result<()> {
    let valid = match storage_class {
        StorageClass::GlacierDeepArchive => {
            matches!(tier, RestoreTier::Bulk | RestoreTier::Standard)
        }
        StorageClass::GlacierFlexibleRetrieval => true,
        StorageClass::GlacierInstantRetrieval => false,
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Configuration(format!(
            "retrieval tier {} is not supported for {:?}",
            tier.s3_name(),
            storage_class
        )))
    }
}

pub async fn plan_restore(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    snapshot_id: Uuid,
    selection: Option<&str>,
) -> Result<RestorePlan> {
    let snapshot = catalog.get_snapshot(snapshot_id)?;
    if snapshot.status != crate::catalog::SnapshotStatus::Complete {
        return Err(Error::NotArchived(format!(
            "snapshot {snapshot_id} is not complete"
        )));
    }
    let namespace =
        catalog.list_namespace(snapshot.root_directory_id, crate::catalog::MAX_PATH_DEPTH)?;
    let selected: Vec<NamespaceEntry> = match selection {
        None => namespace,
        Some(path) => {
            crate::catalog::validate_logical_path(path)?;
            let Some(selected) = catalog.lookup_path(snapshot.root_directory_id, path)? else {
                return Err(Error::InvalidPath(PathBuf::from(path)));
            };
            if selected.kind == EntryKind::Directory {
                let prefix = format!("{path}/");
                namespace
                    .into_iter()
                    .filter(|entry| entry.path == path || entry.path.starts_with(&prefix))
                    .collect()
            } else {
                vec![selected]
            }
        }
    };
    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut symlinks = Vec::new();
    let mut unique_contents = BTreeSet::new();
    let mut records_by_pack: BTreeMap<Uuid, BTreeMap<Uuid, PackRecord>> = BTreeMap::new();
    for entry in selected {
        match entry.kind {
            EntryKind::Directory => directories.push(entry),
            EntryKind::Symlink => symlinks.push(entry),
            EntryKind::File => {
                let content_id = entry.content_id.ok_or_else(|| {
                    Error::Integrity("snapshot file has no content identifier".into())
                })?;
                let content = catalog.get_content(content_id)?;
                let location = content.location.ok_or_else(|| {
                    Error::NotArchived(format!("content {content_id} has no archive location"))
                })?;
                let record = catalog
                    .list_pack_records(location.pack_id)?
                    .into_iter()
                    .find(|record| record.record_id == location.record_id)
                    .ok_or_else(|| {
                        Error::Integrity(format!(
                            "record {} is absent from pack {}",
                            location.record_id, location.pack_id
                        ))
                    })?;
                records_by_pack
                    .entry(location.pack_id)
                    .or_default()
                    .insert(record.record_id, record);
                unique_contents.insert(content_id);
                files.push(RestoreFilePlan {
                    entry,
                    content_id,
                    pack_id: location.pack_id,
                    location,
                });
            }
        }
    }
    let mut packs = Vec::new();
    let mut already_available = 0_u64;
    let mut new_requests = 0_u64;
    let mut bytes_requiring_restoration = 0_u64;
    for (pack_id, records) in records_by_pack {
        let pack = catalog.get_pack(pack_id)?;
        let primary = ObjectRef::new(&pack.bucket, &pack.object_key);
        let (object, selected_replica_id, status) = match storage.restore_status(&primary).await {
            Ok(status) => (primary, None, status),
            Err(error) if crate::storage::is_not_found(&error) => {
                let mut selected = None;
                for replica in catalog.list_replicas(pack_id)? {
                    if replica.status != crate::catalog::PackState::Verified {
                        continue;
                    }
                    let candidate = ObjectRef::new(&replica.bucket, &replica.object_key);
                    if let Ok(status) = storage.restore_status(&candidate).await {
                        selected = Some((candidate, Some(replica.replica_id), status));
                        break;
                    }
                }
                selected.ok_or(error)?
            }
            Err(error) => return Err(error),
        };
        let available = matches!(
            status,
            RestoreStatus::Available | RestoreStatus::NotRequired
        );
        let new_request = status == RestoreStatus::NotRequested;
        already_available += u64::from(available);
        new_requests += u64::from(new_request);
        if !available {
            bytes_requiring_restoration =
                bytes_requiring_restoration.saturating_add(pack.pack_file_size.unwrap_or(0));
        }
        packs.push(RestorePackPlan {
            pack_id,
            object,
            storage_class: pack.storage_class,
            full_pack_size: pack.pack_file_size.unwrap_or(0),
            dictionary_records: dictionary_dependencies(
                &records.values().cloned().collect::<Vec<_>>(),
            ),
            records: records.into_values().collect(),
            selected_replica_id,
            restore_status: status.as_str().into(),
            new_restore_request: new_request,
        });
    }
    let total_full_pack_bytes = packs.iter().map(|pack| pack.full_pack_size).sum();
    let download_volume_bytes = packs
        .iter()
        .flat_map(|pack| &pack.records)
        .map(|record| record.record_length)
        .sum();
    Ok(RestorePlan {
        snapshot_id,
        logical_files: files.len() as u64,
        unique_contents: unique_contents.len() as u64,
        unique_packs: packs.len() as u64,
        already_available_packs: already_available,
        new_restore_requests: new_requests,
        total_full_pack_bytes,
        bytes_requiring_restoration,
        download_volume_bytes,
        directories,
        symlinks,
        files,
        packs,
        expected_time_seconds: None,
    })
}

pub async fn execute_restore(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    plan: &RestorePlan,
    destination: &Path,
    options: &RestoreOptions,
) -> Result<RestoreReport> {
    if options.restored_copy_days == 0 {
        return Err(Error::Configuration(
            "restored-copy duration must be at least one day".into(),
        ));
    }
    fs::create_dir_all(&options.scratch_directory)
        .map_err(|e| Error::io(&options.scratch_directory, e))?;
    let destination_root = prepare_destination_root(destination)?;
    let mut report = RestoreReport {
        snapshot_id: plan.snapshot_id,
        files_restored: 0,
        directories_created: 0,
        symlinks_created: 0,
        unique_contents_downloaded: 0,
        packs_downloaded_from: 0,
        bytes_downloaded: 0,
        destinations: Vec::new(),
    };
    let mut directories = plan.directories.clone();
    directories.sort_by_key(|entry| entry.path.matches('/').count());
    for entry in directories {
        let path = destination_path(&destination_root, &entry.path)?;
        if path.symlink_metadata().is_ok() {
            return Err(Error::UnsafeOperation(format!(
                "refusing to overwrite existing directory {}",
                path.display()
            )));
        }
        fs::create_dir(&path).map_err(|e| Error::io(&path, e))?;
        apply_metadata(&path, &entry.metadata)?;
        report.directories_created += 1;
    }

    for pack in &plan.packs {
        ensure_pack_available(catalog, storage, pack, options).await?;
        let scratch = tempfile::Builder::new()
            .prefix("gpk-restore")
            .tempdir_in(&options.scratch_directory)
            .map_err(Error::IoDirect)?;
        let selected: Vec<&RestoreFilePlan> = plan
            .files
            .iter()
            .filter(|file| file.pack_id == pack.pack_id)
            .collect();
        let mut extracted: BTreeMap<Uuid, PathBuf> = BTreeMap::new();
        let mut dictionaries: BTreeMap<Uuid, Vec<u8>> = BTreeMap::new();
        for base in &pack.dictionary_records {
            let range_path = scratch
                .path()
                .join(format!("dictionary-{}.record", base.record_id));
            storage
                .get_range(
                    &pack.object,
                    base.record_offset,
                    base.record_length,
                    &range_path,
                )
                .await?;
            let mut local_base = base.clone();
            local_base.record_offset = 0;
            let plaintext_path = scratch
                .path()
                .join(format!("dictionary-{}.plain", base.record_id));
            crate::pack::extract_record_range(&range_path, keys, &local_base, &plaintext_path)?;
            dictionaries.insert(base.record_id, read_dictionary_tail(&plaintext_path)?);
            report.bytes_downloaded = report.bytes_downloaded.saturating_add(base.record_length);
        }
        for file in selected {
            let record = pack
                .records
                .iter()
                .find(|record| record.record_id == file.location.record_id)
                .ok_or_else(|| Error::Integrity("restore record missing from pack plan".into()))?;
            if let std::collections::btree_map::Entry::Vacant(entry) =
                extracted.entry(file.content_id)
            {
                let range_path = scratch.path().join(format!("{}.record", Uuid::new_v4()));
                storage
                    .get_range(
                        &pack.object,
                        file.location.record_offset,
                        file.location.record_length,
                        &range_path,
                    )
                    .await?;
                let mut local_record = record.clone();
                local_record.record_offset = 0;
                let plaintext_path = scratch.path().join(format!("{}.plain", Uuid::new_v4()));
                if let Some(dictionary_id) = record.dictionary_record_id {
                    let dictionary = dictionaries.get(&dictionary_id).ok_or_else(|| {
                        Error::Integrity("restore dictionary dependency was not downloaded".into())
                    })?;
                    crate::pack::extract_record_range_with_dictionary(
                        &range_path,
                        keys,
                        &local_record,
                        &plaintext_path,
                        dictionary,
                    )?;
                } else {
                    extract_record_range(&range_path, keys, &local_record, &plaintext_path)?;
                }
                entry.insert(plaintext_path);
                report.bytes_downloaded = report
                    .bytes_downloaded
                    .saturating_add(file.location.record_length);
                report.unique_contents_downloaded += 1;
            }
            let plaintext = &extracted[&file.content_id];
            let destination = destination_path(&destination_root, &file.entry.path)?;
            copy_verified(plaintext, &destination, record)?;
            apply_metadata(&destination, &file.entry.metadata)?;
            report.files_restored += 1;
            report.destinations.push(destination);
        }
        report.packs_downloaded_from += 1;
    }

    for entry in &plan.symlinks {
        let destination = destination_path(&destination_root, &entry.path)?;
        let target = entry
            .metadata
            .symlink_target
            .as_ref()
            .ok_or_else(|| Error::Integrity("snapshot symlink has no target".into()))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, &destination).map_err(|e| Error::io(&destination, e))?;
        #[cfg(not(unix))]
        return Err(Error::Unsupported(
            "symlink restoration is not implemented on this platform".into(),
        ));
        report.symlinks_created += 1;
        report.destinations.push(destination);
    }
    Ok(report)
}

pub async fn prefetch_restores(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    plan: &RestorePlan,
    options: &RestoreOptions,
) -> Result<u64> {
    let mut count = 0_u64;
    for pack in &plan.packs {
        ensure_pack_available(catalog, storage, pack, options).await?;
        count += 1;
    }
    Ok(count)
}

async fn ensure_pack_available(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    pack: &RestorePackPlan,
    options: &RestoreOptions,
) -> Result<()> {
    if pack.storage_class == StorageClass::GlacierInstantRetrieval {
        return Ok(());
    }
    validate_retrieval_tier(pack.storage_class, options.tier)?;
    let mut status = storage.restore_status(&pack.object).await?;
    if status == RestoreStatus::NotRequested {
        if options.cold_read_policy == ColdReadPolicy::FailFast {
            return Err(Error::RestorePending(pack.pack_id));
        }
        let job = catalog.create_restore_job(
            pack.pack_id,
            &pack.object.bucket,
            &pack.object.key,
            options.tier.s3_name(),
            options.restored_copy_days,
        )?;
        if let Err(error) = storage
            .restore(&pack.object, options.tier, options.restored_copy_days)
            .await
        {
            catalog.update_restore_job(job, "failed", None)?;
            return Err(error);
        }
        catalog.update_restore_job(job, "in-progress", None)?;
        status = storage.restore_status(&pack.object).await?;
    }
    let started = std::time::Instant::now();
    loop {
        match status {
            RestoreStatus::Available | RestoreStatus::NotRequired => return Ok(()),
            RestoreStatus::Pending => {
                if options.cold_read_policy != ColdReadPolicy::Wait {
                    return Err(Error::RestorePending(pack.pack_id));
                }
                if started.elapsed() >= Duration::from_secs(options.maximum_wait_seconds) {
                    return Err(Error::RestorePending(pack.pack_id));
                }
                tokio::time::sleep(Duration::from_secs(options.poll_seconds.max(1))).await;
                status = storage.restore_status(&pack.object).await?;
                if status == RestoreStatus::Available
                    && let Some(job) = catalog
                        .list_restore_jobs(Some("in-progress"))?
                        .into_iter()
                        .find(|job| job.pack_id == pack.pack_id)
                {
                    catalog.update_restore_job(
                        job.restore_id,
                        "available",
                        Some(now_unix().saturating_add(
                            i64::from(options.restored_copy_days).saturating_mul(86_400),
                        )),
                    )?;
                }
            }
            RestoreStatus::NotRequested => {
                return Err(Error::RestorePending(pack.pack_id));
            }
        }
    }
}

fn prepare_destination_root(destination: &Path) -> Result<PathBuf> {
    if let Ok(metadata) = fs::symlink_metadata(destination) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::UnsafeOperation(
                "restore destination must be a real directory, not a symlink".into(),
            ));
        }
    } else {
        fs::create_dir_all(destination).map_err(|e| Error::io(destination, e))?;
    }
    destination
        .canonicalize()
        .map_err(|e| Error::io(destination, e))
}

fn destination_path(root: &Path, logical: &str) -> Result<PathBuf> {
    let components = crate::catalog::validate_logical_path(logical)?;
    let mut current = root.to_path_buf();
    for component in components.iter().take(components.len().saturating_sub(1)) {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(Error::UnsafeOperation(format!(
                    "restore parent is not a real directory: {}",
                    current.display()
                )));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| Error::io(&current, e))?;
            }
            Err(error) => return Err(Error::io(&current, error)),
        }
    }
    let destination = root.join(components.join("/"));
    if fs::symlink_metadata(&destination).is_ok() {
        return Err(Error::UnsafeOperation(format!(
            "refusing to overwrite existing restore path {}",
            destination.display()
        )));
    }
    Ok(destination)
}

fn copy_verified(source: &Path, destination: &Path, record: &PackRecord) -> Result<()> {
    let mut input = fs::File::open(source).map_err(|e| Error::io(source, e))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|e| Error::io(destination, e))?;
    let copied = std::io::copy(&mut input, &mut output).map_err(|e| Error::io(destination, e))?;
    output.sync_all().map_err(|e| Error::io(destination, e))?;
    drop(output);
    if copied != record.original_size {
        let _ = fs::remove_file(destination);
        return Err(Error::Integrity("restored file size mismatch".into()));
    }
    let mut file = fs::File::open(destination).map_err(|e| Error::io(destination, e))?;
    let (digest, size) =
        crate::crypto::hash_reader(&mut file).map_err(|e| Error::io(destination, e))?;
    if size != record.original_size || digest != record.plaintext_sha256 {
        let _ = fs::remove_file(destination);
        return Err(Error::Integrity("restored file hash mismatch".into()));
    }
    Ok(())
}

fn apply_metadata(path: &Path, metadata: &crate::model::FileMetadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(metadata.mode & 0o7777))
            .map_err(|e| Error::io(path, e))?;
    }
    let modified =
        filetime::FileTime::from_unix_time(metadata.modified_unix, metadata.modified_nanos);
    filetime::set_file_mtime(path, modified).map_err(|e| Error::io(path, e))?;
    Ok(())
}
