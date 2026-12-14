//! Pack-consolidated restore planning and verified complete-file recovery.

use crate::catalog::{Catalog, EntryKind, NamespaceEntry};
use crate::config::{ColdReadPolicy, Config, RestoreConfig};
use crate::keys::Keyring;
use crate::model::{CompressionAlgorithm, EncryptionAlgorithm, RecordLocation, StorageClass};
use crate::pack::{PackRecord, extract_record_range};
use crate::storage::{BackendKind, ObjectRef, ObjectStorage, RestoreStatus, RestoreTier, now_unix};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct XlRestorePart {
    pub location: RecordLocation,
    pub part_index: u32,
    pub part_count: u32,
    pub part_offset: u64,
    pub part_length: u64,
    pub part_sha256: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreFilePlan {
    pub entry: NamespaceEntry,
    pub content_id: Uuid,
    pub pack_id: Uuid,
    pub location: RecordLocation,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xl_parts: Vec<XlRestorePart>,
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
    pub record_bytes_downloaded: u64,
    pub downloaded_gap_bytes: u64,
    pub range_requests: u64,
    pub coalesced_range_requests: u64,
    #[serde(with = "crate::path_encoding::pathbuf_vec_serde")]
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
    pub coalesce_gap_bytes: u64,
    pub coalesce_max_bytes: u64,
}

impl RestoreOptions {
    pub fn from_config(config: &RestoreConfig, scratch_directory: PathBuf) -> Result<Self> {
        Ok(Self {
            tier: parse_tier(&config.tier)?,
            restored_copy_days: config.restored_copy_days,
            cold_read_policy: config.cold_read_policy.unwrap_or(ColdReadPolicy::Wait),
            poll_seconds: config.poll_seconds,
            maximum_wait_seconds: config.maximum_wait_seconds,
            scratch_directory,
            coalesce_gap_bytes: config.coalesce_gap_bytes,
            coalesce_max_bytes: config.coalesce_max_bytes,
        })
    }
}

pub(crate) fn maintenance_restore_options(
    backend: BackendKind,
    config: &Config,
) -> Result<RestoreOptions> {
    let mut options =
        RestoreOptions::from_config(&config.restore, config.encryption.scratch_directory.clone())?;
    if backend != BackendKind::Local {
        options.cold_read_policy = ColdReadPolicy::FailFast;
    }
    Ok(options)
}

pub fn dictionary_dependencies(records: &[PackRecord]) -> Vec<PackRecord> {
    dictionary_dependencies_from(records, records)
}

fn dictionary_dependencies_from(
    selected_records: &[PackRecord],
    pack_records: &[PackRecord],
) -> Vec<PackRecord> {
    let ids: BTreeSet<Uuid> = selected_records
        .iter()
        .filter_map(|record| record.dictionary_record_id)
        .collect();
    pack_records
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

fn validate_xl_parts(parts: &[crate::catalog::XlContentPart]) -> Result<()> {
    let Some(first) = parts.first() else {
        return Err(Error::NotArchived(
            "XL content has no archived parts".into(),
        ));
    };
    if parts.len() != first.part_count as usize {
        return Err(Error::NotArchived(format!(
            "XL series has {} of {} required parts",
            parts.len(),
            first.part_count
        )));
    }
    let mut expected_offset = 0_u64;
    let mut required = BTreeSet::new();
    for (index, part) in parts.iter().enumerate() {
        if part.part_index as usize != index
            || part.part_count != first.part_count
            || part.part_offset != expected_offset
            || part.part_length == 0
            || part.required_packs.len() != first.part_count as usize
        {
            return Err(Error::Integrity("XL part list is incomplete".into()));
        }
        required.extend(
            part.required_packs
                .iter()
                .map(|reference| reference.pack_id),
        );
        expected_offset = expected_offset
            .checked_add(part.part_length)
            .ok_or_else(|| Error::Integrity("XL restore size overflow".into()))?;
    }
    if required.len() != parts.len() || required != parts.iter().map(|part| part.pack_id).collect()
    {
        return Err(Error::Integrity(
            "XL manifest does not reference every required pack".into(),
        ));
    }
    Ok(())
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
                let (pack_id, location, xl_parts) = if let Some(location) = content.location {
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
                    (location.pack_id, location, Vec::new())
                } else {
                    let parts = catalog.xl_parts_for_content(content_id)?;
                    validate_xl_parts(&parts)?;
                    let mut restore_parts = Vec::new();
                    for part in &parts {
                        let record = catalog
                            .list_pack_records(part.pack_id)?
                            .into_iter()
                            .find(|record| record.record_id == part.record_id)
                            .ok_or_else(|| {
                                Error::Integrity(format!(
                                    "XL record {} is absent from pack {}",
                                    part.record_id, part.pack_id
                                ))
                            })?;
                        records_by_pack
                            .entry(part.pack_id)
                            .or_default()
                            .insert(record.record_id, record);
                        restore_parts.push(XlRestorePart {
                            location: RecordLocation {
                                pack_id: part.pack_id,
                                record_id: part.record_id,
                                record_offset: part.record_offset,
                                record_length: part.record_length,
                            },
                            part_index: part.part_index,
                            part_count: part.part_count,
                            part_offset: part.part_offset,
                            part_length: part.part_length,
                            part_sha256: part.part_sha256,
                        });
                    }
                    let first = restore_parts.first().expect("XL parts are nonempty");
                    (
                        first.location.pack_id,
                        first.location.clone(),
                        restore_parts,
                    )
                };
                unique_contents.insert(content_id);
                files.push(RestoreFilePlan {
                    entry,
                    content_id,
                    pack_id,
                    location,
                    xl_parts,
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
        let selected_records = records.values().cloned().collect::<Vec<_>>();
        let dictionary_records =
            dictionary_dependencies_from(&selected_records, &catalog.list_pack_records(pack_id)?);
        packs.push(RestorePackPlan {
            pack_id,
            object,
            storage_class: pack.storage_class,
            full_pack_size: pack.pack_file_size.unwrap_or(0),
            dictionary_records,
            records: selected_records,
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
    execute_restore_with_progress(catalog, storage, keys, plan, destination, options, None).await
}

pub async fn execute_restore_with_progress(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    plan: &RestorePlan,
    destination: &Path,
    options: &RestoreOptions,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<RestoreReport> {
    let result =
        execute_restore_impl(catalog, storage, keys, plan, destination, options, progress).await;
    if let Some(progress) = progress
        && let Err(error) = &result
    {
        progress.fail(error.code())?;
    }
    result
}

async fn execute_restore_impl(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    plan: &RestorePlan,
    destination: &Path,
    options: &RestoreOptions,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<RestoreReport> {
    if options.restored_copy_days == 0 {
        return Err(Error::Configuration(
            "restored-copy duration must be at least one day".into(),
        ));
    }
    fs::create_dir_all(&options.scratch_directory)
        .map_err(|e| Error::io(&options.scratch_directory, e))?;
    let destination_root = prepare_destination_root(destination)?;
    if let Some(progress) = progress {
        progress.start_stage("restore")?;
        progress.set_totals(
            Some(plan.logical_files),
            Some(
                plan.files
                    .iter()
                    .map(|file| file.entry.original_size.unwrap_or(0))
                    .sum(),
            ),
        )?;
    }
    let mut report = RestoreReport {
        snapshot_id: plan.snapshot_id,
        files_restored: 0,
        directories_created: 0,
        symlinks_created: 0,
        unique_contents_downloaded: 0,
        packs_downloaded_from: 0,
        bytes_downloaded: 0,
        record_bytes_downloaded: 0,
        downloaded_gap_bytes: 0,
        range_requests: 0,
        coalesced_range_requests: 0,
        destinations: Vec::new(),
    };
    let mut directories = plan.directories.clone();
    directories.sort_by_key(|entry| entry.path.matches('/').count());
    let mut restored_directories = Vec::with_capacity(directories.len());
    for entry in directories {
        let path = destination_path(&destination_root, &entry.path)?;
        if path.symlink_metadata().is_ok() {
            return Err(Error::UnsafeOperation(format!(
                "refusing to overwrite existing directory {}",
                path.display()
            )));
        }
        fs::create_dir(&path).map_err(|e| Error::io(&path, e))?;
        make_directory_writable(&path, entry.metadata.mode)?;
        restored_directories.push((path, entry));
        report.directories_created += 1;
    }

    let mut xl_assemblies: BTreeMap<Uuid, XlAssembly> = BTreeMap::new();
    let mut downloaded_contents = BTreeSet::new();
    for pack in &plan.packs {
        ensure_pack_available(catalog, storage, pack, options).await?;
        let scratch = tempfile::Builder::new()
            .prefix("gpk-restore")
            .tempdir_in(&options.scratch_directory)
            .map_err(Error::IoDirect)?;
        let selected: Vec<&RestoreFilePlan> = plan
            .files
            .iter()
            .filter(|file| {
                file.pack_id == pack.pack_id
                    || file
                        .xl_parts
                        .iter()
                        .any(|part| part.location.pack_id == pack.pack_id)
            })
            .collect();
        let mut required = BTreeMap::new();
        for base in &pack.dictionary_records {
            required.insert(base.record_id, base.clone());
        }
        for file in &selected {
            let location = restore_location_for_pack(file, pack.pack_id)?;
            let record = pack
                .records
                .iter()
                .find(|record| record.record_id == location.record_id)
                .ok_or_else(|| Error::Integrity("restore record missing from pack plan".into()))?;
            required.insert(record.record_id, record.clone());
        }
        let dictionary_ids: BTreeSet<Uuid> = pack
            .dictionary_records
            .iter()
            .map(|record| record.record_id)
            .collect();
        let batches = coalesce_records(
            required.into_values().collect(),
            options.coalesce_gap_bytes,
            options.coalesce_max_bytes,
        )?;
        let mut extracted_records: BTreeMap<Uuid, PathBuf> = BTreeMap::new();
        let mut extracted_contents: BTreeMap<Uuid, PathBuf> = BTreeMap::new();
        let mut dictionaries: BTreeMap<Uuid, Vec<u8>> = BTreeMap::new();
        for batch in batches {
            let batch_length = batch.end.saturating_sub(batch.start);
            let batch_path = scratch
                .path()
                .join(format!("batch-{}.record", Uuid::new_v4()));
            storage
                .get_range(&pack.object, batch.start, batch_length, &batch_path)
                .await?;
            report.range_requests += 1;
            report.bytes_downloaded = report.bytes_downloaded.saturating_add(batch_length);
            if batch.records.len() > 1 {
                report.coalesced_range_requests += 1;
            }
            for record in batch.records {
                let range_path = scratch.path().join(format!("{}.record", record.record_id));
                write_record_slice(&batch_path, batch.start, &record, &range_path)?;
                let mut local_record = record.clone();
                local_record.record_offset = 0;
                let plaintext_path = scratch.path().join(format!("{}.plain", record.record_id));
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
                report.record_bytes_downloaded = report
                    .record_bytes_downloaded
                    .saturating_add(record.record_length);
                if dictionary_ids.contains(&record.record_id) {
                    dictionaries.insert(record.record_id, read_dictionary_tail(&plaintext_path)?);
                }
                extracted_records.insert(record.record_id, plaintext_path);
            }
        }
        report.downloaded_gap_bytes = report
            .bytes_downloaded
            .saturating_sub(report.record_bytes_downloaded);
        for file in selected {
            let location = restore_location_for_pack(file, pack.pack_id)?;
            let record = pack
                .records
                .iter()
                .find(|record| record.record_id == location.record_id)
                .ok_or_else(|| Error::Integrity("restore record missing from pack plan".into()))?;
            if let std::collections::btree_map::Entry::Vacant(entry) =
                extracted_contents.entry(file.content_id)
            {
                entry.insert(extracted_records[&record.record_id].clone());
                if downloaded_contents.insert(file.content_id) {
                    report.unique_contents_downloaded += 1;
                }
            }
            let plaintext = &extracted_contents[&file.content_id];
            if !file.xl_parts.is_empty() {
                let part = file
                    .xl_parts
                    .iter()
                    .find(|part| part.location.record_id == location.record_id)
                    .ok_or_else(|| Error::Integrity("XL part location is missing".into()))?;
                append_xl_part(
                    &mut xl_assemblies,
                    file,
                    part,
                    plaintext,
                    &options.scratch_directory,
                )?;
                continue;
            }
            let destination = destination_path(&destination_root, &file.entry.path)?;
            copy_verified(plaintext, &destination, record)?;
            apply_metadata(&destination, &file.entry.metadata)?;
            if let Some(progress) = progress {
                progress.advance(1, record.original_size)?;
            }
            report.files_restored += 1;
            report.destinations.push(destination);
        }
        report.packs_downloaded_from += 1;
    }

    for file in plan.files.iter().filter(|file| !file.xl_parts.is_empty()) {
        let assembly = xl_assemblies.get(&file.content_id).ok_or_else(|| {
            Error::NotArchived(format!(
                "XL content {} has no assembled parts",
                file.content_id
            ))
        })?;
        if assembly.completed_parts.len() != assembly.part_count as usize {
            return Err(Error::NotArchived(format!(
                "XL content {} has {} of {} parts",
                file.content_id,
                assembly.completed_parts.len(),
                assembly.part_count
            )));
        }
        let content = catalog.get_content(file.content_id)?;
        let record = whole_file_record(&content);
        let destination = destination_path(&destination_root, &file.entry.path)?;
        copy_verified(&assembly.path, &destination, &record)?;
        apply_metadata(&destination, &file.entry.metadata)?;
        if let Some(progress) = progress {
            progress.advance(1, record.original_size)?;
        }
        report.files_restored += 1;
        report.destinations.push(destination);
    }
    for assembly in xl_assemblies.values() {
        let _ = fs::remove_file(&assembly.path);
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
    for (path, entry) in restored_directories.into_iter().rev() {
        apply_metadata(&path, &entry.metadata)?;
    }
    if let Some(progress) = progress {
        progress.complete()?;
    }
    Ok(report)
}

#[derive(Debug, Clone, Serialize)]
pub struct PrefetchReport {
    pub requested: u64,
    pub pending: u64,
    pub available: u64,
    pub failed: u64,
    pub errors: Vec<String>,
}

pub async fn prefetch_restores(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    plan: &RestorePlan,
    options: &RestoreOptions,
) -> Result<PrefetchReport> {
    let mut report = PrefetchReport {
        requested: 0,
        pending: 0,
        available: 0,
        failed: 0,
        errors: Vec::new(),
    };
    for pack in &plan.packs {
        if pack.storage_class == StorageClass::GlacierInstantRetrieval {
            report.available += 1;
            continue;
        }
        validate_retrieval_tier(pack.storage_class, options.tier)?;
        match storage.restore_status(&pack.object).await {
            Ok(RestoreStatus::Available | RestoreStatus::NotRequired) => report.available += 1,
            Ok(RestoreStatus::Pending) => report.pending += 1,
            Ok(RestoreStatus::NotRequested) => {
                if options.cold_read_policy == ColdReadPolicy::FailFast {
                    report.failed += 1;
                    report.errors.push("restore-pending".into());
                    continue;
                }
                let job = catalog.create_restore_job(
                    pack.pack_id,
                    &pack.object.bucket,
                    &pack.object.key,
                    options.tier.s3_name(),
                    options.restored_copy_days,
                )?;
                match storage
                    .restore(&pack.object, options.tier, options.restored_copy_days)
                    .await
                {
                    Ok(()) => {
                        catalog.update_restore_job(job, "in-progress", None)?;
                        report.requested += 1;
                        report.pending += 1;
                    }
                    Err(error) => {
                        catalog.update_restore_job(job, "failed", None)?;
                        report.failed += 1;
                        report.errors.push(error.code().into());
                    }
                }
            }
            Err(error) => {
                report.failed += 1;
                report.errors.push(error.code().into());
            }
        }
    }
    Ok(report)
}

pub(crate) async fn ensure_pack_available(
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

fn restore_location_for_pack(file: &RestoreFilePlan, pack_id: Uuid) -> Result<RecordLocation> {
    if file.xl_parts.is_empty() && file.pack_id == pack_id {
        return Ok(file.location.clone());
    }
    file.xl_parts
        .iter()
        .find(|part| part.location.pack_id == pack_id)
        .map(|part| part.location.clone())
        .ok_or_else(|| Error::Integrity("restore file has no part in the current pack".into()))
}

fn append_xl_part(
    assemblies: &mut BTreeMap<Uuid, XlAssembly>,
    file: &RestoreFilePlan,
    part: &XlRestorePart,
    plaintext: &Path,
    scratch: &Path,
) -> Result<()> {
    if assemblies
        .get(&file.content_id)
        .is_some_and(|assembly| assembly.completed_parts.contains(&part.part_index))
    {
        return Ok(());
    }
    let whole_file_sha256 = file
        .entry
        .plaintext_sha256
        .ok_or_else(|| Error::Integrity("XL namespace entry has no whole-file hash".into()))?;
    let whole_file_size = file
        .entry
        .original_size
        .ok_or_else(|| Error::Integrity("XL namespace entry has no whole-file size".into()))?;
    let assembly = if let Some(assembly) = assemblies.get(&file.content_id) {
        assembly
    } else {
        let path = scratch.join(format!(
            "xl-assembly-{}-{}.part",
            file.content_id,
            Uuid::new_v4()
        ));
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| Error::io(&path, e))?;
        assemblies.insert(
            file.content_id,
            XlAssembly {
                path,
                whole_file_sha256,
                whole_file_size,
                part_count: part.part_count,
                completed_parts: BTreeSet::new(),
            },
        );
        &assemblies[&file.content_id]
    };
    if assembly.whole_file_sha256 != whole_file_sha256
        || assembly.whole_file_size != whole_file_size
        || assembly.part_count != part.part_count
        || part
            .part_offset
            .checked_add(part.part_length)
            .is_none_or(|end| end > whole_file_size)
    {
        return Err(Error::Integrity(
            "XL part is outside the whole-file layout".into(),
        ));
    }
    let mut input = fs::File::open(plaintext).map_err(|e| Error::io(plaintext, e))?;
    let (digest, size) =
        crate::crypto::hash_reader(&mut input).map_err(|e| Error::io(plaintext, e))?;
    if digest != part.part_sha256 || size != part.part_length {
        return Err(Error::Integrity(
            "XL part plaintext identity mismatch".into(),
        ));
    }
    input
        .seek(SeekFrom::Start(0))
        .map_err(|e| Error::io(plaintext, e))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .open(&assembly.path)
        .map_err(|e| Error::io(&assembly.path, e))?;
    output
        .seek(SeekFrom::Start(part.part_offset))
        .map_err(|e| Error::io(&assembly.path, e))?;
    let copied = std::io::copy(&mut input.take(part.part_length), &mut output)
        .map_err(|e| Error::io(&assembly.path, e))?;
    output
        .sync_all()
        .map_err(|e| Error::io(&assembly.path, e))?;
    if copied != part.part_length {
        return Err(Error::Integrity("XL assembled part length mismatch".into()));
    }
    assemblies
        .get_mut(&file.content_id)
        .expect("assembly exists")
        .completed_parts
        .insert(part.part_index);
    Ok(())
}

fn whole_file_record(content: &crate::catalog::ContentRecord) -> PackRecord {
    PackRecord {
        record_id: Uuid::nil(),
        content_id: content.content_id,
        plaintext_sha256: content.plaintext_sha256,
        original_size: content.original_size,
        compressed_size: content.original_size,
        record_offset: 0,
        record_length: content.original_size,
        compression_algorithm: CompressionAlgorithm::None,
        encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
        key_reference: String::new(),
        dictionary_record_id: None,
    }
}

struct XlAssembly {
    path: PathBuf,
    whole_file_sha256: [u8; 32],
    whole_file_size: u64,
    part_count: u32,
    completed_parts: BTreeSet<u32>,
}

struct RecordBatch {
    start: u64,
    end: u64,
    records: Vec<PackRecord>,
}

fn coalesce_records(
    mut records: Vec<PackRecord>,
    maximum_gap: u64,
    maximum_batch_bytes: u64,
) -> Result<Vec<RecordBatch>> {
    records.sort_by_key(|record| record.record_offset);
    let mut batches: Vec<RecordBatch> = Vec::new();
    for record in records {
        let record_end = record
            .record_offset
            .checked_add(record.record_length)
            .ok_or_else(|| Error::Integrity("restore record range overflow".into()))?;
        let merged = batches.last_mut().is_some_and(|batch| {
            let gap = record.record_offset.saturating_sub(batch.end);
            let merged_end = batch.end.max(record_end);
            maximum_batch_bytes > 0
                && gap <= maximum_gap
                && merged_end.saturating_sub(batch.start) <= maximum_batch_bytes
        });
        if merged {
            let batch = batches.last_mut().expect("merged batch exists");
            batch.end = batch.end.max(record_end);
            batch.records.push(record);
        } else {
            batches.push(RecordBatch {
                start: record.record_offset,
                end: record_end,
                records: vec![record],
            });
        }
    }
    Ok(batches)
}

fn write_record_slice(
    batch_path: &Path,
    batch_start: u64,
    record: &PackRecord,
    destination: &Path,
) -> Result<()> {
    let relative = record
        .record_offset
        .checked_sub(batch_start)
        .ok_or_else(|| Error::Integrity("record precedes its download batch".into()))?;
    let batch_size = fs::metadata(batch_path)
        .map_err(|e| Error::io(batch_path, e))?
        .len();
    if relative
        .checked_add(record.record_length)
        .is_none_or(|end| end > batch_size)
    {
        return Err(Error::Integrity(
            "complete record is not contained in its download batch".into(),
        ));
    }
    let mut input = fs::File::open(batch_path).map_err(|e| Error::io(batch_path, e))?;
    input
        .seek(SeekFrom::Start(relative))
        .map_err(|e| Error::io(batch_path, e))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
        .map_err(|e| Error::io(destination, e))?;
    let copied = std::io::copy(&mut input.take(record.record_length), &mut output)
        .map_err(|e| Error::io(destination, e))?;
    output.sync_all().map_err(|e| Error::io(destination, e))?;
    if copied != record.record_length {
        return Err(Error::Integrity(
            "downloaded record slice length mismatch".into(),
        ));
    }
    Ok(())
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
    let decoded = crate::path_encoding::decode_logical_path(logical)?;
    let components: Vec<_> = decoded
        .components()
        .map(|component| component.as_os_str().to_os_string())
        .collect();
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
    let destination = root.join(&decoded);
    if fs::symlink_metadata(&destination).is_ok() {
        return Err(Error::UnsafeOperation(format!(
            "refusing to overwrite existing restore path {}",
            destination.display()
        )));
    }
    Ok(destination)
}

fn copy_verified(source: &Path, destination: &Path, record: &PackRecord) -> Result<()> {
    let parent = destination.parent().ok_or_else(|| {
        Error::UnsafeOperation("restore destination has no parent directory".into())
    })?;
    let mut input = fs::File::open(source).map_err(|e| Error::io(source, e))?;
    let mut output = tempfile::Builder::new()
        .prefix(".glacierfs-restore-")
        .tempfile_in(parent)
        .map_err(|e| Error::io(parent, e))?;
    let copied =
        std::io::copy(&mut input, output.as_file_mut()).map_err(|e| Error::io(output.path(), e))?;
    output
        .as_file()
        .sync_all()
        .map_err(|e| Error::io(output.path(), e))?;
    if copied != record.original_size {
        return Err(Error::Integrity("restored file size mismatch".into()));
    }
    let mut file = output.reopen().map_err(|e| Error::io(output.path(), e))?;
    let (digest, size) =
        crate::crypto::hash_reader(&mut file).map_err(|e| Error::io(output.path(), e))?;
    if size != record.original_size || digest != record.plaintext_sha256 {
        return Err(Error::Integrity("restored file hash mismatch".into()));
    }
    output
        .persist_noclobber(destination)
        .map_err(|error| Error::io(destination, error.error))?;
    Ok(())
}

fn make_directory_writable(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode((mode & 0o7777) | 0o700))
            .map_err(|e| Error::io(path, e))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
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

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    fn copy_record(plaintext: &[u8]) -> PackRecord {
        PackRecord {
            record_id: Uuid::new_v4(),
            content_id: Uuid::new_v4(),
            plaintext_sha256: Sha256::digest(plaintext).into(),
            original_size: plaintext.len() as u64,
            compressed_size: plaintext.len() as u64,
            record_offset: 0,
            record_length: plaintext.len() as u64,
            compression_algorithm: CompressionAlgorithm::None,
            encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
            key_reference: String::new(),
            dictionary_record_id: None,
        }
    }

    #[test]
    fn copy_verified_publishes_verified_contents_without_temp_files() {
        let root = TempDir::new().unwrap();
        let source = root.path().join("source");
        let destination = root.path().join("destination");
        let plaintext = b"verified restore contents";
        fs::write(&source, plaintext).unwrap();

        copy_verified(&source, &destination, &copy_record(plaintext)).unwrap();

        assert_eq!(fs::read(&destination).unwrap(), plaintext);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    }

    #[test]
    fn copy_verified_verification_failures_leave_no_final_or_temp_file() {
        for (actual, expected) in [
            (&b"short"[..], &b"longer plaintext"[..]),
            (&b"actual"[..], &b"expect"[..]),
        ] {
            let root = TempDir::new().unwrap();
            let source = root.path().join("source");
            let destination = root.path().join("destination");
            fs::write(&source, actual).unwrap();

            assert!(copy_verified(&source, &destination, &copy_record(expected)).is_err());

            assert!(!destination.exists());
            assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
        }
    }

    #[test]
    fn remote_maintenance_cold_reads_fail_fast() {
        let root = TempDir::new().unwrap();
        let config = Config::new(root.path(), Uuid::new_v4());
        for backend in [BackendKind::S3, BackendKind::S3Compatible] {
            let options = maintenance_restore_options(backend, &config).unwrap();
            assert_eq!(options.cold_read_policy, ColdReadPolicy::FailFast);
        }
        let local = maintenance_restore_options(BackendKind::Local, &config).unwrap();
        assert_eq!(local.cold_read_policy, ColdReadPolicy::Wait);
    }

    #[test]
    fn copy_verified_never_replaces_an_existing_destination() {
        let root = TempDir::new().unwrap();
        let source = root.path().join("source");
        let destination = root.path().join("destination");
        let plaintext = b"new verified contents";
        fs::write(&source, plaintext).unwrap();
        fs::write(&destination, b"existing contents").unwrap();

        assert!(copy_verified(&source, &destination, &copy_record(plaintext)).is_err());

        assert_eq!(fs::read(&destination).unwrap(), b"existing contents");
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    }
}
