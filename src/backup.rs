//! Scanning, whole-file deduplication, immutable packing, and snapshot commit.

use crate::capsule::{CapsuleReplica, CapsuleSpec, seal_capsule};
use crate::catalog::{
    Catalog, LogicalEntry, MAX_PATH_DEPTH, NamespaceEntry, PackInsert, PackState, SnapshotSpec,
    content_id_for,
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
}

pub fn scan_source(vault_id: Uuid, source: &Path) -> Result<ScannedSource> {
    scan_source_filtered(vault_id, source, None)
}

pub fn scan_source_filtered(
    vault_id: Uuid,
    source: &Path,
    selection: Option<&crate::decider::DeciderSelection>,
) -> Result<ScannedSource> {
    if let Some(selection) = selection {
        crate::decider::validate_selection_root(selection, source)?;
    }
    let root_metadata = fs::symlink_metadata(source).map_err(|error| Error::io(source, error))?;
    if !root_metadata.is_dir() {
        return Err(Error::InvalidPath(source.to_path_buf()));
    }
    let mut entries = Vec::new();
    let mut files = BTreeMap::new();
    let mut logical_files = 0_u64;
    let mut total_bytes = 0_u64;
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
        let logical_path = relative.to_str().ok_or_else(|| {
            Error::Unsupported("non-UTF-8 logical paths are not supported in format v1".into())
        })?;
        let logical_path = logical_path.replace(std::path::MAIN_SEPARATOR, "/");
        crate::catalog::validate_logical_path(&logical_path)?;
        let metadata = metadata_for(&item)?;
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
            let mut file = File::open(item.path()).map_err(|e| Error::io(item.path(), e))?;
            let (sha256, original_size) =
                hash_reader(&mut file).map_err(|e| Error::io(item.path(), e))?;
            let after = fs::symlink_metadata(item.path()).map_err(|e| Error::io(item.path(), e))?;
            if after.len() != original_size
                || after.modified().ok() != item.metadata().ok().and_then(|m| m.modified().ok())
            {
                return Err(Error::Integrity(format!(
                    "source file changed while it was being hashed: {}",
                    item.path().display()
                )));
            }
            if original_size > crate::model::MAX_S3_OBJECT_SIZE {
                return Err(Error::Unsupported(format!(
                    "file exceeds the single-object recovery limit and requires a separate recovery strategy: {}",
                    item.path().display()
                )));
            }
            let content_id = content_id_for(vault_id, &sha256, original_size);
            files.entry(content_id).or_insert_with(|| ScannedFile {
                source_path: item.path().to_path_buf(),
                content_id,
                plaintext_sha256: sha256,
                original_size,
                metadata: metadata.clone(),
            });
            entries.push(LogicalEntry::file(
                logical_path,
                metadata,
                sha256,
                original_size,
            ));
            logical_files = logical_files
                .checked_add(1)
                .ok_or_else(|| Error::Integrity("logical file count overflow".into()))?;
            total_bytes = total_bytes
                .checked_add(original_size)
                .ok_or_else(|| Error::Integrity("source size overflow".into()))?;
        }
    }
    Ok(ScannedSource {
        entries,
        files,
        logical_files,
        total_bytes,
        skipped_files,
        skipped_bytes,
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
    backup_path_inner(catalog, keys, storage, config, dataset_id, source, None).await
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
    let selection = crate::decider::load_selection(manifest_path, None)?;
    backup_path_inner(
        catalog,
        keys,
        storage,
        config,
        dataset_id,
        source,
        Some(&selection),
    )
    .await
}

async fn backup_path_inner(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
    selection: Option<&crate::decider::DeciderSelection>,
) -> Result<BackupReport> {
    config.validate()?;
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
    let scanned = scan_source_filtered(config.vault.id, source, selection)?;
    let prepared = catalog.prepare_snapshot(&SnapshotSpec::new(dataset_id), &scanned.entries)?;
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
    let groups = crate::packing::group_files(
        &required_files,
        config.packing.target_pack_size,
        config.packing.max_pack_size,
        config.packing.similarity_policy,
    )?;

    let mut cache_upload_volume = 0_u64;
    if config.cache.hot_cache_enabled {
        for content in &prepared.required_contents {
            let file = scanned.files.get(&content.content_id).ok_or_else(|| {
                Error::Integrity("staged content is missing from the scan".into())
            })?;
            if let Some(size) = crate::cache::stage_hot_file(
                &config.cache,
                Arc::new(keys.clone()),
                storage,
                &config.buckets.cache,
                &config.buckets.cache_prefix,
                file.content_id,
                file.plaintext_sha256,
                file.original_size,
                &file.source_path,
                false,
            )
            .await?
            {
                cache_upload_volume = cache_upload_volume.saturating_add(size);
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
    for group in groups {
        let inputs: Vec<PackBuildInput> = group
            .iter()
            .map(|file| PackBuildInput {
                source_path: file.source_path.clone(),
                content_id: file.content_id,
                plaintext_sha256: file.plaintext_sha256,
                original_size: file.original_size,
                metadata: file.metadata.clone(),
            })
            .collect();
        plaintext_new_bytes = plaintext_new_bytes
            .saturating_add(group.iter().map(|file| file.original_size).sum::<u64>());
        let staging_path = config
            .encryption
            .scratch_directory
            .join(format!("staging-{}.gpk", Uuid::new_v4()));
        let built = crate::pack::build_pack_with_dictionary(
            &staging_path,
            &inputs,
            keys,
            config.packing.compression_level,
            config.packing.compression_frame_size,
            config.packing.dictionary_enabled,
        )?;
        if built.file_size > config.packing.max_pack_size {
            return Err(Error::UnsafeOperation(format!(
                "constructed pack {} exceeds configured maximum size",
                built.index.pack_id
            )));
        }
        verify_pack(&built.path, keys)?;
        let object_checksum = file_checksum_b64(&built.path)?;
        let archive_ref = ObjectRef::new(
            config.buckets.archive.clone(),
            format!(
                "{}/{}.gpk",
                config.buckets.archive_prefix, built.index.pack_id
            ),
        );
        let metadata = opaque_pack_metadata(&built.index.pack_id, &built.full_pack_checksum);
        let options = PutOptions::immutable(config.vault.storage_class, metadata).with_multipart(
            config.network.multipart_threshold,
            config.network.multipart_part_size,
        );
        storage
            .put_file(&archive_ref, &built.path, &options)
            .await?;
        verify_upload(storage, &archive_ref, built.file_size, &object_checksum).await?;
        let mut capsule_replicas = Vec::new();
        let mut verified_replica = None;
        if config.vault.protection_mode == ProtectionMode::Mirror {
            let mirror_bucket =
                config.buckets.mirror_archive.as_ref().ok_or_else(|| {
                    Error::Configuration("mirror bucket is not configured".into())
                })?;
            let replica_ref = ObjectRef::new(
                mirror_bucket.clone(),
                format!("replicas/{}.gpk", built.index.pack_id),
            );
            storage
                .put_file(&replica_ref, &built.path, &options)
                .await?;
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
        let capsule_id = Uuid::new_v4();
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
        let mut insert = PackInsert::verified(
            &archive_ref.bucket,
            &archive_ref.key,
            config.vault.storage_class,
            config.vault.protection_mode,
        );
        insert.dataset_id = Some(dataset_id);
        insert.pack_file_size = Some(built.file_size);
        insert.full_pack_checksum = Some(built.full_pack_checksum);
        insert.capsule = Some(crate::catalog::CapsuleInput {
            capsule_id,
            bucket: capsule_ref.bucket,
            object_key: capsule_ref.key,
            checksum: sealed.checksum,
        });
        catalog.insert_pack(&built.index, &insert)?;
        if let Some((bucket, key)) = verified_replica {
            catalog.register_replica(
                built.index.pack_id,
                &bucket,
                &key,
                config.vault.storage_class,
                PackState::Verified,
            )?;
        }
        physical_data_written = physical_data_written.saturating_add(built.file_size);
        compressed_new_bytes =
            compressed_new_bytes.saturating_add(built.index.total_compressed_bytes);
        dictionary_compressed_files += built
            .index
            .records
            .iter()
            .filter(|record| {
                record.compression_algorithm == crate::model::CompressionAlgorithm::ZstdDictionary
            })
            .count() as u64;
        new_packs = new_packs.saturating_add(1);
        fs::remove_file(&built.path).map_err(|e| Error::io(&built.path, e))?;
    }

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
    let unique_contents = catalog
        .snapshot_content_ids(prepared.root_directory_id)?
        .len() as u64;
    Ok(BackupReport {
        snapshot_id: snapshot.snapshot_id,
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
    })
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
