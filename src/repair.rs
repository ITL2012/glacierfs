//! Verified immutable repair from an independent pack replica.

use crate::capsule::{CapsuleReplica, CapsuleSpec, seal_capsule};
use crate::catalog::{Catalog, EntryKind, NamespaceEntry, PackState};
use crate::config::Config;
use crate::keys::Keyring;
use crate::pack::{full_pack_checksum, verify_pack};
use crate::storage::{ObjectRef, ObjectStorage, PutOptions, now_unix};
use crate::{Error, Result};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairReport {
    pub repair_id: Uuid,
    pub pack_id: Uuid,
    pub source_replica_id: Uuid,
    pub replacement: ObjectRef,
    pub capsule_id: Uuid,
    pub full_pack_checksum: [u8; 32],
    pub target_snapshot_id: Uuid,
    pub generation_id: Option<Uuid>,
    pub state: String,
}

pub async fn repair_pack(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    pack_id: Uuid,
) -> Result<RepairReport> {
    repair_pack_with_force(catalog, keys, storage, config, pack_id, false).await
}

pub async fn repair_pack_with_force(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    pack_id: Uuid,
    force: bool,
) -> Result<RepairReport> {
    if let Some(existing) = load_repair(catalog, pack_id)? {
        if existing.state == "published" {
            return Ok(existing);
        }
        let expected = crate::recovery::catalog_root_etag(
            storage,
            &config.buckets.catalog,
            &config.buckets.catalog_prefix,
        )
        .await?;
        return publish_repair(catalog, keys, storage, config, existing, expected).await;
    }
    let pack = catalog.get_pack(pack_id)?;
    let target_snapshot_id = pack
        .dataset_id
        .and_then(|dataset| catalog.latest_complete_snapshot(dataset).ok().flatten())
        .ok_or_else(|| Error::NotArchived("pack dataset has no completed snapshot".into()))?;
    let expected = crate::recovery::catalog_root_etag(
        storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await?;
    if !force {
        match storage
            .head(&ObjectRef::new(&pack.bucket, &pack.object_key))
            .await
        {
            Ok(_) => {
                return Err(Error::UnsafeOperation(
                    "primary pack is present; use --force only after confirming corruption".into(),
                ));
            }
            Err(error) if crate::storage::is_not_found(&error) => {}
            Err(error) => return Err(error),
        }
    }
    let dataset_id = pack
        .dataset_id
        .ok_or_else(|| Error::Configuration("repair requires a pack dataset".into()))?;
    let mut last_error = None;
    for replica in catalog.list_replicas(pack_id)? {
        if replica.status != PackState::Verified {
            continue;
        }
        let source = ObjectRef::new(&replica.bucket, &replica.object_key);
        match storage.head(&source).await {
            Ok(head) if pack.pack_file_size.is_none_or(|size| head.size == size) => {}
            Ok(_) => continue,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        }
        match verify_replica(catalog, keys, storage, config, &source, &pack).await {
            Ok((index, directory)) => {
                return install_repair(
                    catalog,
                    keys,
                    storage,
                    config,
                    &pack,
                    &source,
                    &index,
                    directory.path(),
                    dataset_id,
                    target_snapshot_id,
                    expected,
                )
                .await;
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(Error::NotArchived(format!(
        "no verified independent copy of pack {pack_id} is available{}",
        last_error.map_or_else(String::new, |error| format!(": {error}"))
    )))
}

async fn verify_replica(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    source: &ObjectRef,
    pack: &crate::catalog::CatalogPack,
) -> Result<(crate::pack::PackIndex, tempfile::TempDir)> {
    fs::create_dir_all(&config.encryption.scratch_directory)
        .map_err(|e| Error::io(&config.encryption.scratch_directory, e))?;
    let directory = tempfile::Builder::new()
        .prefix("repair-")
        .tempdir_in(&config.encryption.scratch_directory)
        .map_err(Error::IoDirect)?;
    let records = catalog.list_pack_records(pack.pack_id)?;
    let plan = crate::restore::RestorePlan {
        snapshot_id: pack.pack_id,
        logical_files: 0,
        unique_contents: 0,
        unique_packs: 1,
        already_available_packs: 0,
        new_restore_requests: 1,
        total_full_pack_bytes: pack.pack_file_size.unwrap_or(0),
        bytes_requiring_restoration: pack.pack_file_size.unwrap_or(0),
        download_volume_bytes: 0,
        directories: Vec::new(),
        symlinks: Vec::new(),
        files: Vec::new(),
        packs: vec![crate::restore::RestorePackPlan {
            pack_id: pack.pack_id,
            object: source.clone(),
            storage_class: pack.storage_class,
            full_pack_size: pack.pack_file_size.unwrap_or(0),
            records: crate::restore::dictionary_dependencies(&records),
            dictionary_records: records.clone(),
            selected_replica_id: None,
            restore_status: "not-requested".into(),
            new_restore_request: true,
        }],
        expected_time_seconds: None,
    };
    let options = crate::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )?;
    crate::restore::prefetch_restores(catalog, storage, &plan, &options).await?;
    let path = directory.path().join("verified.gpk");
    storage
        .get_range(source, 0, pack.pack_file_size.unwrap_or(0), &path)
        .await?;
    let index = verify_pack(&path, keys)?;
    if index.pack_id != pack.pack_id
        || index.vault_id != catalog.vault_id()
        || index.records != records
        || full_pack_checksum(&path)? != pack.pack_checksum
    {
        return Err(Error::Integrity(
            "replica content does not match the catalog's full-pack identity".into(),
        ));
    }
    Ok((index, directory))
}

#[allow(clippy::too_many_arguments)]
async fn install_repair(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    pack: &crate::catalog::CatalogPack,
    source: &ObjectRef,
    index: &crate::pack::PackIndex,
    directory: &Path,
    _dataset_id: Uuid,
    target_snapshot_id: Uuid,
    expected_root_etag: Option<String>,
) -> Result<RepairReport> {
    let replacement = ObjectRef::new(
        &pack.bucket,
        format!(
            "{}/repairs/{}.gcp",
            config.buckets.archive_prefix,
            Uuid::new_v4()
        ),
    );
    let capsule_id = Uuid::new_v4();
    let multipart_plan = crate::storage::plan_upload(
        pack.pack_file_size.unwrap_or(0),
        config.network.multipart_threshold,
        config.network.multipart_part_size,
    )?;
    let multipart_manifest = crate::storage::MultipartManifest::new(
        pack.pack_file_size.unwrap_or(0),
        &multipart_plan,
        pack.pack_checksum,
        capsule_id,
        target_snapshot_id,
    );
    let options = PutOptions::immutable(
        pack.storage_class,
        BTreeMap::from([
            ("gp-format".into(), "1".into()),
            ("gp-pack-id".into(), pack.pack_id.to_string()),
            ("gp-checksum".into(), hex::encode(pack.pack_checksum)),
            ("gp-repair-of".into(), source.key.clone()),
        ]),
    )
    .with_multipart(
        config.network.multipart_threshold,
        config.network.multipart_part_size,
    )
    .with_multipart_manifest(multipart_manifest);
    let pack_path = directory.join("verified.gpk");
    storage.put_file(&replacement, &pack_path, &options).await?;
    let head = storage.head(&replacement).await?;
    if head.size != pack.pack_file_size.unwrap_or(0) {
        return Err(Error::Integrity("repair upload size mismatch".into()));
    }
    let capsule_ref = ObjectRef::new(
        &config.buckets.catalog,
        format!(
            "{}/capsules/{capsule_id}.gpc",
            config.buckets.catalog_prefix
        ),
    );
    let aliases = repair_aliases(catalog, &index.records)?;
    let replicas = catalog
        .list_replicas(pack.pack_id)?
        .into_iter()
        .map(|replica| CapsuleReplica {
            object: ObjectRef::new(replica.bucket, replica.object_key),
            storage_class: replica.storage_class,
            verified: replica.status == PackState::Verified,
        })
        .collect();
    let sealed = seal_capsule(
        index,
        &CapsuleSpec {
            capsule_id,
            object: replacement.clone(),
            storage_class: pack.storage_class,
            protection_mode: pack.protection_mode,
            pack_file_size: pack.pack_file_size.unwrap_or(0),
            pack_checksum: pack.pack_checksum,
            aliases,
            replicas,
        },
        keys,
        config.packing.compression_level,
    )?;
    storage
        .put_bytes(
            &capsule_ref,
            &sealed.bytes,
            &PutOptions::new().with_if_none_match(true),
        )
        .await?;
    let report = RepairReport {
        repair_id: Uuid::new_v4(),
        pack_id: pack.pack_id,
        source_replica_id: catalog
            .list_replicas(pack.pack_id)?
            .into_iter()
            .find(|replica| replica.bucket == source.bucket && replica.object_key == source.key)
            .map(|replica| replica.replica_id)
            .ok_or_else(|| Error::Integrity("repair source is not a cataloged replica".into()))?,
        replacement: replacement.clone(),
        capsule_id,
        full_pack_checksum: pack.pack_checksum,
        target_snapshot_id,
        generation_id: None,
        state: "pending-publication".into(),
    };
    let connection = catalog.connection();
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| {
        connection.execute(
            "UPDATE packs SET bucket = ?2, object_key = ?3, state = 'verified' WHERE pack_id = ?1",
            params![
                pack.pack_id.to_string(),
                replacement.bucket,
                replacement.key
            ],
        )?;
        connection.execute(
            "UPDATE pack_capsules SET capsule_id = ?2, bucket = ?3, object_key = ?4, checksum = ?5, created_unix = ?6, verified = 1 WHERE pack_id = ?1",
            params![
                pack.pack_id.to_string(),
                capsule_id.to_string(),
                capsule_ref.bucket,
                capsule_ref.key,
                sealed.checksum.as_slice(),
                now_unix()
            ],
        )?;
        connection.execute(
            "INSERT INTO pack_repairs (repair_id, pack_id, source_replica_id, replacement_bucket, replacement_key, \
             capsule_id, full_pack_checksum, target_snapshot_id, created_unix, published, generation_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, NULL)",
            params![
                report.repair_id.to_string(),
                report.pack_id.to_string(),
                report.source_replica_id.to_string(),
                replacement.bucket,
                replacement.key,
                capsule_id.to_string(),
                pack.pack_checksum.as_slice(),
                target_snapshot_id.to_string(),
                now_unix(),
            ],
        )?;
        Ok(())
    })();
    match result {
        Ok(()) => connection.execute_batch("COMMIT")?,
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(error);
        }
    }
    publish_repair(catalog, keys, storage, config, report, expected_root_etag).await
}

async fn publish_repair(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    mut report: RepairReport,
    expected_root_etag: Option<String>,
) -> Result<RepairReport> {
    let published = crate::recovery::publish_catalog(
        catalog,
        keys,
        storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
        report.target_snapshot_id,
        config.packing.compression_level,
        expected_root_etag,
    )
    .await?;
    catalog.connection().execute(
        "UPDATE pack_repairs SET published = 1, generation_id = ?2 WHERE repair_id = ?1",
        params![
            report.repair_id.to_string(),
            published.generation_id.to_string()
        ],
    )?;
    catalog.record_generation_id(
        published.generation_id,
        Some(&published.object.bucket),
        Some(&published.object.key),
        &published.checksum,
    )?;
    report.generation_id = Some(published.generation_id);
    report.state = "published".into();
    Ok(report)
}

fn repair_aliases(
    catalog: &Catalog,
    records: &[crate::pack::PackRecord],
) -> Result<Vec<NamespaceEntry>> {
    let content: std::collections::BTreeSet<Uuid> =
        records.iter().map(|record| record.content_id).collect();
    let mut aliases = Vec::new();
    for snapshot in catalog.list_retained_snapshots()? {
        for entry in
            catalog.list_namespace(snapshot.root_directory_id, crate::catalog::MAX_PATH_DEPTH)?
        {
            if entry.kind == EntryKind::File
                && entry.content_id.is_some_and(|id| content.contains(&id))
            {
                aliases.push(entry);
            }
        }
    }
    Ok(aliases)
}

fn load_repair(catalog: &Catalog, pack_id: Uuid) -> Result<Option<RepairReport>> {
    catalog
        .connection()
        .query_row(
            "SELECT repair_id, source_replica_id, replacement_bucket, replacement_key, capsule_id, \
             full_pack_checksum, target_snapshot_id, generation_id, published FROM pack_repairs WHERE pack_id = ?1",
            params![pack_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )
        .optional()?
        .map(|(repair, source, bucket, key, capsule, checksum, snapshot, generation, published)| {
            let generation_id = generation
                .as_deref()
                .map(|value| Uuid::parse_str(value).map_err(|e| Error::Integrity(e.to_string())))
                .transpose()?;
            Ok(RepairReport {
                repair_id: Uuid::parse_str(&repair).map_err(|e| Error::Integrity(e.to_string()))?,
                pack_id,
                source_replica_id: Uuid::parse_str(&source).map_err(|e| Error::Integrity(e.to_string()))?,
                replacement: ObjectRef::new(bucket, key),
                capsule_id: Uuid::parse_str(&capsule).map_err(|e| Error::Integrity(e.to_string()))?,
                full_pack_checksum: checksum.try_into().map_err(|_| Error::Integrity("repair checksum width".into()))?,
                target_snapshot_id: Uuid::parse_str(&snapshot).map_err(|e| Error::Integrity(e.to_string()))?,
                generation_id,
                state: if published == 1 { "published".into() } else { "pending-publication".into() },
            })
        })
        .transpose()
}
