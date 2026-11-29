//! Packet Compaction Engine: immutable record evacuation and recoverable migration.

use crate::catalog::{Catalog, EntryKind, NamespaceEntry, PackState, SnapshotStatus};
use crate::config::Config;
use crate::cost::RegionalPricing;
use crate::keys::Keyring;
use crate::model::{ProtectionMode, StorageClass};
use crate::pack::PackRecord;
use crate::storage::{ObjectStorage, now_unix};
use crate::{Error, Result};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionPolicy {
    pub minimum_obsolete_fraction: f64,
    pub minimum_obsolete_bytes: u64,
    pub allow_early_deletion: bool,
    pub require_positive_first_year_savings: bool,
    pub deleted_pack_grace_days: u32,
}

impl Default for CompactionPolicy {
    fn default() -> Self {
        Self {
            minimum_obsolete_fraction: 0.25,
            minimum_obsolete_bytes: 64 * 1024 * 1024,
            allow_early_deletion: false,
            require_positive_first_year_savings: true,
            deleted_pack_grace_days: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionCandidate {
    pub pack_id: Uuid,
    pub total_records: u64,
    pub live_records: u64,
    pub obsolete_records: u64,
    pub live_plaintext_bytes: u64,
    pub obsolete_plaintext_bytes: u64,
    pub live_storage_bytes: u64,
    pub obsolete_storage_bytes: u64,
    pub obsolete_fraction: f64,
    pub age_days: f64,
    pub minimum_storage_days: u16,
    pub early_deletion: bool,
    pub eligible: bool,
    pub reasons: Vec<String>,
    pub estimated_first_year_net_savings: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionPlan {
    pub candidates: Vec<CompactionCandidate>,
    pub eligible_packs: u64,
    pub estimated_live_evacuation_bytes: u64,
    pub estimated_obsolete_reclaimable_bytes: u64,
    pub deletion_is_automatic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionJob {
    pub job_id: Uuid,
    pub old_pack_id: Uuid,
    pub target_snapshot_id: Uuid,
    pub state: String,
    pub expected_root_etag: Option<String>,
    pub live_records: u64,
    pub obsolete_records: u64,
    pub live_bytes: u64,
    pub obsolete_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionReport {
    pub job_id: Uuid,
    pub old_pack_id: Uuid,
    pub new_pack_ids: Vec<Uuid>,
    pub records_evacuated: u64,
    pub bytes_evacuated: u64,
    pub replacement_bytes: u64,
    pub measured_first_year_net_savings: Option<f64>,
    pub state: String,
    pub original_pack_deleted: bool,
}

pub async fn plan_compaction(
    catalog: &Catalog,
    config: &Config,
    pricing: Option<&RegionalPricing>,
    policy: &CompactionPolicy,
) -> Result<CompactionPlan> {
    validate_policy(policy)?;
    let live = live_content_ids(catalog)?;
    let mut candidates = Vec::new();
    for pack in catalog.list_packs()? {
        if compaction_job_for_pack(catalog, pack.pack_id)?.is_some() {
            continue;
        }
        let records = catalog.list_pack_records(pack.pack_id)?;
        if records.is_empty() {
            continue;
        }
        candidates.push(assess_pack(
            catalog,
            config,
            pricing,
            policy,
            pack.pack_id,
            &records,
            &live,
        )?);
    }
    let eligible_packs = candidates
        .iter()
        .filter(|candidate| candidate.eligible)
        .count() as u64;
    let estimated_live_evacuation_bytes = candidates
        .iter()
        .filter(|candidate| candidate.eligible)
        .map(|candidate| candidate.live_storage_bytes)
        .sum();
    let estimated_obsolete_reclaimable_bytes = candidates
        .iter()
        .filter(|candidate| candidate.eligible)
        .map(|candidate| candidate.obsolete_storage_bytes)
        .sum();
    Ok(CompactionPlan {
        candidates,
        eligible_packs,
        estimated_live_evacuation_bytes,
        estimated_obsolete_reclaimable_bytes,
        deletion_is_automatic: false,
    })
}

fn validate_policy(policy: &CompactionPolicy) -> Result<()> {
    if !policy.minimum_obsolete_fraction.is_finite()
        || !(0.0..=1.0).contains(&policy.minimum_obsolete_fraction)
    {
        return Err(Error::Configuration(
            "minimum obsolete fraction must be between zero and one".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn assess_pack(
    catalog: &Catalog,
    config: &Config,
    pricing: Option<&RegionalPricing>,
    policy: &CompactionPolicy,
    pack_id: Uuid,
    records: &[PackRecord],
    live: &BTreeSet<Uuid>,
) -> Result<CompactionCandidate> {
    let pack = catalog.get_pack(pack_id)?;
    let live_records: Vec<&PackRecord> = records
        .iter()
        .filter(|record| live.contains(&record.content_id))
        .collect();
    let live_storage_bytes = live_records
        .iter()
        .map(|record| record.record_length)
        .sum::<u64>();
    let live_plaintext_bytes = live_records
        .iter()
        .map(|record| record.original_size)
        .sum::<u64>();
    let total_storage = pack
        .pack_file_size
        .unwrap_or_else(|| records.iter().map(|record| record.record_length).sum());
    let total_plaintext = records
        .iter()
        .map(|record| record.original_size)
        .sum::<u64>();
    let obsolete_storage_bytes = total_storage.saturating_sub(live_storage_bytes);
    let obsolete_plaintext_bytes = total_plaintext.saturating_sub(live_plaintext_bytes);
    let obsolete_fraction = if total_storage == 0 {
        0.0
    } else {
        obsolete_storage_bytes as f64 / total_storage as f64
    };
    let age_seconds = now_unix().saturating_sub(pack.created_unix).max(0);
    let age_days = age_seconds as f64 / 86_400.0;
    let minimum_days = pack.storage_class.minimum_storage_days();
    let early = age_seconds < i64::from(minimum_days) * 86_400;
    let mut reasons = Vec::new();
    if catalog.xl_manifest(pack_id)?.is_some() {
        reasons.push("XL part packs require whole-series compaction".into());
    }
    if live_records.is_empty() {
        reasons.push("no live records: use ordinary reachability GC instead".into());
    }
    if obsolete_storage_bytes < policy.minimum_obsolete_bytes {
        reasons.push("obsolete bytes are below the configured threshold".into());
    }
    if obsolete_fraction < policy.minimum_obsolete_fraction {
        reasons.push("obsolete fraction is below the configured threshold".into());
    }
    if early && !policy.allow_early_deletion {
        reasons.push("Glacier minimum storage duration has not elapsed".into());
    }
    let savings = estimate_first_year_savings(
        config,
        pricing,
        &pack,
        total_storage,
        live_storage_bytes,
        age_seconds,
    )?;
    if policy.require_positive_first_year_savings {
        match savings {
            None => reasons.push("required pricing is UNKNOWN".into()),
            Some(value) if value <= 0.0 => {
                reasons.push("estimated first-year savings are not positive".into());
            }
            Some(_) => {}
        }
    }
    let eligible = reasons.is_empty();
    Ok(CompactionCandidate {
        pack_id,
        total_records: records.len() as u64,
        live_records: live_records.len() as u64,
        obsolete_records: records.len() as u64 - live_records.len() as u64,
        live_plaintext_bytes,
        obsolete_plaintext_bytes,
        live_storage_bytes,
        obsolete_storage_bytes,
        obsolete_fraction,
        age_days,
        minimum_storage_days: minimum_days,
        early_deletion: early,
        eligible,
        reasons,
        estimated_first_year_net_savings: savings,
    })
}

fn estimate_first_year_savings(
    config: &Config,
    pricing: Option<&RegionalPricing>,
    pack: &crate::catalog::CatalogPack,
    old_storage_bytes: u64,
    live_storage_bytes: u64,
    age_seconds: i64,
) -> Result<Option<f64>> {
    let Some(pricing) = pricing else {
        return Ok(None);
    };
    let class = pricing.class(pack.storage_class);
    let Some(storage_price) = class.storage_gb_month else {
        return Ok(None);
    };
    let Some(retrieval_price) = (match config.restore.tier.to_ascii_lowercase().as_str() {
        "bulk" => class.retrieval_bulk_gb,
        "standard" => class.retrieval_standard_gb,
        "expedited" => class.retrieval_expedited_gb,
        _ => None,
    }) else {
        return Ok(None);
    };
    let Some(restore_request) = class.restore_request_per_1000 else {
        return Ok(None);
    };
    let Some(put_request) = class.put_per_1000 else {
        return Ok(None);
    };
    let Some(temporary_price) = class.temporary_restore_gb_month else {
        return Ok(None);
    };
    let Some(metadata_put) = pricing.standard_put_per_1000 else {
        return Ok(None);
    };
    let copies = if pack.protection_mode == ProtectionMode::Mirror {
        2.0
    } else {
        1.0
    };
    let gib = 1024.0 * 1024.0 * 1024.0;
    let storage_savings = (old_storage_bytes.saturating_sub(live_storage_bytes)) as f64 / gib
        * storage_price
        * 12.0
        * copies;
    let retrieval_cost = old_storage_bytes as f64 / gib * retrieval_price
        + restore_request / 1000.0
        + old_storage_bytes as f64 / gib
            * temporary_price
            * f64::from(config.restore.restored_copy_days)
            / 30.0;
    let upload_parts =
        (live_storage_bytes.max(1) as f64 / config.network.multipart_part_size as f64).ceil();
    let upload_cost = upload_parts * put_request * copies / 1000.0 + 4.0 * metadata_put / 1000.0;
    let remaining_days =
        (i64::from(pack.storage_class.minimum_storage_days()) * 86_400 - age_seconds).max(0) as f64
            / 86_400.0;
    let early_penalty =
        old_storage_bytes as f64 / gib * storage_price * (remaining_days / 30.0) * copies;
    Ok(Some(
        storage_savings - retrieval_cost - upload_cost - early_penalty,
    ))
}

pub async fn prepare_compaction(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    config: &Config,
    pricing: Option<&RegionalPricing>,
    policy: &CompactionPolicy,
    pack_id: Uuid,
) -> Result<CompactionJob> {
    if let Some(job) = compaction_job_for_pack(catalog, pack_id)? {
        return Ok(job);
    }
    let live = live_content_ids(catalog)?;
    let records = catalog.list_pack_records(pack_id)?;
    let assessment = assess_pack(catalog, config, pricing, policy, pack_id, &records, &live)?;
    if !assessment.eligible {
        return Err(Error::UnsafeOperation(format!(
            "pack {pack_id} is not economically and operationally eligible: {}",
            assessment.reasons.join("; ")
        )));
    }
    let pack = catalog.get_pack(pack_id)?;
    let dataset_id = pack
        .dataset_id
        .ok_or_else(|| Error::Configuration("compaction requires a pack dataset".into()))?;
    let target_snapshot_id = catalog
        .latest_complete_snapshot(dataset_id)?
        .ok_or_else(|| Error::NotArchived("pack dataset has no completed snapshot".into()))?;
    let expected_root_etag = crate::recovery::catalog_root_etag(
        storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await?;
    let job = CompactionJob {
        job_id: Uuid::new_v4(),
        old_pack_id: pack_id,
        target_snapshot_id,
        state: "prepared".into(),
        expected_root_etag,
        live_records: assessment.live_records,
        obsolete_records: assessment.obsolete_records,
        live_bytes: assessment.live_plaintext_bytes,
        obsolete_bytes: assessment.obsolete_plaintext_bytes,
    };
    catalog.connection().execute(
        "INSERT INTO compaction_jobs (job_id, vault_id, old_pack_id, target_snapshot_id, state, \
         expected_root_etag, live_records, obsolete_records, live_bytes, obsolete_bytes, created_unix, updated_unix) \
         VALUES (?1, ?2, ?3, ?4, 'prepared', ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
        params![
            job.job_id.to_string(),
            catalog.vault_id().to_string(),
            pack_id.to_string(),
            target_snapshot_id.to_string(),
            job.expected_root_etag,
            assessment.live_records as i64,
            assessment.obsolete_records as i64,
            assessment.live_plaintext_bytes as i64,
            assessment.obsolete_plaintext_bytes as i64,
            now_unix(),
        ],
    )?;
    Ok(job)
}

pub fn compaction_job_for_pack(catalog: &Catalog, pack_id: Uuid) -> Result<Option<CompactionJob>> {
    catalog
        .connection()
        .query_row(
            "SELECT job_id, old_pack_id, target_snapshot_id, state, expected_root_etag, live_records, \
             obsolete_records, live_bytes, obsolete_bytes FROM compaction_jobs WHERE old_pack_id = ?1",
            params![pack_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            },
        )
        .optional()?
        .map(|(job, old, snapshot, state, etag, live, obsolete, live_bytes, obsolete_bytes)| {
            Ok(CompactionJob {
                job_id: Uuid::parse_str(&job).map_err(|e| Error::Integrity(e.to_string()))?,
                old_pack_id: Uuid::parse_str(&old).map_err(|e| Error::Integrity(e.to_string()))?,
                target_snapshot_id: Uuid::parse_str(&snapshot)
                    .map_err(|e| Error::Integrity(e.to_string()))?,
                state,
                expected_root_etag: etag,
                live_records: live as u64,
                obsolete_records: obsolete as u64,
                live_bytes: live_bytes as u64,
                obsolete_bytes: obsolete_bytes as u64,
            })
        })
        .transpose()
}

pub fn live_content_ids(catalog: &Catalog) -> Result<BTreeSet<Uuid>> {
    let mut snapshots = catalog.list_retained_snapshots()?;
    for dataset in catalog.list_datasets()? {
        snapshots.extend(
            catalog
                .list_snapshots(dataset.dataset_id)?
                .into_iter()
                .filter(|snapshot| snapshot.status == SnapshotStatus::Prepared),
        );
    }
    let mut contents = BTreeSet::new();
    for snapshot in snapshots {
        contents.extend(catalog.snapshot_content_ids(snapshot.root_directory_id)?);
    }
    Ok(contents)
}

fn aliases_for_records(catalog: &Catalog, records: &[PackRecord]) -> Result<Vec<NamespaceEntry>> {
    let content: BTreeSet<Uuid> = records.iter().map(|record| record.content_id).collect();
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

pub(crate) fn state_is_migrated(state: &str) -> bool {
    matches!(state, "local-committed" | "published")
}

fn storage_class_needs_restore(class: StorageClass) -> bool {
    class != StorageClass::GlacierInstantRetrieval
}

pub async fn execute_compaction(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    job_id: Uuid,
) -> Result<CompactionReport> {
    execute_compaction_with_review(
        catalog,
        keys,
        storage,
        config,
        job_id,
        None,
        &CompactionPolicy {
            allow_early_deletion: true,
            require_positive_first_year_savings: false,
            ..CompactionPolicy::default()
        },
    )
    .await
}

pub async fn execute_compaction_with_review(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    job_id: Uuid,
    pricing: Option<&RegionalPricing>,
    policy: &CompactionPolicy,
) -> Result<CompactionReport> {
    let mut job = load_compaction_job(catalog, job_id)?;
    if job.state == "published" {
        return compaction_report(catalog, job);
    }
    if job.state == "prepared" {
        evacuate_records(catalog, keys, storage, config, &job).await?;
        catalog.connection().execute(
            "UPDATE compaction_jobs SET state = 'evacuated', updated_unix = ?2 WHERE job_id = ?1",
            params![job.job_id.to_string(), now_unix()],
        )?;
        job.state = "evacuated".into();
    }
    if job.state == "evacuated" {
        let review = review_replacement(catalog, config, pricing, policy, &job)?;
        commit_local_moves(catalog, &job, &review)?;
        job.state = "local-committed".into();
    }
    let expected = crate::recovery::catalog_root_etag(
        storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await?;
    let published = crate::recovery::publish_catalog(
        catalog,
        keys,
        storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
        job.target_snapshot_id,
        config.packing.compression_level,
        expected,
    )
    .await?;
    catalog.connection().execute(
        "UPDATE compaction_jobs SET state = 'published', expected_root_etag = NULL, updated_unix = ?2 WHERE job_id = ?1",
        params![job.job_id.to_string(), now_unix()],
    )?;
    catalog.record_generation_id(
        published.generation_id,
        Some(&published.object.bucket),
        Some(&published.object.key),
        &published.checksum,
    )?;
    job.state = "published".into();
    compaction_report(catalog, job)
}

async fn evacuate_records(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    job: &CompactionJob,
) -> Result<()> {
    let old_pack = catalog.get_pack(job.old_pack_id)?;
    let live = live_content_ids(catalog)?;
    let old_records = catalog.list_pack_records(job.old_pack_id)?;
    let all_old_records = old_records.clone();
    let already_moved = moved_content_ids(catalog, job.job_id)?;
    let mut remaining: Vec<PackRecord> = old_records
        .into_iter()
        .filter(|record| {
            live.contains(&record.content_id) && !already_moved.contains(&record.content_id)
        })
        .collect();
    if already_moved.len() as u64 + remaining.len() as u64 != job.live_records {
        return Err(Error::UnsafeOperation(
            "live snapshot references changed after compaction planning; re-plan required".into(),
        ));
    }
    if remaining.is_empty() {
        return Ok(());
    }
    remaining.sort_by_key(|record| record.record_offset);
    restore_old_pack(catalog, storage, config, &old_pack, &remaining).await?;
    let mut groups: Vec<Vec<PackRecord>> = Vec::new();
    let mut current = Vec::new();
    let mut current_size = 0_u64;
    for record in remaining.iter().cloned() {
        if !current.is_empty()
            && current_size.saturating_add(record.original_size) > config.packing.target_pack_size
        {
            groups.push(std::mem::take(&mut current));
            current_size = 0;
        }
        current_size = current_size.saturating_add(record.original_size);
        current.push(record);
        if current_size >= config.packing.target_pack_size {
            groups.push(std::mem::take(&mut current));
            current_size = 0;
        }
    }
    if !current.is_empty() {
        groups.push(current);
    }
    let scratch = tempfile::Builder::new()
        .prefix("gpk-compaction")
        .tempdir_in(&config.encryption.scratch_directory)
        .map_err(Error::IoDirect)?;
    let required_dictionaries: BTreeSet<Uuid> = remaining
        .iter()
        .filter_map(|record| record.dictionary_record_id)
        .collect();
    let mut dictionaries = std::collections::BTreeMap::new();
    for base in all_old_records
        .iter()
        .filter(|record| required_dictionaries.contains(&record.record_id))
    {
        let range_path = scratch
            .path()
            .join(format!("dictionary-{}.record", base.record_id));
        storage
            .get_range(
                &crate::storage::ObjectRef::new(&old_pack.bucket, &old_pack.object_key),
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
        dictionaries.insert(
            base.record_id,
            crate::restore::read_dictionary_tail(&plaintext_path)?,
        );
    }
    for group in groups {
        let mut inputs = Vec::new();
        for record in &group {
            let range_path = scratch.path().join(format!("{}.record", record.record_id));
            storage
                .get_range(
                    &crate::storage::ObjectRef::new(&old_pack.bucket, &old_pack.object_key),
                    record.record_offset,
                    record.record_length,
                    &range_path,
                )
                .await?;
            let mut local = record.clone();
            local.record_offset = 0;
            let metadata = crate::pack::read_record_metadata_range(&range_path, keys, &local)?;
            let plaintext_path = scratch.path().join(format!("{}.plain", record.content_id));
            if let Some(dictionary_id) = record.dictionary_record_id {
                let dictionary = dictionaries.get(&dictionary_id).ok_or_else(|| {
                    Error::Integrity("evacuation dictionary dependency is missing".into())
                })?;
                crate::pack::extract_record_range_with_dictionary(
                    &range_path,
                    keys,
                    &local,
                    &plaintext_path,
                    dictionary,
                )?;
            } else {
                crate::pack::extract_record_range(&range_path, keys, &local, &plaintext_path)?;
            }
            inputs.push(crate::pack::PackBuildInput {
                source_path: plaintext_path,
                content_id: record.content_id,
                plaintext_sha256: record.plaintext_sha256,
                original_size: record.original_size,
                metadata,
                xl_part: None,
            });
        }
        let pack_path = scratch
            .path()
            .join(format!("replacement-{}.gpk", Uuid::new_v4()));
        let built = crate::pack::build_pack_with_dictionary(
            &pack_path,
            &inputs,
            keys,
            config.packing.compression_level,
            config.packing.compression_frame_size,
            config.packing.dictionary_enabled,
        )?;
        if built.file_size > config.packing.max_pack_size {
            return Err(Error::UnsafeOperation(
                "replacement pack exceeds maximum size".into(),
            ));
        }
        crate::pack::verify_pack(&built.path, keys)?;
        upload_replacement(catalog, keys, storage, config, job, &old_pack, &built).await?;
    }
    Ok(())
}

async fn restore_old_pack(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    config: &Config,
    pack: &crate::catalog::CatalogPack,
    records: &[PackRecord],
) -> Result<()> {
    if !storage_class_needs_restore(pack.storage_class) {
        return Ok(());
    }
    let pack_plan = crate::restore::RestorePackPlan {
        pack_id: pack.pack_id,
        object: crate::storage::ObjectRef::new(&pack.bucket, &pack.object_key),
        storage_class: pack.storage_class,
        full_pack_size: pack.pack_file_size.unwrap_or(0),
        records: records.to_vec(),
        dictionary_records: crate::restore::dictionary_dependencies(records),
        selected_replica_id: None,
        restore_status: "not-requested".into(),
        new_restore_request: true,
    };
    let plan = crate::restore::RestorePlan {
        snapshot_id: Uuid::nil(),
        logical_files: 0,
        unique_contents: 0,
        unique_packs: 1,
        already_available_packs: 0,
        new_restore_requests: 1,
        total_full_pack_bytes: pack_plan.full_pack_size,
        bytes_requiring_restoration: pack_plan.full_pack_size,
        download_volume_bytes: 0,
        directories: Vec::new(),
        symlinks: Vec::new(),
        files: Vec::new(),
        packs: vec![pack_plan],
        expected_time_seconds: None,
    };
    let options = crate::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )?;
    crate::restore::prefetch_restores(catalog, storage, &plan, &options).await?;
    Ok(())
}

async fn upload_replacement(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    config: &Config,
    job: &CompactionJob,
    old_pack: &crate::catalog::CatalogPack,
    built: &crate::pack::BuiltPack,
) -> Result<()> {
    let object = crate::storage::ObjectRef::new(
        &config.buckets.archive,
        format!(
            "{}/compaction/{}.gcp",
            config.buckets.archive_prefix, built.index.pack_id
        ),
    );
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
        job.target_snapshot_id,
    );
    let options = crate::storage::PutOptions::immutable(
        old_pack.storage_class,
        std::collections::BTreeMap::from([
            ("gp-format".into(), "1".into()),
            ("gp-pack-id".into(), built.index.pack_id.to_string()),
            ("gp-checksum".into(), hex::encode(built.full_pack_checksum)),
        ]),
    )
    .with_multipart(
        config.network.multipart_threshold,
        config.network.multipart_part_size,
    )
    .with_multipart_manifest(multipart_manifest);
    storage.put_file(&object, &built.path, &options).await?;
    let head = storage.head(&object).await?;
    if head.size != built.file_size {
        return Err(Error::Integrity(
            "replacement pack upload size mismatch".into(),
        ));
    }
    let mut replica = None;
    if old_pack.protection_mode == ProtectionMode::Mirror {
        let bucket = config.buckets.mirror_archive.as_ref().ok_or_else(|| {
            Error::Configuration("mirror bucket is required for compaction".into())
        })?;
        let replica_object =
            crate::storage::ObjectRef::new(bucket, format!("replicas/{}.gpk", built.index.pack_id));
        storage
            .put_file(&replica_object, &built.path, &options)
            .await?;
        let replica_head = storage.head(&replica_object).await?;
        if replica_head.size != built.file_size {
            return Err(Error::Integrity("replacement replica size mismatch".into()));
        }
        replica = Some(crate::capsule::CapsuleReplica {
            object: replica_object,
            storage_class: old_pack.storage_class,
            verified: true,
        });
    }
    let capsule_object = crate::storage::ObjectRef::new(
        &config.buckets.catalog,
        format!(
            "{}/capsules/{capsule_id}.gpc",
            config.buckets.catalog_prefix
        ),
    );
    let sealed = crate::capsule::seal_capsule(
        &built.index,
        &crate::capsule::CapsuleSpec {
            capsule_id,
            object: object.clone(),
            storage_class: old_pack.storage_class,
            protection_mode: old_pack.protection_mode,
            pack_file_size: built.file_size,
            pack_checksum: built.full_pack_checksum,
            aliases: aliases_for_records(catalog, &built.index.records)?,
            replicas: replica.iter().cloned().collect(),
        },
        keys,
        config.packing.compression_level,
    )?;
    storage
        .put_bytes(
            &capsule_object,
            &sealed.bytes,
            &crate::storage::PutOptions::new().with_if_none_match(true),
        )
        .await?;
    register_replacement(
        catalog,
        job,
        old_pack,
        built,
        &object,
        &capsule_object,
        sealed.checksum,
        replica,
    )
}

#[allow(clippy::too_many_arguments)]
fn register_replacement(
    catalog: &Catalog,
    job: &CompactionJob,
    old_pack: &crate::catalog::CatalogPack,
    built: &crate::pack::BuiltPack,
    object: &crate::storage::ObjectRef,
    capsule: &crate::storage::ObjectRef,
    capsule_checksum: [u8; 32],
    replica: Option<crate::capsule::CapsuleReplica>,
) -> Result<()> {
    let capsule_id = Uuid::parse_str(
        capsule
            .key
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .trim_end_matches(".gpc"),
    )
    .map_err(|e| Error::Integrity(format!("invalid capsule key: {e}")))?;
    let connection = catalog.connection();
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| {
        connection.execute(
            "INSERT INTO packs (pack_id, vault_id, dataset_id, bucket, object_key, storage_class, protection_mode, \
             state, record_count, total_plaintext_bytes, total_compressed_bytes, total_encrypted_bytes, pack_checksum, \
             pack_file_size, created_unix, uploaded_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9, ?10, ?11, ?12, ?13, ?14, NULL)",
            params![
                built.index.pack_id.to_string(),
                catalog.vault_id().to_string(),
                old_pack.dataset_id.map(|id| id.to_string()),
                object.bucket,
                object.key,
                storage_db_name(old_pack.storage_class),
                protection_db_name(old_pack.protection_mode),
                built.index.records.len() as i64,
                built.index.total_plaintext_bytes as i64,
                built.index.total_compressed_bytes as i64,
                built.index.total_encrypted_bytes as i64,
                built.full_pack_checksum.as_slice(),
                built.file_size as i64,
                built.index.created_unix,
            ],
        )?;
        connection.execute(
            "INSERT INTO pack_capsules (capsule_id, pack_id, bucket, object_key, checksum, created_unix, verified) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
            params![capsule_id.to_string(), built.index.pack_id.to_string(), capsule.bucket, capsule.key, capsule_checksum.as_slice(), now_unix()],
        )?;
        let position: i64 = connection.query_row(
            "SELECT COALESCE(MAX(position), -1) + 1 FROM compaction_new_packs WHERE job_id = ?1",
            params![job.job_id.to_string()],
            |row| row.get(0),
        )?;
        connection.execute(
            "INSERT INTO compaction_new_packs (job_id, pack_id, position) VALUES (?1, ?2, ?3)",
            params![
                job.job_id.to_string(),
                built.index.pack_id.to_string(),
                position
            ],
        )?;
        let mut statement = connection.prepare(
            "INSERT INTO compaction_record_moves (job_id, content_id, old_pack_id, old_record_id, new_pack_id, \
             new_record_id, new_offset, new_length, compressed_size, compression_algorithm, encryption_algorithm, key_reference, dictionary_record_id) \
             SELECT ?1, cl.content_id, cl.pack_id, cl.record_id, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10 \
             FROM content_locations cl WHERE cl.content_id = ?11 AND cl.pack_id = ?12 AND cl.record_id = ?13",
        )?;
        let old_record_ids: std::collections::BTreeMap<Uuid, String> = catalog
            .list_pack_records(old_pack.pack_id)?
            .into_iter()
            .map(|record| (record.content_id, record.record_id.to_string()))
            .collect();
        for record in &built.index.records {
            let changed = statement.execute(params![
                job.job_id.to_string(),
                built.index.pack_id.to_string(),
                record.record_id.to_string(),
                record.record_offset as i64,
                record.record_length as i64,
                record.compressed_size as i64,
                compression_db_name(record.compression_algorithm),
                encryption_db_name(record.encryption_algorithm),
                record.key_reference,
                record.dictionary_record_id.map(|id| id.to_string()),
                record.content_id.to_string(),
                old_pack.pack_id.to_string(),
                old_record_ids
                    .get(&record.content_id)
                    .ok_or_else(|| { Error::Integrity("old record identity is missing".into()) })?,
            ])?;
            if changed != 1 {
                return Err(Error::Integrity(format!(
                    "live content {} moved during evacuation",
                    record.content_id
                )));
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => connection.execute_batch("COMMIT")?,
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            return Err(error);
        }
    }
    if let Some(replica) = replica {
        catalog.register_replica(
            built.index.pack_id,
            &replica.object.bucket,
            &replica.object.key,
            replica.storage_class,
            PackState::Verified,
        )?;
    }
    Ok(())
}

fn storage_db_name(class: StorageClass) -> &'static str {
    match class {
        StorageClass::GlacierFlexibleRetrieval => "glacier-flexible-retrieval",
        StorageClass::GlacierDeepArchive => "glacier-deep-archive",
        StorageClass::GlacierInstantRetrieval => "glacier-instant-retrieval",
    }
}

fn protection_db_name(mode: ProtectionMode) -> &'static str {
    match mode {
        ProtectionMode::Single => "single",
        ProtectionMode::Protected => "protected",
        ProtectionMode::Mirror => "mirror",
    }
}

fn compression_db_name(algorithm: crate::model::CompressionAlgorithm) -> &'static str {
    match algorithm {
        crate::model::CompressionAlgorithm::None => "none",
        crate::model::CompressionAlgorithm::Zstd => "zstd",
        crate::model::CompressionAlgorithm::ZstdDictionary => "zstd-dictionary",
    }
}

fn encryption_db_name(algorithm: crate::model::EncryptionAlgorithm) -> &'static str {
    match algorithm {
        crate::model::EncryptionAlgorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
    }
}

struct MeasuredReview {
    replacement_bytes: u64,
    savings: Option<f64>,
}

fn review_replacement(
    catalog: &Catalog,
    config: &Config,
    pricing: Option<&RegionalPricing>,
    policy: &CompactionPolicy,
    job: &CompactionJob,
) -> Result<MeasuredReview> {
    let old_pack = catalog.get_pack(job.old_pack_id)?;
    let replacement_bytes: i64 = catalog.connection().query_row(
        "SELECT COALESCE(SUM(pack_file_size), 0) FROM packs WHERE pack_id IN \
         (SELECT pack_id FROM compaction_new_packs WHERE job_id = ?1)",
        params![job.job_id.to_string()],
        |row| row.get(0),
    )?;
    if replacement_bytes <= 0 {
        return Err(Error::Integrity(
            "compaction has no measured replacement bytes".into(),
        ));
    }
    let age = now_unix().saturating_sub(old_pack.created_unix).max(0);
    if age < i64::from(old_pack.storage_class.minimum_storage_days()) * 86_400
        && !policy.allow_early_deletion
    {
        return Err(Error::UnsafeOperation(
            "Glacier minimum storage duration has not elapsed".into(),
        ));
    }
    let savings = match pricing {
        Some(pricing) => estimate_first_year_savings(
            config,
            Some(pricing),
            &old_pack,
            old_pack.pack_file_size.unwrap_or(0),
            replacement_bytes as u64,
            age,
        )?,
        None => None,
    };
    catalog.connection().execute(
        "UPDATE compaction_jobs SET replacement_bytes = ?2, measured_first_year_net_savings = COALESCE(?3, measured_first_year_net_savings), updated_unix = ?4 WHERE job_id = ?1",
        params![job.job_id.to_string(), replacement_bytes, savings, now_unix()],
    )?;
    if policy.require_positive_first_year_savings {
        match savings {
            None => {
                return Err(Error::PriceUnknown(
                    "measured compaction savings require complete regional pricing".into(),
                ));
            }
            Some(value) if value <= 0.0 => {
                return Err(Error::UnsafeOperation(format!(
                    "measured first-year compaction savings are not positive: {value}"
                )));
            }
            Some(_) => {}
        }
    }
    Ok(MeasuredReview {
        replacement_bytes: replacement_bytes as u64,
        savings,
    })
}

fn commit_local_moves(
    catalog: &Catalog,
    job: &CompactionJob,
    review: &MeasuredReview,
) -> Result<()> {
    let connection = catalog.connection();
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| {
        let state: String = connection.query_row(
            "SELECT state FROM compaction_jobs WHERE job_id = ?1",
            params![job.job_id.to_string()],
            |row| row.get(0),
        )?;
        if state != "evacuated" {
            return Err(Error::UnsafeOperation(format!(
                "compaction job {} cannot commit from state {state}",
                job.job_id
            )));
        }
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM compaction_record_moves WHERE job_id = ?1",
            params![job.job_id.to_string()],
            |row| row.get(0),
        )?;
        if count as u64 != job.live_records {
            return Err(Error::Integrity(
                "not every surviving record has a verified replacement".into(),
            ));
        }
        let mut statement = connection.prepare(
            "SELECT content_id, old_pack_id, old_record_id, new_pack_id, new_record_id, new_offset, new_length, \
             compressed_size, compression_algorithm, encryption_algorithm, key_reference, dictionary_record_id FROM compaction_record_moves WHERE job_id = ?1",
        )?;
        let rows = statement.query_map(params![job.job_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, Option<String>>(11)?,
            ))
        })?;
        for row in rows {
            let (
                content,
                old_pack,
                old_record,
                new_pack,
                new_record,
                offset,
                length,
                compressed,
                compression,
                encryption,
                key,
                dictionary_id,
            ) = row?;
            let changed = connection.execute(
                "UPDATE content_locations SET pack_id = ?2, record_id = ?3, record_offset = ?4, record_length = ?5, \
                 compressed_size = ?6, compression_algorithm = ?7, encryption_algorithm = ?8, key_reference = ?9, dictionary_record_id = ?10 \
                 WHERE content_id = ?1 AND pack_id = ?11 AND record_id = ?12 AND location_kind = 'archive'",
                params![content, new_pack, new_record, offset, length, compressed, compression, encryption, key, dictionary_id, old_pack, old_record],
            )?;
            if changed != 1 {
                return Err(Error::Integrity(
                    "a live record changed location before compaction commit".into(),
                ));
            }
        }
        connection.execute(
            "UPDATE packs SET state = 'verified', uploaded_unix = ?1 WHERE pack_id IN \
             (SELECT pack_id FROM compaction_new_packs WHERE job_id = ?2) AND state = 'pending'",
            params![now_unix(), job.job_id.to_string()],
        )?;
        connection.execute(
            "UPDATE compaction_jobs SET state = 'local-committed', replacement_bytes = ?2, \
             measured_first_year_net_savings = COALESCE(?3, measured_first_year_net_savings), updated_unix = ?4 WHERE job_id = ?1",
            params![job.job_id.to_string(), review.replacement_bytes as i64, review.savings, now_unix()],
        )?;
        connection.execute(
            "INSERT INTO transaction_log (operation, entity_kind, entity_id, detail, created_unix) \
             VALUES ('local-commit', 'compaction', ?1, ?2, ?3)",
            params![
                job.job_id.to_string(),
                job.old_pack_id.to_string(),
                now_unix()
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
    Ok(())
}

fn load_compaction_job(catalog: &Catalog, job_id: Uuid) -> Result<CompactionJob> {
    let old_pack_id: String = catalog
        .connection()
        .query_row(
            "SELECT old_pack_id FROM compaction_jobs WHERE job_id = ?1",
            params![job_id.to_string()],
            |row| row.get(0),
        )
        .optional()?
        .ok_or_else(|| Error::Unsupported(format!("compaction job {job_id} not found")))?;
    let old_pack_id = Uuid::parse_str(&old_pack_id).map_err(|e| Error::Integrity(e.to_string()))?;
    let job = compaction_job_for_pack(catalog, old_pack_id)?
        .ok_or_else(|| Error::Integrity("compaction job disappeared".into()))?;
    if job.job_id != job_id {
        return Err(Error::Integrity("compaction job identity mismatch".into()));
    }
    Ok(job)
}

fn moved_content_ids(catalog: &Catalog, job_id: Uuid) -> Result<BTreeSet<Uuid>> {
    let mut statement = catalog
        .connection()
        .prepare("SELECT content_id FROM compaction_record_moves WHERE job_id = ?1")?;
    let rows = statement.query_map(params![job_id.to_string()], |row| row.get::<_, String>(0))?;
    let mut contents = BTreeSet::new();
    for row in rows {
        contents.insert(Uuid::parse_str(&row?).map_err(|e| Error::Integrity(e.to_string()))?);
    }
    Ok(contents)
}

pub fn compaction_new_pack_ids(catalog: &Catalog, job_id: Uuid) -> Result<Vec<Uuid>> {
    let mut statement = catalog
        .connection()
        .prepare("SELECT pack_id FROM compaction_new_packs WHERE job_id = ?1 ORDER BY position")?;
    let rows = statement.query_map(params![job_id.to_string()], |row| row.get::<_, String>(0))?;
    let mut packs = Vec::new();
    for row in rows {
        packs.push(Uuid::parse_str(&row?).map_err(|e| Error::Integrity(e.to_string()))?);
    }
    Ok(packs)
}

fn compaction_report(catalog: &Catalog, job: CompactionJob) -> Result<CompactionReport> {
    let original_pack_deleted = catalog
        .connection()
        .query_row(
            "SELECT 1 FROM compaction_deletions WHERE job_id = ?1",
            params![job.job_id.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
        .is_some();
    let new_pack_ids = compaction_new_pack_ids(catalog, job.job_id)?;
    let bytes = if new_pack_ids.is_empty() {
        0
    } else {
        catalog.connection().query_row(
            "SELECT COALESCE(SUM(pack_file_size), 0) FROM packs WHERE pack_id IN \
             (SELECT pack_id FROM compaction_new_packs WHERE job_id = ?1)",
            params![job.job_id.to_string()],
            |row| row.get::<_, i64>(0),
        )? as u64
    };
    let measured_savings = catalog.connection().query_row(
        "SELECT measured_first_year_net_savings FROM compaction_jobs WHERE job_id = ?1",
        params![job.job_id.to_string()],
        |row| row.get::<_, Option<f64>>(0),
    )?;
    Ok(CompactionReport {
        job_id: job.job_id,
        old_pack_id: job.old_pack_id,
        new_pack_ids,
        records_evacuated: job.live_records,
        bytes_evacuated: bytes,
        replacement_bytes: bytes,
        measured_first_year_net_savings: measured_savings,
        state: job.state,
        original_pack_deleted,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactionDeletionReport {
    pub job_id: Uuid,
    pub old_pack_id: Uuid,
    pub versions_deleted: u64,
    pub bytes_reclaimed: u64,
    pub early_deletion: bool,
    pub original_pack_deleted: bool,
}

pub async fn delete_compacted_pack(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    config: &Config,
    policy: &CompactionPolicy,
    job_id: Uuid,
    approval_token: &str,
) -> Result<CompactionDeletionReport> {
    let job = load_compaction_job(catalog, job_id)?;
    if job.state != "published" {
        return Err(Error::UnsafeOperation(
            "original pack cannot be deleted before the migrated catalog root is published".into(),
        ));
    }
    if let Some(report) = existing_deletion_report(catalog, &job)? {
        return Ok(report);
    }
    if !config.retention.allow_gc_execute {
        return Err(Error::UnsafeOperation(
            "compaction deletion requires retention.allow_gc_execute".into(),
        ));
    }
    let expected = config
        .retention
        .gc_approval_token
        .as_deref()
        .ok_or_else(|| {
            Error::Configuration("compaction deletion requires an approval token".into())
        })?;
    use subtle::ConstantTimeEq;
    if !bool::from(approval_token.as_bytes().ct_eq(expected.as_bytes())) {
        return Err(Error::Authentication);
    }
    let new_packs = compaction_new_pack_ids(catalog, job.job_id)?;
    if new_packs.is_empty() {
        return Err(Error::Integrity(
            "compaction has no replacement pack".into(),
        ));
    }
    for pack_id in &new_packs {
        if catalog.get_pack(*pack_id)?.state != PackState::Verified {
            return Err(Error::NotArchived(format!(
                "replacement pack {pack_id} is not verified"
            )));
        }
    }
    if catalog
        .required_pack_ids_all_retained()?
        .contains(&job.old_pack_id)
    {
        return Err(Error::UnsafeOperation(
            "a retained or prepared snapshot still references the original pack".into(),
        ));
    }
    if !catalog
        .list_retention_references(job.old_pack_id)?
        .is_empty()
    {
        return Err(Error::UnsafeOperation(
            "explicit retention references prevent original-pack deletion".into(),
        ));
    }
    let old_pack = catalog.get_pack(job.old_pack_id)?;
    let age = now_unix().saturating_sub(old_pack.created_unix).max(0);
    let early = age < i64::from(old_pack.storage_class.minimum_storage_days()) * 86_400;
    if early && !policy.allow_early_deletion {
        return Err(Error::UnsafeOperation(
            "Glacier minimum storage duration has not elapsed".into(),
        ));
    }
    if age < i64::from(policy.deleted_pack_grace_days) * 86_400 {
        return Err(Error::UnsafeOperation(
            "deleted-pack grace period has not elapsed".into(),
        ));
    }
    let mut objects = vec![crate::storage::ObjectRef::new(
        &old_pack.bucket,
        &old_pack.object_key,
    )];
    for replica in catalog.list_replicas(old_pack.pack_id)? {
        objects.push(crate::storage::ObjectRef::new(
            replica.bucket,
            replica.object_key,
        ));
    }
    if let Some(capsule) = catalog.get_capsule(old_pack.pack_id)? {
        objects.push(crate::storage::ObjectRef::new(
            capsule.bucket,
            capsule.object_key,
        ));
    }
    let mut versions_deleted = 0_u64;
    let mut bytes_reclaimed = 0_u64;
    for object in objects {
        let (versions, bytes) = delete_all_versions(storage, &object).await?;
        versions_deleted = versions_deleted.saturating_add(versions);
        bytes_reclaimed = bytes_reclaimed.saturating_add(bytes);
    }
    let connection = catalog.connection();
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| {
        connection.execute(
            "UPDATE file_contents SET durability = 'backup-pending' WHERE content_id IN \
             (SELECT content_id FROM content_locations WHERE pack_id = ?1)",
            params![old_pack.pack_id.to_string()],
        )?;
        connection.execute(
            "DELETE FROM content_locations WHERE pack_id = ?1",
            params![old_pack.pack_id.to_string()],
        )?;
        connection.execute(
            "DELETE FROM pack_capsules WHERE pack_id = ?1",
            params![old_pack.pack_id.to_string()],
        )?;
        connection.execute(
            "UPDATE pack_replicas SET status = 'failed' WHERE pack_id = ?1",
            params![old_pack.pack_id.to_string()],
        )?;
        connection.execute(
            "UPDATE packs SET state = 'failed' WHERE pack_id = ?1",
            params![old_pack.pack_id.to_string()],
        )?;
        connection.execute(
            "INSERT INTO compaction_deletions (job_id, old_pack_id, deleted_unix, versions_deleted, bytes_reclaimed) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![job.job_id.to_string(), old_pack.pack_id.to_string(), now_unix(), versions_deleted as i64, bytes_reclaimed as i64],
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
    Ok(CompactionDeletionReport {
        job_id: job.job_id,
        old_pack_id: job.old_pack_id,
        versions_deleted,
        bytes_reclaimed,
        early_deletion: early,
        original_pack_deleted: true,
    })
}

async fn delete_all_versions(
    storage: &dyn ObjectStorage,
    object: &crate::storage::ObjectRef,
) -> Result<(u64, u64)> {
    let mut bytes = 0_u64;
    let mut count = 0_u64;
    let mut seen = BTreeSet::new();
    loop {
        let versions = storage.list_versions(object).await?;
        if versions.is_empty() {
            break;
        }
        for version in versions {
            if !seen.insert(version.version_id.clone()) {
                return Err(Error::Storage(format!(
                    "object version did not disappear during reclamation: {}",
                    object.display_id()
                )));
            }
            bytes = bytes.saturating_add(version.size);
            count = count.saturating_add(1);
            storage.delete(object, Some(&version.version_id)).await?;
        }
    }
    Ok((count, bytes))
}

fn existing_deletion_report(
    catalog: &Catalog,
    job: &CompactionJob,
) -> Result<Option<CompactionDeletionReport>> {
    catalog
        .connection()
        .query_row(
            "SELECT versions_deleted, bytes_reclaimed FROM compaction_deletions WHERE job_id = ?1",
            params![job.job_id.to_string()],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .optional()?
        .map(|(versions, bytes)| {
            Ok(CompactionDeletionReport {
                job_id: job.job_id,
                old_pack_id: job.old_pack_id,
                versions_deleted: versions as u64,
                bytes_reclaimed: bytes as u64,
                early_deletion: false,
                original_pack_deleted: true,
            })
        })
        .transpose()
}
