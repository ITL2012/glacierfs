use crate::catalog::{Catalog, CatalogPack};
use crate::config::Config;
use crate::keys::Keyring;
use crate::model::StorageClass;
use crate::pack::{
    PackRecord, extract_record_range, extract_record_range_with_dictionary, verify_pack,
};
use crate::restore::{
    RestoreOptions, RestorePackPlan, dictionary_dependencies, read_dictionary_tail,
};
use crate::storage::{ObjectRef, ObjectStorage, RestoreStatus, now_unix};
use crate::{Error, Result};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrityAuditMode {
    Metadata,
    Sampled,
    Full,
}

impl IntegrityAuditMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "metadata" => Ok(Self::Metadata),
            "sampled" => Ok(Self::Sampled),
            "full" => Ok(Self::Full),
            _ => Err(Error::Configuration(format!(
                "unknown integrity audit mode {value:?}"
            ))),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Sampled => "sampled",
            Self::Full => "full",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityAuditReport {
    pub schema_version: u16,
    pub mode: IntegrityAuditMode,
    pub complete: bool,
    pub checks_are_metadata_only: bool,
    pub packs_selected: u64,
    pub packs_verified: u64,
    pub records_selected: u64,
    pub records_verified: u64,
    pub deferred_records: u64,
    pub restore_bytes: u64,
    pub download_bytes: u64,
    pub range_requests: u64,
    pub cold_restore_requests: u64,
    pub estimated_cost_usd: Option<f64>,
    pub cost_status: String,
    pub notes: Vec<String>,
}

#[derive(Debug)]
struct Budget {
    restore: u64,
    download: u64,
    requests: u64,
}

pub async fn run_scheduled_integrity(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    config: &Config,
) -> Result<Vec<IntegrityAuditReport>> {
    run_scheduled_integrity_impl(catalog, storage, keys, config, None).await
}

pub async fn run_scheduled_integrity_for_dataset(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    config: &Config,
    dataset_id: Uuid,
) -> Result<Vec<IntegrityAuditReport>> {
    let resolved = config.for_dataset(catalog, dataset_id)?;
    run_scheduled_integrity_impl(catalog, storage, keys, &resolved, Some(dataset_id)).await
}

async fn run_scheduled_integrity_impl(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    config: &Config,
    dataset_id: Option<Uuid>,
) -> Result<Vec<IntegrityAuditReport>> {
    let mut reports = Vec::new();
    for (mode, interval) in [
        (
            IntegrityAuditMode::Metadata,
            config.integrity.metadata_interval_seconds,
        ),
        (
            IntegrityAuditMode::Sampled,
            config.integrity.sample_interval_seconds,
        ),
        (
            IntegrityAuditMode::Full,
            config.integrity.full_interval_seconds,
        ),
    ] {
        if interval == 0 || !mode_is_due(catalog, mode, interval)? {
            continue;
        }
        if mode == IntegrityAuditMode::Full && config.integrity.restore_budget_bytes == 0 {
            continue;
        }
        reports.push(run_integrity(catalog, storage, keys, config, mode, true, dataset_id).await?);
    }
    Ok(reports)
}

pub async fn run_integrity_audit(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    config: &Config,
    mode: IntegrityAuditMode,
) -> Result<IntegrityAuditReport> {
    run_integrity(catalog, storage, keys, config, mode, false, None).await
}

pub async fn run_integrity_audit_for_dataset(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    config: &Config,
    mode: IntegrityAuditMode,
    dataset_id: Uuid,
) -> Result<IntegrityAuditReport> {
    let resolved = config.for_dataset(catalog, dataset_id)?;
    run_integrity(
        catalog,
        storage,
        keys,
        &resolved,
        mode,
        false,
        Some(dataset_id),
    )
    .await
}

async fn run_integrity(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    config: &Config,
    mode: IntegrityAuditMode,
    due_only: bool,
    dataset_id: Option<Uuid>,
) -> Result<IntegrityAuditReport> {
    if mode == IntegrityAuditMode::Full && config.integrity.restore_budget_bytes == 0 {
        return Err(Error::UnsafeOperation(
            "full integrity verification requires an explicit restore budget".into(),
        ));
    }
    if mode == IntegrityAuditMode::Metadata {
        let audit = if let Some(dataset_id) = dataset_id {
            crate::recovery::audit_packs_for_dataset(catalog, storage, keys, dataset_id).await?
        } else {
            crate::recovery::audit_packs(catalog, storage, keys).await?
        };
        let report = IntegrityAuditReport {
            schema_version: 1,
            mode,
            complete: true,
            checks_are_metadata_only: true,
            packs_selected: audit.packs_checked,
            packs_verified: audit.healthy_packs,
            records_selected: 0,
            records_verified: 0,
            deferred_records: 0,
            restore_bytes: 0,
            download_bytes: 0,
            range_requests: 0,
            cold_restore_requests: 0,
            estimated_cost_usd: None,
            cost_status: "UNKNOWN: metadata audit does not estimate charges".into(),
            notes: vec![format!(
                "{} degraded and {} unrecoverable packs require review",
                audit.degraded_packs, audit.unrecoverable_packs
            )],
        };
        mark_mode_complete(catalog, mode)?;
        return Ok(report);
    }
    fs::create_dir_all(&config.encryption.scratch_directory)
        .map_err(|e| Error::io(&config.encryption.scratch_directory, e))?;
    let now = now_unix();
    let interval = match mode {
        IntegrityAuditMode::Sampled => config.integrity.sample_interval_seconds,
        IntegrityAuditMode::Full => config.integrity.full_interval_seconds,
        IntegrityAuditMode::Metadata => unreachable!(),
    };
    let last_verified = verification_times(catalog)?;
    let mut candidates: Vec<(CatalogPack, Vec<PackRecord>)> = Vec::new();
    for pack in catalog.list_packs()? {
        if dataset_id.is_some_and(|dataset| pack.dataset_id != Some(dataset)) {
            continue;
        }
        if pack.state != crate::catalog::PackState::Verified {
            continue;
        }
        let records = catalog
            .list_pack_records(pack.pack_id)?
            .into_iter()
            .filter(|record| {
                let due = last_verified.get(&record.record_id).is_none_or(|last| {
                    *last <= now && now.saturating_sub(*last) as u64 >= interval
                });
                let sampled = mode == IntegrityAuditMode::Full
                    || sample_includes(
                        record.content_id,
                        now,
                        interval,
                        config.integrity.sample_ppm,
                    );
                (!due_only || due) && sampled
            })
            .collect::<Vec<_>>();
        if !records.is_empty() {
            candidates.push((pack, records));
        }
    }
    let records_selected = candidates
        .iter()
        .map(|(_, records)| records.len() as u64)
        .sum();
    let mut report = IntegrityAuditReport {
        schema_version: 1,
        mode,
        complete: false,
        checks_are_metadata_only: false,
        packs_selected: candidates.len() as u64,
        packs_verified: 0,
        records_selected,
        records_verified: 0,
        deferred_records: 0,
        restore_bytes: 0,
        download_bytes: 0,
        range_requests: 0,
        cold_restore_requests: 0,
        estimated_cost_usd: None,
        cost_status: "UNKNOWN: supply current regional pricing for a charge estimate".into(),
        notes: Vec::new(),
    };
    let mut budget = Budget {
        restore: config.integrity.restore_budget_bytes,
        download: config.integrity.download_budget_bytes,
        requests: u64::from(config.integrity.request_budget),
    };
    for (pack, records) in candidates {
        let object = ObjectRef::new(&pack.bucket, &pack.object_key);
        let cold = pack.storage_class != StorageClass::GlacierInstantRetrieval
            && storage.restore_status(&object).await? != RestoreStatus::Available;
        let restore_bytes = if cold {
            pack.pack_file_size.unwrap_or(0)
        } else {
            0
        };
        let all_records = catalog.list_pack_records(pack.pack_id)?;
        let (download_bytes, requests) = if mode == IntegrityAuditMode::Full {
            (pack.pack_file_size.unwrap_or(0), 1)
        } else {
            let required = required_records(&records, &all_records);
            (
                required.iter().map(|record| record.record_length).sum(),
                required.len() as u64,
            )
        };
        if restore_bytes > budget.restore
            || download_bytes > budget.download
            || requests > budget.requests
        {
            report.deferred_records += records.len() as u64;
            continue;
        }
        let pack_plan = restore_pack_plan(&pack, &object, &records);
        let options = RestoreOptions::from_config(
            &config.restore,
            config.encryption.scratch_directory.clone(),
        )?;
        crate::restore::ensure_pack_available(catalog, storage, &pack_plan, &options).await?;
        if cold {
            report.restore_bytes = report.restore_bytes.saturating_add(restore_bytes);
            report.cold_restore_requests += 1;
            budget.restore = budget.restore.saturating_sub(restore_bytes);
        }
        let scratch = tempfile::Builder::new()
            .prefix("gpk-integrity")
            .tempdir_in(&config.encryption.scratch_directory)
            .map_err(Error::IoDirect)?;
        if mode == IntegrityAuditMode::Full {
            let path = scratch.path().join("verified.gpk");
            storage.get_range(&object, 0, download_bytes, &path).await?;
            verify_pack(&path, keys)?;
            report.download_bytes = report.download_bytes.saturating_add(download_bytes);
            report.range_requests += 1;
            budget.download = budget.download.saturating_sub(download_bytes);
            budget.requests = budget.requests.saturating_sub(1);
            for record in catalog.list_pack_records(pack.pack_id)? {
                mark_record_verified(catalog, &record)?;
                report.records_verified += 1;
            }
        } else {
            let required = required_records(&records, &all_records);
            let selected: BTreeSet<Uuid> = records.iter().map(|record| record.record_id).collect();
            let dictionary_ids: BTreeSet<Uuid> = records
                .iter()
                .filter_map(|record| record.dictionary_record_id)
                .collect();
            let mut dictionaries: BTreeMap<Uuid, Vec<u8>> = BTreeMap::new();
            for record in required {
                let range = scratch.path().join(format!("{}.record", record.record_id));
                storage
                    .get_range(&object, record.record_offset, record.record_length, &range)
                    .await?;
                report.download_bytes = report.download_bytes.saturating_add(record.record_length);
                report.range_requests += 1;
                let mut local = record.clone();
                local.record_offset = 0;
                let plaintext = scratch.path().join(format!("{}.plain", record.record_id));
                if let Some(dictionary_id) = record.dictionary_record_id {
                    let dictionary = dictionaries.get(&dictionary_id).ok_or_else(|| {
                        Error::Integrity("integrity dictionary was not downloaded".into())
                    })?;
                    extract_record_range_with_dictionary(
                        &range, keys, &local, &plaintext, dictionary,
                    )?;
                } else {
                    extract_record_range(&range, keys, &local, &plaintext)?;
                }
                if dictionary_ids.contains(&record.record_id) {
                    dictionaries.insert(record.record_id, read_dictionary_tail(&plaintext)?);
                }
                if selected.contains(&record.record_id) {
                    mark_record_verified(catalog, &record)?;
                    report.records_verified += 1;
                }
            }
            budget.download = budget.download.saturating_sub(download_bytes);
            budget.requests = budget.requests.saturating_sub(requests);
        }
        report.packs_verified += 1;
    }
    if report.deferred_records > 0 {
        report.notes.push(
            "Budget exhausted; deferred records remain due and no partial full verification is claimed"
                .into(),
        );
    }
    report.complete = report.deferred_records == 0;
    if report.complete {
        mark_mode_complete(catalog, mode)?;
    }
    Ok(report)
}

fn required_records(records: &[PackRecord], all_records: &[PackRecord]) -> Vec<PackRecord> {
    let selected: BTreeSet<Uuid> = records.iter().map(|record| record.record_id).collect();
    let dependencies: BTreeSet<Uuid> = records
        .iter()
        .filter_map(|record| record.dictionary_record_id)
        .collect();
    let mut required: Vec<_> = all_records
        .iter()
        .filter(|record| {
            selected.contains(&record.record_id) || dependencies.contains(&record.record_id)
        })
        .cloned()
        .collect();
    required.sort_by_key(|record| record.record_offset);
    required
}

fn restore_pack_plan(
    pack: &CatalogPack,
    object: &ObjectRef,
    records: &[PackRecord],
) -> RestorePackPlan {
    RestorePackPlan {
        pack_id: pack.pack_id,
        object: object.clone(),
        storage_class: pack.storage_class,
        full_pack_size: pack.pack_file_size.unwrap_or(0),
        records: records.to_vec(),
        dictionary_records: dictionary_dependencies(records),
        selected_replica_id: None,
        restore_status: "not-requested".into(),
        new_restore_request: true,
    }
}

fn sample_includes(content_id: Uuid, now: i64, interval: u64, ppm: u32) -> bool {
    if ppm == 0 {
        return false;
    }
    let epoch = (now.max(0) as u64) / interval.max(1);
    let digest = Sha256::new()
        .chain_update(content_id.as_bytes())
        .chain_update(epoch.to_le_bytes())
        .finalize();
    let score = u64::from_le_bytes(digest[..8].try_into().expect("digest prefix")) % 1_000_000;
    score < u64::from(ppm)
}

fn verification_times(catalog: &Catalog) -> Result<BTreeMap<Uuid, i64>> {
    let mut statement = catalog
        .connection()
        .prepare("SELECT record_id, last_verified_unix FROM integrity_record_verification")?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    })?;
    let mut times = BTreeMap::new();
    for row in rows {
        let (record, time) = row?;
        times.insert(
            Uuid::parse_str(&record).map_err(|e| Error::Integrity(e.to_string()))?,
            time,
        );
    }
    Ok(times)
}

fn mark_record_verified(catalog: &Catalog, record: &PackRecord) -> Result<()> {
    catalog.connection().execute(
        "INSERT INTO integrity_record_verification (record_id, content_id, last_verified_unix, result) \
         VALUES (?1, ?2, ?3, 'verified') ON CONFLICT(record_id) DO UPDATE SET \
         content_id = excluded.content_id, last_verified_unix = excluded.last_verified_unix, result = 'verified'",
        params![record.record_id.to_string(), record.content_id.to_string(), now_unix()],
    )?;
    Ok(())
}

fn mark_mode_complete(catalog: &Catalog, mode: IntegrityAuditMode) -> Result<()> {
    catalog.connection().execute(
        "INSERT INTO integrity_mode_runs (mode, last_completed_unix) VALUES (?1, ?2) \
         ON CONFLICT(mode) DO UPDATE SET last_completed_unix = excluded.last_completed_unix",
        params![mode.name(), now_unix()],
    )?;
    Ok(())
}

fn mode_is_due(catalog: &Catalog, mode: IntegrityAuditMode, interval: u64) -> Result<bool> {
    let last: Option<i64> = catalog
        .connection()
        .query_row(
            "SELECT last_completed_unix FROM integrity_mode_runs WHERE mode = ?1",
            params![mode.name()],
            |row| row.get(0),
        )
        .optional()?;
    let now = now_unix();
    Ok(last.is_none_or(|last| last <= now && now.saturating_sub(last) as u64 >= interval))
}
