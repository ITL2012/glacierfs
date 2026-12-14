//! Persistent, paged recovery with plan approval and physical usage caps.

use crate::catalog::{Catalog, EntryKind, NamespaceEntry, SnapshotStatus};
use crate::keys::Keyring;
use crate::model::{CompressionAlgorithm, EncryptionAlgorithm, RecordLocation, StorageClass};
use crate::pack::{PackRecord, extract_record_range};
use crate::progress::ProgressReporter;
use crate::restore::{RestoreFilePlan, XlRestorePart, parse_tier, validate_retrieval_tier};
use crate::storage::{ObjectRef, ObjectStorage, RestoreStatus, now_unix};
use crate::{Error, Result};
use futures::future::join_all;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use uuid::Uuid;

const PLAN_PAGE_SIZE: usize = 128;
const RECOVERY_FORMAT_VERSION: u16 = 1;

const RECOVERY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS recovery_jobs (
    job_id TEXT NOT NULL PRIMARY KEY,
    snapshot_id TEXT NOT NULL,
    selection TEXT,
    destination TEXT NOT NULL,
    policy_json TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    fingerprint TEXT NOT NULL DEFAULT '',
    budget_json TEXT,
    usage_json TEXT NOT NULL,
    state TEXT NOT NULL,
    planning_cursor TEXT,
    last_error TEXT,
    created_unix INTEGER NOT NULL,
    updated_unix INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_recovery_destination_active
    ON recovery_jobs(destination) WHERE state != 'completed';
CREATE TABLE IF NOT EXISTS recovery_entries (
    job_id TEXT NOT NULL,
    path TEXT NOT NULL,
    kind TEXT NOT NULL,
    depth INTEGER NOT NULL,
    entry_json TEXT NOT NULL,
    file_json TEXT,
    content_id TEXT,
    state TEXT NOT NULL DEFAULT 'pending',
    PRIMARY KEY (job_id, path)
);
CREATE INDEX IF NOT EXISTS idx_recovery_entries_state
    ON recovery_entries(job_id, state, kind, depth);
CREATE INDEX IF NOT EXISTS idx_recovery_entries_content
    ON recovery_entries(job_id, content_id);
CREATE TABLE IF NOT EXISTS recovery_packs (
    job_id TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    pack_json TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'unknown',
    restore_id TEXT,
    requested INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    PRIMARY KEY (job_id, pack_id)
);
CREATE INDEX IF NOT EXISTS idx_recovery_packs_state
    ON recovery_packs(job_id, state, pack_id);
CREATE TABLE IF NOT EXISTS recovery_records (
    job_id TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    plaintext_path TEXT,
    state TEXT NOT NULL DEFAULT 'pending',
    dictionary_only INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (job_id, pack_id, record_id)
);
CREATE INDEX IF NOT EXISTS idx_recovery_records_pending
    ON recovery_records(job_id, pack_id, state);
CREATE TABLE IF NOT EXISTS recovery_entry_records (
    job_id TEXT NOT NULL,
    path TEXT NOT NULL,
    pack_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    part_index INTEGER,
    PRIMARY KEY (job_id, path, pack_id, record_id)
);
CREATE INDEX IF NOT EXISTS idx_recovery_entry_records_record
    ON recovery_entry_records(job_id, pack_id, record_id);
CREATE TABLE IF NOT EXISTS recovery_contents (
    job_id TEXT NOT NULL,
    content_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    assembly_path TEXT,
    state TEXT NOT NULL DEFAULT 'pending',
    PRIMARY KEY (job_id, content_id)
);
CREATE TABLE IF NOT EXISTS recovery_content_parts (
    job_id TEXT NOT NULL,
    content_id TEXT NOT NULL,
    part_index INTEGER NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    PRIMARY KEY (job_id, content_id, part_index)
);
CREATE TABLE IF NOT EXISTS recovery_object_claims (
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    owner_job_id TEXT NOT NULL,
    claimed_unix INTEGER NOT NULL,
    PRIMARY KEY (bucket, object_key)
);
"#;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBudget {
    pub cold_restore_requests: u64,
    pub full_pack_restore_bytes: u64,
    pub download_bytes: u64,
    pub range_requests: u64,
    pub metadata_requests: u64,
}

impl RecoveryBudget {
    fn checked_add(self, other: Self) -> Result<Self> {
        Ok(Self {
            cold_restore_requests: self
                .cold_restore_requests
                .checked_add(other.cold_restore_requests)
                .ok_or_else(budget_overflow)?,
            full_pack_restore_bytes: self
                .full_pack_restore_bytes
                .checked_add(other.full_pack_restore_bytes)
                .ok_or_else(budget_overflow)?,
            download_bytes: self
                .download_bytes
                .checked_add(other.download_bytes)
                .ok_or_else(budget_overflow)?,
            range_requests: self
                .range_requests
                .checked_add(other.range_requests)
                .ok_or_else(budget_overflow)?,
            metadata_requests: self
                .metadata_requests
                .checked_add(other.metadata_requests)
                .ok_or_else(budget_overflow)?,
        })
    }

    fn require_within(self, limits: Self) -> Result<()> {
        let checks = [
            (
                "cold restore requests",
                self.cold_restore_requests,
                limits.cold_restore_requests,
            ),
            (
                "full-pack restore bytes",
                self.full_pack_restore_bytes,
                limits.full_pack_restore_bytes,
            ),
            ("download bytes", self.download_bytes, limits.download_bytes),
            ("range requests", self.range_requests, limits.range_requests),
            (
                "metadata/status/poll requests",
                self.metadata_requests,
                limits.metadata_requests,
            ),
        ];
        for (name, required, limit) in checks {
            if required > limit {
                return Err(Error::UnsafeOperation(format!(
                    "recovery budget for {name} is {limit}, but {required} is required; no recovery request was made"
                )));
            }
        }
        Ok(())
    }
}

fn budget_overflow() -> Error {
    Error::Configuration("recovery budget arithmetic overflow".into())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkRecoveryPolicy {
    pub tier: String,
    pub restored_copy_days: u32,
    pub poll_seconds: u64,
    pub maximum_wait_seconds: u64,
    pub coalesce_gap_bytes: u64,
    pub coalesce_max_bytes: u64,
    pub concurrency: usize,
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub scratch_directory: PathBuf,
}

impl BulkRecoveryPolicy {
    fn validate(&self) -> Result<()> {
        if self.restored_copy_days == 0 {
            return Err(Error::Configuration(
                "restored-copy duration must be at least one day".into(),
            ));
        }
        if self.concurrency == 0 || self.concurrency > 64 {
            return Err(Error::Configuration(
                "bulk recovery concurrency must be between 1 and 64".into(),
            ));
        }
        parse_tier(&self.tier)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkRecoveryPlan {
    pub format_version: u16,
    pub job_id: Uuid,
    pub snapshot_id: Uuid,
    pub selection: Option<String>,
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub destination: PathBuf,
    pub state: String,
    pub logical_files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub unique_contents: u64,
    pub unique_packs: u64,
    pub cold_restore_requests_worst_case: u64,
    pub full_pack_restore_bytes_worst_case: u64,
    pub download_bytes: u64,
    pub range_requests: u64,
    pub metadata_request_limit: u64,
    pub tier: String,
    pub restored_copy_days: u32,
    pub expected_time_seconds: Option<u64>,
    pub cost_estimate: String,
    pub pricing_provenance: String,
    pub plan_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkRecoveryStatus {
    #[serde(flatten)]
    pub plan: BulkRecoveryPlan,
    pub files_committed: u64,
    pub directories_committed: u64,
    pub symlinks_committed: u64,
    pub packs_completed: u64,
    pub packs_pending: u64,
    pub packs_failed: u64,
    pub usage: RecoveryBudget,
    pub budget: Option<RecoveryBudget>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkRecoveryReport {
    pub job_id: Uuid,
    pub state: String,
    pub files_committed: u64,
    pub logical_files: u64,
    pub packs_submitted: u64,
    pub packs_pending: u64,
    pub packs_available: u64,
    pub packs_completed: u64,
    pub packs_failed: u64,
    pub usage: RecoveryBudget,
    pub budget: RecoveryBudget,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RecoveryPack {
    pack_id: Uuid,
    object: ObjectRef,
    storage_class: StorageClass,
    full_pack_size: u64,
    selected_replica_id: Option<Uuid>,
}

#[derive(Debug)]
struct JobRow {
    plan: BulkRecoveryPlan,
    policy: BulkRecoveryPolicy,
    fingerprint: String,
    budget: Option<RecoveryBudget>,
    usage: RecoveryBudget,
    state: String,
    cursor: Option<String>,
    last_error: Option<String>,
}

#[derive(Debug)]
struct PackRow {
    pack: RecoveryPack,
    state: String,
    restore_id: Option<Uuid>,
    requested: bool,
}

#[derive(Debug)]
struct RecordRow {
    record: PackRecord,
    plaintext_path: Option<PathBuf>,
    state: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredPath(#[serde(with = "crate::path_encoding::pathbuf_serde")] PathBuf);

fn ensure_schema(catalog: &Catalog) -> Result<()> {
    catalog.connection().execute_batch(RECOVERY_SCHEMA)?;
    Ok(())
}

fn sql_u64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Integrity("recovery value exceeds SQLite range".into()))
}

fn sql_usize(value: usize) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Integrity("recovery value exceeds SQLite range".into()))
}

fn from_sql_u64(value: i64) -> Result<u64> {
    u64::try_from(value).map_err(|_| Error::Integrity("negative recovery value in catalog".into()))
}

fn stored_path(path: &Path) -> Result<String> {
    serde_json::to_string(&StoredPath(path.to_path_buf())).map_err(Into::into)
}

fn load_stored_path(value: &str) -> Result<PathBuf> {
    Ok(serde_json::from_str::<StoredPath>(value)?.0)
}

fn absolute_destination(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).map_err(|e| Error::io(path, e))?;
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return Err(Error::UnsafeOperation(
                        "bulk recovery destination escapes its filesystem root".into(),
                    ));
                }
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    match fs::symlink_metadata(&normalized) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(Error::UnsafeOperation(
                    "bulk recovery destination must be a real directory, not a symlink".into(),
                ));
            }
            return normalized
                .canonicalize()
                .map_err(|e| Error::io(&normalized, e));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::io(&normalized, error)),
    }

    let mut ancestor = normalized.as_path();
    let mut suffix = Vec::new();
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let name = ancestor.file_name().ok_or_else(|| {
                    Error::UnsafeOperation(
                        "bulk recovery destination has no existing filesystem ancestor".into(),
                    )
                })?;
                suffix.push(name.to_os_string());
                ancestor = ancestor.parent().ok_or_else(|| {
                    Error::UnsafeOperation(
                        "bulk recovery destination has no existing filesystem ancestor".into(),
                    )
                })?;
            }
            Err(error) => return Err(Error::io(ancestor, error)),
        }
    }
    if !fs::metadata(ancestor)
        .map_err(|e| Error::io(ancestor, e))?
        .is_dir()
    {
        return Err(Error::UnsafeOperation(
            "bulk recovery destination's existing ancestor must be a directory".into(),
        ));
    }
    let mut destination = ancestor
        .canonicalize()
        .map_err(|e| Error::io(ancestor, e))?;
    for component in suffix.into_iter().rev() {
        destination.push(component);
    }
    Ok(destination)
}

pub fn plan_bulk_recovery(
    catalog: &Catalog,
    snapshot_id: Uuid,
    selection: Option<&str>,
    destination: &Path,
    policy: &BulkRecoveryPolicy,
) -> Result<BulkRecoveryPlan> {
    ensure_schema(catalog)?;
    policy.validate()?;
    let snapshot = catalog.get_snapshot(snapshot_id)?;
    if snapshot.status != SnapshotStatus::Complete {
        return Err(Error::NotArchived(format!(
            "snapshot {snapshot_id} is not complete"
        )));
    }
    if let Some(path) = selection {
        crate::catalog::validate_logical_path(path)?;
        if catalog
            .lookup_path(snapshot.root_directory_id, path)?
            .is_none()
        {
            return Err(Error::InvalidPath(PathBuf::from(path)));
        }
    }
    let destination = absolute_destination(destination)?;
    let encoded_destination = stored_path(&destination)?;
    let existing: Option<String> = catalog
        .connection()
        .query_row(
            "SELECT job_id FROM recovery_jobs WHERE destination = ?1 AND state != 'completed'",
            params![&encoded_destination],
            |row| row.get(0),
        )
        .optional()?;
    let job_id = if let Some(existing) = existing {
        let id = Uuid::parse_str(&existing)
            .map_err(|_| Error::Integrity("invalid recovery job identifier".into()))?;
        let job = load_job(catalog, id)?;
        if job.plan.snapshot_id != snapshot_id
            || job.plan.selection.as_deref() != selection
            || job.policy.tier != policy.tier
            || job.policy.restored_copy_days != policy.restored_copy_days
            || job.policy.poll_seconds != policy.poll_seconds
            || job.policy.maximum_wait_seconds != policy.maximum_wait_seconds
            || job.policy.coalesce_gap_bytes != policy.coalesce_gap_bytes
            || job.policy.coalesce_max_bytes != policy.coalesce_max_bytes
            || job.policy.concurrency != policy.concurrency
            || job.policy.scratch_directory != policy.scratch_directory
        {
            return Err(Error::UnsafeOperation(
                "destination already belongs to a different active recovery plan".into(),
            ));
        }
        if !matches!(job.state.as_str(), "planning" | "planned") {
            return Err(Error::UnsafeOperation(
                "destination belongs to a recovery job that has already started".into(),
            ));
        }
        id
    } else {
        let id = Uuid::new_v4();
        let plan = BulkRecoveryPlan {
            format_version: RECOVERY_FORMAT_VERSION,
            job_id: id,
            snapshot_id,
            selection: selection.map(str::to_string),
            destination: destination.clone(),
            state: "planning".into(),
            logical_files: 0,
            directories: 0,
            symlinks: 0,
            unique_contents: 0,
            unique_packs: 0,
            cold_restore_requests_worst_case: 0,
            full_pack_restore_bytes_worst_case: 0,
            download_bytes: 0,
            range_requests: 0,
            metadata_request_limit: 0,
            tier: policy.tier.clone(),
            restored_copy_days: policy.restored_copy_days,
            expected_time_seconds: None,
            cost_estimate: "UNKNOWN".into(),
            pricing_provenance: "not-supplied".into(),
            plan_fingerprint: String::new(),
        };
        catalog.connection().execute(
            "INSERT INTO recovery_jobs (job_id, snapshot_id, selection, destination, policy_json, \
             plan_json, usage_json, state, created_unix, updated_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'planning', ?8, ?8)",
            params![
                id.to_string(),
                snapshot_id.to_string(),
                selection,
                &encoded_destination,
                serde_json::to_string(policy)?,
                serde_json::to_string(&plan)?,
                serde_json::to_string(&RecoveryBudget::default())?,
                now_unix(),
            ],
        )?;
        id
    };

    loop {
        let job = load_job(catalog, job_id)?;
        if job.state == "planned" {
            return Ok(job.plan);
        }
        let page = catalog.list_namespace_page(
            snapshot.root_directory_id,
            job.cursor.as_deref(),
            selection,
            PLAN_PAGE_SIZE,
        )?;
        if page.is_empty() {
            break;
        }
        plan_page(catalog, job_id, &page)?;
        let cursor = page.last().map(|entry| entry.path.clone());
        catalog.connection().execute(
            "UPDATE recovery_jobs SET planning_cursor = ?2, updated_unix = ?3 WHERE job_id = ?1",
            params![job_id.to_string(), cursor, now_unix()],
        )?;
    }
    finalize_plan(catalog, job_id, policy)
}

fn plan_page(catalog: &Catalog, job_id: Uuid, entries: &[NamespaceEntry]) -> Result<()> {
    let mut all_records: BTreeMap<Uuid, BTreeMap<Uuid, PackRecord>> = BTreeMap::new();
    let mut selected_records: BTreeMap<Uuid, BTreeMap<Uuid, (PackRecord, bool)>> = BTreeMap::new();
    let mut prepared = Vec::new();
    for entry in entries {
        let file = match entry.kind {
            EntryKind::Directory | EntryKind::Symlink => None,
            EntryKind::File => {
                let content_id = entry.content_id.ok_or_else(|| {
                    Error::Integrity("snapshot file has no content identifier".into())
                })?;
                let content = catalog.get_content(content_id)?;
                let (pack_id, location, xl_parts) = if let Some(location) = content.location {
                    let record = record_for_location(
                        catalog,
                        &mut all_records,
                        location.pack_id,
                        location.record_id,
                    )?;
                    insert_selected_record(
                        &mut selected_records,
                        &all_records,
                        location.pack_id,
                        record,
                        false,
                    )?;
                    (location.pack_id, location, Vec::new())
                } else {
                    let parts = catalog.xl_parts_for_content(content_id)?;
                    validate_xl_series(&parts)?;
                    let mut restore_parts = Vec::new();
                    for part in &parts {
                        let record = record_for_location(
                            catalog,
                            &mut all_records,
                            part.pack_id,
                            part.record_id,
                        )?;
                        insert_selected_record(
                            &mut selected_records,
                            &all_records,
                            part.pack_id,
                            record,
                            false,
                        )?;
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
                    let first = restore_parts
                        .first()
                        .expect("validated XL parts are nonempty");
                    (
                        first.location.pack_id,
                        first.location.clone(),
                        restore_parts,
                    )
                };
                Some(RestoreFilePlan {
                    entry: entry.clone(),
                    content_id,
                    pack_id,
                    location,
                    xl_parts,
                })
            }
        };
        prepared.push((entry, file));
    }

    catalog.in_transaction(|| {
        for (pack_id, records) in &selected_records {
            if !records.is_empty() {
                ensure_recovery_pack(catalog, job_id, *pack_id)?;
            }
        }
        for (entry, file) in &prepared {
            let depth = entry.path.matches('/').count() + 1;
            catalog.connection().execute(
                "INSERT OR REPLACE INTO recovery_entries (job_id, path, kind, depth, entry_json, file_json, content_id, state) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending')",
                params![
                    job_id.to_string(),
                    entry.path,
                    match entry.kind {
                        EntryKind::File => "file",
                        EntryKind::Directory => "directory",
                        EntryKind::Symlink => "symlink",
                    },
                    sql_usize(depth)?,
                    serde_json::to_string(entry)?,
                    file.as_ref().map(serde_json::to_string).transpose()?,
                    file.as_ref().map(|file| file.content_id.to_string()),
                ],
            )?;
            if let Some(file) = file {
                let kind = if file.xl_parts.is_empty() { "ordinary" } else { "xl" };
                catalog.connection().execute(
                    "INSERT OR IGNORE INTO recovery_contents (job_id, content_id, kind, state) \
                     VALUES (?1, ?2, ?3, 'pending')",
                    params![job_id.to_string(), file.content_id.to_string(), kind],
                )?;
                if file.xl_parts.is_empty() {
                    insert_entry_record(catalog, job_id, &entry.path, file.pack_id, file.location.record_id, None)?;
                } else {
                    for part in &file.xl_parts {
                        insert_entry_record(
                            catalog,
                            job_id,
                            &entry.path,
                            part.location.pack_id,
                            part.location.record_id,
                            Some(part.part_index),
                        )?;
                        catalog.connection().execute(
                            "INSERT OR IGNORE INTO recovery_content_parts (job_id, content_id, part_index, state) \
                             VALUES (?1, ?2, ?3, 'pending')",
                            params![job_id.to_string(), file.content_id.to_string(), sql_u64(u64::from(part.part_index))?],
                        )?;
                    }
                }
            }
        }
        for (pack_id, records) in &selected_records {
            for (record, dictionary_only) in records.values() {
                catalog.connection().execute(
                    "INSERT INTO recovery_records (job_id, pack_id, record_id, record_json, dictionary_only) \
                     VALUES (?1, ?2, ?3, ?4, ?5) \
                     ON CONFLICT(job_id, pack_id, record_id) DO UPDATE SET dictionary_only = MIN(dictionary_only, excluded.dictionary_only)",
                    params![
                        job_id.to_string(),
                        pack_id.to_string(),
                        record.record_id.to_string(),
                        serde_json::to_string(record)?,
                        i64::from(*dictionary_only),
                    ],
                )?;
            }
        }
        Ok(())
    })
}

fn insert_entry_record(
    catalog: &Catalog,
    job_id: Uuid,
    path: &str,
    pack_id: Uuid,
    record_id: Uuid,
    part_index: Option<u32>,
) -> Result<()> {
    catalog.connection().execute(
        "INSERT OR IGNORE INTO recovery_entry_records (job_id, path, pack_id, record_id, part_index) \
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            job_id.to_string(),
            path,
            pack_id.to_string(),
            record_id.to_string(),
            part_index.map(|value| sql_u64(u64::from(value))).transpose()?,
        ],
    )?;
    Ok(())
}

fn record_for_location(
    catalog: &Catalog,
    cache: &mut BTreeMap<Uuid, BTreeMap<Uuid, PackRecord>>,
    pack_id: Uuid,
    record_id: Uuid,
) -> Result<PackRecord> {
    if let std::collections::btree_map::Entry::Vacant(entry) = cache.entry(pack_id) {
        let records = catalog
            .list_pack_records(pack_id)?
            .into_iter()
            .map(|record| (record.record_id, record))
            .collect();
        entry.insert(records);
    }
    cache
        .get(&pack_id)
        .and_then(|records| records.get(&record_id))
        .cloned()
        .ok_or_else(|| {
            Error::Integrity(format!("record {record_id} is absent from pack {pack_id}"))
        })
}

fn insert_selected_record(
    selected: &mut BTreeMap<Uuid, BTreeMap<Uuid, (PackRecord, bool)>>,
    all_records: &BTreeMap<Uuid, BTreeMap<Uuid, PackRecord>>,
    pack_id: Uuid,
    record: PackRecord,
    dictionary_only: bool,
) -> Result<()> {
    {
        let records = selected.entry(pack_id).or_default();
        if let Some((_, existing_dictionary_only)) = records.get_mut(&record.record_id) {
            *existing_dictionary_only &= dictionary_only;
            return Ok(());
        }
        records.insert(record.record_id, (record.clone(), dictionary_only));
    }
    if let Some(dictionary_id) = record.dictionary_record_id {
        let dictionary = all_records
            .get(&pack_id)
            .and_then(|records| records.get(&dictionary_id))
            .cloned()
            .ok_or_else(|| {
                Error::Integrity(format!(
                    "dictionary record {dictionary_id} is absent from pack {pack_id}"
                ))
            })?;
        insert_selected_record(selected, all_records, pack_id, dictionary, true)?;
    }
    Ok(())
}

fn ensure_recovery_pack(catalog: &Catalog, job_id: Uuid, pack_id: Uuid) -> Result<()> {
    let pack = catalog.get_pack(pack_id)?;
    let persisted = RecoveryPack {
        pack_id,
        object: ObjectRef::new(&pack.bucket, &pack.object_key),
        storage_class: pack.storage_class,
        full_pack_size: pack
            .pack_file_size
            .filter(|size| *size > 0)
            .ok_or_else(|| {
                Error::NotArchived(format!(
                    "pack {pack_id} has no verified nonzero size; refusing unbounded cold recovery"
                ))
            })?,
        selected_replica_id: None,
    };
    catalog.connection().execute(
        "INSERT OR IGNORE INTO recovery_packs (job_id, pack_id, pack_json) VALUES (?1, ?2, ?3)",
        params![
            job_id.to_string(),
            pack_id.to_string(),
            serde_json::to_string(&persisted)?,
        ],
    )?;
    Ok(())
}

fn validate_xl_series(parts: &[crate::catalog::XlContentPart]) -> Result<()> {
    let Some(first) = parts.first() else {
        return Err(Error::NotArchived(
            "XL content has no archived parts".into(),
        ));
    };
    if parts.len() != first.part_count as usize {
        return Err(Error::NotArchived("XL series is incomplete".into()));
    }
    let mut offset = 0_u64;
    let mut required = BTreeSet::new();
    for (index, part) in parts.iter().enumerate() {
        if part.part_index as usize != index
            || part.part_count != first.part_count
            || part.part_offset != offset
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
        offset = offset
            .checked_add(part.part_length)
            .ok_or_else(|| Error::Integrity("XL restore size overflow".into()))?;
    }
    if required.len() != parts.len() || required != parts.iter().map(|part| part.pack_id).collect()
    {
        return Err(Error::Integrity(
            "XL manifest does not reference every pack".into(),
        ));
    }
    Ok(())
}

fn finalize_plan(
    catalog: &Catalog,
    job_id: Uuid,
    policy: &BulkRecoveryPolicy,
) -> Result<BulkRecoveryPlan> {
    let mut job = load_job(catalog, job_id)?;
    let logical_files = count_entries(catalog, job_id, "file", None)?;
    let directories = count_entries(catalog, job_id, "directory", None)?;
    let symlinks = count_entries(catalog, job_id, "symlink", None)?;
    let unique_contents = query_u64(
        catalog,
        "SELECT COUNT(*) FROM recovery_contents WHERE job_id = ?1",
        job_id,
    )?;
    let packs = load_packs(catalog, job_id, false)?;
    let mut cold_requests = 0_u64;
    let mut full_pack_bytes = 0_u64;
    let mut download_bytes = 0_u64;
    let mut range_requests = 0_u64;
    let mut fingerprint = Sha256::new();
    fingerprint.update(b"glacierfs/bulk-recovery/v1");
    fingerprint.update(job.plan.snapshot_id.as_bytes());
    fingerprint.update(serde_json::to_vec(&job.plan.selection)?);
    fingerprint.update(serde_json::to_vec(&StoredPath(
        job.plan.destination.clone(),
    ))?);
    fingerprint.update(serde_json::to_vec(policy)?);
    fingerprint.update(b"UNKNOWN:not-supplied");
    for pack_row in &packs {
        if pack_row.pack.storage_class != StorageClass::GlacierInstantRetrieval {
            validate_retrieval_tier(pack_row.pack.storage_class, parse_tier(&policy.tier)?)?;
            cold_requests = cold_requests.checked_add(1).ok_or_else(budget_overflow)?;
            full_pack_bytes = full_pack_bytes
                .checked_add(pack_row.pack.full_pack_size)
                .ok_or_else(budget_overflow)?;
        }
        let records = load_records(catalog, job_id, pack_row.pack.pack_id, false)?;
        let batches = coalesce_records(
            records.into_iter().map(|row| row.record).collect(),
            policy.coalesce_gap_bytes,
            policy.coalesce_max_bytes,
        )?;
        for batch in &batches {
            if batch.end > pack_row.pack.full_pack_size {
                return Err(Error::Integrity(format!(
                    "pack {0} recovery range exceeds its verified size",
                    pack_row.pack.pack_id
                )));
            }
            range_requests = range_requests.checked_add(1).ok_or_else(budget_overflow)?;
            download_bytes = download_bytes
                .checked_add(batch.end - batch.start)
                .ok_or_else(budget_overflow)?;
        }
        fingerprint.update(pack_row.pack.pack_id.as_bytes());
        fingerprint.update(serde_json::to_vec(&pack_row.pack)?);
        fingerprint.update(serde_json::to_vec(&batches)?);
    }
    let poll_count = if policy.maximum_wait_seconds == 0 {
        1
    } else {
        policy
            .maximum_wait_seconds
            .checked_div(policy.poll_seconds.max(1))
            .unwrap_or(0)
            .saturating_add(2)
    };
    let metadata_limit = cold_requests
        .checked_mul(poll_count.checked_add(1).ok_or_else(budget_overflow)?)
        .ok_or_else(budget_overflow)?;
    let fingerprint = hex::encode(fingerprint.finalize());
    job.plan.logical_files = logical_files;
    job.plan.directories = directories;
    job.plan.symlinks = symlinks;
    job.plan.unique_contents = unique_contents;
    job.plan.unique_packs = packs.len() as u64;
    job.plan.cold_restore_requests_worst_case = cold_requests;
    job.plan.full_pack_restore_bytes_worst_case = full_pack_bytes;
    job.plan.download_bytes = download_bytes;
    job.plan.range_requests = range_requests;
    job.plan.metadata_request_limit = metadata_limit;
    job.plan.plan_fingerprint = fingerprint.clone();
    job.plan.state = "planned".into();
    catalog.in_transaction(|| {
        catalog.connection().execute(
            "UPDATE recovery_jobs SET plan_json = ?2, fingerprint = ?3, state = 'planned', \
             planning_cursor = NULL, updated_unix = ?4 WHERE job_id = ?1",
            params![
                job_id.to_string(),
                serde_json::to_string(&job.plan)?,
                fingerprint,
                now_unix(),
            ],
        )?;
        Ok(())
    })?;
    Ok(job.plan)
}

fn query_u64(catalog: &Catalog, sql: &str, job_id: Uuid) -> Result<u64> {
    let value = catalog
        .connection()
        .query_row(sql, params![job_id.to_string()], |row| row.get::<_, i64>(0))?;
    from_sql_u64(value)
}

fn count_entries(catalog: &Catalog, job_id: Uuid, kind: &str, state: Option<&str>) -> Result<u64> {
    let value = catalog.connection().query_row(
        "SELECT COUNT(*) FROM recovery_entries WHERE job_id = ?1 AND kind = ?2 \
         AND (?3 IS NULL OR state = ?3)",
        params![job_id.to_string(), kind, state],
        |row| row.get::<_, i64>(0),
    )?;
    from_sql_u64(value)
}

fn load_job(catalog: &Catalog, job_id: Uuid) -> Result<JobRow> {
    let row = catalog
        .connection()
        .query_row(
            "SELECT policy_json, plan_json, fingerprint, budget_json, usage_json, state, \
             planning_cursor, last_error FROM recovery_jobs WHERE job_id = ?1",
            params![job_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| Error::Configuration(format!("recovery job {job_id} does not exist")))?;
    let mut plan: BulkRecoveryPlan = serde_json::from_str(&row.1)?;
    plan.state = row.5.clone();
    Ok(JobRow {
        plan,
        policy: serde_json::from_str(&row.0)?,
        fingerprint: row.2,
        budget: row.3.as_deref().map(serde_json::from_str).transpose()?,
        usage: serde_json::from_str(&row.4)?,
        state: row.5,
        cursor: row.6,
        last_error: row.7,
    })
}

fn load_packs(catalog: &Catalog, job_id: Uuid, include_completed: bool) -> Result<Vec<PackRow>> {
    let mut statement = catalog.connection().prepare(
        "SELECT pack_json, state, restore_id, requested FROM recovery_packs \
         WHERE job_id = ?1 AND (?2 OR state != 'completed') ORDER BY pack_id",
    )?;
    let rows = statement.query_map(params![job_id.to_string(), include_completed], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut packs = Vec::new();
    for row in rows {
        let (pack, state, restore_id, requested) = row?;
        packs.push(PackRow {
            pack: serde_json::from_str(&pack)?,
            state,
            restore_id: restore_id
                .as_deref()
                .map(Uuid::parse_str)
                .transpose()
                .map_err(|_| Error::Integrity("invalid recovery restore identifier".into()))?,
            requested: requested != 0,
        });
    }
    Ok(packs)
}

fn load_records(
    catalog: &Catalog,
    job_id: Uuid,
    pack_id: Uuid,
    pending_only: bool,
) -> Result<Vec<RecordRow>> {
    let mut statement = catalog.connection().prepare(
        "SELECT record_json, plaintext_path, state FROM recovery_records \
         WHERE job_id = ?1 AND pack_id = ?2 AND (?3 = 0 OR state = 'pending') \
         ORDER BY json_extract(record_json, '$.record_offset'), record_id",
    )?;
    let rows = statement.query_map(
        params![job_id.to_string(), pack_id.to_string(), pending_only],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<String>>(1)?,
                row.get::<_, String>(2)?,
            ))
        },
    )?;
    let mut records = Vec::new();
    for row in rows {
        let (record, path, state) = row?;
        records.push(RecordRow {
            record: serde_json::from_str(&record)?,
            plaintext_path: path.as_deref().map(load_stored_path).transpose()?,
            state,
        });
    }
    Ok(records)
}

pub fn bulk_recovery_status(catalog: &Catalog, job_id: Uuid) -> Result<BulkRecoveryStatus> {
    ensure_schema(catalog)?;
    let job = load_job(catalog, job_id)?;
    let packs = load_packs(catalog, job_id, true)?;
    Ok(BulkRecoveryStatus {
        files_committed: count_entries(catalog, job_id, "file", Some("committed"))?,
        directories_committed: count_entries(catalog, job_id, "directory", Some("committed"))?,
        symlinks_committed: count_entries(catalog, job_id, "symlink", Some("committed"))?,
        packs_completed: packs
            .iter()
            .filter(|pack| pack.state == "completed")
            .count() as u64,
        packs_pending: packs
            .iter()
            .filter(|pack| matches!(pack.state.as_str(), "pending" | "requesting"))
            .count() as u64,
        packs_failed: packs.iter().filter(|pack| pack.state == "failed").count() as u64,
        plan: job.plan,
        usage: job.usage,
        budget: job.budget,
        last_error: job.last_error,
    })
}

#[derive(Debug, Clone, Serialize)]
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
    records.sort_by_key(|record| (record.record_offset, record.record_id));
    let mut batches: Vec<RecordBatch> = Vec::new();
    for record in records {
        let end = record
            .record_offset
            .checked_add(record.record_length)
            .ok_or_else(|| Error::Integrity("recovery record range overflow".into()))?;
        let merge = batches.last_mut().is_some_and(|batch| {
            let gap = record.record_offset.saturating_sub(batch.end);
            maximum_batch_bytes > 0
                && gap <= maximum_gap
                && batch.end.max(end).saturating_sub(batch.start) <= maximum_batch_bytes
        });
        if merge {
            let batch = batches.last_mut().expect("merge target exists");
            batch.end = batch.end.max(end);
            batch.records.push(record);
        } else {
            batches.push(RecordBatch {
                start: record.record_offset,
                end,
                records: vec![record],
            });
        }
    }
    Ok(batches)
}

struct ExecutionLock {
    _file: fs::File,
}

impl ExecutionLock {
    fn acquire(path: &Path) -> Result<Self> {
        use fs2::FileExt;
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| Error::io(path, e))?;
        file.try_lock_exclusive().map_err(|_| {
            Error::UnsafeOperation("another process is executing this recovery job".into())
        })?;
        Ok(Self { _file: file })
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn execute_bulk_recovery(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    job_id: Uuid,
    approval: &str,
    budget: RecoveryBudget,
    allow_unknown_costs: bool,
    retry_failed_requests: bool,
    progress: Option<&ProgressReporter>,
) -> Result<BulkRecoveryReport> {
    ensure_schema(catalog)?;
    let mut job = load_job(catalog, job_id)?;
    if absolute_destination(&job.plan.destination)? != job.plan.destination {
        return Err(Error::UnsafeOperation(
            "bulk recovery destination identity changed after planning; create a new plan".into(),
        ));
    }
    if !matches!(
        job.state.as_str(),
        "planned" | "running" | "waiting" | "failed" | "completed"
    ) {
        return Err(Error::UnsafeOperation(
            "recovery planning must complete before execution".into(),
        ));
    }
    if job.fingerprint.is_empty() || approval != job.fingerprint {
        return Err(Error::UnsafeOperation(
            "recovery approval does not match this exact plan fingerprint".into(),
        ));
    }
    if !allow_unknown_costs {
        return Err(Error::PriceUnknown(
            "bulk recovery pricing is UNKNOWN; explicitly allow unknown costs and rely on physical usage caps"
                .into(),
        ));
    }
    job.policy.validate()?;
    if let Some(existing) = job.budget
        && existing != budget
    {
        return Err(Error::UnsafeOperation(
            "recovery budgets are fixed to the approved job; create a new plan to change them"
                .into(),
        ));
    }
    if job.state == "completed" {
        validate_committed_outputs(catalog, &job)?;
        release_recovery_claims(catalog, job_id)?;
        return recovery_report(catalog, job, 0, 0);
    }

    let scratch = job_scratch(&job.policy, job_id);
    fs::create_dir_all(&scratch).map_err(|e| Error::io(&scratch, e))?;
    let _lock = ExecutionLock::acquire(&scratch.join("executor.lock"))?;
    reconcile_incomplete_xl(catalog, &job)?;
    for pack in load_packs(catalog, job_id, true)?
        .into_iter()
        .filter(|pack| pack.state == "completed")
    {
        cleanup_completed_pack(catalog, job_id, pack.pack.pack_id)?;
    }
    reconcile_missing_records(catalog, job_id)?;
    let required = required_usage(catalog, job_id, retry_failed_requests, true)?;
    job.usage.checked_add(required)?.require_within(budget)?;
    if job.budget.is_none() {
        catalog.connection().execute(
            "UPDATE recovery_jobs SET budget_json = ?2, updated_unix = ?3 WHERE job_id = ?1",
            params![
                job_id.to_string(),
                serde_json::to_string(&budget)?,
                now_unix()
            ],
        )?;
        job.budget = Some(budget);
    }
    set_job_state(catalog, job_id, "running", None)?;
    let destination = prepare_destination_root(&job.plan.destination)?;
    prepare_directories(catalog, job_id, &destination)?;
    reset_missing_committed_symlinks(catalog, job_id, &destination)?;
    initialize_progress(catalog, &job, progress)?;
    let result = execute_recovery_scheduler(
        catalog,
        storage,
        keys,
        &job,
        retry_failed_requests,
        progress,
    )
    .await;
    match result {
        Ok((state, submitted, available)) => {
            let mut finished = load_job(catalog, job_id)?;
            finished.state = state.clone();
            finished.plan.state = state.clone();
            if state == "completed" {
                finalize_directories(catalog, job_id)?;
                validate_committed_outputs(catalog, &finished)?;
                if let Some(progress) = progress {
                    progress.complete()?;
                }
            } else if state == "waiting"
                && let Some(progress) = progress
            {
                progress.set_stage("waiting-for-glacier")?;
            }
            set_job_state(catalog, job_id, &state, None)?;
            release_recovery_claims(catalog, job_id)?;
            recovery_report(catalog, finished, submitted, available)
        }
        Err(error) => {
            set_job_state(catalog, job_id, "failed", Some(error.code()))?;
            release_recovery_claims(catalog, job_id)?;
            if let Some(progress) = progress {
                progress.fail(error.code())?;
            }
            Err(error)
        }
    }
}

fn job_scratch(policy: &BulkRecoveryPolicy, job_id: Uuid) -> PathBuf {
    policy
        .scratch_directory
        .join(format!("glacierfs-bulk-recovery-{job_id}"))
}

fn set_job_state(catalog: &Catalog, job_id: Uuid, state: &str, error: Option<&str>) -> Result<()> {
    catalog.connection().execute(
        "UPDATE recovery_jobs SET state = ?2, last_error = ?3, updated_unix = ?4 WHERE job_id = ?1",
        params![job_id.to_string(), state, error, now_unix()],
    )?;
    Ok(())
}

fn set_pack_state(
    catalog: &Catalog,
    job_id: Uuid,
    pack_id: Uuid,
    state: &str,
    restore_id: Option<Uuid>,
    requested: Option<bool>,
    error: Option<&str>,
) -> Result<()> {
    catalog.connection().execute(
        "UPDATE recovery_packs SET state = ?3, restore_id = COALESCE(?4, restore_id), \
         requested = COALESCE(?5, requested), last_error = ?6 WHERE job_id = ?1 AND pack_id = ?2",
        params![
            job_id.to_string(),
            pack_id.to_string(),
            state,
            restore_id.map(|id| id.to_string()),
            requested,
            error,
        ],
    )?;
    Ok(())
}

fn claim_recovery_object(catalog: &Catalog, job_id: Uuid, object: &ObjectRef) -> Result<bool> {
    catalog.in_transaction(|| {
        let inserted = catalog.connection().execute(
            "INSERT INTO recovery_object_claims (bucket, object_key, owner_job_id, claimed_unix) \
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(bucket, object_key) DO NOTHING",
            params![object.bucket, object.key, job_id.to_string(), now_unix()],
        )?;
        if inserted == 1 {
            return Ok(true);
        }
        let owner: String = catalog.connection().query_row(
            "SELECT owner_job_id FROM recovery_object_claims WHERE bucket = ?1 AND object_key = ?2",
            params![object.bucket, object.key],
            |row| row.get(0),
        )?;
        Ok(owner == job_id.to_string())
    })
}

fn release_recovery_object(catalog: &Catalog, job_id: Uuid, object: &ObjectRef) -> Result<()> {
    catalog.connection().execute(
        "DELETE FROM recovery_object_claims WHERE bucket = ?1 AND object_key = ?2 AND owner_job_id = ?3",
        params![object.bucket, object.key, job_id.to_string()],
    )?;
    Ok(())
}

fn release_recovery_claims(catalog: &Catalog, job_id: Uuid) -> Result<()> {
    catalog.connection().execute(
        "DELETE FROM recovery_object_claims WHERE owner_job_id = ?1",
        params![job_id.to_string()],
    )?;
    Ok(())
}

fn reserve_usage(
    catalog: &Catalog,
    job_id: Uuid,
    limits: RecoveryBudget,
    delta: RecoveryBudget,
) -> Result<()> {
    catalog.in_transaction(|| {
        let (usage_json, budget_json): (String, Option<String>) = catalog.connection().query_row(
            "SELECT usage_json, budget_json FROM recovery_jobs WHERE job_id = ?1",
            params![job_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let stored_budget: RecoveryBudget = budget_json
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?
            .unwrap_or(limits);
        if stored_budget != limits {
            return Err(Error::UnsafeOperation(
                "recovery budget changed during execution".into(),
            ));
        }
        let usage: RecoveryBudget = serde_json::from_str(&usage_json)?;
        let updated = usage.checked_add(delta)?;
        updated.require_within(stored_budget)?;
        catalog.connection().execute(
            "UPDATE recovery_jobs SET usage_json = ?2, updated_unix = ?3 WHERE job_id = ?1",
            params![
                job_id.to_string(),
                serde_json::to_string(&updated)?,
                now_unix()
            ],
        )?;
        Ok(())
    })
}

fn required_usage(
    catalog: &Catalog,
    job_id: Uuid,
    retry_requests: bool,
    include_status: bool,
) -> Result<RecoveryBudget> {
    let job = load_job(catalog, job_id)?;
    let packs = load_packs(catalog, job_id, false)?;
    let mut required = RecoveryBudget::default();
    for pack in packs {
        if pack.pack.storage_class != StorageClass::GlacierInstantRetrieval {
            if include_status {
                required.metadata_requests = required
                    .metadata_requests
                    .checked_add(1)
                    .ok_or_else(budget_overflow)?;
            }
            let new_request = match pack.state.as_str() {
                "unknown" | "not-requested" => !pack.requested,
                "requesting" | "request-failed" => retry_requests,
                _ => false,
            };
            if new_request {
                required.metadata_requests = required
                    .metadata_requests
                    .checked_add(1)
                    .ok_or_else(budget_overflow)?;
                required.cold_restore_requests = required
                    .cold_restore_requests
                    .checked_add(1)
                    .ok_or_else(budget_overflow)?;
                required.full_pack_restore_bytes = required
                    .full_pack_restore_bytes
                    .checked_add(pack.pack.full_pack_size)
                    .ok_or_else(budget_overflow)?;
            }
        }
        let records = load_records(catalog, job_id, pack.pack.pack_id, true)?;
        let batches = coalesce_records(
            records.into_iter().map(|row| row.record).collect(),
            job.policy.coalesce_gap_bytes,
            job.policy.coalesce_max_bytes,
        )?;
        for batch in batches {
            required.range_requests = required
                .range_requests
                .checked_add(1)
                .ok_or_else(budget_overflow)?;
            required.download_bytes = required
                .download_bytes
                .checked_add(batch.end - batch.start)
                .ok_or_else(budget_overflow)?;
        }
    }
    Ok(required)
}

fn reconcile_missing_records(catalog: &Catalog, job_id: Uuid) -> Result<()> {
    for pack in load_packs(catalog, job_id, false)? {
        for record in load_records(catalog, job_id, pack.pack.pack_id, false)? {
            if record.state == "verified"
                && record
                    .plaintext_path
                    .as_ref()
                    .is_none_or(|path| !path.is_file())
            {
                catalog.connection().execute(
                    "UPDATE recovery_records SET state = 'pending', plaintext_path = NULL \
                     WHERE job_id = ?1 AND pack_id = ?2 AND record_id = ?3",
                    params![
                        job_id.to_string(),
                        pack.pack.pack_id.to_string(),
                        record.record.record_id.to_string()
                    ],
                )?;
            }
        }
    }
    Ok(())
}

async fn execute_recovery_scheduler(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    job: &JobRow,
    retry_failed_requests: bool,
    progress: Option<&ProgressReporter>,
) -> Result<(String, u64, u64)> {
    let job_id = job.plan.job_id;
    let budget = job.budget.expect("budget persisted before scheduler");
    let tier = parse_tier(&job.policy.tier)?;
    let mut available_discovered = 0_u64;
    let active = load_packs(catalog, job_id, false)?;
    for pack in &active {
        if pack.pack.storage_class != StorageClass::GlacierInstantRetrieval {
            validate_retrieval_tier(pack.pack.storage_class, tier)?;
        }
    }
    for chunk in active.chunks(job.policy.concurrency) {
        let mut calls = Vec::new();
        for pack in chunk {
            if pack.pack.storage_class == StorageClass::GlacierInstantRetrieval {
                continue;
            }
            reserve_usage(
                catalog,
                job_id,
                budget,
                RecoveryBudget {
                    metadata_requests: 1,
                    ..RecoveryBudget::default()
                },
            )?;
            calls.push(async move {
                let result = storage.restore_status(&pack.pack.object).await;
                (pack.pack.pack_id, result)
            });
        }
        for (pack_id, result) in join_all(calls).await {
            let pack = active
                .iter()
                .find(|pack| pack.pack.pack_id == pack_id)
                .expect("status response belongs to active pack");
            match result {
                Ok(RestoreStatus::Available | RestoreStatus::NotRequired) => {
                    available_discovered = available_discovered.saturating_add(1);
                    set_pack_state(catalog, job_id, pack_id, "available", None, None, None)?;
                    if let Some(restore_id) = pack.restore_id {
                        catalog.update_restore_job(
                            restore_id,
                            "available",
                            Some(now_unix().saturating_add(
                                i64::from(job.policy.restored_copy_days).saturating_mul(86_400),
                            )),
                        )?;
                    }
                }
                Ok(RestoreStatus::Pending) => {
                    set_pack_state(catalog, job_id, pack_id, "pending", None, Some(true), None)?;
                }
                Ok(RestoreStatus::NotRequested) => {
                    let state = if pack.state == "unknown" || pack.state == "not-requested" {
                        "not-requested"
                    } else {
                        "request-failed"
                    };
                    set_pack_state(catalog, job_id, pack_id, state, None, None, None)?;
                }
                Err(error) => {
                    set_pack_state(
                        catalog,
                        job_id,
                        pack_id,
                        "failed",
                        None,
                        None,
                        Some(error.code()),
                    )?;
                    return Err(error);
                }
            }
        }
    }
    for pack in &active {
        if pack.pack.storage_class == StorageClass::GlacierInstantRetrieval {
            available_discovered = available_discovered.saturating_add(1);
            set_pack_state(
                catalog,
                job_id,
                pack.pack.pack_id,
                "available",
                None,
                None,
                None,
            )?;
        }
    }

    let after_status = load_packs(catalog, job_id, false)?;
    let refreshed = load_job(catalog, job_id)?;
    let remaining_required = required_usage(catalog, job_id, retry_failed_requests, false)?;
    refreshed
        .usage
        .checked_add(remaining_required)?
        .require_within(budget)?;
    if !retry_failed_requests
        && after_status
            .iter()
            .any(|pack| matches!(pack.state.as_str(), "requesting" | "request-failed"))
    {
        return Err(Error::UnsafeOperation(
            "a previous Glacier restore request has uncertain or failed state; inspect it and explicitly retry failed requests"
                .into(),
        ));
    }
    let submissions: Vec<PackRow> = after_status
        .into_iter()
        .filter(|pack| {
            pack.state == "not-requested"
                || (retry_failed_requests
                    && matches!(pack.state.as_str(), "requesting" | "request-failed"))
        })
        .collect();
    let mut submitted = 0_u64;
    for chunk in submissions.chunks(job.policy.concurrency) {
        let mut owned = Vec::new();
        for pack in chunk {
            if !claim_recovery_object(catalog, job_id, &pack.pack.object)? {
                continue;
            }
            let restore_id = match pack.restore_id {
                Some(id) => id,
                None => catalog.create_restore_job(
                    pack.pack.pack_id,
                    &pack.pack.object.bucket,
                    &pack.pack.object.key,
                    tier.s3_name(),
                    job.policy.restored_copy_days,
                )?,
            };
            set_pack_state(
                catalog,
                job_id,
                pack.pack.pack_id,
                "requesting",
                Some(restore_id),
                Some(true),
                None,
            )?;
            owned.push(pack);
        }
        let calls = owned.iter().map(|pack| async {
            reserve_usage(
                catalog,
                job_id,
                budget,
                RecoveryBudget {
                    metadata_requests: 1,
                    ..RecoveryBudget::default()
                },
            )?;
            let result = match storage.restore_status(&pack.pack.object).await {
                Ok(RestoreStatus::NotRequested) => {
                    reserve_usage(
                        catalog,
                        job_id,
                        budget,
                        RecoveryBudget {
                            cold_restore_requests: 1,
                            full_pack_restore_bytes: pack.pack.full_pack_size,
                            ..RecoveryBudget::default()
                        },
                    )?;
                    storage
                        .restore(&pack.pack.object, tier, job.policy.restored_copy_days)
                        .await
                        .map(|()| (true, RestoreStatus::Pending))
                }
                Ok(status @ (RestoreStatus::Available | RestoreStatus::NotRequired)) => {
                    Ok((false, status))
                }
                Ok(RestoreStatus::Pending) => Ok((false, RestoreStatus::Pending)),
                Err(error) => Err(error),
            };
            Ok::<_, Error>((pack.pack.pack_id, pack.restore_id, result))
        });
        for result in join_all(calls).await {
            let (pack_id, old_restore_id, result) = result?;
            let restore_id = load_packs(catalog, job_id, true)?
                .into_iter()
                .find(|pack| pack.pack.pack_id == pack_id)
                .and_then(|pack| pack.restore_id)
                .or(old_restore_id);
            match result {
                Ok((requested_now, status)) => {
                    if requested_now {
                        submitted = submitted.saturating_add(1);
                    }
                    let state = match status {
                        RestoreStatus::Pending => "pending",
                        RestoreStatus::Available | RestoreStatus::NotRequired => "available",
                        RestoreStatus::NotRequested => {
                            return Err(Error::Integrity(
                                "cold restore succeeded without becoming pending".into(),
                            ));
                        }
                    };
                    set_pack_state(catalog, job_id, pack_id, state, None, Some(true), None)?;
                    if let Some(restore_id) = restore_id {
                        match status {
                            RestoreStatus::Pending => {
                                catalog.update_restore_job(restore_id, "in-progress", None)?;
                            }
                            RestoreStatus::Available | RestoreStatus::NotRequired => {
                                catalog.update_restore_job(
                                    restore_id,
                                    "available",
                                    Some(
                                        now_unix().saturating_add(
                                            i64::from(job.policy.restored_copy_days)
                                                .saturating_mul(86_400),
                                        ),
                                    ),
                                )?;
                            }
                            RestoreStatus::NotRequested => unreachable!(),
                        }
                    }
                    let pack = owned
                        .iter()
                        .find(|pack| pack.pack.pack_id == pack_id)
                        .expect("submitted pack has an object claim");
                    release_recovery_object(catalog, job_id, &pack.pack.object)?;
                }
                Err(error) => {
                    set_pack_state(
                        catalog,
                        job_id,
                        pack_id,
                        "request-failed",
                        None,
                        Some(true),
                        Some(error.code()),
                    )?;
                    if let Some(restore_id) = restore_id {
                        catalog.update_restore_job(restore_id, "failed", None)?;
                    }
                    let pack = owned
                        .iter()
                        .find(|pack| pack.pack.pack_id == pack_id)
                        .expect("submitted pack has an object claim");
                    release_recovery_object(catalog, job_id, &pack.pack.object)?;
                    return Err(error);
                }
            }
        }
    }

    let ready = load_packs(catalog, job_id, false)?;
    for pack in ready.iter().filter(|pack| pack.state == "available") {
        if let Err(error) = download_pack(catalog, storage, keys, job, &pack.pack, progress).await {
            set_pack_state(
                catalog,
                job_id,
                pack.pack.pack_id,
                "failed",
                None,
                None,
                Some(error.code()),
            )?;
            return Err(error);
        }
        set_pack_state(
            catalog,
            job_id,
            pack.pack.pack_id,
            "completed",
            None,
            None,
            None,
        )?;
        cleanup_completed_pack(catalog, job_id, pack.pack.pack_id)?;
    }
    let remaining = load_packs(catalog, job_id, false)?;
    let failed = remaining
        .iter()
        .any(|pack| matches!(pack.state.as_str(), "failed" | "request-failed"));
    let pending = remaining
        .iter()
        .any(|pack| matches!(pack.state.as_str(), "pending" | "requesting"));
    let state = if failed {
        "failed"
    } else if pending || !remaining.is_empty() {
        "waiting"
    } else {
        reconcile_incomplete_xl(catalog, job)?;
        finalize_symlinks(catalog, job_id, &job.plan.destination)?;
        "completed"
    };
    Ok((state.into(), submitted, available_discovered))
}

fn recovery_report(
    catalog: &Catalog,
    job: JobRow,
    submitted: u64,
    available: u64,
) -> Result<BulkRecoveryReport> {
    let packs = load_packs(catalog, job.plan.job_id, true)?;
    Ok(BulkRecoveryReport {
        job_id: job.plan.job_id,
        state: job.state,
        files_committed: count_entries(catalog, job.plan.job_id, "file", Some("committed"))?,
        logical_files: job.plan.logical_files,
        packs_submitted: submitted,
        packs_pending: packs
            .iter()
            .filter(|pack| matches!(pack.state.as_str(), "pending" | "requesting"))
            .count() as u64,
        packs_available: available,
        packs_completed: packs
            .iter()
            .filter(|pack| pack.state == "completed")
            .count() as u64,
        packs_failed: packs
            .iter()
            .filter(|pack| matches!(pack.state.as_str(), "failed" | "request-failed"))
            .count() as u64,
        usage: job.usage,
        budget: job.budget.unwrap_or_default(),
    })
}

async fn download_pack(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    job: &JobRow,
    pack: &RecoveryPack,
    progress: Option<&ProgressReporter>,
) -> Result<()> {
    let job_id = job.plan.job_id;
    let budget = job.budget.expect("budget persisted before download");
    let records = load_records(catalog, job_id, pack.pack_id, false)?;
    let scratch = job_scratch(&job.policy, job_id);
    let records_directory = scratch.join("records");
    fs::create_dir_all(&records_directory).map_err(|e| Error::io(&records_directory, e))?;
    let download_directory = tempfile::Builder::new()
        .prefix("pack-download-")
        .tempdir_in(&scratch)
        .map_err(Error::IoDirect)?;
    let mut verified: BTreeMap<Uuid, PathBuf> = BTreeMap::new();
    for record in &records {
        if record.state == "verified" {
            let path = record.plaintext_path.as_ref().ok_or_else(|| {
                Error::Integrity("verified recovery record has no plaintext path".into())
            })?;
            verify_plaintext(path, &record.record)?;
            verified.insert(record.record.record_id, path.clone());
        }
    }
    let mut remaining: BTreeMap<Uuid, PackRecord> = records
        .iter()
        .filter(|record| record.state == "pending")
        .map(|record| (record.record.record_id, record.record.clone()))
        .collect();
    let pending: Vec<PackRecord> = remaining.values().cloned().collect();
    let batches = coalesce_records(
        pending,
        job.policy.coalesce_gap_bytes,
        job.policy.coalesce_max_bytes,
    )?;
    for chunk in batches.chunks(job.policy.concurrency) {
        let calls = chunk.iter().map(|batch| {
            let path = download_directory
                .path()
                .join(format!("batch-{}.bin", Uuid::new_v4()));
            async move {
                let length = batch.end - batch.start;
                reserve_usage(
                    catalog,
                    job_id,
                    budget,
                    RecoveryBudget {
                        download_bytes: length,
                        range_requests: 1,
                        ..RecoveryBudget::default()
                    },
                )?;
                let result = storage
                    .get_range(&pack.object, batch.start, length, &path)
                    .await;
                Ok::<_, Error>((batch, path, result))
            }
        });
        for result in join_all(calls).await {
            let (batch, path, result) = result?;
            result?;
            for record in &batch.records {
                let slice = download_directory
                    .path()
                    .join(format!("{}.record", record.record_id));
                write_record_slice(&path, batch.start, record, &slice)?;
            }
            extract_ready_records(
                catalog,
                keys,
                job_id,
                pack.pack_id,
                &records_directory,
                download_directory.path(),
                &mut verified,
                &mut remaining,
            )?;
        }
    }

    if !remaining.is_empty() {
        return Err(Error::Integrity(
            "recovery dictionary dependency cycle or missing base".into(),
        ));
    }

    for record in &records {
        let plaintext = verified
            .get(&record.record.record_id)
            .ok_or_else(|| Error::Integrity("recovery record was not extracted".into()))?;
        publish_ordinary_entries(
            catalog,
            job,
            &record.record,
            plaintext,
            &job.plan.destination,
            progress,
        )?;
        assemble_xl_entries(catalog, job, &record.record, plaintext, progress)?;
    }
    Ok(())
}

fn cleanup_completed_pack(catalog: &Catalog, job_id: Uuid, pack_id: Uuid) -> Result<()> {
    for record in load_records(catalog, job_id, pack_id, false)? {
        if let Some(path) = record.plaintext_path
            && let Err(error) = fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(Error::io(&path, error));
        }
        catalog.connection().execute(
            "UPDATE recovery_records SET state = 'consumed', plaintext_path = NULL \
             WHERE job_id = ?1 AND pack_id = ?2 AND record_id = ?3",
            params![
                job_id.to_string(),
                pack_id.to_string(),
                record.record.record_id.to_string()
            ],
        )?;
    }
    Ok(())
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
        .ok_or_else(|| Error::Integrity("record precedes its recovery batch".into()))?;
    let batch_size = fs::metadata(batch_path)
        .map_err(|e| Error::io(batch_path, e))?
        .len();
    if relative
        .checked_add(record.record_length)
        .is_none_or(|end| end > batch_size)
    {
        return Err(Error::Integrity(
            "complete record is not contained in its recovery batch".into(),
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
            "downloaded recovery record length mismatch".into(),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_ready_records(
    catalog: &Catalog,
    keys: &Keyring,
    job_id: Uuid,
    pack_id: Uuid,
    records_directory: &Path,
    download_directory: &Path,
    verified: &mut BTreeMap<Uuid, PathBuf>,
    remaining: &mut BTreeMap<Uuid, PackRecord>,
) -> Result<()> {
    loop {
        let ready: Vec<Uuid> = remaining
            .values()
            .filter(|record| {
                download_directory
                    .join(format!("{}.record", record.record_id))
                    .is_file()
                    && record
                        .dictionary_record_id
                        .is_none_or(|id| verified.contains_key(&id))
            })
            .map(|record| record.record_id)
            .collect();
        if ready.is_empty() {
            return Ok(());
        }
        for record_id in ready {
            let record = remaining.remove(&record_id).expect("ready record exists");
            let path = extract_durable_record(
                catalog,
                keys,
                job_id,
                pack_id,
                &record,
                records_directory,
                download_directory,
                verified,
            )?;
            verified.insert(record_id, path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_durable_record(
    catalog: &Catalog,
    keys: &Keyring,
    job_id: Uuid,
    pack_id: Uuid,
    record: &PackRecord,
    records_directory: &Path,
    download_directory: &Path,
    verified: &BTreeMap<Uuid, PathBuf>,
) -> Result<PathBuf> {
    let plaintext = records_directory.join(format!("{}.plain", record.record_id));
    if plaintext.exists() {
        verify_plaintext(&plaintext, record)?;
    } else {
        let work = tempfile::Builder::new()
            .prefix("extract-")
            .tempdir_in(records_directory)
            .map_err(Error::IoDirect)?;
        let extracted = work.path().join("plaintext");
        let slice = download_directory.join(format!("{}.record", record.record_id));
        let mut local_record = record.clone();
        local_record.record_offset = 0;
        if let Some(dictionary_id) = record.dictionary_record_id {
            let dictionary_path = verified.get(&dictionary_id).ok_or_else(|| {
                Error::Integrity("recovery dictionary base is not verified".into())
            })?;
            let dictionary = crate::restore::read_dictionary_tail(dictionary_path)?;
            crate::pack::extract_record_range_with_dictionary(
                &slice,
                keys,
                &local_record,
                &extracted,
                &dictionary,
            )?;
        } else {
            extract_record_range(&slice, keys, &local_record, &extracted)?;
        }
        verify_plaintext(&extracted, record)?;
        match fs::hard_link(&extracted, &plaintext) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                verify_plaintext(&plaintext, record)?;
            }
            Err(error) => return Err(Error::io(&plaintext, error)),
        }
        sync_directory(records_directory)?;
    }
    catalog.connection().execute(
        "UPDATE recovery_records SET state = 'verified', plaintext_path = ?4 \
         WHERE job_id = ?1 AND pack_id = ?2 AND record_id = ?3",
        params![
            job_id.to_string(),
            pack_id.to_string(),
            record.record_id.to_string(),
            stored_path(&plaintext)?
        ],
    )?;
    Ok(plaintext)
}

fn publish_ordinary_entries(
    catalog: &Catalog,
    job: &JobRow,
    record: &PackRecord,
    plaintext: &Path,
    destination: &Path,
    progress: Option<&ProgressReporter>,
) -> Result<()> {
    let paths = linked_paths(catalog, job.plan.job_id, record, false)?;
    for path in paths {
        let (entry, file, state) = load_recovery_file(catalog, job.plan.job_id, &path)?;
        let file = file.ok_or_else(|| Error::Integrity("file recovery row has no plan".into()))?;
        if !file.xl_parts.is_empty() || file.content_id != record.content_id {
            continue;
        }
        if state == "committed" {
            continue;
        }
        publish_file(
            catalog,
            job.plan.job_id,
            &entry,
            plaintext,
            record,
            destination,
            progress,
        )?;
    }
    Ok(())
}

fn linked_paths(
    catalog: &Catalog,
    job_id: Uuid,
    record: &PackRecord,
    xl: bool,
) -> Result<Vec<String>> {
    let mut statement = catalog.connection().prepare(
        "SELECT path FROM recovery_entry_records WHERE job_id = ?1 AND pack_id = ?2 \
         AND record_id = ?3 AND (?4 = 0 OR part_index IS NOT NULL) \
         AND (?4 = 1 OR part_index IS NULL) ORDER BY path",
    )?;
    let rows = statement.query_map(
        params![
            job_id.to_string(),
            record_location_pack(catalog, job_id, record)?.to_string(),
            record.record_id.to_string(),
            xl
        ],
        |row| row.get::<_, String>(0),
    )?;
    let mut paths = Vec::new();
    for path in rows {
        paths.push(path?);
    }
    Ok(paths)
}

fn record_location_pack(catalog: &Catalog, job_id: Uuid, record: &PackRecord) -> Result<Uuid> {
    let value: Option<String> = catalog
        .connection()
        .query_row(
            "SELECT pack_id FROM recovery_records WHERE job_id = ?1 AND record_id = ?2",
            params![job_id.to_string(), record.record_id.to_string()],
            |row| row.get(0),
        )
        .optional()?;
    value
        .ok_or_else(|| Error::Integrity("recovery record has no pack".into()))
        .and_then(|value| {
            Uuid::parse_str(&value).map_err(|_| Error::Integrity("invalid recovery pack ID".into()))
        })
}

fn assemble_xl_entries(
    catalog: &Catalog,
    job: &JobRow,
    record: &PackRecord,
    plaintext: &Path,
    progress: Option<&ProgressReporter>,
) -> Result<()> {
    let paths = linked_paths(catalog, job.plan.job_id, record, true)?;
    let mut contents = BTreeSet::new();
    for path in paths {
        let (_, file, _) = load_recovery_file(catalog, job.plan.job_id, &path)?;
        let file = file.ok_or_else(|| Error::Integrity("XL recovery row has no plan".into()))?;
        if file.xl_parts.is_empty() || !contents.insert(file.content_id) {
            continue;
        }
        let part = file
            .xl_parts
            .iter()
            .find(|part| part.location.record_id == record.record_id)
            .ok_or_else(|| Error::Integrity("XL entry has no matching part".into()))?;
        append_durable_xl_part(catalog, job, file.content_id, part, plaintext)?;
        publish_completed_xl(catalog, job, file.content_id, progress)?;
    }
    Ok(())
}

fn append_durable_xl_part(
    catalog: &Catalog,
    job: &JobRow,
    content_id: Uuid,
    part: &XlRestorePart,
    plaintext: &Path,
) -> Result<()> {
    let job_id = job.plan.job_id;
    let content = catalog.get_content(content_id)?;
    if part
        .part_offset
        .checked_add(part.part_length)
        .is_none_or(|end| end > content.original_size)
    {
        return Err(Error::Integrity("XL part exceeds whole-file size".into()));
    }
    let xl_directory = job_scratch(&job.policy, job_id).join("xl");
    fs::create_dir_all(&xl_directory).map_err(|e| Error::io(&xl_directory, e))?;
    let existing: Option<String> = catalog.connection().query_row(
        "SELECT assembly_path FROM recovery_contents WHERE job_id = ?1 AND content_id = ?2",
        params![job_id.to_string(), content_id.to_string()],
        |row| row.get(0),
    )?;
    let assembly = existing
        .as_deref()
        .map(load_stored_path)
        .transpose()?
        .unwrap_or_else(|| xl_directory.join(format!("{content_id}.assembly")));
    if !assembly.exists() {
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&assembly)
            .map_err(|e| Error::io(&assembly, e))?;
        file.set_len(content.original_size)
            .map_err(|e| Error::io(&assembly, e))?;
        file.sync_all().map_err(|e| Error::io(&assembly, e))?;
    }
    catalog.connection().execute(
        "UPDATE recovery_contents SET assembly_path = ?3 WHERE job_id = ?1 AND content_id = ?2",
        params![
            job_id.to_string(),
            content_id.to_string(),
            stored_path(&assembly)?
        ],
    )?;
    let part_state: String = catalog.connection().query_row(
        "SELECT state FROM recovery_content_parts WHERE job_id = ?1 AND content_id = ?2 AND part_index = ?3",
        params![job_id.to_string(), content_id.to_string(), sql_u64(u64::from(part.part_index))?],
        |row| row.get(0),
    )?;
    if part_state == "completed" && verify_xl_region(&assembly, part).is_ok() {
        return Ok(());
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
        .open(&assembly)
        .map_err(|e| Error::io(&assembly, e))?;
    output
        .seek(SeekFrom::Start(part.part_offset))
        .map_err(|e| Error::io(&assembly, e))?;
    let copied = std::io::copy(&mut input.take(part.part_length), &mut output)
        .map_err(|e| Error::io(&assembly, e))?;
    output.sync_all().map_err(|e| Error::io(&assembly, e))?;
    if copied != part.part_length {
        return Err(Error::Integrity("XL assembled part length mismatch".into()));
    }
    verify_xl_region(&assembly, part)?;
    catalog.connection().execute(
        "UPDATE recovery_content_parts SET state = 'completed' \
         WHERE job_id = ?1 AND content_id = ?2 AND part_index = ?3",
        params![
            job_id.to_string(),
            content_id.to_string(),
            sql_u64(u64::from(part.part_index))?
        ],
    )?;
    Ok(())
}

fn verify_xl_region(assembly: &Path, part: &XlRestorePart) -> Result<()> {
    let mut file = fs::File::open(assembly).map_err(|e| Error::io(assembly, e))?;
    file.seek(SeekFrom::Start(part.part_offset))
        .map_err(|e| Error::io(assembly, e))?;
    let mut limited = file.take(part.part_length);
    let (digest, size) =
        crate::crypto::hash_reader(&mut limited).map_err(|e| Error::io(assembly, e))?;
    if size != part.part_length || digest != part.part_sha256 {
        return Err(Error::Integrity(
            "persisted XL part identity mismatch".into(),
        ));
    }
    Ok(())
}

fn publish_completed_xl(
    catalog: &Catalog,
    job: &JobRow,
    content_id: Uuid,
    progress: Option<&ProgressReporter>,
) -> Result<()> {
    let job_id = job.plan.job_id;
    let remaining: i64 = catalog.connection().query_row(
        "SELECT COUNT(*) FROM recovery_content_parts WHERE job_id = ?1 AND content_id = ?2 AND state != 'completed'",
        params![job_id.to_string(), content_id.to_string()],
        |row| row.get(0),
    )?;
    if remaining != 0 {
        return Ok(());
    }
    let content = catalog.get_content(content_id)?;
    let (assembly, state): (Option<String>, String) = catalog.connection().query_row(
        "SELECT assembly_path, state FROM recovery_contents WHERE job_id = ?1 AND content_id = ?2",
        params![job_id.to_string(), content_id.to_string()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if state == "completed" {
        return Ok(());
    }
    let assembly = load_stored_path(
        &assembly.ok_or_else(|| Error::Integrity("XL assembly path is missing".into()))?,
    )?;
    let record = whole_file_record(&content);
    verify_plaintext(&assembly, &record)?;
    if state != "completed" {
        catalog.connection().execute(
            "UPDATE recovery_contents SET state = 'verified' WHERE job_id = ?1 AND content_id = ?2",
            params![job_id.to_string(), content_id.to_string()],
        )?;
        let mut statement = catalog.connection().prepare(
            "SELECT path FROM recovery_entries WHERE job_id = ?1 AND content_id = ?2 ORDER BY path",
        )?;
        let paths = statement
            .query_map(params![job_id.to_string(), content_id.to_string()], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for path in paths {
            let (entry, _, entry_state) = load_recovery_file(catalog, job_id, &path)?;
            if entry_state != "committed" {
                publish_file(
                    catalog,
                    job_id,
                    &entry,
                    &assembly,
                    &record,
                    &job.plan.destination,
                    progress,
                )?;
            }
        }
        catalog.connection().execute(
            "UPDATE recovery_contents SET state = 'completed' WHERE job_id = ?1 AND content_id = ?2",
            params![job_id.to_string(), content_id.to_string()],
        )?;
    }
    fs::remove_file(&assembly).map_err(|e| Error::io(&assembly, e))?;
    Ok(())
}

fn reconcile_incomplete_xl(catalog: &Catalog, job: &JobRow) -> Result<()> {
    let job_id = job.plan.job_id;
    let mut statement = catalog.connection().prepare(
        "SELECT content_id FROM recovery_contents WHERE job_id = ?1 AND kind = 'xl' \
         AND state != 'completed' ORDER BY content_id",
    )?;
    let content_ids = statement
        .query_map(params![job_id.to_string()], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for content_id in content_ids {
        let content_id = Uuid::parse_str(&content_id)
            .map_err(|_| Error::Integrity("invalid XL recovery content ID".into()))?;
        let content = catalog.get_content(content_id)?;
        let file_json: String = catalog.connection().query_row(
            "SELECT file_json FROM recovery_entries WHERE job_id = ?1 AND content_id = ?2 LIMIT 1",
            params![job_id.to_string(), content_id.to_string()],
            |row| row.get(0),
        )?;
        let file: RestoreFilePlan = serde_json::from_str(&file_json)?;
        let directory = job_scratch(&job.policy, job_id).join("xl");
        fs::create_dir_all(&directory).map_err(|e| Error::io(&directory, e))?;
        let assembly = directory.join(format!("{content_id}.assembly"));
        let valid_size = fs::metadata(&assembly)
            .is_ok_and(|metadata| metadata.is_file() && metadata.len() == content.original_size);
        if !valid_size {
            let file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&assembly)
                .map_err(|e| Error::io(&assembly, e))?;
            file.set_len(content.original_size)
                .map_err(|e| Error::io(&assembly, e))?;
            file.sync_all().map_err(|e| Error::io(&assembly, e))?;
            sync_directory(&directory)?;
        }
        catalog.connection().execute(
            "UPDATE recovery_contents SET assembly_path = ?3 WHERE job_id = ?1 AND content_id = ?2",
            params![
                job_id.to_string(),
                content_id.to_string(),
                stored_path(&assembly)?
            ],
        )?;
        let mut reset = false;
        for part in &file.xl_parts {
            let state: String = catalog.connection().query_row(
                "SELECT state FROM recovery_content_parts WHERE job_id = ?1 AND content_id = ?2 AND part_index = ?3",
                params![job_id.to_string(), content_id.to_string(), sql_u64(u64::from(part.part_index))?],
                |row| row.get(0),
            )?;
            if state == "completed" {
                if valid_size && verify_xl_region(&assembly, part).is_ok() {
                    continue;
                }
                reset_xl_part(catalog, job_id, content_id, part)?;
                reset = true;
            } else if state != "pending" {
                return Err(Error::Integrity("unknown XL recovery part state".into()));
            }
        }
        if reset {
            catalog.connection().execute(
                "UPDATE recovery_contents SET state = 'pending' WHERE job_id = ?1 AND content_id = ?2",
                params![job_id.to_string(), content_id.to_string()],
            )?;
            return Err(Error::UnsafeOperation(
                "an incomplete XL assembly was missing or damaged; its affected parts were reset and must be recovered on an explicit resume"
                    .into(),
            ));
        }
        publish_completed_xl(catalog, job, content_id, None)?;
    }
    Ok(())
}

fn reset_xl_part(
    catalog: &Catalog,
    job_id: Uuid,
    content_id: Uuid,
    part: &XlRestorePart,
) -> Result<()> {
    catalog.connection().execute(
        "UPDATE recovery_content_parts SET state = 'pending' \
         WHERE job_id = ?1 AND content_id = ?2 AND part_index = ?3",
        params![
            job_id.to_string(),
            content_id.to_string(),
            sql_u64(u64::from(part.part_index))?
        ],
    )?;
    let records = load_records(catalog, job_id, part.location.pack_id, false)?;
    let record = records
        .iter()
        .find(|record| record.record.record_id == part.location.record_id)
        .ok_or_else(|| Error::Integrity("XL recovery record is missing".into()))?;
    let reusable = record
        .plaintext_path
        .as_ref()
        .is_some_and(|path| verify_plaintext(path, &record.record).is_ok());
    if !reusable {
        catalog.connection().execute(
            "UPDATE recovery_records SET state = 'pending', plaintext_path = NULL \
             WHERE job_id = ?1 AND pack_id = ?2 AND record_id = ?3",
            params![
                job_id.to_string(),
                part.location.pack_id.to_string(),
                part.location.record_id.to_string()
            ],
        )?;
        let state: String = catalog.connection().query_row(
            "SELECT state FROM recovery_packs WHERE job_id = ?1 AND pack_id = ?2",
            params![job_id.to_string(), part.location.pack_id.to_string()],
            |row| row.get(0),
        )?;
        if state == "completed" {
            set_pack_state(
                catalog,
                job_id,
                part.location.pack_id,
                "available",
                None,
                None,
                None,
            )?;
        }
    }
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

fn load_recovery_file(
    catalog: &Catalog,
    job_id: Uuid,
    path: &str,
) -> Result<(NamespaceEntry, Option<RestoreFilePlan>, String)> {
    let row = catalog
        .connection()
        .query_row(
            "SELECT entry_json, file_json, state FROM recovery_entries WHERE job_id = ?1 AND path = ?2",
            params![job_id.to_string(), path],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| Error::Integrity("recovery entry is missing".into()))?;
    Ok((
        serde_json::from_str(&row.0)?,
        row.1.as_deref().map(serde_json::from_str).transpose()?,
        row.2,
    ))
}

fn prepare_destination_root(destination: &Path) -> Result<PathBuf> {
    if let Ok(metadata) = fs::symlink_metadata(destination) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(Error::UnsafeOperation(
                "recovery destination must be a real directory, not a symlink".into(),
            ));
        }
    } else {
        fs::create_dir_all(destination).map_err(|e| Error::io(destination, e))?;
    }
    destination
        .canonicalize()
        .map_err(|e| Error::io(destination, e))
}

fn recovery_destination(root: &Path, logical: &str) -> Result<PathBuf> {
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
                return Err(Error::UnsafeOperation(
                    "recovery parent is not a real directory".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&current).map_err(|e| Error::io(&current, e))?;
            }
            Err(error) => return Err(Error::io(&current, error)),
        }
    }
    Ok(root.join(decoded))
}

fn publish_file(
    catalog: &Catalog,
    job_id: Uuid,
    entry: &NamespaceEntry,
    source: &Path,
    record: &PackRecord,
    root: &Path,
    progress: Option<&ProgressReporter>,
) -> Result<()> {
    let destination = recovery_destination(root, &entry.path)?;
    if fs::symlink_metadata(&destination).is_ok() {
        verify_existing_output(&destination, record)?;
    } else {
        let parent = destination
            .parent()
            .ok_or_else(|| Error::Integrity("recovery output has no parent".into()))?;
        let mut temporary = tempfile::Builder::new()
            .prefix(".glacierfs-bulk-")
            .tempfile_in(parent)
            .map_err(Error::IoDirect)?;
        let mut input = fs::File::open(source).map_err(|e| Error::io(source, e))?;
        std::io::copy(&mut input, temporary.as_file_mut())
            .map_err(|e| Error::io(&destination, e))?;
        temporary.as_file().sync_all().map_err(Error::IoDirect)?;
        verify_plaintext(temporary.path(), record)?;
        temporary
            .persist_noclobber(&destination)
            .map_err(|error| Error::io(&destination, error.error))?;
        sync_directory(parent)?;
    }
    apply_metadata(&destination, &entry.metadata)?;
    catalog.in_transaction(|| {
        catalog.connection().execute(
            "UPDATE recovery_entries SET state = 'committed' WHERE job_id = ?1 AND path = ?2",
            params![job_id.to_string(), entry.path],
        )?;
        Ok(())
    })?;
    if let Some(progress) = progress {
        progress.advance(1, record.original_size)?;
    }
    Ok(())
}

fn verify_existing_output(path: &Path, record: &PackRecord) -> Result<()> {
    let metadata = fs::symlink_metadata(path).map_err(|e| Error::io(path, e))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(Error::UnsafeOperation(
            "refusing to replace a non-regular recovery output".into(),
        ));
    }
    verify_plaintext(path, record).map_err(|_| {
        Error::UnsafeOperation(
            "existing recovery output does not match the approved content; refusing to overwrite it"
                .into(),
        )
    })
}

fn verify_plaintext(path: &Path, record: &PackRecord) -> Result<()> {
    let mut file = fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let (digest, size) = crate::crypto::hash_reader(&mut file).map_err(|e| Error::io(path, e))?;
    if size != record.original_size || digest != record.plaintext_sha256 {
        return Err(Error::Integrity(
            "recovery plaintext identity mismatch".into(),
        ));
    }
    Ok(())
}

fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| Error::io(path, e))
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

fn prepare_directories(catalog: &Catalog, job_id: Uuid, root: &Path) -> Result<()> {
    let mut statement = catalog.connection().prepare(
        "SELECT path FROM recovery_entries WHERE job_id = ?1 AND kind = 'directory' \
         AND state = 'created' ORDER BY depth, path",
    )?;
    let created = statement
        .query_map(params![job_id.to_string()], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for path in created {
        let destination = recovery_destination(root, &path)?;
        match fs::symlink_metadata(&destination) {
            Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(Error::UnsafeOperation(
                    "an existing recovery directory was replaced by a non-directory".into(),
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                catalog.connection().execute(
                    "UPDATE recovery_entries SET state = 'pending' WHERE job_id = ?1 AND path = ?2",
                    params![job_id.to_string(), path],
                )?;
            }
            Err(error) => return Err(Error::io(&destination, error)),
        }
    }
    loop {
        let entries = namespace_kind_page(catalog, job_id, "directory", "pending", 128)?;
        if entries.is_empty() {
            return Ok(());
        }
        for entry in entries {
            let path = recovery_destination(root, &entry.path)?;
            match fs::symlink_metadata(&path) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(Error::UnsafeOperation(
                        "refusing to replace an existing recovery directory path".into(),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    fs::create_dir(&path).map_err(|e| Error::io(&path, e))?;
                }
                Err(error) => return Err(Error::io(&path, error)),
            }
            make_directory_writable(&path, entry.metadata.mode)?;
            catalog.connection().execute(
                "UPDATE recovery_entries SET state = 'created' WHERE job_id = ?1 AND path = ?2",
                params![job_id.to_string(), entry.path],
            )?;
        }
    }
}

fn finalize_directories(catalog: &Catalog, job_id: Uuid) -> Result<()> {
    loop {
        let mut statement = catalog.connection().prepare(
            "SELECT path FROM recovery_entries WHERE job_id = ?1 AND kind = 'directory' \
             AND state = 'created' ORDER BY depth DESC, path LIMIT 128",
        )?;
        let paths = statement
            .query_map(params![job_id.to_string()], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if paths.is_empty() {
            return Ok(());
        }
        for path in paths {
            let (entry, _, _) = load_recovery_file(catalog, job_id, &path)?;
            let destination =
                recovery_destination(&load_job(catalog, job_id)?.plan.destination, &entry.path)?;
            apply_metadata(&destination, &entry.metadata)?;
            catalog.connection().execute(
                "UPDATE recovery_entries SET state = 'committed' WHERE job_id = ?1 AND path = ?2",
                params![job_id.to_string(), path],
            )?;
        }
    }
}

fn reset_missing_committed_symlinks(catalog: &Catalog, job_id: Uuid, root: &Path) -> Result<()> {
    let mut statement = catalog.connection().prepare(
        "SELECT path FROM recovery_entries WHERE job_id = ?1 AND kind = 'symlink' \
         AND state = 'committed' ORDER BY path",
    )?;
    let paths = statement
        .query_map(params![job_id.to_string()], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    for path in paths {
        let destination = recovery_destination(root, &path)?;
        if let Err(error) = fs::symlink_metadata(&destination) {
            if error.kind() == std::io::ErrorKind::NotFound {
                catalog.connection().execute(
                    "UPDATE recovery_entries SET state = 'pending' WHERE job_id = ?1 AND path = ?2",
                    params![job_id.to_string(), path],
                )?;
            } else {
                return Err(Error::io(&destination, error));
            }
        }
    }
    Ok(())
}

fn finalize_symlinks(catalog: &Catalog, job_id: Uuid, root: &Path) -> Result<()> {
    loop {
        let entries = namespace_kind_page(catalog, job_id, "symlink", "pending", 128)?;
        if entries.is_empty() {
            return Ok(());
        }
        for entry in entries {
            let target = entry
                .metadata
                .symlink_target
                .as_ref()
                .ok_or_else(|| Error::Integrity("snapshot symlink has no target".into()))?;
            let destination = recovery_destination(root, &entry.path)?;
            #[cfg(unix)]
            {
                match fs::symlink_metadata(&destination) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        let existing =
                            fs::read_link(&destination).map_err(|e| Error::io(&destination, e))?;
                        if existing != *target {
                            return Err(Error::UnsafeOperation(
                                "existing recovery symlink has a different target".into(),
                            ));
                        }
                    }
                    Ok(_) => {
                        return Err(Error::UnsafeOperation(
                            "refusing to replace a non-symlink recovery output".into(),
                        ));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        std::os::unix::fs::symlink(target, &destination)
                            .map_err(|e| Error::io(&destination, e))?;
                    }
                    Err(error) => return Err(Error::io(&destination, error)),
                }
            }
            #[cfg(not(unix))]
            return Err(Error::Unsupported(
                "symlink recovery is not implemented on this platform".into(),
            ));
            sync_directory(destination.parent().ok_or_else(|| {
                Error::Integrity("recovery symlink has no parent directory".into())
            })?)?;
            catalog.connection().execute(
                "UPDATE recovery_entries SET state = 'committed' WHERE job_id = ?1 AND path = ?2",
                params![job_id.to_string(), entry.path],
            )?;
        }
    }
}

fn namespace_kind_page(
    catalog: &Catalog,
    job_id: Uuid,
    kind: &str,
    state: &str,
    limit: usize,
) -> Result<Vec<NamespaceEntry>> {
    let mut statement = catalog.connection().prepare(
        "SELECT entry_json FROM recovery_entries WHERE job_id = ?1 AND kind = ?2 AND state = ?3 \
         ORDER BY depth, path LIMIT ?4",
    )?;
    let rows = statement.query_map(
        params![job_id.to_string(), kind, state, sql_usize(limit)?],
        |row| row.get::<_, String>(0),
    )?;
    let mut entries = Vec::new();
    for row in rows {
        entries.push(serde_json::from_str(&row?)?);
    }
    Ok(entries)
}

fn validate_committed_outputs(catalog: &Catalog, job: &JobRow) -> Result<()> {
    let total = query_u64(
        catalog,
        "SELECT COUNT(*) FROM recovery_entries WHERE job_id = ?1",
        job.plan.job_id,
    )?;
    let committed = query_u64(
        catalog,
        "SELECT COUNT(*) FROM recovery_entries WHERE job_id = ?1 AND state = 'committed'",
        job.plan.job_id,
    )?;
    if total != committed {
        return Err(Error::Integrity(
            "recovery cannot complete with uncommitted namespace entries".into(),
        ));
    }
    let mut after = String::new();
    loop {
        let mut statement = catalog.connection().prepare(
            "SELECT path FROM recovery_entries WHERE job_id = ?1 \
             AND state = 'committed' AND path > ?2 ORDER BY path LIMIT 128",
        )?;
        let paths = statement
            .query_map(params![job.plan.job_id.to_string(), after], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if paths.is_empty() {
            return Ok(());
        }
        for path in &paths {
            let (entry, _, _) = load_recovery_file(catalog, job.plan.job_id, path)?;
            let destination = recovery_destination(&job.plan.destination, path)?;
            match entry.kind {
                EntryKind::File => {
                    let content_id = entry.content_id.ok_or_else(|| {
                        Error::Integrity("committed file has no content ID".into())
                    })?;
                    let content = catalog.get_content(content_id)?;
                    verify_existing_output(&destination, &whole_file_record(&content))?;
                }
                EntryKind::Directory => {
                    let metadata = fs::symlink_metadata(&destination)
                        .map_err(|e| Error::io(&destination, e))?;
                    if !metadata.is_dir() || metadata.file_type().is_symlink() {
                        return Err(Error::UnsafeOperation(
                            "committed recovery directory is missing or has the wrong type".into(),
                        ));
                    }
                }
                EntryKind::Symlink => {
                    #[cfg(unix)]
                    {
                        let target = entry.metadata.symlink_target.as_ref().ok_or_else(|| {
                            Error::Integrity("snapshot symlink has no target".into())
                        })?;
                        let metadata = fs::symlink_metadata(&destination)
                            .map_err(|e| Error::io(&destination, e))?;
                        if !metadata.file_type().is_symlink()
                            || fs::read_link(&destination)
                                .map_err(|e| Error::io(&destination, e))?
                                != *target
                        {
                            return Err(Error::UnsafeOperation(
                                "committed recovery symlink is missing or has the wrong target"
                                    .into(),
                            ));
                        }
                    }
                }
            }
        }
        after = paths.last().expect("nonempty page").clone();
    }
}

fn initialize_progress(
    catalog: &Catalog,
    job: &JobRow,
    progress: Option<&ProgressReporter>,
) -> Result<()> {
    let Some(progress) = progress else {
        return Ok(());
    };
    let files = count_entries(catalog, job.plan.job_id, "file", Some("committed"))?;
    let bytes: i64 = catalog.connection().query_row(
        "SELECT COALESCE(SUM(json_extract(entry_json, '$.original_size')), 0) \
         FROM recovery_entries WHERE job_id = ?1 AND kind = 'file' AND state = 'committed'",
        params![job.plan.job_id.to_string()],
        |row| row.get(0),
    )?;
    progress.set_stage("bulk-recovery")?;
    let total_bytes: i64 = catalog.connection().query_row(
        "SELECT COALESCE(SUM(json_extract(entry_json, '$.original_size')), 0) \
         FROM recovery_entries WHERE job_id = ?1 AND kind = 'file'",
        params![job.plan.job_id.to_string()],
        |row| row.get(0),
    )?;
    progress.set_totals(
        Some(job.plan.logical_files),
        Some(from_sql_u64(total_bytes)?),
    )?;
    progress.set_processed(files, from_sql_u64(bytes)?)?;
    Ok(())
}
