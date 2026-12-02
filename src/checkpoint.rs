//! Resumable scan, snapshot, and pack-stage checkpoints.

use crate::backup::ScannedSource;
use crate::catalog::{Catalog, PreparedSnapshot, SnapshotSpec, SnapshotStatus};
use crate::config::Config;
use crate::selection::Selection;
use crate::storage::now_unix;
use crate::{Error, Result};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct BackupJob {
    pub job_id: Uuid,
    pub snapshot_id: Uuid,
    pub dataset_id: Uuid,
    pub fingerprint: String,
    pub root_etag: Option<String>,
    pub state: String,
}

#[derive(Debug)]
pub struct ScanCheckpoint {
    pub job: BackupJob,
    pub scanned: ScannedSource,
}

enum ScanResolution {
    Resume(ScannedSource),
    Fresh(ScannedSource),
}

#[derive(Debug, Clone)]
pub struct PackCheckpoint {
    pub state: String,
    pub built_json: Option<String>,
    pub pending_json: Option<String>,
}

pub async fn create_or_resume_scan(
    catalog: &Catalog,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
    selection: Option<&Selection>,
    expected_root_etag: Option<String>,
) -> Result<ScanCheckpoint> {
    create_or_resume_scan_with_progress(
        catalog,
        config,
        dataset_id,
        source,
        selection,
        expected_root_etag,
        None,
    )
    .await
}

pub async fn create_or_resume_scan_with_progress(
    catalog: &Catalog,
    config: &Config,
    dataset_id: Uuid,
    source: &Path,
    selection: Option<&Selection>,
    expected_root_etag: Option<String>,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<ScanCheckpoint> {
    let source_root = source.canonicalize().map_err(|e| Error::io(source, e))?;
    let fingerprint = fingerprint(
        &source_root,
        dataset_id,
        config,
        selection,
        expected_root_etag.as_deref(),
    )?;
    let mut fresh = None;
    if let Some(job) = load_job(catalog, &fingerprint, dataset_id)? {
        match revalidate_scan(catalog, config, &source_root, selection, &job)? {
            ScanResolution::Resume(scanned) => return Ok(ScanCheckpoint { job, scanned }),
            ScanResolution::Fresh(scanned) => {
                set_job_state(catalog, job.job_id, "failed")?;
                fresh = Some(scanned);
            }
        }
    }
    let scanned = match fresh {
        Some(scanned) => scanned,
        None => crate::backup::scan_source_with_performance_and_evidence_and_progress(
            config.vault.id,
            &source_root,
            selection,
            &config.performance,
            config.performance.scan_reuse_enabled.then_some(catalog),
            progress,
        )?,
    };
    let snapshot_id = Uuid::new_v4();
    catalog.prepare_snapshot_with_id(
        snapshot_id,
        &SnapshotSpec::new(dataset_id),
        &scanned.entries,
    )?;
    let job = BackupJob {
        job_id: Uuid::new_v4(),
        snapshot_id,
        dataset_id,
        fingerprint,
        root_etag: expected_root_etag,
        state: "snapshot-prepared".into(),
    };
    let connection = catalog.connection();
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let result = (|| {
        connection.execute(
            "INSERT INTO backup_jobs (job_id, fingerprint, dataset_id, snapshot_id, source_root, root_etag, \
             state, skipped_files, skipped_bytes, created_unix, updated_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![
                job.job_id.to_string(),
                job.fingerprint,
                dataset_id.to_string(),
                snapshot_id.to_string(),
                path_bytes(&source_root),
                job.root_etag,
                job.state,
                scanned.skipped_files as i64,
                scanned.skipped_bytes as i64,
                now_unix(),
            ],
        )?;
        for entry in &scanned.entries {
            connection.execute(
                "INSERT INTO backup_entries (job_id, entry_json) VALUES (?1, ?2)",
                params![job.job_id.to_string(), serde_json::to_string(entry)?],
            )?;
        }
        for file in scanned.files.values() {
            connection.execute(
                "INSERT INTO backup_file_records (job_id, content_id, source_path, file_json) VALUES (?1, ?2, ?3, ?4)",
                params![
                    job.job_id.to_string(),
                    file.content_id.to_string(),
                    path_bytes(&file.source_path),
                    serde_json::to_string(file)?,
                ],
            )?;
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
    Ok(ScanCheckpoint { job, scanned })
}

pub fn prepare_snapshot_for_job(catalog: &Catalog, job: &BackupJob) -> Result<PreparedSnapshot> {
    let snapshot = catalog.get_snapshot(job.snapshot_id)?;
    if snapshot.dataset_id != job.dataset_id {
        return Err(Error::Integrity(format!(
            "checkpoint snapshot {} belongs to a different dataset",
            snapshot.snapshot_id
        )));
    }
    if snapshot.status != SnapshotStatus::Prepared {
        return Err(Error::UnsafeOperation(format!(
            "checkpoint snapshot {} is not prepared",
            snapshot.snapshot_id
        )));
    }
    let mut required_contents = Vec::new();
    for content_id in catalog.snapshot_content_ids(snapshot.root_directory_id)? {
        let content = catalog.get_content(content_id)?;
        if catalog
            .find_archived_content(&content.plaintext_sha256, content.original_size)?
            .is_none()
        {
            required_contents.push(content);
        }
    }
    Ok(PreparedSnapshot {
        snapshot_id: snapshot.snapshot_id,
        root_directory_id: snapshot.root_directory_id,
        manifest_checksum: snapshot.manifest_checksum,
        required_contents,
        entry_count: snapshot.entry_count,
        file_count: snapshot.file_count,
        total_plaintext_bytes: snapshot.total_plaintext_bytes,
    })
}

fn scan_source(
    catalog: &Catalog,
    config: &Config,
    source: &Path,
    selection: Option<&Selection>,
) -> Result<ScannedSource> {
    crate::backup::scan_source_with_performance_and_evidence(
        config.vault.id,
        source,
        selection,
        &config.performance,
        config.performance.scan_reuse_enabled.then_some(catalog),
    )
}

fn revalidate_scan(
    catalog: &Catalog,
    config: &Config,
    source: &Path,
    selection: Option<&Selection>,
    job: &BackupJob,
) -> Result<ScanResolution> {
    let fresh = scan_source(catalog, config, source, selection)?;
    let mut statement = catalog
        .connection()
        .prepare("SELECT content_id, file_json FROM backup_file_records WHERE job_id = ?1")?;
    let rows = statement.query_map(params![job.job_id.to_string()], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut files = BTreeMap::new();
    for row in rows {
        let (content_id, json) = row?;
        let file: crate::packing::ScannedFile = serde_json::from_str(&json)?;
        if file.content_id.to_string() != content_id {
            return Err(Error::Integrity(
                "checkpoint file content identity does not match its key".into(),
            ));
        }
        files.insert(file.content_id, file);
    }
    let mut statement = catalog
        .connection()
        .prepare("SELECT entry_json FROM backup_entries WHERE job_id = ?1 ORDER BY rowid")?;
    let rows = statement.query_map(params![job.job_id.to_string()], |row| {
        row.get::<_, String>(0)
    })?;
    let entries = rows
        .map(|row| serde_json::from_str(&row?).map_err(Error::from))
        .collect::<Result<Vec<crate::catalog::LogicalEntry>>>()?;
    let (skipped_files, skipped_bytes) = catalog.connection().query_row(
        "SELECT skipped_files, skipped_bytes FROM backup_jobs WHERE job_id = ?1",
        params![job.job_id.to_string()],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    let unchanged = serde_json::to_vec(&entries)? == serde_json::to_vec(&fresh.entries)?
        && serde_json::to_vec(&files)? == serde_json::to_vec(&fresh.files)?
        && skipped_files
            == i64::try_from(fresh.skipped_files)
                .map_err(|_| Error::Integrity("skipped file count exceeds i64".into()))?
        && skipped_bytes
            == i64::try_from(fresh.skipped_bytes)
                .map_err(|_| Error::Integrity("skipped byte count exceeds i64".into()))?;
    if unchanged {
        Ok(ScanResolution::Resume(fresh))
    } else {
        Ok(ScanResolution::Fresh(fresh))
    }
}

fn load_job(catalog: &Catalog, fingerprint: &str, dataset_id: Uuid) -> Result<Option<BackupJob>> {
    catalog
        .connection()
        .query_row(
            "SELECT job_id, snapshot_id, dataset_id, fingerprint, root_etag, state FROM backup_jobs \
             WHERE fingerprint = ?1 AND dataset_id = ?2 AND state != 'complete' AND state != 'failed' \
             ORDER BY updated_unix DESC LIMIT 1",
            params![fingerprint, dataset_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?
        .map(|(job, snapshot, dataset, fingerprint, root_etag, state)| {
            Ok(BackupJob {
                job_id: Uuid::parse_str(&job).map_err(|e| Error::Integrity(e.to_string()))?,
                snapshot_id: Uuid::parse_str(&snapshot).map_err(|e| Error::Integrity(e.to_string()))?,
                dataset_id: Uuid::parse_str(&dataset).map_err(|e| Error::Integrity(e.to_string()))?,
                fingerprint,
                root_etag,
                state,
            })
        })
        .transpose()
}

pub fn load_pack_checkpoints(
    catalog: &Catalog,
    job_id: Uuid,
) -> Result<BTreeMap<usize, PackCheckpoint>> {
    let mut statement = catalog.connection().prepare(
        "SELECT sequence, state, built_json, pending_json FROM backup_pack_jobs WHERE job_id = ?1",
    )?;
    let rows = statement.query_map(params![job_id.to_string()], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, Option<String>>(2)?,
            row.get::<_, Option<String>>(3)?,
        ))
    })?;
    let mut checkpoints = BTreeMap::new();
    for row in rows {
        let (sequence, state, built_json, pending_json) = row?;
        checkpoints.insert(
            usize::try_from(sequence)
                .map_err(|_| Error::Integrity("negative pack sequence".into()))?,
            PackCheckpoint {
                state,
                built_json,
                pending_json,
            },
        );
    }
    Ok(checkpoints)
}

pub fn save_planned_pack(
    catalog: &Catalog,
    job_id: Uuid,
    sequence: usize,
    built: &crate::pack::BuiltPack,
) -> Result<()> {
    catalog.connection().execute(
        "INSERT INTO backup_pack_jobs (job_id, sequence, pack_id, state, built_json, pending_json) \
         VALUES (?1, ?2, ?3, 'planned', ?4, NULL) ON CONFLICT(job_id, sequence) DO UPDATE SET \
         pack_id = excluded.pack_id, state = 'planned', built_json = excluded.built_json, pending_json = NULL",
        params![
            job_id.to_string(),
            sequence as i64,
            built.index.pack_id.to_string(),
            serde_json::to_string(built)?,
        ],
    )?;
    Ok(())
}

pub fn save_uploaded_pack(
    catalog: &Catalog,
    job_id: Uuid,
    sequence: usize,
    pack_id: Uuid,
    pending_json: &str,
) -> Result<()> {
    catalog.connection().execute(
        "UPDATE backup_pack_jobs SET state = 'uploaded', pending_json = ?3 WHERE job_id = ?1 AND sequence = ?2 AND pack_id = ?4",
        params![job_id.to_string(), sequence as i64, pending_json, pack_id.to_string()],
    )?;
    Ok(())
}

pub fn save_committed_pack(catalog: &Catalog, job_id: Uuid, sequence: usize) -> Result<()> {
    catalog.connection().execute(
        "UPDATE backup_pack_jobs SET state = 'committed' WHERE job_id = ?1 AND sequence = ?2",
        params![job_id.to_string(), sequence as i64],
    )?;
    Ok(())
}

pub fn set_job_state(catalog: &Catalog, job_id: Uuid, state: &str) -> Result<()> {
    catalog.connection().execute(
        "UPDATE backup_jobs SET state = ?2, updated_unix = ?3 WHERE job_id = ?1",
        params![job_id.to_string(), state, now_unix()],
    )?;
    Ok(())
}

pub fn complete_job(catalog: &Catalog, job_id: Uuid) -> Result<()> {
    set_job_state(catalog, job_id, "complete")
}

fn path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_encoded_bytes().to_vec()
}

fn hash_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn fingerprint(
    source: &Path,
    dataset_id: Uuid,
    config: &Config,
    selection: Option<&Selection>,
    root_etag: Option<&str>,
) -> Result<String> {
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, b"glacierfs/v1/backup-job");
    hash_field(&mut hasher, &path_bytes(source));
    hash_field(&mut hasher, dataset_id.as_bytes());
    if let Some(etag) = root_etag {
        hasher.update([1]);
        hash_field(&mut hasher, etag.as_bytes());
    } else {
        hasher.update([0]);
    }
    if let Some(selection) = selection {
        hasher.update([1]);
        hash_field(&mut hasher, &serde_json::to_vec(selection)?);
    } else {
        hasher.update([0]);
    }
    hash_field(&mut hasher, &serde_json::to_vec(config)?);
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;

    #[test]
    fn checkpoint_fingerprints_preserve_distinct_byte_paths() {
        let vault = Uuid::new_v4();
        let dataset = Uuid::new_v4();
        let config = Config::new(Path::new("/vault"), vault);
        let first = PathBuf::from(OsString::from_vec(b"/source-\xff".to_vec()));
        let second = PathBuf::from(OsString::from_vec(b"/source-\xfe".to_vec()));
        let first_fingerprint = fingerprint(&first, dataset, &config, None, None).unwrap();
        let second_fingerprint = fingerprint(&second, dataset, &config, None, None).unwrap();
        assert_ne!(first_fingerprint, second_fingerprint);
        assert_eq!(path_bytes(&first), b"/source-\xff");
    }

    #[test]
    fn non_utf8_config_paths_support_fingerprinting_and_serialization() {
        let home = PathBuf::from(OsString::from_vec(b"/vault-\xff".to_vec()));
        let vault = Uuid::new_v4();
        let dataset = Uuid::new_v4();
        let config = Config::new(&home, vault);
        fingerprint(Path::new("/source"), dataset, &config, None, None).unwrap();

        let json = serde_json::to_vec(&config).unwrap();
        let decoded: Config = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            decoded.encryption.recovery_bundle,
            config.encryption.recovery_bundle
        );
        assert_eq!(
            decoded.encryption.local_catalog,
            config.encryption.local_catalog
        );
        assert_eq!(
            decoded.encryption.scratch_directory,
            config.encryption.scratch_directory
        );
        assert_eq!(decoded.cache.local_directory, config.cache.local_directory);

        let text = toml::to_string(&config).unwrap();
        let decoded: Config = toml::from_str(&text).unwrap();
        assert_eq!(
            decoded.encryption.recovery_bundle,
            config.encryption.recovery_bundle
        );
        assert_eq!(decoded.cache.local_directory, config.cache.local_directory);
    }
}
