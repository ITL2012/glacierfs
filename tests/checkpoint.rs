use glacierfs::backup::backup_path;
use glacierfs::catalog::{Catalog, SnapshotStatus};
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::storage::{LocalStorage, ObjectRef, ObjectStorage, op};
use sha2::Digest as _;
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn setup(root: &TempDir) -> (Config, Keyring, Catalog, LocalStorage, Uuid) {
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [61; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[62; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let dataset = catalog.create_dataset("checkpoint", None, None).unwrap();
    (config, keys, catalog, storage, dataset)
}

#[tokio::test]
async fn capsule_failure_resume_reuses_scan_and_pack_artifacts() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, dataset) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"checkpoint data".repeat(100)).unwrap();
    storage.faults().fail(op::PUT_BYTES);
    assert!(
        backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .is_err()
    );
    let checkpoints = glacierfs::checkpoint::load_pack_checkpoints(
        &catalog,
        catalog
            .connection()
            .query_row("SELECT job_id FROM backup_jobs LIMIT 1", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap()
            .parse()
            .unwrap(),
    )
    .unwrap();
    let planned = checkpoints.values().next().unwrap();
    assert_eq!(planned.state, "planned");
    let planned_build: glacierfs::pack::BuiltPack =
        serde_json::from_str(planned.built_json.as_ref().unwrap()).unwrap();
    let pack_id = planned_build.index.pack_id;

    storage.faults().clear();
    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(catalog.list_snapshots(dataset).unwrap().len(), 1);
    assert_eq!(
        catalog.get_pack(pack_id).unwrap().pack_checksum,
        planned_build.full_pack_checksum
    );
    assert_eq!(
        catalog.get_snapshot(report.snapshot_id).unwrap().status,
        SnapshotStatus::Complete
    );
    let job_id: Uuid = catalog
        .connection()
        .query_row("SELECT job_id FROM backup_jobs LIMIT 1", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap()
        .parse()
        .unwrap();
    let states = glacierfs::checkpoint::load_pack_checkpoints(&catalog, job_id).unwrap();
    assert!(
        states
            .values()
            .all(|checkpoint| checkpoint.state == "committed")
    );
}

#[tokio::test]
async fn uploaded_checkpoint_commit_is_idempotent() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, dataset) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"uploaded data").unwrap();
    backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let job_id: Uuid = catalog
        .connection()
        .query_row("SELECT job_id FROM backup_jobs LIMIT 1", [], |row| {
            row.get::<_, String>(0)
        })
        .unwrap()
        .parse()
        .unwrap();
    let snapshot_id: Uuid = catalog
        .connection()
        .query_row(
            "SELECT snapshot_id FROM backup_jobs WHERE job_id = ?1",
            [job_id.to_string()],
            |row| row.get::<_, String>(0),
        )
        .unwrap()
        .parse()
        .unwrap();
    catalog
        .connection()
        .execute(
            "UPDATE backup_jobs SET state = 'snapshot-prepared' WHERE job_id = ?1",
            [job_id.to_string()],
        )
        .unwrap();
    catalog
        .connection()
        .execute(
            "UPDATE backup_pack_jobs SET state = 'uploaded' WHERE job_id = ?1",
            [job_id.to_string()],
        )
        .unwrap();
    catalog.connection().execute(
        "UPDATE snapshots SET status = 'prepared', committed_unix = NULL WHERE snapshot_id = ?1",
        [snapshot_id.to_string()],
    ).unwrap();
    storage
        .delete(
            &ObjectRef::new(
                &config.buckets.catalog,
                format!(
                    "{}/pointers/catalog-root.json",
                    config.buckets.catalog_prefix
                ),
            ),
            None,
        )
        .await
        .unwrap();
    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(report.snapshot_id, snapshot_id);
    assert_eq!(
        catalog.get_snapshot(snapshot_id).unwrap().status,
        SnapshotStatus::Complete
    );
}

#[tokio::test]
async fn changed_source_invalidates_checkpoint() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, dataset) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"old contents").unwrap();
    let first = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    fs::write(source.join("file.txt"), b"new contents").unwrap();
    let second = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_ne!(first.snapshot_id, second.snapshot_id);
    assert!(second.new_packs > 0);
    let snapshot = catalog.get_snapshot(second.snapshot_id).unwrap();
    let entry = catalog
        .lookup_path(snapshot.root_directory_id, "file.txt")
        .unwrap()
        .unwrap();
    assert_eq!(entry.original_size, Some(b"new contents".len() as u64));
}

async fn interrupt_before_capsule(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &LocalStorage,
    config: &Config,
    dataset: Uuid,
    source: &std::path::Path,
) {
    storage.faults().fail(op::PUT_BYTES);
    assert!(
        backup_path(catalog, keys, storage, config, dataset, source)
            .await
            .is_err()
    );
    storage.faults().clear();
}

fn prepared_snapshot_id(catalog: &Catalog, dataset: Uuid) -> Uuid {
    catalog
        .list_snapshots(dataset)
        .unwrap()
        .into_iter()
        .find(|snapshot| snapshot.status == SnapshotStatus::Prepared)
        .unwrap()
        .snapshot_id
}

#[tokio::test]
async fn checkpoint_resume_cannot_cross_datasets() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, dataset_a) = setup(&root);
    let dataset_b = catalog.create_dataset("other", None, None).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"checkpoint data".repeat(100)).unwrap();
    interrupt_before_capsule(&catalog, &keys, &storage, &config, dataset_a, &source).await;
    let prepared_a = prepared_snapshot_id(&catalog, dataset_a);

    let report = backup_path(&catalog, &keys, &storage, &config, dataset_b, &source)
        .await
        .unwrap();
    let snapshot = catalog.get_snapshot(report.snapshot_id).unwrap();
    assert_eq!(snapshot.dataset_id, dataset_b);
    assert_ne!(snapshot.snapshot_id, prepared_a);
    assert_eq!(catalog.list_snapshots(dataset_a).unwrap().len(), 1);
    assert_eq!(catalog.list_snapshots(dataset_b).unwrap().len(), 1);
}

#[tokio::test]
async fn checkpoint_policy_change_starts_a_new_job() {
    let root = TempDir::new().unwrap();
    let (mut config, keys, catalog, storage, dataset) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"checkpoint data".repeat(100)).unwrap();
    interrupt_before_capsule(&catalog, &keys, &storage, &config, dataset, &source).await;
    let prepared = prepared_snapshot_id(&catalog, dataset);

    config.vault.storage_class = glacierfs::model::StorageClass::GlacierInstantRetrieval;
    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_ne!(report.snapshot_id, prepared);
    let packs = catalog.required_pack_ids(report.snapshot_id).unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(
        catalog.get_pack(packs[0]).unwrap().storage_class,
        glacierfs::model::StorageClass::GlacierInstantRetrieval
    );
}

#[cfg(unix)]
#[tokio::test]
async fn changed_symlink_invalidates_checkpoint() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, dataset) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"checkpoint data".repeat(100)).unwrap();
    let target_a = root.path().join("target-a");
    let target_b = root.path().join("target-b");
    fs::write(&target_a, b"a").unwrap();
    fs::write(&target_b, b"b").unwrap();
    std::os::unix::fs::symlink(&target_a, source.join("link")).unwrap();
    interrupt_before_capsule(&catalog, &keys, &storage, &config, dataset, &source).await;

    fs::remove_file(source.join("link")).unwrap();
    std::os::unix::fs::symlink(&target_b, source.join("link")).unwrap();
    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let snapshot = catalog.get_snapshot(report.snapshot_id).unwrap();
    let link = catalog
        .lookup_path(snapshot.root_directory_id, "link")
        .unwrap()
        .unwrap();
    assert_eq!(link.metadata.symlink_target, Some(target_b));
}

#[tokio::test]
async fn same_size_and_mtime_change_invalidates_checkpoint() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, dataset) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let path = source.join("file.txt");
    fs::write(&path, b"old contents").unwrap();
    let original = fs::metadata(&path).unwrap();
    interrupt_before_capsule(&catalog, &keys, &storage, &config, dataset, &source).await;

    fs::write(&path, b"new contents").unwrap();
    filetime::set_file_times(
        &path,
        filetime::FileTime::from_last_access_time(&original),
        filetime::FileTime::from_last_modification_time(&original),
    )
    .unwrap();
    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let snapshot = catalog.get_snapshot(report.snapshot_id).unwrap();
    let file = catalog
        .lookup_path(snapshot.root_directory_id, "file.txt")
        .unwrap()
        .unwrap();
    assert_eq!(
        file.plaintext_sha256,
        Some(<[u8; 32]>::from(sha2::Sha256::digest(b"new contents")))
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn non_utf8_checkpoint_resume_reuses_the_same_job() {
    use std::os::unix::ffi::OsStringExt;
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, dataset) = setup(&root);
    let source = root
        .path()
        .join(std::ffi::OsString::from_vec(b"source-\xff".to_vec()));
    fs::create_dir_all(&source).unwrap();
    let name = std::ffi::OsString::from_vec(b"file-\xfe".to_vec());
    fs::write(source.join(name), b"checkpoint data".repeat(100)).unwrap();
    interrupt_before_capsule(&catalog, &keys, &storage, &config, dataset, &source).await;
    let prepared = prepared_snapshot_id(&catalog, dataset);

    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(report.snapshot_id, prepared);
    assert_eq!(
        catalog
            .list_snapshots(dataset)
            .unwrap()
            .into_iter()
            .filter(|snapshot| snapshot.status == SnapshotStatus::Complete)
            .count(),
        1
    );
    let storage_type: String = catalog
        .connection()
        .query_row(
            "SELECT typeof(source_path) FROM backup_file_records LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(storage_type, "blob");
}
