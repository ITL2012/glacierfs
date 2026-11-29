use glacierfs::backup::backup_path;
use glacierfs::catalog::Catalog;
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::recovery::{rebuild_from_capsules, recover_latest_catalog};
use glacierfs::restore::{RestoreOptions, execute_restore, plan_restore};
use glacierfs::storage::{LocalStorage, ObjectRef, ObjectStorage, PutOptions, op};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

async fn fixture(
    root: &TempDir,
    include_ordinary: bool,
) -> (Config, Keyring, Catalog, LocalStorage, Uuid, Uuid, Vec<u8>) {
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.cache.hot_cache_enabled = false;
    config.packing.target_pack_size = 64 * 1024;
    config.packing.max_pack_size = 256 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.packing.dictionary_enabled = false;
    config.restore.poll_seconds = 0;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [191; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[192; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let data = vec![b'x'; 200_000];
    fs::write(source.join("xl.bin"), &data).unwrap();
    if include_ordinary {
        fs::write(source.join("ordinary.bin"), vec![b'y'; 10_000]).unwrap();
    }
    let dataset = catalog.create_dataset("xl", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let snapshot = catalog.get_snapshot(backup.snapshot_id).unwrap();
    let content_id = catalog
        .lookup_path(snapshot.root_directory_id, "xl.bin")
        .unwrap()
        .unwrap()
        .content_id
        .unwrap();
    (
        config,
        keys,
        catalog,
        storage,
        backup.snapshot_id,
        content_id,
        data,
    )
}

async fn restore(
    catalog: &Catalog,
    storage: &LocalStorage,
    keys: &Keyring,
    config: &Config,
    snapshot_id: Uuid,
    destination: &std::path::Path,
) -> glacierfs::restore::RestoreReport {
    let plan = plan_restore(catalog, storage, snapshot_id, None)
        .await
        .unwrap();
    let options =
        RestoreOptions::from_config(&config.restore, config.encryption.scratch_directory.clone())
            .unwrap();
    execute_restore(catalog, storage, keys, &plan, destination, &options)
        .await
        .unwrap()
}

#[tokio::test]
async fn xl_series_round_trip_dedup_clean_recovery_and_capsules() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, snapshot_id, content_id, data) =
        fixture(&root, true).await;
    let parts = catalog.xl_parts_for_content(content_id).unwrap();
    assert_eq!(parts.len(), 4);
    assert_eq!(catalog.required_pack_ids(snapshot_id).unwrap().len(), 5);
    assert_eq!(catalog.list_packs().unwrap().len(), 5);
    for part in &parts {
        let manifest = catalog.xl_manifest(part.pack_id).unwrap().unwrap();
        manifest.validate().unwrap();
        assert_eq!(manifest.required_packs.len(), 4);
        assert_eq!(manifest.series_id, content_id);
        assert!(manifest.current().unwrap().part_length > 0);
    }
    let dataset = catalog.get_snapshot(snapshot_id).unwrap().dataset_id;
    let source = root.path().join("source");
    let repeated = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(repeated.new_packs, 0, "complete XL identity deduplicates");
    let planned = glacierfs::planner::plan_packets(
        &config,
        &source,
        &glacierfs::planner::PacketPlanOptions::from_config(&config),
    )
    .unwrap();
    assert_eq!(planned.pack_count, 5);
    assert_eq!(
        planned
            .packs
            .iter()
            .flat_map(|pack| &pack.files)
            .filter(|file| file.xl_part.is_some())
            .count(),
        4
    );

    let report = restore(
        &catalog,
        &storage,
        &keys,
        &config,
        snapshot_id,
        &root.path().join("restored"),
    )
    .await;
    assert_eq!(report.files_restored, 2);
    assert_eq!(fs::read(root.path().join("restored/xl.bin")).unwrap(), data);
    assert_eq!(
        fs::read(root.path().join("restored/ordinary.bin")).unwrap(),
        vec![b'y'; 10_000]
    );

    let recovered = Catalog::in_memory(config.vault.id, &[193; 32]).unwrap();
    recover_latest_catalog(
        &recovered,
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert_eq!(recovered.xl_parts_for_content(content_id).unwrap().len(), 4);
    restore(
        &recovered,
        &storage,
        &keys,
        &config,
        snapshot_id,
        &root.path().join("clean-restored"),
    )
    .await;
    assert_eq!(
        fs::read(root.path().join("clean-restored/xl.bin")).unwrap(),
        data
    );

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
    let physical = Catalog::in_memory(config.vault.id, &[194; 32]).unwrap();
    rebuild_from_capsules(
        &physical,
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert_eq!(physical.list_packs().unwrap().len(), 5);
    for part in &parts {
        let manifest = physical.xl_manifest(part.pack_id).unwrap().unwrap();
        assert_eq!(manifest.required_packs.len(), 4);
        manifest.validate().unwrap();
    }
}

#[tokio::test]
async fn missing_xl_part_never_produces_a_partial_file() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, snapshot_id, content_id, _) = fixture(&root, false).await;
    let parts = catalog.xl_parts_for_content(content_id).unwrap();
    let missing = &parts[1];
    let pack = catalog.get_pack(missing.pack_id).unwrap();
    let plan = plan_restore(&catalog, &storage, snapshot_id, None)
        .await
        .unwrap();
    storage
        .delete(&ObjectRef::new(&pack.bucket, &pack.object_key), None)
        .await
        .unwrap();
    let options =
        RestoreOptions::from_config(&config.restore, config.encryption.scratch_directory.clone())
            .unwrap();
    let destination = root.path().join("missing-restore");
    assert!(
        execute_restore(&catalog, &storage, &keys, &plan, &destination, &options)
            .await
            .is_err()
    );
    assert!(!destination.join("xl.bin").exists());
}

#[tokio::test]
async fn corrupt_xl_part_never_produces_a_partial_file() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, snapshot_id, content_id, _) = fixture(&root, false).await;
    let parts = catalog.xl_parts_for_content(content_id).unwrap();
    let damaged = &parts[2];
    let pack = catalog.get_pack(damaged.pack_id).unwrap();
    let plan = plan_restore(&catalog, &storage, snapshot_id, None)
        .await
        .unwrap();
    storage
        .put_bytes(
            &ObjectRef::new(&pack.bucket, &pack.object_key),
            b"corrupt XL part",
            &PutOptions::new(),
        )
        .await
        .unwrap();
    let options =
        RestoreOptions::from_config(&config.restore, config.encryption.scratch_directory.clone())
            .unwrap();
    let destination = root.path().join("corrupt-restore");
    assert!(
        execute_restore(&catalog, &storage, &keys, &plan, &destination, &options)
            .await
            .is_err()
    );
    assert!(!destination.join("xl.bin").exists());
}

#[tokio::test]
async fn xl_backup_resumes_and_compression_stays_effective() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.cache.hot_cache_enabled = false;
    config.packing.target_pack_size = 64 * 1024;
    config.packing.max_pack_size = 256 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.restore.poll_seconds = 0;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [195; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[196; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let data = vec![b'z'; 200_000];
    fs::write(source.join("xl.bin"), &data).unwrap();
    let dataset = catalog.create_dataset("xl-resume", None, None).unwrap();
    storage.faults().fail(op::PUT_BYTES);
    assert!(
        backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .is_err()
    );
    storage.faults().clear();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(backup.xl_files_split, 1);
    assert_eq!(backup.new_packs, 4);
    let snapshot = catalog.get_snapshot(backup.snapshot_id).unwrap();
    let content_id = catalog
        .lookup_path(snapshot.root_directory_id, "xl.bin")
        .unwrap()
        .unwrap()
        .content_id
        .unwrap();
    for part in catalog.xl_parts_for_content(content_id).unwrap() {
        let record = catalog.list_pack_records(part.pack_id).unwrap().remove(0);
        assert!(record.compressed_size < record.original_size / 10);
    }
    restore(
        &catalog,
        &storage,
        &keys,
        &config,
        backup.snapshot_id,
        &root.path().join("resumed-restored"),
    )
    .await;
    assert_eq!(
        fs::read(root.path().join("resumed-restored/xl.bin")).unwrap(),
        data
    );
}
