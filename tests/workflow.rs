use glacierfs::backup::backup_path;
use glacierfs::catalog::{Catalog, PackState, SnapshotStatus};
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::recovery::{import_remote_catalog, load_latest_catalog, rebuild_from_capsules};
use glacierfs::storage::{LocalStorage, ObjectStorage, op};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn setup(root: &TempDir) -> (Config, Keyring, Catalog, LocalStorage) {
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 96 * 1024;
    config.packing.max_pack_size = 4 * 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.encryption.local_catalog = home.join("catalog.db");
    let keys = Keyring::from_master(vault, [77; 32]);
    fs::create_dir_all(&home).unwrap();
    let catalog = Catalog::open(&config.encryption.local_catalog, vault, &[88; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    (config, keys, catalog, storage)
}

#[tokio::test]
async fn backup_deduplicates_and_modification_does_not_rewrite_packs() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(source.join("one")).unwrap();
    fs::create_dir_all(source.join("two")).unwrap();
    let duplicate = b"same complete file contents".repeat(100);
    fs::write(source.join("one/first.txt"), &duplicate).unwrap();
    fs::write(source.join("two/alias.txt"), &duplicate).unwrap();
    fs::write(source.join("large.txt"), vec![b'x'; 180_000]).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();

    let first = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(first.logical_files, 3);
    assert_eq!(first.unique_contents, 2);
    assert_eq!(first.duplicate_files_eliminated, 1);
    assert!(first.new_packs >= 2);
    assert!(first.compression_savings_bytes > 0);
    assert!(first.cache_upload_volume > 0);
    assert_eq!(
        catalog.get_snapshot(first.snapshot_id).unwrap().status,
        SnapshotStatus::Complete
    );
    let old_packs = catalog.list_packs().unwrap();
    let old_bytes = storage
        .get_bytes(
            &glacierfs::storage::ObjectRef::new(&old_packs[0].bucket, &old_packs[0].object_key),
            4 * 1024 * 1024,
        )
        .await
        .unwrap();
    for pack in &old_packs {
        assert_eq!(pack.state, PackState::Verified);
        assert!(catalog.get_capsule(pack.pack_id).unwrap().is_some());
    }

    fs::write(source.join("one/first.txt"), b"new version".repeat(100)).unwrap();
    let second = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_ne!(first.snapshot_id, second.snapshot_id);
    assert!(second.new_packs >= 1);
    let after = storage
        .get_bytes(
            &glacierfs::storage::ObjectRef::new(&old_packs[0].bucket, &old_packs[0].object_key),
            4 * 1024 * 1024,
        )
        .await
        .unwrap();
    assert_eq!(old_bytes, after, "an old immutable pack was rewritten");
    assert_eq!(catalog.list_snapshots(dataset).unwrap().len(), 2);

    let third = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(
        third.new_packs, 0,
        "unchanged content must not be archived again"
    );
    assert_eq!(third.physical_data_written, 0);
    assert_eq!(
        third.cache_upload_volume, 0,
        "unchanged content needs no staging upload"
    );
    assert_eq!(
        catalog.get_snapshot(third.snapshot_id).unwrap().status,
        SnapshotStatus::Complete
    );
}

#[tokio::test]
async fn clean_catalog_and_capsule_only_recovery_are_distinguished() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(source.join("private")).unwrap();
    fs::write(
        source.join("private/report.txt"),
        b"recover me".repeat(1000),
    )
    .unwrap();
    let dataset = catalog
        .create_dataset("docs", Some("/private/source"), None)
        .unwrap();
    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();

    let recovered = Catalog::in_memory(config.vault.id, &[99; 32]).unwrap();
    let (remote, pointer) = load_latest_catalog(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    let recovery = import_remote_catalog(&recovered, &remote, &pointer).unwrap();
    assert!(recovery.complete_logical_recovery);
    assert_eq!(recovery.snapshots_recovered, 1);
    let snapshot = recovered.get_snapshot(report.snapshot_id).unwrap();
    let entry = recovered
        .lookup_path(snapshot.root_directory_id, "private/report.txt")
        .unwrap()
        .unwrap();
    assert_eq!(entry.original_size, Some(10_000));
    assert_eq!(recovered.list_packs().unwrap().len(), 1);

    let physical = Catalog::in_memory(config.vault.id, &[100; 32]).unwrap();
    let fallback = rebuild_from_capsules(
        &physical,
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert!(!fallback.complete_logical_recovery);
    assert_eq!(fallback.packs_recovered, 1);
    assert!(fallback.aliases_available >= 1);
    assert_eq!(physical.list_retained_snapshots().unwrap().len(), 0);
}

#[tokio::test]
async fn restore_executes_whole_record_ranges_and_verified_aliases() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(source.join("documents/empty")).unwrap();
    let contents = b"restorable compressed bytes".repeat(500);
    fs::write(source.join("documents/report.txt"), &contents).unwrap();
    fs::write(source.join("documents/copy.txt"), &contents).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let plan =
        glacierfs::restore::plan_restore(&catalog, &storage, backup.snapshot_id, Some("documents"))
            .await
            .unwrap();
    assert_eq!(plan.logical_files, 2);
    assert_eq!(plan.unique_contents, 1);
    assert_eq!(plan.unique_packs, 1);
    assert_eq!(plan.new_restore_requests, 1);

    let mut options = glacierfs::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )
    .unwrap();
    options.cold_read_policy = glacierfs::config::ColdReadPolicy::FailFast;
    let fail_fast = glacierfs::restore::execute_restore(
        &catalog,
        &storage,
        &keys,
        &plan,
        &root.path().join("too-early"),
        &options,
    )
    .await;
    assert!(matches!(
        fail_fast,
        Err(glacierfs::Error::RestorePending(_))
    ));

    options.cold_read_policy = glacierfs::config::ColdReadPolicy::Wait;
    let restored = glacierfs::restore::execute_restore(
        &catalog,
        &storage,
        &keys,
        &plan,
        &root.path().join("restored"),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(restored.files_restored, 2);
    assert_eq!(restored.unique_contents_downloaded, 1);
    assert_eq!(restored.directories_created, 2);
    assert_eq!(
        fs::read(root.path().join("restored/documents/report.txt")).unwrap(),
        contents
    );
    assert_eq!(
        fs::read(root.path().join("restored/documents/copy.txt")).unwrap(),
        contents
    );
    assert!(root.path().join("restored/documents/empty").is_dir());
    assert!(!catalog.list_restore_jobs(None).unwrap().is_empty());
}

#[tokio::test]
async fn restore_never_overwrites_an_existing_file() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("report.txt"), b"archived version").unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let plan = glacierfs::restore::plan_restore(
        &catalog,
        &storage,
        backup.snapshot_id,
        Some("report.txt"),
    )
    .await
    .unwrap();
    let destination = root.path().join("restored");
    fs::create_dir_all(&destination).unwrap();
    fs::write(destination.join("report.txt"), b"user data").unwrap();
    let options = glacierfs::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )
    .unwrap();
    assert!(
        glacierfs::restore::execute_restore(
            &catalog,
            &storage,
            &keys,
            &plan,
            &destination,
            &options,
        )
        .await
        .is_err()
    );
    assert_eq!(
        fs::read(destination.join("report.txt")).unwrap(),
        b"user data"
    );
}

#[tokio::test]
async fn pack_audit_maps_missing_pack_damage_to_logical_files() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("lost.txt"), b"only primary copy").unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let healthy = glacierfs::recovery::audit_packs(&catalog, &storage, &keys)
        .await
        .unwrap();
    assert_eq!(healthy.healthy_packs, 1);
    let pack = catalog.list_packs().unwrap().remove(0);
    storage
        .delete(
            &glacierfs::storage::ObjectRef::new(&pack.bucket, &pack.object_key),
            None,
        )
        .await
        .unwrap();
    let audit = glacierfs::recovery::audit_packs(&catalog, &storage, &keys)
        .await
        .unwrap();
    assert_eq!(audit.unrecoverable_packs, 1);
    assert_eq!(audit.packs[0].affected_files[0].path, "lost.txt");
    assert!(!audit.packs[0].recoverable_from_replica);
}

#[tokio::test]
async fn verified_mirror_is_used_when_the_primary_pack_is_missing() {
    let root = TempDir::new().unwrap();
    let (mut config, keys, catalog, storage) = setup(&root);
    config.vault.protection_mode = glacierfs::model::ProtectionMode::Mirror;
    config.buckets.mirror_archive = Some("mirror".into());
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let contents = b"mirror recoverable".repeat(100);
    fs::write(source.join("mirrored.txt"), &contents).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let pack = catalog.list_packs().unwrap().remove(0);
    assert_eq!(catalog.list_replicas(pack.pack_id).unwrap().len(), 1);
    storage
        .delete(
            &glacierfs::storage::ObjectRef::new(&pack.bucket, &pack.object_key),
            None,
        )
        .await
        .unwrap();
    let audit = glacierfs::recovery::audit_packs(&catalog, &storage, &keys)
        .await
        .unwrap();
    assert_eq!(audit.unrecoverable_packs, 0);
    assert_eq!(audit.degraded_packs, 1);
    assert!(audit.packs[0].recoverable_from_replica);

    let plan = glacierfs::restore::plan_restore(
        &catalog,
        &storage,
        backup.snapshot_id,
        Some("mirrored.txt"),
    )
    .await
    .unwrap();
    assert!(plan.packs[0].selected_replica_id.is_some());
    let options = glacierfs::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )
    .unwrap();
    glacierfs::restore::execute_restore(
        &catalog,
        &storage,
        &keys,
        &plan,
        &root.path().join("mirror-restored"),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("mirror-restored/mirrored.txt")).unwrap(),
        contents
    );

    let recovered = Catalog::in_memory(config.vault.id, &[101; 32]).unwrap();
    let (remote, pointer) = load_latest_catalog(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    import_remote_catalog(&recovered, &remote, &pointer).unwrap();
    assert_eq!(recovered.list_replicas(pack.pack_id).unwrap().len(), 1);
}

#[tokio::test]
async fn stale_catalog_writer_cannot_overwrite_a_newer_generation() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"first").unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let stale = glacierfs::recovery::catalog_root_etag(
        &storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    fs::write(source.join("file.txt"), b"second").unwrap();
    let second = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let prepared = catalog
        .prepare_snapshot(&glacierfs::catalog::SnapshotSpec::new(dataset), &[])
        .unwrap();
    let error = glacierfs::recovery::publish_catalog(
        &catalog,
        &keys,
        &storage,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
        prepared.snapshot_id,
        3,
        stale,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("changed concurrently"));
    assert_eq!(
        catalog.get_snapshot(prepared.snapshot_id).unwrap().status,
        SnapshotStatus::Prepared
    );
    let (_, pointer) = load_latest_catalog(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert_eq!(pointer.committed_snapshot_id, second.snapshot_id);
}

#[tokio::test]
async fn catalog_generations_reference_immutable_snapshot_history() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    fs::write(source.join("file.txt"), b"first").unwrap();
    backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    fs::write(source.join("file.txt"), b"second").unwrap();
    backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let (_, pointer) = load_latest_catalog(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    let bytes = storage
        .get_bytes(&pointer.object, 64 * 1024 * 1024)
        .await
        .unwrap();
    let compact = glacierfs::recovery::open_remote_catalog(&bytes, &keys).unwrap();
    assert!(compact.manifests.is_empty());
    assert_eq!(compact.snapshot_references.len(), 2);
    let (hydrated, _) = load_latest_catalog(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert_eq!(hydrated.manifests.len(), 2);
    let recovered = Catalog::in_memory(config.vault.id, &[111; 32]).unwrap();
    let report = import_remote_catalog(&recovered, &hydrated, &pointer).unwrap();
    assert_eq!(report.snapshots_recovered, 2);
}

#[tokio::test]
async fn metadata_failure_never_marks_snapshot_complete() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"important".repeat(100)).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    storage.faults().fail(op::PUT_BYTES);
    let error = backup_path(&catalog, &keys, &storage, &config, dataset, &source).await;
    assert!(error.is_err());
    let snapshots = catalog.list_snapshots(dataset).unwrap();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].status, SnapshotStatus::Prepared);
    assert!(catalog.list_packs().unwrap().is_empty());
}

#[tokio::test]
async fn exporting_a_complete_snapshot_preserves_its_commit_timestamp() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"important".repeat(100)).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    let report = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let original = catalog.get_snapshot(report.snapshot_id).unwrap();
    let committed_unix = original.committed_unix.unwrap();

    let exported =
        glacierfs::recovery::export_catalog(&catalog, Uuid::new_v4(), report.snapshot_id).unwrap();
    let manifest = exported
        .manifests
        .iter()
        .find(|manifest| manifest.snapshot.snapshot_id == report.snapshot_id)
        .unwrap();
    assert_eq!(manifest.snapshot.committed_unix, Some(committed_unix));
    assert_eq!(manifest.snapshot.created_unix, original.created_unix);
}
