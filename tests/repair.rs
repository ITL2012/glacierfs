use glacierfs::catalog::Catalog;
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::model::ProtectionMode;
use glacierfs::storage::{LocalStorage, ObjectRef, ObjectStorage, PutOptions};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

async fn mirrored_backup(
    root: &TempDir,
) -> (Config, Keyring, Catalog, LocalStorage, Uuid, Uuid, Vec<u8>) {
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.buckets.mirror_archive = Some("mirror".into());
    config.vault.protection_mode = ProtectionMode::Mirror;
    config.packing.target_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [81; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[82; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let data = b"independently recoverable mirror data".repeat(100);
    fs::write(source.join("file.txt"), &data).unwrap();
    let dataset = catalog.create_dataset("mirror", None, None).unwrap();
    let backup =
        glacierfs::backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .unwrap();
    let pack_id = catalog.list_packs().unwrap()[0].pack_id;
    (
        config,
        keys,
        catalog,
        storage,
        backup.snapshot_id,
        pack_id,
        data,
    )
}

fn assert_repair_scratch_removed(config: &Config) {
    let remaining: Vec<_> = fs::read_dir(&config.encryption.scratch_directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("repair-"))
        })
        .collect();
    assert!(
        remaining.is_empty(),
        "repair scratch remains: {remaining:?}"
    );
}

#[tokio::test]
async fn missing_primary_is_repaired_from_a_verified_mirror() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, snapshot_id, pack_id, data) = mirrored_backup(&root).await;
    let pack = catalog.get_pack(pack_id).unwrap();
    storage
        .delete(&ObjectRef::new(&pack.bucket, &pack.object_key), None)
        .await
        .unwrap();
    let report = glacierfs::repair::repair_pack(&catalog, &keys, &storage, &config, pack_id)
        .await
        .unwrap();
    assert_eq!(report.state, "published");
    assert_repair_scratch_removed(&config);
    assert!(report.replacement.key.contains("repairs/"));
    assert_eq!(
        catalog.get_pack(pack_id).unwrap().object_key,
        report.replacement.key
    );
    assert!(catalog.get_capsule(pack_id).unwrap().is_some());

    let plan = glacierfs::restore::plan_restore(&catalog, &storage, snapshot_id, Some("file.txt"))
        .await
        .unwrap();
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
        &root.path().join("restored"),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("restored/file.txt")).unwrap(),
        data
    );

    let repeated = glacierfs::repair::repair_pack(&catalog, &keys, &storage, &config, pack_id)
        .await
        .unwrap();
    assert_eq!(repeated.replacement.key, report.replacement.key);
}

#[tokio::test]
async fn corrupt_replica_is_never_used_for_repair() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, _, pack_id, _) = mirrored_backup(&root).await;
    let pack = catalog.get_pack(pack_id).unwrap();
    storage
        .delete(&ObjectRef::new(&pack.bucket, &pack.object_key), None)
        .await
        .unwrap();
    let replica = catalog.list_replicas(pack_id).unwrap().remove(0);
    let replica_ref = ObjectRef::new(&replica.bucket, &replica.object_key);
    storage
        .put_bytes(
            &replica_ref,
            &vec![0; pack.pack_file_size.unwrap() as usize],
            &PutOptions::new(),
        )
        .await
        .unwrap();
    assert!(
        glacierfs::repair::repair_pack(&catalog, &keys, &storage, &config, pack_id)
            .await
            .is_err()
    );
    assert_repair_scratch_removed(&config);
    assert_eq!(
        catalog.get_pack(pack_id).unwrap().object_key,
        pack.object_key
    );
    assert!(catalog.get_capsule(pack_id).unwrap().is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn unreadable_primary_does_not_trigger_replica_repair() {
    use std::os::unix::fs::PermissionsExt;
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, _, pack_id, _) = mirrored_backup(&root).await;
    let pack = catalog.get_pack(pack_id).unwrap();
    let primary = ObjectRef::new(&pack.bucket, &pack.object_key);
    let current = root
        .path()
        .join("objects")
        .join(&primary.bucket)
        .join("objects")
        .join(hex::encode(primary.key.as_bytes()))
        .join("current.json");
    fs::set_permissions(&current, fs::Permissions::from_mode(0o000)).unwrap();

    let result = glacierfs::repair::repair_pack(&catalog, &keys, &storage, &config, pack_id).await;
    fs::set_permissions(&current, fs::Permissions::from_mode(0o600)).unwrap();

    assert!(
        result.is_err(),
        "an ambiguous primary error must stop repair"
    );
    assert_eq!(
        catalog.get_pack(pack_id).unwrap().object_key,
        pack.object_key
    );
    let repairs: i64 = catalog
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM pack_repairs WHERE pack_id = ?1",
            [pack_id.to_string()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(repairs, 0);
}
