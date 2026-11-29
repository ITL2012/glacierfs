#[cfg(unix)]
#[tokio::test]
async fn scan_reuse_is_opt_in_and_periodically_verifies_full_hashes() {
    use filetime::FileTime;
    use glacierfs::backup::backup_path;
    use glacierfs::catalog::Catalog;
    use glacierfs::config::Config;
    use glacierfs::keys::Keyring;
    use glacierfs::storage::LocalStorage;
    use sha2::{Digest, Sha256};
    use std::fs;
    use tempfile::TempDir;
    use uuid::Uuid;

    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    for index in 0..4 {
        fs::write(source.join(format!("file-{index}")), b"old-data").unwrap();
    }
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.cache.hot_cache_enabled = false;
    config.packing.target_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.performance.scan_reuse_enabled = true;
    config.performance.scan_reuse_full_hash_seconds = 3600;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [151; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[152; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let dataset = catalog.create_dataset("evidence", None, None).unwrap();

    let first = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(first.scan_reused_files, 0);
    let second = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(second.scan_reused_files, 4);
    assert_eq!(second.new_packs, 0);

    let changed = source.join("file-0");
    let original_times = FileTime::from_last_modification_time(&fs::metadata(&changed).unwrap());
    fs::write(&changed, b"new-data").unwrap();
    filetime::set_file_mtime(&changed, original_times).unwrap();
    assert_eq!(fs::metadata(&changed).unwrap().len(), 8);
    let third = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(third.scan_reused_files, 3);
    assert_eq!(third.new_packs, 1);
    let snapshot = catalog.get_snapshot(third.snapshot_id).unwrap();
    let changed_entry = catalog
        .lookup_path(snapshot.root_directory_id, "file-0")
        .unwrap()
        .unwrap();
    assert_eq!(
        changed_entry.plaintext_sha256.unwrap(),
        <[u8; 32]>::from(Sha256::digest(b"new-data"))
    );

    config.performance.scan_reuse_full_hash_seconds = 0;
    let forced = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(forced.scan_reused_files, 0);
    assert_eq!(forced.new_packs, 0);
}
