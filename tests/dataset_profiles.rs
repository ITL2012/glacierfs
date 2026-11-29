use glacierfs::backup::backup_path;
use glacierfs::cache::Cache;
use glacierfs::catalog::Catalog;
use glacierfs::config::{Config, DatasetProfile};
use glacierfs::keys::Keyring;
use glacierfs::model::StorageClass;
use glacierfs::recovery::recover_latest_catalog;
use glacierfs::storage::LocalStorage;
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;
use uuid::Uuid;

#[tokio::test]
async fn dataset_profiles_apply_and_survive_clean_recovery() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 1024 * 1024;
    config.packing.max_pack_size = 4 * 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.restore.poll_seconds = 0;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [181; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[182; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    for index in 0..4 {
        fs::write(
            source.join(format!("file-{index}")),
            vec![index as u8; 50_000],
        )
        .unwrap();
    }
    let customized = catalog.create_dataset("customized", None, None).unwrap();
    let standard = catalog.create_dataset("standard", None, None).unwrap();
    catalog
        .set_dataset_profile(
            customized,
            &DatasetProfile {
                target_pack_size: Some(64 * 1024),
                storage_class: Some(StorageClass::GlacierInstantRetrieval),
                cache_pinning: Some(true),
                maximum_snapshots: Some(2),
                ..DatasetProfile::default()
            },
        )
        .unwrap();
    let first = backup_path(&catalog, &keys, &storage, &config, customized, &source)
        .await
        .unwrap();
    let second = backup_path(&catalog, &keys, &storage, &config, standard, &source)
        .await
        .unwrap();
    assert!(first.new_packs > second.new_packs);
    assert!(first.shared_compression_files > 0);
    assert_eq!(second.shared_compression_files, 0);
    let resolved = config.for_dataset(&catalog, customized).unwrap();
    assert_eq!(resolved.packing.target_pack_size, 64 * 1024);
    assert_eq!(
        resolved.vault.storage_class,
        StorageClass::GlacierInstantRetrieval
    );
    assert_eq!(resolved.retention.maximum_snapshots, Some(2));
    assert!(resolved.cache.pin_new_content);
    let stats = Cache::new(config.cache.clone(), Arc::new(keys.clone()))
        .unwrap()
        .stats()
        .unwrap();
    assert!(stats.pinned_entries > 0);

    let recovered = Catalog::in_memory(vault, &[183; 32]).unwrap();
    recover_latest_catalog(
        &recovered,
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    let profile = recovered
        .dataset_profile(customized)
        .unwrap()
        .unwrap()
        .profile;
    assert_eq!(profile.target_pack_size, Some(64 * 1024));
    assert_eq!(
        profile.storage_class,
        Some(StorageClass::GlacierInstantRetrieval)
    );
    assert_eq!(profile.maximum_snapshots, Some(2));
    assert!(profile.cache_pinning.unwrap());
}
