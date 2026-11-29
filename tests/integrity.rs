use glacierfs::backup::backup_path;
use glacierfs::catalog::Catalog;
use glacierfs::config::Config;
use glacierfs::integrity::{IntegrityAuditMode, run_integrity_audit, run_scheduled_integrity};
use glacierfs::keys::Keyring;
use glacierfs::measurement::MeasuredStorage;
use glacierfs::storage::LocalStorage;
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

async fn fixture(
    root: &TempDir,
) -> (
    Config,
    Keyring,
    Catalog,
    MeasuredStorage<LocalStorage>,
    usize,
) {
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.cache.hot_cache_enabled = false;
    config.packing.target_pack_size = 64 * 1024;
    config.packing.max_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.restore.poll_seconds = 0;
    config.integrity.sample_ppm = 1_000_000;
    config.integrity.download_budget_bytes = 1024 * 1024 * 1024;
    config.integrity.restore_budget_bytes = 1024 * 1024 * 1024;
    config.integrity.request_budget = 1000;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [171; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[172; 32]).unwrap();
    let storage = MeasuredStorage::new(LocalStorage::open(root.path().join("objects")).unwrap());
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    for index in 0..4 {
        fs::write(
            source.join(format!("file-{index}")),
            format!("payload-{index}").repeat(100),
        )
        .unwrap();
    }
    let dataset = catalog.create_dataset("integrity", None, None).unwrap();
    backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let records = catalog
        .list_packs()
        .unwrap()
        .iter()
        .map(|pack| pack.record_count as usize)
        .sum();
    (config, keys, catalog, storage, records)
}

#[tokio::test]
async fn scheduled_audits_verify_content_once_per_interval() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage, records) = fixture(&root).await;
    let scheduled = run_scheduled_integrity(&catalog, &storage, &keys, &config)
        .await
        .unwrap();
    assert_eq!(scheduled.len(), 2);
    assert!(scheduled.iter().all(|report| report.complete));
    assert!(
        scheduled
            .iter()
            .any(|report| report.mode == IntegrityAuditMode::Metadata)
    );
    assert!(
        scheduled
            .iter()
            .any(|report| report.mode == IntegrityAuditMode::Sampled)
    );
    assert_eq!(
        scheduled
            .iter()
            .find(|report| report.mode == IntegrityAuditMode::Sampled)
            .unwrap()
            .records_verified,
        records as u64
    );
    let verified: i64 = catalog
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM integrity_record_verification",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(verified, records as i64);

    let mut full_config = config.clone();
    full_config.integrity.full_interval_seconds = 3600;
    let full = run_scheduled_integrity(&catalog, &storage, &keys, &full_config)
        .await
        .unwrap();
    assert_eq!(full.len(), 1);
    assert_eq!(full[0].mode, IntegrityAuditMode::Full);
    assert!(full[0].complete);
    assert!(
        run_scheduled_integrity(&catalog, &storage, &keys, &full_config)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn budget_deferral_is_not_success_and_full_requires_budget() {
    let root = TempDir::new().unwrap();
    let (mut config, keys, catalog, storage, _) = fixture(&root).await;
    config.integrity.restore_budget_bytes = 0;
    assert!(
        run_integrity_audit(&catalog, &storage, &keys, &config, IntegrityAuditMode::Full)
            .await
            .is_err()
    );
    config.integrity.download_budget_bytes = 1;
    let report = run_integrity_audit(
        &catalog,
        &storage,
        &keys,
        &config,
        IntegrityAuditMode::Sampled,
    )
    .await
    .unwrap();
    assert!(!report.complete);
    assert!(report.deferred_records > 0);
    assert_eq!(report.records_verified, 0);
    assert_eq!(report.range_requests, 0);
    let verified: i64 = catalog
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM integrity_record_verification",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(verified, 0);
}
