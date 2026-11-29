use glacierfs::backup::{backup_path, scan_source_with_performance};
use glacierfs::catalog::Catalog;
use glacierfs::config::{Config, PerformanceConfig};
use glacierfs::keys::Keyring;
use glacierfs::measurement::MeasuredStorage;
use glacierfs::storage::LocalStorage;
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn fixture(root: &TempDir) -> std::path::PathBuf {
    let source = root.path().join("source");
    fs::create_dir_all(source.join("nested")).unwrap();
    for index in 0..24 {
        let data = if index % 3 == 0 {
            b"shared complete file".repeat(100)
        } else {
            format!("unique-file-{index}").repeat(100).into_bytes()
        };
        let path = if index % 2 == 0 {
            source.join(format!("file-{index:02}.txt"))
        } else {
            source.join("nested").join(format!("file-{index:02}.txt"))
        };
        fs::write(path, data).unwrap();
    }
    source
}

#[test]
fn parallel_hashing_is_deterministic_across_worker_counts() {
    let root = TempDir::new().unwrap();
    let source = fixture(&root);
    let vault = Uuid::new_v4();
    let sequential = scan_source_with_performance(
        vault,
        &source,
        None,
        &PerformanceConfig {
            hash_workers: 1,
            archive_upload_concurrency: 1,
            ..PerformanceConfig::default()
        },
    )
    .unwrap();
    let parallel = scan_source_with_performance(
        vault,
        &source,
        None,
        &PerformanceConfig {
            hash_workers: 4,
            pack_workers: 2,
            hot_upload_concurrency: 2,
            archive_upload_concurrency: 1,
            ..PerformanceConfig::default()
        },
    )
    .unwrap();
    let first: Vec<_> = sequential
        .entries
        .iter()
        .map(|entry| (&entry.path, entry.content_id, entry.plaintext_sha256))
        .collect();
    let second: Vec<_> = parallel
        .entries
        .iter()
        .map(|entry| (&entry.path, entry.content_id, entry.plaintext_sha256))
        .collect();
    assert_eq!(first, second);
    assert_eq!(sequential.logical_files, parallel.logical_files);
    assert_eq!(sequential.total_bytes, parallel.total_bytes);
    assert_eq!(sequential.files.len(), parallel.files.len());
}

#[tokio::test]
async fn multi_worker_backup_and_restore_preserve_every_file() {
    let root = TempDir::new().unwrap();
    let source = fixture(&root);
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 8 * 1024;
    config.packing.max_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.performance = PerformanceConfig {
        hash_workers: 4,
        pack_workers: 2,
        hot_upload_concurrency: 2,
        archive_upload_concurrency: 2,
        ..PerformanceConfig::default()
    };
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [71; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[72; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let dataset = catalog.create_dataset("parallel", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert!(backup.new_packs > 1);
    assert!(backup.shared_compression_files > 0);
    let plan = glacierfs::restore::plan_restore(&catalog, &storage, backup.snapshot_id, None)
        .await
        .unwrap();
    let options = glacierfs::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )
    .unwrap();
    let report = glacierfs::restore::execute_restore(
        &catalog,
        &storage,
        &keys,
        &plan,
        &root.path().join("restored"),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(report.files_restored, 24);
    for index in 0..24 {
        let expected = if index % 3 == 0 {
            b"shared complete file".repeat(100)
        } else {
            format!("unique-file-{index}").repeat(100).into_bytes()
        };
        let path = if index % 2 == 0 {
            root.path().join(format!("restored/file-{index:02}.txt"))
        } else {
            root.path()
                .join(format!("restored/nested/file-{index:02}.txt"))
        };
        assert_eq!(fs::read(path).unwrap(), expected);
    }
}

#[tokio::test]
async fn nearby_records_use_fewer_verified_range_requests() {
    let root = TempDir::new().unwrap();
    let source = fixture(&root);
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.cache.hot_cache_enabled = false;
    config.packing.target_pack_size = 8 * 1024;
    config.packing.max_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.restore.coalesce_gap_bytes = 1024 * 1024;
    config.restore.coalesce_max_bytes = 16 * 1024 * 1024;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [73; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[74; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let dataset = catalog.create_dataset("coalesce", None, None).unwrap();
    let backup =
        glacierfs::backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .unwrap();
    let record_count: usize = catalog
        .list_packs()
        .unwrap()
        .into_iter()
        .map(|pack| pack.record_count as usize)
        .sum();
    assert!(record_count > 4);
    let storage = MeasuredStorage::new(storage);
    let plan = glacierfs::restore::plan_restore(&catalog, &storage, backup.snapshot_id, None)
        .await
        .unwrap();
    let options = glacierfs::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )
    .unwrap();
    let report = glacierfs::restore::execute_restore(
        &catalog,
        &storage,
        &keys,
        &plan,
        &root.path().join("coalesced-restore"),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(report.files_restored, 24);
    assert!(report.range_requests < record_count as u64);
    assert!(report.coalesced_range_requests > 0);
    assert!(report.bytes_downloaded >= report.record_bytes_downloaded);
    assert_eq!(
        report.bytes_downloaded - report.record_bytes_downloaded,
        report.downloaded_gap_bytes
    );
    assert_eq!(
        storage.metrics().operations.get("get_range"),
        Some(&report.range_requests)
    );
}
