use glacierfs::config::Config;
use glacierfs::planner::{PacketPlanOptions, plan_packets};
use glacierfs::progress::{ProgressReporter, ProgressState};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn config(root: &TempDir) -> Config {
    let mut config = Config::new(&root.path().join("home"), Uuid::new_v4());
    config.packing.target_pack_size = 64;
    config.packing.max_pack_size = 256;
    config.packing.compression_frame_size = 64 * 1024;
    config.cache.hot_cache_enabled = false;
    config
}

#[test]
fn interrupted_plan_resumes_without_duplicate_packs_or_paths() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("a.bin"), vec![1_u8; 40]).unwrap();
    fs::write(source.join("b.bin"), vec![2_u8; 50]).unwrap();
    fs::write(source.join("c.bin"), vec![3_u8; 60]).unwrap();
    let config = config(&root);
    let progress_path = root.path().join("progress.json");
    let mut options = PacketPlanOptions::from_config(&config);
    options.progress_file = Some(progress_path.clone());
    options.stop_after_packs = Some(1);
    assert!(plan_packets(&config, &source, &options).is_err());
    let reporter = ProgressReporter::open(&progress_path, "packet-plan").unwrap();
    assert_eq!(reporter.snapshot().unwrap().state, ProgressState::Failed);
    assert_eq!(reporter.resume().unwrap().completed_packs.len(), 1);

    options.stop_after_packs = None;
    let report = plan_packets(&config, &source, &options).unwrap();
    let reporter = ProgressReporter::open(&progress_path, "packet-plan").unwrap();
    assert_eq!(report.pack_count, 3);
    assert_eq!(report.packs.len(), 3);
    assert_eq!(report.logical_files, 3);
    assert_eq!(reporter.snapshot().unwrap().state, ProgressState::Completed);
    assert_eq!(reporter.snapshot().unwrap().processed_items, 3);
    assert_eq!(reporter.snapshot().unwrap().total_items, Some(3));
    assert_eq!(reporter.snapshot().unwrap().percent, Some(100.0));
    assert_eq!(reporter.resume().unwrap().completed_packs.len(), 3);

    let repeated = plan_packets(&config, &source, &options).unwrap();
    assert_eq!(repeated.pack_count, 3);
    assert_eq!(repeated.logical_files, 3);
    assert_eq!(reporter.resume().unwrap().completed_packs.len(), 3);
    let progress_text = fs::read_to_string(&progress_path).unwrap();
    assert!(!progress_text.contains(source.to_str().unwrap()));
}

#[test]
fn changed_source_cannot_reuse_a_checkpoint() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let path = source.join("a.bin");
    fs::write(&path, vec![1_u8; 40]).unwrap();
    fs::write(source.join("b.bin"), vec![2_u8; 50]).unwrap();
    fs::write(source.join("c.bin"), vec![3_u8; 60]).unwrap();
    let config = config(&root);
    let progress_path = root.path().join("progress.json");
    let mut options = PacketPlanOptions::from_config(&config);
    options.progress_file = Some(progress_path);
    options.stop_after_packs = Some(1);
    assert!(plan_packets(&config, &source, &options).is_err());
    fs::write(&path, vec![9_u8; 40]).unwrap();
    options.stop_after_packs = None;
    assert!(plan_packets(&config, &source, &options).is_err());
}

#[test]
fn shared_scanner_reports_hash_progress() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("a.bin"), vec![1_u8; 40]).unwrap();
    fs::write(source.join("b.bin"), vec![2_u8; 50]).unwrap();
    let progress_path = root.path().join("progress.json");
    let reporter = ProgressReporter::open(&progress_path, "backup").unwrap();
    let scanned = glacierfs::backup::scan_source_with_performance_and_evidence_and_progress(
        Uuid::new_v4(),
        &source,
        None,
        &Default::default(),
        None,
        Some(&reporter),
    )
    .unwrap();
    assert_eq!(scanned.logical_files, 2);
    let snapshot = reporter.snapshot().unwrap();
    assert_eq!(snapshot.stage, "hash");
    assert_eq!(snapshot.processed_items, 2);
    assert_eq!(snapshot.processed_bytes, 90);
}

#[tokio::test]
async fn backup_and_restore_report_completion() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("a.bin"), vec![1_u8; 40]).unwrap();
    fs::write(source.join("b.bin"), vec![2_u8; 50]).unwrap();
    let mut config = config(&root);
    config.packing.max_pack_size = 1024 * 1024;
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.restore.poll_seconds = 0;
    fs::create_dir_all(&config.encryption.scratch_directory).unwrap();
    let keys = glacierfs::keys::Keyring::from_master(config.vault.id, [171; 32]);
    let catalog = glacierfs::catalog::Catalog::open(
        &config.encryption.local_catalog,
        config.vault.id,
        &[172; 32],
    )
    .unwrap();
    let storage = glacierfs::storage::LocalStorage::open(root.path().join("objects")).unwrap();
    let dataset = catalog.create_dataset("progress", None, None).unwrap();
    let backup_progress =
        ProgressReporter::open(&root.path().join("backup-progress.json"), "backup").unwrap();
    let selection = glacierfs::selection::Selection::default();
    let backup = glacierfs::backup::backup_path_with_selection_and_progress(
        &catalog,
        &keys,
        &storage,
        &config,
        dataset,
        &source,
        &selection,
        &backup_progress,
    )
    .await
    .unwrap();
    assert_eq!(
        backup_progress.snapshot().unwrap().state,
        ProgressState::Completed
    );

    let plan = glacierfs::restore::plan_restore(&catalog, &storage, backup.snapshot_id, None)
        .await
        .unwrap();
    let options = glacierfs::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )
    .unwrap();
    let restore_progress =
        ProgressReporter::open(&root.path().join("restore-progress.json"), "restore").unwrap();
    glacierfs::restore::execute_restore_with_progress(
        &catalog,
        &storage,
        &keys,
        &plan,
        &root.path().join("restored"),
        &options,
        Some(&restore_progress),
    )
    .await
    .unwrap();
    let snapshot = restore_progress.snapshot().unwrap();
    assert_eq!(snapshot.state, ProgressState::Completed);
    assert_eq!(snapshot.processed_items, 2);
    assert_eq!(snapshot.processed_bytes, 90);
}
