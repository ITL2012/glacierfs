use glacierpack::backup::{backup_path_with_decider, scan_source_filtered};
use glacierpack::catalog::Catalog;
use glacierpack::config::Config;
use glacierpack::decider::{load_selection, validate_selection_root};
use glacierpack::keys::Keyring;
use glacierpack::planner::{PacketPlanOptions, plan_packets_with_decider};
use glacierpack::storage::LocalStorage;
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn fixture(root: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = root.path().join("source");
    fs::create_dir_all(source.join("critical")).unwrap();
    fs::create_dir_all(source.join("media")).unwrap();
    fs::create_dir_all(source.join("review")).unwrap();
    fs::create_dir_all(source.join("replaceable")).unwrap();
    fs::write(source.join("critical/report.txt"), b"critical").unwrap();
    fs::write(source.join("media/movie.mp4"), b"0123456789").unwrap();
    fs::write(source.join("review/notes.txt"), b"notes").unwrap();
    fs::write(source.join("replaceable/copy.mp4"), [0_u8; 20]).unwrap();
    let manifest = root.path().join("backup-manifest.json");
    let manifest_json = serde_json::json!({
        "tool": "decider",
        "tool_version": "1.0",
        "analysis_version": "decision-analysis/1",
        "scan_root": source,
        "capacity_bytes": 100,
        "critical_overage": false,
        "entries": [
            {
                "path": "critical",
                "classification": "CRITICAL",
                "confidence": 0.99,
                "size_bytes": 8,
                "file_count": 1,
                "pending_human_review": false,
                "within_capacity": true,
                "cumulative_bytes": 8,
                "reason": "documents"
            },
            {
                "path": "media",
                "classification": "CRITICAL",
                "confidence": 0.99,
                "size_bytes": 10,
                "file_count": 1,
                "pending_human_review": false,
                "within_capacity": false,
                "cumulative_bytes": 18,
                "reason": "over capacity"
            },
            {
                "path": "review",
                "classification": "LOW",
                "confidence": 0.70,
                "size_bytes": 5,
                "file_count": 1,
                "pending_human_review": true,
                "within_capacity": true,
                "cumulative_bytes": 23,
                "reason": "preserve uncertainty"
            },
            {
                "path": "replaceable",
                "classification": "REPLACEABLE",
                "confidence": 0.99,
                "size_bytes": 20,
                "file_count": 1,
                "pending_human_review": false,
                "within_capacity": true,
                "cumulative_bytes": 43,
                "reason": "approved offsite exclusion only"
            }
        ]
    });
    fs::write(
        &manifest,
        serde_json::to_vec_pretty(&manifest_json).unwrap(),
    )
    .unwrap();
    (source, manifest)
}

#[test]
fn decider_selection_is_conservative_and_reports_skips() {
    let root = TempDir::new().unwrap();
    let (source, manifest) = fixture(&root);
    let selection = load_selection(&manifest, None).unwrap();
    assert!(selection.includes("critical/report.txt"));
    assert!(selection.includes("review/notes.txt"));
    assert!(!selection.includes("media/movie.mp4"));
    assert!(!selection.includes("replaceable/copy.mp4"));
    assert_eq!(selection.skipped_entries, 2);
    assert_eq!(selection.skipped_files, 2);
    assert_eq!(selection.skipped_bytes, 30);
    validate_selection_root(&selection, &source).unwrap();
    let scanned = scan_source_filtered(Uuid::new_v4(), &source, Some(&selection)).unwrap();
    assert_eq!(scanned.logical_files, 2);
    assert_eq!(scanned.skipped_files, 2);
    assert_eq!(scanned.skipped_bytes, 30);
}

#[tokio::test]
async fn decider_backup_and_packet_plan_use_the_same_include_list() {
    let root = TempDir::new().unwrap();
    let (source, manifest) = fixture(&root);
    let home = root.path().join("home");
    let vault = Uuid::new_v4();
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 64 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [91; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[92; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let dataset = catalog.create_dataset("decider", None, None).unwrap();
    let report = backup_path_with_decider(
        &catalog, &keys, &storage, &config, dataset, &source, &manifest,
    )
    .await
    .unwrap();
    assert_eq!(report.logical_files, 2);
    assert_eq!(report.skipped_files, 2);
    assert_eq!(report.skipped_bytes, 30);
    let snapshot = catalog.get_snapshot(report.snapshot_id).unwrap();
    assert!(
        catalog
            .lookup_path(snapshot.root_directory_id, "critical/report.txt")
            .unwrap()
            .is_some()
    );
    assert!(
        catalog
            .lookup_path(snapshot.root_directory_id, "review/notes.txt")
            .unwrap()
            .is_some()
    );
    assert!(
        catalog
            .lookup_path(snapshot.root_directory_id, "media/movie.mp4")
            .unwrap()
            .is_none()
    );

    let plan = plan_packets_with_decider(
        &config,
        &source,
        &PacketPlanOptions::from_config(&config),
        &manifest,
    )
    .unwrap();
    assert_eq!(plan.logical_files, 2);
    assert_eq!(plan.skipped_files, 2);
    assert_eq!(plan.skipped_bytes, 30);
}

#[test]
fn decider_rejects_traversal_and_mismatched_roots() {
    let root = TempDir::new().unwrap();
    let (_source, manifest) = fixture(&root);
    let mut json: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    json["entries"][0]["path"] = serde_json::Value::String("../outside".into());
    fs::write(&manifest, serde_json::to_vec(&json).unwrap()).unwrap();
    assert!(load_selection(&manifest, None).is_err());
    let (_source, manifest) = fixture(&root);
    let selection = load_selection(&manifest, None).unwrap();
    assert!(validate_selection_root(&selection, &root.path().join("other")).is_err());
}
