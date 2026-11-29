use glacierfs::config::Config;
use glacierfs::model::SimilarityPolicy;
use glacierfs::packing::{ScannedFile, group_files};
use glacierfs::planner::{PacketPlanOptions, PlanAccuracy, plan_packets};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn config(root: &TempDir) -> Config {
    let vault = Uuid::new_v4();
    let mut config = Config::new(&root.path().join("home"), vault);
    config.packing.target_pack_size = 64 * 1024;
    config.packing.max_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config
}

fn scanned_file(path: &std::path::Path, size: u64) -> ScannedFile {
    ScannedFile {
        source_path: path.to_path_buf(),
        content_id: Uuid::new_v4(),
        plaintext_sha256: [0; 32],
        original_size: size,
        metadata: glacierfs::model::FileMetadata {
            mode: 0o644,
            uid: 0,
            gid: 0,
            modified_unix: 0,
            modified_nanos: 0,
            created_unix: None,
            symlink_target: None,
            extended_attributes: vec![],
        },
        xl_part: None,
    }
}

#[test]
fn grouping_never_splits_a_file_and_respects_target_size() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("file");
    fs::write(&path, []).unwrap();
    let files = vec![
        scanned_file(&path, 300),
        scanned_file(&path, 200),
        scanned_file(&path, 400),
        scanned_file(&path, 600),
    ];
    let groups = group_files(&files, 512, 4096, SimilarityPolicy::SizeOnly).unwrap();
    let sizes: Vec<u64> = groups
        .iter()
        .map(|group| group.iter().map(|file| file.original_size).sum())
        .collect();
    assert_eq!(sizes, vec![500, 400, 600]);
    assert_eq!(groups.iter().map(|group| group.len()).sum::<usize>(), 4);
    let capped = glacierfs::packing::group_files_with_record_cap(
        &files,
        4096,
        8192,
        SimilarityPolicy::SizeOnly,
        2,
    )
    .unwrap();
    assert_eq!(capped.len(), 2);
    assert!(capped.iter().all(|group| group.len() <= 2));
}

#[test]
fn dry_run_indexes_deduplicates_and_exact_build_measures_real_pack_sizes() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(source.join("text")).unwrap();
    fs::create_dir_all(source.join("binary")).unwrap();
    let repeated = b"same text content with useful compression".repeat(1000);
    fs::write(source.join("text/first.txt"), &repeated).unwrap();
    fs::write(source.join("text/alias.txt"), &repeated).unwrap();
    fs::write(source.join("binary/random.bin"), [1_u8; 100_000]).unwrap();
    let config = config(&root);
    let options = PacketPlanOptions {
        accuracy: PlanAccuracy::ExactTemporaryBuild,
        ..PacketPlanOptions::from_config(&config)
    };
    let report = plan_packets(&config, &source, &options).unwrap();
    assert_eq!(report.logical_files, 3);
    assert_eq!(report.unique_contents, 2);
    assert_eq!(report.duplicate_files_eliminated, 1);
    assert_eq!(report.duplicate_bytes, repeated.len() as u64);
    assert_eq!(report.uploaded_bytes, 0);
    assert!(!report.cross_file_compression_enabled);
    assert!(report.physical_pack_bytes > 0);
    assert!(report.compressed_bytes < report.unique_bytes);
    assert_eq!(
        report.packs.iter().map(|pack| pack.file_count).sum::<u64>(),
        3
    );
    assert_eq!(
        report
            .packs
            .iter()
            .flat_map(|pack| &pack.files)
            .filter(|file| file.xl_part.is_some())
            .count(),
        2
    );
    let total: u64 = report.packs.iter().map(|pack| pack.total_pack_bytes).sum();
    assert_eq!(total, report.physical_pack_bytes);
    assert!(
        report
            .packs
            .iter()
            .flat_map(|pack| &pack.files)
            .any(|file| file.paths.len() == 2)
    );
}

#[test]
fn simhash_mode_is_deterministic_and_does_not_upload() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(
        source.join("a.json"),
        br#"{"same":true,"values":[1,2,3]}"#.repeat(100),
    )
    .unwrap();
    fs::write(
        source.join("b.json"),
        br#"{"same":true,"values":[1,2,4]}"#.repeat(100),
    )
    .unwrap();
    let config = config(&root);
    let options = PacketPlanOptions {
        similarity_policy: SimilarityPolicy::ContentSimhash,
        ..PacketPlanOptions::from_config(&config)
    };
    let first = plan_packets(&config, &source, &options).unwrap();
    let second = plan_packets(&config, &source, &options).unwrap();
    let first_ids: Vec<Uuid> = first
        .packs
        .iter()
        .flat_map(|pack| &pack.files)
        .map(|file| file.content_id)
        .collect();
    let second_ids: Vec<Uuid> = second
        .packs
        .iter()
        .flat_map(|pack| &pack.files)
        .map(|file| file.content_id)
        .collect();
    assert_eq!(first_ids, second_ids);
    assert_eq!(first.uploaded_bytes, 0);
}
