use glacierfs::benchmark::{BenchmarkConfig, BenchmarkProfile, run_benchmark};
use tempfile::TempDir;

#[tokio::test]
async fn all_benchmark_profiles_measure_real_local_backup_and_restore() {
    let root = TempDir::new().unwrap();
    let mut identities = std::collections::BTreeMap::new();
    for profile in BenchmarkProfile::ALL {
        let config = BenchmarkConfig {
            root: root.path().join(profile_name(profile)).join("first"),
            profile,
            file_count: Some(4),
            file_size: Some(4096),
            restore_samples: 2,
        };
        let first = run_benchmark(&config).await.unwrap();
        let second = run_benchmark(&BenchmarkConfig {
            root: config.root.with_file_name("second"),
            ..config
        })
        .await
        .unwrap();
        assert_eq!(
            first.dataset.deterministic_sha256,
            second.dataset.deterministic_sha256
        );
        assert_eq!(first.dataset.files, 4);
        assert_eq!(first.restore.files, 2);
        assert!(first.backup.requests > 0);
        assert!(first.restore.requests > 0);
        assert!(first.shared_compression_files > 0);
        assert!(!first.live_aws_executed);
        assert!(first.peak_scratch_bytes.is_none());
        assert!(first.peak_scratch_status.contains("UNAVAILABLE"));
        if profile == BenchmarkProfile::Duplicates {
            assert_eq!(first.dataset.unique_contents, 2);
        }
        identities.insert(profile, first.dataset.deterministic_sha256);
    }
    assert_eq!(identities.len(), 5);
}

#[tokio::test]
async fn benchmark_refuses_nonempty_roots() {
    let root = TempDir::new().unwrap();
    std::fs::write(root.path().join("keep"), b"keep").unwrap();
    let error = run_benchmark(&BenchmarkConfig::new(
        root.path().to_path_buf(),
        BenchmarkProfile::TinyFiles,
    ))
    .await
    .unwrap_err();
    assert!(error.to_string().contains("must be empty"));
}

fn profile_name(profile: BenchmarkProfile) -> &'static str {
    match profile {
        BenchmarkProfile::TinyFiles => "tiny",
        BenchmarkProfile::LargeFiles => "large",
        BenchmarkProfile::Duplicates => "duplicates",
        BenchmarkProfile::SimilarJson => "json",
        BenchmarkProfile::RandomData => "random",
    }
}
