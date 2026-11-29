use glacierfs::config::Config;
use glacierfs::drill::{DrillScenario, run_recovery_drills};
use glacierfs::keys::Keyring;
use tempfile::TempDir;
use uuid::Uuid;

#[tokio::test]
async fn all_local_recovery_drills_meet_acceptance_criteria() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let config = Config::new(&root.path().join("unused-home"), vault);
    let keys = Keyring::from_master(vault, [131; 32]);
    let report = run_recovery_drills(&config, &keys, &[132; 32], &root.path().join("drill"))
        .await
        .unwrap();
    assert_eq!(report.scenarios.len(), 5);
    assert!(!report.live_aws_executed);
    assert!(report.all_acceptance_criteria_met);
    for scenario in &report.scenarios {
        assert!(scenario.passed, "{scenario:?}");
        assert!(scenario.all_hashes_match, "{scenario:?}");
        assert!(scenario.metrics.total_requests > 0, "{scenario:?}");
        let expected_failures = u64::from(matches!(
            scenario.scenario,
            DrillScenario::CapsuleLoss | DrillScenario::ReplicaLoss
        ));
        assert_eq!(scenario.metrics.failed_requests, expected_failures);
        assert!(scenario.estimated_cost_usd.is_none());
        assert!(scenario.cost_status.contains("UNKNOWN"));
        if scenario.scenario == DrillScenario::RemoteCatalogLoss {
            assert!(!scenario.logical_recovery);
            assert_eq!(scenario.records_verified, 3);
        } else {
            assert_eq!(scenario.files_restored, 3);
        }
    }
}

#[tokio::test]
async fn drills_refuse_a_nonempty_output_root() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let config = Config::new(&root.path().join("home"), vault);
    let keys = Keyring::from_master(vault, [133; 32]);
    std::fs::write(root.path().join("keep.txt"), b"do not touch").unwrap();
    let error = run_recovery_drills(&config, &keys, &[134; 32], root.path())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("must be empty"));
}
