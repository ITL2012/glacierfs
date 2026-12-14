use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";

fn run(home: &Path, store: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_glacierfs"));
    command
        .env("GLACIERPACK_RECOVERY_PASSPHRASE", PASSPHRASE)
        .arg("--config")
        .arg(home.join("config.toml"))
        .arg("--local-store")
        .arg(store)
        .arg("--json")
        .args(args);
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command {args:?} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn schema_output(home: &Path, store: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_glacierfs"));
    command
        .env("GLACIERPACK_RECOVERY_PASSPHRASE", PASSPHRASE)
        .arg("--config")
        .arg(home.join("config.toml"))
        .arg("--local-store")
        .arg(store)
        .arg("--json")
        .arg("--status-schema")
        .args(args);
    command.output().unwrap()
}

fn run_new_env(home: &Path, store: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_glacierfs"));
    command
        .env("GLACIERFS_RECOVERY_PASSPHRASE", PASSPHRASE)
        .env_remove("GLACIERPACK_RECOVERY_PASSPHRASE")
        .arg("--config")
        .arg(home.join("config.toml"))
        .arg("--local-store")
        .arg(store)
        .arg("--json")
        .args(args);
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command {args:?} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn json(output: Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap()
}

fn path_text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn binary_backup_restore_and_clean_catalog_rebuild() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("vault");
    let store = root.path().join("objects");
    let source = root.path().join("source");
    fs::create_dir_all(source.join("documents")).unwrap();
    let contents = b"CLI backup and recovery".repeat(1000);
    fs::write(source.join("documents/report.txt"), &contents).unwrap();

    let initialized = json(run(
        &home,
        &store,
        &[
            "init",
            "--home",
            path_text(&home),
            "--archive-bucket",
            "archive",
            "--cache-bucket",
            "cache",
            "--catalog-bucket",
            "catalog",
        ],
    ));
    assert!(initialized["vault_id"].is_string());
    assert!(home.join("offline-recovery-bundle.json").exists());

    let backup = json(run(
        &home,
        &store,
        &["backup", path_text(&source), "--dataset", "docs"],
    ));
    assert_eq!(backup["logical_files"], 1);
    assert!(backup["backend"].as_str().unwrap().contains("test-only"));
    let snapshot_id = backup["snapshot_id"].as_str().unwrap().to_string();

    let snapshots = json(run(&home, &store, &["snapshots", "--dataset", "docs"]));
    assert_eq!(snapshots.as_array().unwrap().len(), 1);
    let found = json(run(&home, &store, &["find", "report", "--dataset", "docs"]));
    assert_eq!(found[0]["path"], "documents/report.txt");
    let plan = json(run(
        &home,
        &store,
        &[
            "restore-plan",
            &snapshot_id,
            "--path",
            "documents/report.txt",
        ],
    ));
    assert_eq!(plan["unique_packs"], 1);

    let restored = root.path().join("restored");
    run(
        &home,
        &store,
        &[
            "restore",
            &snapshot_id,
            "--path",
            "documents/report.txt",
            "--destination",
            path_text(&restored),
            "--execute",
        ],
    );
    assert_eq!(
        fs::read(restored.join("documents/report.txt")).unwrap(),
        contents
    );

    let packs = json(run(&home, &store, &["pack-audit"]));
    assert_eq!(packs["healthy_packs"], 1);
    let compaction = json(run(&home, &store, &["compact"]));
    assert_eq!(compaction["deletion_is_automatic"], false);
    let catalog = home.join("catalog.db");
    fs::remove_file(&catalog).unwrap();
    for suffix in ["catalog.db-shm", "catalog.db-wal"] {
        let path = home.join(suffix);
        if path.exists() {
            fs::remove_file(path).unwrap();
        }
    }
    let recovery = json(run(&home, &store, &["catalog-rebuild"]));
    assert_eq!(recovery["complete_logical_recovery"], true);
    assert_eq!(recovery["snapshots_recovered"], 1);
    let found_after = json(run(&home, &store, &["find", "report", "--dataset", "docs"]));
    assert_eq!(found_after[0]["path"], "documents/report.txt");
}

#[test]
fn binary_bulk_recovery_requires_approval_and_budgets_then_resumes() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("vault");
    let store = root.path().join("objects");
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let contents = b"guarded bulk recovery".repeat(1000);
    fs::write(source.join("first.txt"), &contents).unwrap();
    fs::write(source.join("alias.txt"), &contents).unwrap();
    run(
        &home,
        &store,
        &[
            "init",
            "--home",
            path_text(&home),
            "--archive-bucket",
            "archive",
            "--cache-bucket",
            "cache",
            "--catalog-bucket",
            "catalog",
        ],
    );
    let backup = json(run(
        &home,
        &store,
        &["backup", path_text(&source), "--dataset", "docs"],
    ));
    let snapshot_id = backup["snapshot_id"].as_str().unwrap();
    let destination = root.path().join("bulk-restored");
    let plan = json(run(
        &home,
        &store,
        &[
            "bulk-restore-plan",
            snapshot_id,
            "--destination",
            path_text(&destination),
        ],
    ));
    assert_eq!(plan["logical_files"], 2);
    assert_eq!(plan["unique_contents"], 1);
    assert_eq!(plan["cost_estimate"], "UNKNOWN");
    let job_id = plan["job_id"].as_str().unwrap();
    let approval = plan["plan_fingerprint"].as_str().unwrap();
    let status = json(run(&home, &store, &["bulk-restore-status", job_id]));
    assert_eq!(status["files_committed"], 0);
    assert_eq!(status["budget"], Value::Null);

    let refused = schema_output(&home, &store, &["bulk-restore", job_id]);
    assert!(!refused.status.success());

    let cold = plan["cold_restore_requests_worst_case"]
        .as_u64()
        .unwrap()
        .to_string();
    let full = plan["full_pack_restore_bytes_worst_case"]
        .as_u64()
        .unwrap()
        .to_string();
    let download = plan["download_bytes"].as_u64().unwrap().to_string();
    let ranges = plan["range_requests"].as_u64().unwrap().to_string();
    let metadata = plan["metadata_request_limit"].as_u64().unwrap().to_string();
    let execute = [
        "bulk-restore",
        job_id,
        "--execute",
        "--approve-plan",
        approval,
        "--allow-unknown-costs",
        "--max-cold-restores",
        &cold,
        "--max-full-pack-restore-bytes",
        &full,
        "--max-download-bytes",
        &download,
        "--max-range-requests",
        &ranges,
        "--max-metadata-requests",
        &metadata,
    ];
    let first = json(run(&home, &store, &execute));
    assert_eq!(first["state"], "waiting");
    assert_eq!(first["packs_submitted"], 1);
    assert!(!destination.join("first.txt").exists());
    let second = json(run(&home, &store, &execute));
    assert_eq!(second["state"], "completed");
    assert_eq!(second["files_committed"], 2);
    assert_eq!(fs::read(destination.join("first.txt")).unwrap(), contents);
    assert_eq!(fs::read(destination.join("alias.txt")).unwrap(), contents);
    let repeated = json(run(&home, &store, &execute));
    assert_eq!(repeated["state"], "completed");
    assert_eq!(repeated["usage"], second["usage"]);
}

#[test]
fn binary_recovery_drill_is_explicitly_local_only() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("vault");
    let store = root.path().join("unused-store");
    run(
        &home,
        &store,
        &[
            "init",
            "--home",
            path_text(&home),
            "--archive-bucket",
            "archive",
            "--cache-bucket",
            "cache",
            "--catalog-bucket",
            "catalog",
        ],
    );
    let report = json(run(
        &home,
        &store,
        &["recovery-drill", path_text(&root.path().join("drill"))],
    ));
    assert_eq!(report["live_aws_executed"], false);
    assert_eq!(report["all_acceptance_criteria_met"], true);
    assert_eq!(report["scenarios"].as_array().unwrap().len(), 5);
}

#[test]
fn binary_new_environment_names_and_gcp_objects_are_supported() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("vault");
    let store = root.path().join("objects");
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"new environment").unwrap();
    run_new_env(
        &home,
        &store,
        &[
            "init",
            "--home",
            path_text(&home),
            "--archive-bucket",
            "archive",
            "--cache-bucket",
            "cache",
            "--catalog-bucket",
            "catalog",
        ],
    );
    run_new_env(
        &home,
        &store,
        &["backup", path_text(&source), "--dataset", "docs"],
    );
    let audit = json(run_new_env(&home, &store, &["pack-audit"]));
    let pack_id = audit["packs"][0]["pack_id"].as_str().unwrap().to_string();
    let inspection = json(run_new_env(&home, &store, &["pack-inspect", &pack_id]));
    assert!(
        inspection["pack"]["object_key"]
            .as_str()
            .unwrap()
            .ends_with(".gcp")
    );
}

#[test]
fn binary_status_schema_wraps_reports_and_normalizes_errors() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("vault");
    let store = root.path().join("objects");
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"status").unwrap();
    run(
        &home,
        &store,
        &[
            "init",
            "--home",
            path_text(&home),
            "--archive-bucket",
            "archive",
            "--cache-bucket",
            "cache",
            "--catalog-bucket",
            "catalog",
        ],
    );
    let output = schema_output(
        &home,
        &store,
        &["backup", path_text(&source), "--dataset", "docs"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json(output);
    assert_eq!(report["schema_version"], 1);
    assert!(report["generated_at_unix"].is_number());
    assert_eq!(report["data"]["durability"], "archived-and-verified");
    assert!(report["data"]["stage_timestamps"]["catalog_published_unix"].is_number());

    let explanation = json(run(
        &home,
        &store,
        &["config-explain", path_text(&source), "--dataset", "docs"],
    ));
    assert_eq!(explanation["schema_version"], 1);
    assert_eq!(explanation["selected_files"], 1);
    assert_eq!(
        explanation["resolved_config_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(explanation["retention"]["deletion_is_automatic"], false);
    assert_eq!(explanation["deletion"]["physical_deletion_executed"], false);

    let failure = schema_output(
        &home,
        &store,
        &["restore-plan", "00000000-0000-0000-0000-000000000000"],
    );
    assert!(!failure.status.success());
    let error: Value = serde_json::from_slice(&failure.stderr).unwrap();
    assert_eq!(error["schema_version"], 1);
    assert!(error["error"]["code"].is_string());
    assert!(error["error"]["message"].is_string());
}

#[test]
fn binary_dataset_profile_and_retention_plan_do_not_delete_history() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("vault");
    let store = root.path().join("objects");
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"first").unwrap();
    run(
        &home,
        &store,
        &[
            "init",
            "--home",
            path_text(&home),
            "--archive-bucket",
            "archive",
            "--cache-bucket",
            "cache",
            "--catalog-bucket",
            "catalog",
        ],
    );
    run(
        &home,
        &store,
        &["backup", path_text(&source), "--dataset", "docs"],
    );
    fs::write(source.join("file.txt"), b"second").unwrap();
    run(
        &home,
        &store,
        &["backup", path_text(&source), "--dataset", "docs"],
    );
    let profile = root.path().join("profile.json");
    fs::write(
        &profile,
        b"{\"maximum_snapshots\":1,\"cache_pinning\":true}",
    )
    .unwrap();
    let applied = json(run(
        &home,
        &store,
        &["dataset-profile", "docs", "--profile", path_text(&profile)],
    ));
    assert_eq!(applied["resolved"]["retention"]["maximum_snapshots"], 1);
    let plan = json(run(&home, &store, &["retention-plan", "--dataset", "docs"]));
    assert_eq!(plan[0]["candidates"].as_array().unwrap().len(), 1);
    assert_eq!(plan[0]["deletion_is_automatic"], false);
    let snapshots = json(run(&home, &store, &["snapshots", "--dataset", "docs"]));
    assert_eq!(snapshots.as_array().unwrap().len(), 2);
    run(&home, &store, &["dataset-profile", "docs", "--clear"]);
    let inherited = json(run(&home, &store, &["dataset-profile", "docs"]));
    assert!(inherited["resolved"]["retention"]["maximum_snapshots"].is_null());
}

#[test]
fn binary_benchmark_runs_standalone_with_local_metrics() {
    let root = TempDir::new().unwrap();
    let report = json(run(
        &root.path().join("unused-home"),
        &root.path().join("unused-store"),
        &[
            "benchmark",
            path_text(&root.path().join("bench")),
            "--profile",
            "tiny-files",
            "--files",
            "2",
            "--file-size",
            "1024",
            "--restore-samples",
            "1",
        ],
    ));
    assert_eq!(report.as_array().unwrap().len(), 1);
    assert_eq!(report[0]["live_aws_executed"], false);
    assert_eq!(report[0]["dataset"]["files"], 2);
    assert!(report[0]["backup"]["requests"].as_u64().unwrap() > 0);
}

#[test]
fn binary_profile_and_optimize_do_not_upload() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("unused-home");
    let store = root.path().join("unused-store");
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("a"), b"same").unwrap();
    fs::write(source.join("b"), b"same").unwrap();
    let profile_path = root.path().join("profile.json");
    let profile = json(run(
        &home,
        &store,
        &[
            "profile",
            path_text(&source),
            "--output",
            path_text(&profile_path),
        ],
    ));
    assert_eq!(profile["file_count"], 2);
    assert_eq!(profile["unique_file_count"], 1);
    assert!(!store.exists());
    let optimized = json(run(
        &home,
        &store,
        &["optimize-packing", "--profile", path_text(&profile_path)],
    ));
    assert_eq!(optimized["candidates"].as_array().unwrap().len(), 7);
    assert!(optimized["cheapest_candidate"].is_null());
    assert!(!store.exists());
}

#[test]
fn binary_passphrase_file_and_local_journal_enforce_safety_boundaries() {
    let root = TempDir::new().unwrap();
    let home = root.path().join("vault");
    let store = root.path().join("objects");
    let source = root.path().join("source");
    let secret = root.path().join("recovery.pass");
    let journal = root.path().join("journal.jsonl");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("file.txt"), b"passphrase file backup").unwrap();
    fs::write(&secret, format!("{PASSPHRASE}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let command = |args: &[&str], use_store: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_glacierfs"));
        command
            .env_remove("GLACIERFS_RECOVERY_PASSPHRASE")
            .env_remove("GLACIERPACK_RECOVERY_PASSPHRASE")
            .arg("--passphrase-file")
            .arg(&secret)
            .arg("--config")
            .arg(home.join("config.toml"))
            .arg("--json");
        if use_store {
            command.arg("--local-store").arg(&store);
        }
        command.args(args).output().unwrap()
    };
    let initialized = command(
        &[
            "init",
            "--home",
            path_text(&home),
            "--archive-bucket",
            "archive",
            "--cache-bucket",
            "cache",
            "--catalog-bucket",
            "catalog",
        ],
        true,
    );
    assert!(initialized.status.success());
    let backup = command(
        &[
            "--journal",
            path_text(&journal),
            "backup",
            path_text(&source),
            "--dataset",
            "docs",
        ],
        true,
    );
    assert!(backup.status.success());
    let raw = fs::read_to_string(&journal).unwrap();
    assert!(raw.contains("put-file"));
    assert!(!raw.contains(path_text(&source)));
    let refused = command(&["--journal", path_text(&journal), "snapshots"], false);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("refusing to construct an AWS backend")
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
        let insecure = command(&["snapshots"], true);
        assert!(!insecure.status.success());
        assert!(String::from_utf8_lossy(&insecure.stderr).contains("group or other users"));
    }
}
