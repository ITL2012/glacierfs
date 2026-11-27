use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

const PASSPHRASE: &str = "correct horse battery staple";

fn run(home: &Path, store: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_glacierpack"));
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
