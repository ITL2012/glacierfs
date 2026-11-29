#![cfg(unix)]

use filetime::FileTime;
use glacierfs::backup::backup_path;
use glacierfs::catalog::Catalog;
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::restore::{RestoreOptions, execute_restore, plan_restore};
use glacierfs::storage::LocalStorage;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use tempfile::TempDir;
use uuid::Uuid;

fn assert_directory_metadata(path: &Path, modified: FileTime) {
    let metadata = fs::metadata(path).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o500);
    assert_eq!(metadata.mtime(), modified.unix_seconds());
    assert_eq!(metadata.mtime_nsec(), modified.nanoseconds() as i64);
}

#[tokio::test]
async fn nested_restricted_directories_restore_contents_before_final_metadata() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.restore.poll_seconds = 0;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [151; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[152; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();

    let source = root.path().join("source");
    let outer = source.join("restricted");
    let inner = outer.join("nested");
    fs::create_dir_all(&inner).unwrap();
    let contents = b"contents below read-only directories".repeat(100);
    fs::write(inner.join("file.txt"), &contents).unwrap();
    std::os::unix::fs::symlink("file.txt", inner.join("alias")).unwrap();

    let outer_mtime = FileTime::from_unix_time(1_600_000_000, 123_456_789);
    let inner_mtime = FileTime::from_unix_time(1_500_000_000, 987_654_321);
    filetime::set_file_mtime(&inner, inner_mtime).unwrap();
    filetime::set_file_mtime(&outer, outer_mtime).unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o500)).unwrap();

    let dataset = catalog.create_dataset("restricted", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let plan = plan_restore(&catalog, &storage, backup.snapshot_id, None)
        .await
        .unwrap();
    let options =
        RestoreOptions::from_config(&config.restore, config.encryption.scratch_directory.clone())
            .unwrap();
    let destination = root.path().join("restored");
    execute_restore(&catalog, &storage, &keys, &plan, &destination, &options)
        .await
        .unwrap();

    let restored_outer = destination.join("restricted");
    let restored_inner = restored_outer.join("nested");
    assert_eq!(fs::read(restored_inner.join("file.txt")).unwrap(), contents);
    assert_eq!(
        fs::read_link(restored_inner.join("alias")).unwrap(),
        Path::new("file.txt")
    );
    assert_directory_metadata(&restored_inner, inner_mtime);
    assert_directory_metadata(&restored_outer, outer_mtime);

    fs::set_permissions(&restored_outer, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&restored_inner, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&outer, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
}
