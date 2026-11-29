use glacierfs::backup::backup_path;
use glacierfs::catalog::Catalog;
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::recovery::{
    load_latest_catalog_metadata, load_namespace_proof, load_snapshot_manifest,
    recover_latest_catalog, verify_namespace_path_proof,
};
use glacierfs::storage::LocalStorage;
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

#[tokio::test]
async fn directory_nodes_support_on_demand_proofs_and_streaming_recovery() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 96 * 1024;
    config.packing.max_pack_size = 4 * 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [120; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[121; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(source.join("one/shared")).unwrap();
    fs::create_dir_all(source.join("two/shared")).unwrap();
    let data = b"shared authenticated subtree".repeat(100);
    fs::write(source.join("one/shared/file.txt"), &data).unwrap();
    fs::write(source.join("two/shared/file.txt"), &data).unwrap();
    let dataset = catalog.create_dataset("streaming", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();

    let (remote, pointer) = load_latest_catalog_metadata(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert!(remote.manifests.is_empty());
    assert_eq!(remote.snapshot_references.len(), 1);
    let manifest = load_snapshot_manifest(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
        &remote.snapshot_references[0],
    )
    .await
    .unwrap();
    assert!(manifest.entries.is_empty());
    assert!(!manifest.directories.is_empty());
    assert_eq!(
        manifest.directories.last().unwrap().directory_id,
        catalog
            .get_snapshot(backup.snapshot_id)
            .unwrap()
            .root_directory_id
    );

    let proof = load_namespace_proof(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
        &manifest,
        "one/shared/file.txt",
    )
    .await
    .unwrap();
    assert_eq!(proof.steps.len(), 3);
    let target = verify_namespace_path_proof(&proof).unwrap();
    assert_eq!(target.original_size, Some(data.len() as u64));
    let mut tampered = proof.clone();
    tampered.steps[0].directory.entries[0]
        .metadata
        .modified_nanos += 1;
    assert!(verify_namespace_path_proof(&tampered).is_err());

    let recovered = Catalog::in_memory(vault, &[122; 32]).unwrap();
    let report = recover_latest_catalog(
        &recovered,
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert!(report.complete_logical_recovery);
    assert_eq!(report.snapshots_recovered, 1);
    let snapshot = catalog.get_snapshot(backup.snapshot_id).unwrap();
    let expected = catalog
        .list_namespace(snapshot.root_directory_id, 32)
        .unwrap();
    let actual = recovered
        .list_namespace(snapshot.root_directory_id, 32)
        .unwrap();
    assert_eq!(expected.len(), 6);
    assert_eq!(
        expected.iter().map(|entry| &entry.path).collect::<Vec<_>>(),
        actual.iter().map(|entry| &entry.path).collect::<Vec<_>>()
    );
    assert_eq!(
        recovered.required_pack_ids(backup.snapshot_id).unwrap(),
        catalog.required_pack_ids(backup.snapshot_id).unwrap()
    );
    assert_eq!(pointer.committed_snapshot_id, backup.snapshot_id);
}
