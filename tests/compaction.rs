use glacierfs::compaction::{
    CompactionPolicy, execute_compaction, plan_compaction, prepare_compaction,
};
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::recovery::{import_remote_catalog, load_latest_catalog};
use glacierfs::storage::{LocalStorage, ObjectRef, ObjectStorage, op};
use glacierfs::{backup, catalog};
use sha2::Digest;
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn setup(root: &TempDir) -> (Config, Keyring, catalog::Catalog, LocalStorage) {
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 1024 * 1024;
    config.packing.max_pack_size = 4 * 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [51; 32]);
    let catalog = catalog::Catalog::open(&home.join("catalog.db"), vault, &[52; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    (config, keys, catalog, storage)
}

fn policy() -> CompactionPolicy {
    CompactionPolicy {
        minimum_obsolete_fraction: 0.1,
        minimum_obsolete_bytes: 0,
        allow_early_deletion: true,
        require_positive_first_year_savings: false,
        deleted_pack_grace_days: 0,
    }
}

#[tokio::test]
async fn evacuation_resumes_and_preserves_live_history_without_rewriting_old_pack() {
    let root = TempDir::new().unwrap();
    let (mut config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let keep = b"surviving complete file".repeat(100);
    let obsolete = b"obsolete complete file".repeat(100);
    fs::write(source.join("keep.txt"), &keep).unwrap();
    fs::write(source.join("obsolete.txt"), &obsolete).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    let first = backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let old_pack = catalog.list_packs().unwrap().remove(0);
    let old_object = ObjectRef::new(&old_pack.bucket, &old_pack.object_key);
    let old_bytes = storage
        .get_bytes(&old_object, 4 * 1024 * 1024)
        .await
        .unwrap();
    fs::remove_file(source.join("obsolete.txt")).unwrap();
    let second = backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    assert_eq!(second.new_packs, 0);
    catalog.delete_snapshot(first.snapshot_id).unwrap();

    let plan = plan_compaction(&catalog, &config, None, &policy())
        .await
        .unwrap();
    assert_eq!(plan.eligible_packs, 1);
    let job = prepare_compaction(
        &catalog,
        &storage,
        &config,
        None,
        &policy(),
        old_pack.pack_id,
    )
    .await
    .unwrap();
    storage.faults().fail(op::PUT_FILE);
    assert!(
        execute_compaction(&catalog, &keys, &storage, &config, job.job_id)
            .await
            .is_err()
    );
    let keep_sha: [u8; 32] = sha2::Sha256::digest(&keep).into();
    let keep_content = catalog
        .list_pack_records(old_pack.pack_id)
        .unwrap()
        .into_iter()
        .find(|record| record.plaintext_sha256 == keep_sha)
        .unwrap();
    assert_eq!(
        catalog
            .get_content(keep_content.content_id)
            .unwrap()
            .location
            .unwrap()
            .pack_id,
        old_pack.pack_id,
        "failed evacuation must leave the old location usable"
    );

    storage.faults().clear();
    let report = execute_compaction(&catalog, &keys, &storage, &config, job.job_id)
        .await
        .unwrap();
    assert_eq!(report.state, "published");
    assert_eq!(report.records_evacuated, 1);
    assert_eq!(report.new_pack_ids.len(), 1);
    assert!(!report.original_pack_deleted);
    assert_eq!(
        catalog
            .get_content(keep_content.content_id)
            .unwrap()
            .location
            .unwrap()
            .pack_id,
        report.new_pack_ids[0]
    );
    assert_eq!(
        storage
            .get_bytes(&old_object, 4 * 1024 * 1024)
            .await
            .unwrap(),
        old_bytes,
        "the original immutable pack changed"
    );
    assert_eq!(
        catalog.required_pack_ids(second.snapshot_id).unwrap(),
        report.new_pack_ids
    );

    let repeated = execute_compaction(&catalog, &keys, &storage, &config, job.job_id)
        .await
        .unwrap();
    assert_eq!(repeated.new_pack_ids, report.new_pack_ids);

    let plan =
        glacierfs::restore::plan_restore(&catalog, &storage, first.snapshot_id, Some("keep.txt"))
            .await
            .unwrap();
    let options = glacierfs::restore::RestoreOptions::from_config(
        &config.restore,
        config.encryption.scratch_directory.clone(),
    )
    .unwrap();
    glacierfs::restore::execute_restore(
        &catalog,
        &storage,
        &keys,
        &plan,
        &root.path().join("restored"),
        &options,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("restored/keep.txt")).unwrap(),
        keep
    );

    let (remote, pointer) = load_latest_catalog(
        &storage,
        &keys,
        &config.buckets.catalog,
        &config.buckets.catalog_prefix,
    )
    .await
    .unwrap();
    assert!(
        !remote
            .packs
            .iter()
            .any(|pack| pack.index.pack_id == old_pack.pack_id)
    );
    assert!(
        remote
            .packs
            .iter()
            .any(|pack| pack.index.pack_id == report.new_pack_ids[0])
    );
    let recovered = catalog::Catalog::in_memory(config.vault.id, &[53; 32]).unwrap();
    let recovery = import_remote_catalog(&recovered, &remote, &pointer).unwrap();
    assert!(recovery.complete_logical_recovery);
    assert_eq!(
        recovered.required_pack_ids(second.snapshot_id).unwrap(),
        report.new_pack_ids
    );

    config.retention.allow_gc_execute = true;
    config.retention.gc_approval_token = Some("approved-test-token".into());
    assert!(
        glacierfs::compaction::delete_compacted_pack(
            &catalog,
            &storage,
            &config,
            &policy(),
            job.job_id,
            "wrong-token",
        )
        .await
        .is_err()
    );
    let deleted = glacierfs::compaction::delete_compacted_pack(
        &catalog,
        &storage,
        &config,
        &policy(),
        job.job_id,
        "approved-test-token",
    )
    .await
    .unwrap();
    assert!(deleted.original_pack_deleted);
    assert!(deleted.versions_deleted >= 2);
    assert!(
        ObjectStorage::list_versions(&storage, &old_object)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        catalog.get_pack(old_pack.pack_id).unwrap().state,
        catalog::PackState::Failed
    );
    let repeated_delete = glacierfs::compaction::delete_compacted_pack(
        &catalog,
        &storage,
        &config,
        &policy(),
        job.job_id,
        "approved-test-token",
    )
    .await
    .unwrap();
    assert_eq!(repeated_delete.versions_deleted, deleted.versions_deleted);
    assert_eq!(
        catalog.required_pack_ids(second.snapshot_id).unwrap(),
        report.new_pack_ids
    );
}

#[tokio::test]
async fn exact_preview_blocks_negative_savings_before_migration() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let keep = b"keep".repeat(100);
    let obsolete = b"obsolete".repeat(100);
    fs::write(source.join("keep.txt"), &keep).unwrap();
    fs::write(source.join("obsolete.txt"), &obsolete).unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    let first =
        glacierfs::backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .unwrap();
    let old_pack = catalog.list_packs().unwrap().remove(0);
    fs::remove_file(source.join("obsolete.txt")).unwrap();
    let second =
        glacierfs::backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .unwrap();
    catalog.delete_snapshot(first.snapshot_id).unwrap();
    let keep_sha: [u8; 32] = sha2::Sha256::digest(&keep).into();
    let keep_record = catalog
        .list_pack_records(old_pack.pack_id)
        .unwrap()
        .into_iter()
        .find(|record| record.plaintext_sha256 == keep_sha)
        .unwrap();
    let job = prepare_compaction(
        &catalog,
        &storage,
        &config,
        None,
        &policy(),
        old_pack.pack_id,
    )
    .await
    .unwrap();
    let mut strict = policy();
    strict.require_positive_first_year_savings = true;
    let error = glacierfs::compaction::execute_compaction_with_review(
        &catalog,
        &keys,
        &storage,
        &config,
        job.job_id,
        Some(&complete_pricing()),
        &strict,
    )
    .await
    .unwrap_err();
    assert!(error.to_string().contains("not positive"));
    assert_eq!(
        catalog
            .get_content(keep_record.content_id)
            .unwrap()
            .location
            .unwrap()
            .pack_id,
        old_pack.pack_id
    );
    assert_eq!(
        glacierfs::compaction::compaction_job_for_pack(&catalog, old_pack.pack_id)
            .unwrap()
            .unwrap()
            .state,
        "evacuated"
    );
    let report = execute_compaction(&catalog, &keys, &storage, &config, job.job_id)
        .await
        .unwrap();
    assert!(report.replacement_bytes > 0);
    assert!(report.measured_first_year_net_savings.is_some());
    assert_eq!(
        catalog.required_pack_ids(second.snapshot_id).unwrap(),
        report.new_pack_ids
    );
}

fn complete_pricing() -> glacierfs::cost::RegionalPricing {
    let mut pricing = glacierfs::cost::RegionalPricing::unknown("us-east-1");
    pricing.standard_put_per_1000 = Some(0.005);
    pricing.set_class(
        glacierfs::model::StorageClass::GlacierDeepArchive,
        glacierfs::cost::ClassPricing {
            storage_gb_month: Some(0.00099),
            put_per_1000: Some(0.05),
            restore_request_per_1000: Some(0.03),
            retrieval_bulk_gb: Some(0.0025),
            retrieval_standard_gb: Some(0.02),
            retrieval_expedited_gb: None,
            temporary_restore_gb_month: Some(0.023),
        },
    );
    pricing
}

#[tokio::test]
async fn early_deletion_and_unknown_economics_block_unapproved_compaction() {
    let root = TempDir::new().unwrap();
    let (config, keys, catalog, storage) = setup(&root);
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("keep"), b"keep").unwrap();
    fs::write(source.join("obsolete"), b"obsolete").unwrap();
    let dataset = catalog.create_dataset("docs", None, None).unwrap();
    backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    fs::remove_file(source.join("obsolete")).unwrap();
    backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    let plan = plan_compaction(&catalog, &config, None, &CompactionPolicy::default())
        .await
        .unwrap();
    assert_eq!(plan.eligible_packs, 0);
    let candidate = &plan.candidates[0];
    assert!(candidate.early_deletion);
    assert!(
        candidate
            .reasons
            .iter()
            .any(|reason| reason.contains("minimum storage"))
    );
    assert!(
        candidate
            .reasons
            .iter()
            .any(|reason| reason.contains("UNKNOWN"))
    );
}
