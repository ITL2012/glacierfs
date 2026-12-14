use async_trait::async_trait;
use glacierfs::backup::backup_path;
use glacierfs::bulk_restore::{
    BulkRecoveryPolicy, RecoveryBudget, execute_bulk_recovery, plan_bulk_recovery,
};
use glacierfs::catalog::Catalog;
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::storage::{
    BackendKind, DeleteOutcome, ListPage, ListRequest, LocalConfig, LocalStorage, ObjectIdentity,
    ObjectInfo, ObjectRef, ObjectStorage, ObjectVersion, PutOptions, RestoreStatus, RestoreTier,
};
use glacierfs::{Error, Result};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use tempfile::TempDir;
use uuid::Uuid;

struct CountingStorage {
    inner: LocalStorage,
    ranges: AtomicU64,
    restores: AtomicU64,
    statuses: AtomicU64,
    fail_range: AtomicU64,
}

impl CountingStorage {
    fn new(inner: LocalStorage) -> Self {
        Self {
            inner,
            ranges: AtomicU64::new(0),
            restores: AtomicU64::new(0),
            statuses: AtomicU64::new(0),
            fail_range: AtomicU64::new(0),
        }
    }
}

#[async_trait]
impl ObjectStorage for CountingStorage {
    fn kind(&self) -> BackendKind {
        self.inner.kind()
    }

    async fn put_bytes(
        &self,
        r: &ObjectRef,
        data: &[u8],
        options: &PutOptions,
    ) -> Result<ObjectIdentity> {
        self.inner.put_bytes(r, data, options).await
    }

    async fn put_file(
        &self,
        r: &ObjectRef,
        path: &Path,
        options: &PutOptions,
    ) -> Result<ObjectIdentity> {
        self.inner.put_file(r, path, options).await
    }

    async fn get_bytes(&self, r: &ObjectRef, max_bytes: u64) -> Result<Vec<u8>> {
        self.inner.get_bytes(r, max_bytes).await
    }

    async fn get_range(
        &self,
        r: &ObjectRef,
        offset: u64,
        length: u64,
        dest: &Path,
    ) -> Result<ObjectIdentity> {
        let call = self.ranges.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_range.load(Ordering::SeqCst) {
            return Err(Error::Storage("injected range interruption".into()));
        }
        self.inner.get_range(r, offset, length, dest).await
    }

    async fn head(&self, r: &ObjectRef) -> Result<ObjectInfo> {
        self.inner.head(r).await
    }

    async fn list(&self, request: &ListRequest) -> Result<ListPage> {
        self.inner.list(request).await
    }

    async fn restore(&self, r: &ObjectRef, tier: RestoreTier, days: u32) -> Result<()> {
        self.restores.fetch_add(1, Ordering::SeqCst);
        self.inner.restore(r, tier, days).await
    }

    async fn restore_status(&self, r: &ObjectRef) -> Result<RestoreStatus> {
        self.statuses.fetch_add(1, Ordering::SeqCst);
        self.inner.restore_status(r).await
    }

    async fn delete(&self, r: &ObjectRef, version_id: Option<&str>) -> Result<DeleteOutcome> {
        self.inner.delete(r, version_id).await
    }

    async fn list_versions(&self, r: &ObjectRef) -> Result<Vec<ObjectVersion>> {
        ObjectStorage::list_versions(&self.inner, r).await
    }
}

struct Fixture {
    config: Config,
    keys: Keyring,
    catalog: Catalog,
    snapshot_id: Uuid,
}

async fn fixture(
    root: &TempDir,
    restore_delay_seconds: u64,
    xl: bool,
    dictionary: bool,
) -> Fixture {
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.cache.hot_cache_enabled = false;
    config.packing.target_pack_size = if xl || dictionary { 64 * 1024 } else { 1024 };
    config.packing.max_pack_size = if xl { 256 * 1024 } else { 64 * 1024 };
    config.packing.compression_frame_size = 64 * 1024;
    config.packing.dictionary_enabled = dictionary;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [211; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[212; 32]).unwrap();
    let storage = LocalStorage::with_config(
        root.path().join("objects"),
        LocalConfig {
            restore_delay_seconds,
            ..LocalConfig::default()
        },
    )
    .unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    if xl {
        let data = vec![b'x'; 200_000];
        fs::write(source.join("xl.bin"), &data).unwrap();
        fs::write(source.join("xl-alias.bin"), &data).unwrap();
    } else if dictionary {
        let mut state = 17_u64;
        let shared: Vec<u8> = (0..4096)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 32) as u8
            })
            .collect();
        for (index, name) in ["first.bin", "second.bin", "third.bin"]
            .into_iter()
            .enumerate()
        {
            let mut data = shared.clone();
            data.extend((0..512).map(|offset| ((index + 1) * 31 + offset) as u8));
            fs::write(source.join(name), data).unwrap();
        }
    } else {
        for (name, byte) in [
            ("first.bin", b'a'),
            ("second.bin", b'b'),
            ("third.bin", b'c'),
        ] {
            fs::write(source.join(name), vec![byte; 4096]).unwrap();
        }
        fs::write(source.join("alias.bin"), vec![b'a'; 4096]).unwrap();
    }
    let dataset = catalog.create_dataset("bulk", None, None).unwrap();
    let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
        .await
        .unwrap();
    Fixture {
        config,
        keys,
        catalog,
        snapshot_id: backup.snapshot_id,
    }
}

fn policy(fixture: &Fixture, root: &TempDir) -> BulkRecoveryPolicy {
    BulkRecoveryPolicy {
        tier: fixture.config.restore.tier.clone(),
        restored_copy_days: 1,
        poll_seconds: 0,
        maximum_wait_seconds: 60,
        coalesce_gap_bytes: 0,
        coalesce_max_bytes: 1024,
        concurrency: 2,
        scratch_directory: root.path().join("scratch"),
    }
}

fn exact_budget(plan: &glacierfs::bulk_restore::BulkRecoveryPlan) -> RecoveryBudget {
    RecoveryBudget {
        cold_restore_requests: plan.cold_restore_requests_worst_case,
        full_pack_restore_bytes: plan.full_pack_restore_bytes_worst_case,
        download_bytes: plan.download_bytes,
        range_requests: plan.range_requests,
        metadata_requests: plan.metadata_request_limit,
    }
}

async fn execute(
    fixture: &Fixture,
    storage: &dyn ObjectStorage,
    job_id: Uuid,
    approval: &str,
    budget: RecoveryBudget,
) -> Result<glacierfs::bulk_restore::BulkRecoveryReport> {
    execute_bulk_recovery(
        &fixture.catalog,
        storage,
        &fixture.keys,
        job_id,
        approval,
        budget,
        true,
        false,
        None,
    )
    .await
}

#[tokio::test]
async fn cold_requests_are_not_duplicated_and_expense_gates_fail_closed() {
    let root = TempDir::new().unwrap();
    let fixture = fixture(&root, 3600, false, false).await;
    let plan = plan_bulk_recovery(
        &fixture.catalog,
        fixture.snapshot_id,
        None,
        &root.path().join("restored"),
        &policy(&fixture, &root),
    )
    .unwrap();
    let counting = CountingStorage::new(
        LocalStorage::with_config(
            root.path().join("objects"),
            LocalConfig {
                restore_delay_seconds: 3600,
                ..LocalConfig::default()
            },
        )
        .unwrap(),
    );
    let budget = exact_budget(&plan);
    let denied = execute_bulk_recovery(
        &fixture.catalog,
        &counting,
        &fixture.keys,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
        false,
        false,
        None,
    )
    .await;
    assert!(matches!(denied, Err(Error::PriceUnknown(_))));
    let mut cases = Vec::new();
    let mut too_small = budget;
    too_small.cold_restore_requests -= 1;
    cases.push(too_small);
    let mut too_small = budget;
    too_small.full_pack_restore_bytes -= 1;
    cases.push(too_small);
    let mut too_small = budget;
    too_small.download_bytes -= 1;
    cases.push(too_small);
    let mut too_small = budget;
    too_small.range_requests -= 1;
    cases.push(too_small);
    for too_small in cases {
        assert!(
            execute(
                &fixture,
                &counting,
                plan.job_id,
                &plan.plan_fingerprint,
                too_small
            )
            .await
            .is_err()
        );
        assert_eq!(counting.restores.load(Ordering::SeqCst), 0);
        assert_eq!(counting.statuses.load(Ordering::SeqCst), 0);
        assert_eq!(counting.ranges.load(Ordering::SeqCst), 0);
    }
    let first = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(first.state, "waiting");
    assert_eq!(
        counting.restores.load(Ordering::SeqCst),
        plan.cold_restore_requests_worst_case
    );
    assert_eq!(
        counting.statuses.load(Ordering::SeqCst),
        2 * plan.cold_restore_requests_worst_case,
        "each submission must recheck restore state while holding the object claim"
    );
    let second = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(second.state, "waiting");
    assert_eq!(
        counting.restores.load(Ordering::SeqCst),
        plan.cold_restore_requests_worst_case
    );
    assert_eq!(
        counting.statuses.load(Ordering::SeqCst),
        3 * plan.cold_restore_requests_worst_case
    );
    assert!(!root.path().join("restored/first.bin").exists());
}

#[tokio::test]
async fn exact_metadata_budget_is_enforced_before_any_status_request() {
    let root = TempDir::new().unwrap();
    let fixture = fixture(&root, 3600, false, false).await;
    let mut policy = policy(&fixture, &root);
    policy.maximum_wait_seconds = 0;
    let plan = plan_bulk_recovery(
        &fixture.catalog,
        fixture.snapshot_id,
        None,
        &root.path().join("restored"),
        &policy,
    )
    .unwrap();
    let counting = CountingStorage::new(
        LocalStorage::with_config(
            root.path().join("objects"),
            LocalConfig {
                restore_delay_seconds: 3600,
                ..LocalConfig::default()
            },
        )
        .unwrap(),
    );
    let budget = exact_budget(&plan);
    let mut too_small = budget;
    too_small.metadata_requests -= 1;
    assert!(
        execute(
            &fixture,
            &counting,
            plan.job_id,
            &plan.plan_fingerprint,
            too_small
        )
        .await
        .is_err()
    );
    assert_eq!(counting.statuses.load(Ordering::SeqCst), 0);
    assert_eq!(counting.restores.load(Ordering::SeqCst), 0);
    let first = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(first.state, "waiting");
    assert_eq!(
        counting.statuses.load(Ordering::SeqCst),
        2 * plan.cold_restore_requests_worst_case
    );
}

#[tokio::test]
async fn interrupted_ranges_resume_without_redownload_and_never_overwrite() {
    let root = TempDir::new().unwrap();
    let fixture = fixture(&root, 0, false, false).await;
    let destination = root.path().join("restored");
    let plan = plan_bulk_recovery(
        &fixture.catalog,
        fixture.snapshot_id,
        None,
        &destination,
        &policy(&fixture, &root),
    )
    .unwrap();
    assert!(plan.range_requests > 1);
    let counting = CountingStorage::new(LocalStorage::open(root.path().join("objects")).unwrap());
    counting.fail_range.store(2, Ordering::SeqCst);
    let budget = exact_budget(&plan);
    let mut retry_budget = budget;
    retry_budget.download_bytes += 1024;
    retry_budget.range_requests += 1;
    let primed = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        retry_budget,
    )
    .await
    .unwrap();
    assert_eq!(primed.state, "waiting");
    let interrupted = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        retry_budget,
    )
    .await;
    assert!(
        interrupted.is_err(),
        "expected interruption, got {interrupted:?}; ranges={}; planned_ranges={}",
        counting.ranges.load(Ordering::SeqCst),
        plan.range_requests
    );
    let first_usage = glacierfs::bulk_restore::bulk_recovery_status(&fixture.catalog, plan.job_id)
        .unwrap()
        .usage;
    assert!(first_usage.range_requests < budget.range_requests);
    counting.fail_range.store(0, Ordering::SeqCst);
    let completed = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        retry_budget,
    )
    .await
    .unwrap();
    assert_eq!(completed.state, "completed");
    assert_eq!(completed.files_committed, 4);
    assert_eq!(
        fs::read(destination.join("first.bin")).unwrap(),
        vec![b'a'; 4096]
    );
    assert_eq!(
        fs::read(destination.join("alias.bin")).unwrap(),
        vec![b'a'; 4096]
    );
    let ranges = counting.ranges.load(Ordering::SeqCst);
    let repeated = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        retry_budget,
    )
    .await
    .unwrap();
    assert_eq!(repeated.usage, completed.usage);
    assert_eq!(counting.ranges.load(Ordering::SeqCst), ranges);
    fs::write(destination.join("first.bin"), b"do not overwrite").unwrap();
    assert!(
        execute(
            &fixture,
            &counting,
            plan.job_id,
            &plan.plan_fingerprint,
            retry_budget
        )
        .await
        .is_err()
    );
    assert_eq!(
        fs::read(destination.join("first.bin")).unwrap(),
        b"do not overwrite"
    );
}

#[tokio::test]
async fn xl_aliases_resume_from_completed_parts() {
    let root = TempDir::new().unwrap();
    let fixture = fixture(&root, 0, true, false).await;
    let destination = root.path().join("restored");
    let plan = plan_bulk_recovery(
        &fixture.catalog,
        fixture.snapshot_id,
        None,
        &destination,
        &policy(&fixture, &root),
    )
    .unwrap();
    assert_eq!(plan.logical_files, 2);
    assert_eq!(plan.unique_contents, 1);
    assert_eq!(plan.unique_packs, 4);
    let counting = CountingStorage::new(LocalStorage::open(root.path().join("objects")).unwrap());
    counting.fail_range.store(2, Ordering::SeqCst);
    let budget = exact_budget(&plan);
    let mut retry_budget = budget;
    retry_budget.download_bytes += 1024;
    retry_budget.range_requests += 1;
    let primed = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        retry_budget,
    )
    .await
    .unwrap();
    assert_eq!(primed.state, "waiting");
    let interrupted = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        retry_budget,
    )
    .await;
    assert!(
        interrupted.is_err(),
        "expected interruption, got {interrupted:?}; ranges={}; planned_ranges={}",
        counting.ranges.load(Ordering::SeqCst),
        plan.range_requests
    );
    assert!(!destination.join("xl.bin").exists());
    assert!(!destination.join("xl-alias.bin").exists());
    counting.fail_range.store(0, Ordering::SeqCst);
    let completed = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        retry_budget,
    )
    .await
    .unwrap();
    assert_eq!(completed.state, "completed");
    assert_eq!(completed.files_committed, 2);
    assert_eq!(
        fs::read(destination.join("xl.bin")).unwrap(),
        vec![b'x'; 200_000]
    );
    assert_eq!(
        fs::read(destination.join("xl-alias.bin")).unwrap(),
        vec![b'x'; 200_000]
    );
    assert!(counting.ranges.load(Ordering::SeqCst) < 2 * plan.range_requests);
}

#[tokio::test]
async fn selective_dictionary_recovery_downloads_the_verified_base() {
    let root = TempDir::new().unwrap();
    let fixture = fixture(&root, 0, false, true).await;
    let snapshot = fixture.catalog.get_snapshot(fixture.snapshot_id).unwrap();
    let entries = fixture
        .catalog
        .list_namespace(
            snapshot.root_directory_id,
            glacierfs::catalog::MAX_PATH_DEPTH,
        )
        .unwrap();
    let mut dependent = None;
    for entry in entries {
        let Some(content_id) = entry.content_id else {
            continue;
        };
        let content = fixture.catalog.get_content(content_id).unwrap();
        let Some(location) = content.location else {
            continue;
        };
        let records = fixture.catalog.list_pack_records(location.pack_id).unwrap();
        let record = records
            .iter()
            .find(|record| record.record_id == location.record_id)
            .unwrap();
        if let Some(dictionary_id) = record.dictionary_record_id {
            let dictionary = records
                .iter()
                .find(|candidate| candidate.record_id == dictionary_id)
                .unwrap();
            dependent = Some((entry.path, record.record_length, dictionary.record_length));
            break;
        }
    }
    let (selection, record_length, dictionary_length) =
        dependent.expect("fixture should select a same-pack dictionary");
    let destination = root.path().join("dictionary-restored");
    let plan = plan_bulk_recovery(
        &fixture.catalog,
        fixture.snapshot_id,
        Some(&selection),
        &destination,
        &policy(&fixture, &root),
    )
    .unwrap();
    assert_eq!(plan.logical_files, 1);
    assert_eq!(plan.range_requests, 2);
    assert_eq!(plan.download_bytes, record_length + dictionary_length);
    let counting = CountingStorage::new(LocalStorage::open(root.path().join("objects")).unwrap());
    let budget = exact_budget(&plan);
    let first = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(first.state, "waiting");
    let completed = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(completed.state, "completed");
    assert_eq!(
        fs::read(destination.join(&selection)).unwrap(),
        fs::read(root.path().join("source").join(selection)).unwrap()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn unix_paths_symlinks_empty_directories_and_metadata_survive_bulk_recovery() {
    #[cfg(target_os = "linux")]
    use std::ffi::OsString;
    #[cfg(target_os = "linux")]
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;

    let root = TempDir::new().unwrap();
    let fixture = fixture(&root, 0, false, false).await;
    let source = root.path().join("special-source");
    fs::create_dir(&source).unwrap();
    fs::create_dir(source.join("empty")).unwrap();
    fs::set_permissions(source.join("empty"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(source.join("target.bin"), b"metadata target").unwrap();
    fs::set_permissions(source.join("target.bin"), fs::Permissions::from_mode(0o640)).unwrap();
    #[cfg(target_os = "linux")]
    let non_utf8 = OsString::from_vec(b"non-utf8-\xff.bin".to_vec());
    #[cfg(target_os = "linux")]
    fs::write(source.join(&non_utf8), b"byte path").unwrap();
    std::os::unix::fs::symlink("target.bin", source.join("target-link")).unwrap();
    let dataset = fixture
        .catalog
        .create_dataset("special", None, None)
        .unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let backup = backup_path(
        &fixture.catalog,
        &fixture.keys,
        &storage,
        &fixture.config,
        dataset,
        &source,
    )
    .await
    .unwrap();
    let destination = root.path().join("special-restored");
    let plan = plan_bulk_recovery(
        &fixture.catalog,
        backup.snapshot_id,
        None,
        &destination,
        &policy(&fixture, &root),
    )
    .unwrap();
    assert_eq!(
        plan.logical_files,
        if cfg!(target_os = "linux") { 2 } else { 1 }
    );
    assert_eq!(plan.symlinks, 1);
    assert!(plan.directories >= 1);
    let counting = CountingStorage::new(storage);
    let budget = exact_budget(&plan);
    let first = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(first.state, "waiting");
    let completed = execute(
        &fixture,
        &counting,
        plan.job_id,
        &plan.plan_fingerprint,
        budget,
    )
    .await
    .unwrap();
    assert_eq!(completed.state, "completed");
    #[cfg(target_os = "linux")]
    assert_eq!(fs::read(destination.join(non_utf8)).unwrap(), b"byte path");
    assert_eq!(
        fs::read_link(destination.join("target-link")).unwrap(),
        Path::new("target.bin")
    );
    assert_eq!(
        fs::metadata(destination.join("target.bin"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        fs::metadata(destination.join("empty"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
}

#[tokio::test]
async fn destination_aliases_reuse_one_job_and_identity_is_revalidated() {
    let root = TempDir::new().unwrap();
    let fixture = fixture(&root, 0, false, false).await;
    let policy = policy(&fixture, &root);
    let destination = root.path().join("recovered");
    let plan = plan_bulk_recovery(
        &fixture.catalog,
        fixture.snapshot_id,
        None,
        &destination,
        &policy,
    )
    .unwrap();
    let alias = root.path().join("not-created").join("..").join("recovered");
    let resumed =
        plan_bulk_recovery(&fixture.catalog, fixture.snapshot_id, None, &alias, &policy).unwrap();
    assert_eq!(resumed.job_id, plan.job_id);
    assert_eq!(resumed.destination, plan.destination);
    assert!(
        plan_bulk_recovery(
            &fixture.catalog,
            fixture.snapshot_id,
            Some("first.bin"),
            &alias,
            &policy,
        )
        .is_err()
    );

    #[cfg(unix)]
    {
        let physical = root.path().join("physical");
        let link = root.path().join("link");
        fs::create_dir(&physical).unwrap();
        std::os::unix::fs::symlink(&physical, &link).unwrap();
        let physical_plan = plan_bulk_recovery(
            &fixture.catalog,
            fixture.snapshot_id,
            None,
            &physical.join("output"),
            &policy,
        )
        .unwrap();
        let linked_plan = plan_bulk_recovery(
            &fixture.catalog,
            fixture.snapshot_id,
            None,
            &link.join(".").join("output"),
            &policy,
        )
        .unwrap();
        assert_eq!(linked_plan.job_id, physical_plan.job_id);
        assert_eq!(linked_plan.destination, physical_plan.destination);

        let redirected = root.path().join("redirected");
        fs::create_dir(&redirected).unwrap();
        std::os::unix::fs::symlink(&redirected, &destination).unwrap();
        let storage =
            CountingStorage::new(LocalStorage::open(root.path().join("objects")).unwrap());
        let error = execute(
            &fixture,
            &storage,
            plan.job_id,
            &plan.plan_fingerprint,
            exact_budget(&plan),
        )
        .await
        .unwrap_err();
        assert!(matches!(error, Error::UnsafeOperation(_)));
        assert_eq!(storage.restores.load(Ordering::SeqCst), 0);
        assert_eq!(storage.ranges.load(Ordering::SeqCst), 0);
    }
}
