use glacierfs::model::{MAX_S3_MULTIPART_PARTS, MAX_S3_OBJECT_SIZE, StorageClass};
use glacierfs::storage::{
    ListRequest, LocalConfig, LocalStorage, MultipartManifest, MultipartPart, MultipartState,
    MultipartStore, ObjectRef, ObjectStorage, PutOptions, RestoreStatus, RestoreTier,
    SqliteMultipartStore, is_not_found, is_precondition_failed, plan_upload, validate_key,
    validate_metadata,
};
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

#[test]
fn multipart_plans_respect_part_count_and_service_maximum() {
    let small = plan_upload(GIB, 64 * MIB, 64 * MIB as usize).unwrap();
    assert!(small.multipart);
    assert_eq!(small.part_count, 16);
    let large = plan_upload(1024 * GIB, 64 * MIB, 64 * MIB as usize).unwrap();
    assert!(large.part_count as usize <= MAX_S3_MULTIPART_PARTS);
    assert!(large.part_size > 64 * MIB as usize);
    let maximum = plan_upload(MAX_S3_OBJECT_SIZE, 64 * MIB, 64 * MIB as usize).unwrap();
    assert_eq!(maximum.part_count as usize, MAX_S3_MULTIPART_PARTS);
    assert_eq!(maximum.part_size, 5 * GIB as usize);
    assert!(plan_upload(MAX_S3_OBJECT_SIZE + 1, 64 * MIB, 64 * MIB as usize).is_err());
    assert!(plan_upload(GIB, 64 * MIB, 1024).is_err());
}

#[tokio::test]
async fn conditional_writes_ranges_and_pagination_are_enforced() {
    let root = TempDir::new().unwrap();
    let storage = LocalStorage::open(root.path()).unwrap();
    let object = ObjectRef::new("bucket", "prefix/opaque");
    let first = storage
        .put_bytes(
            &object,
            b"0123456789",
            &PutOptions::new().with_if_none_match(true),
        )
        .await
        .unwrap();
    let error = storage
        .put_bytes(
            &object,
            b"replacement",
            &PutOptions::new().with_if_none_match(true),
        )
        .await
        .unwrap_err();
    assert!(is_precondition_failed(&error));
    let error = storage
        .put_bytes(
            &object,
            b"replacement",
            &PutOptions::new().with_expected_etag("wrong"),
        )
        .await
        .unwrap_err();
    assert!(is_precondition_failed(&error));
    storage
        .put_bytes(
            &object,
            b"abcdefghij",
            &PutOptions::new().with_expected_etag(first.etag.unwrap()),
        )
        .await
        .unwrap();
    let range = root.path().join("range");
    storage.get_range(&object, 2, 4, &range).await.unwrap();
    assert_eq!(fs::read(&range).unwrap(), b"cdef");
    storage.get_range(&object, 0, 1, &range).await.unwrap_err();
    assert_eq!(fs::read(&range).unwrap(), b"cdef");

    for key in ["prefix/a", "prefix/b", "prefix/c"] {
        storage
            .put_bytes(&ObjectRef::new("bucket", key), b"x", &PutOptions::new())
            .await
            .unwrap();
    }
    let first_page = storage
        .list(
            &ListRequest::new("bucket")
                .with_prefix("prefix/")
                .with_max_keys(2),
        )
        .await
        .unwrap();
    assert_eq!(first_page.objects.len(), 2);
    assert!(first_page.truncated);
    let second_page = storage
        .list(
            &ListRequest::new("bucket")
                .with_prefix("prefix/")
                .with_max_keys(2)
                .with_continuation_token(first_page.next_continuation_token.unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(second_page.objects.len(), 2);
    assert!(!second_page.truncated);
}

#[tokio::test]
async fn versioned_delete_markers_do_not_reclaim_old_versions() {
    let root = TempDir::new().unwrap();
    let storage = LocalStorage::open(root.path()).unwrap();
    let object = ObjectRef::new("bucket", "versioned");
    storage
        .put_bytes(&object, b"one", &PutOptions::new())
        .await
        .unwrap();
    storage
        .put_bytes(&object, b"two", &PutOptions::new())
        .await
        .unwrap();
    let outcome = storage.delete(&object, None).await.unwrap();
    assert!(outcome.delete_marker);
    assert!(is_not_found(&storage.head(&object).await.unwrap_err()));
    let versions = storage.list_versions(&object).unwrap();
    assert_eq!(versions.len(), 3);
    assert_eq!(
        versions
            .iter()
            .filter(|version| !version.delete_marker)
            .count(),
        2
    );
    assert!(versions.last().unwrap().delete_marker);
    let oldest = versions.first().unwrap().version_id.clone();
    let reclaimed = storage.delete(&object, Some(&oldest)).await.unwrap();
    assert!(!reclaimed.delete_marker);
    assert_eq!(storage.list_versions(&object).unwrap().len(), 2);
}

#[tokio::test]
async fn restore_state_is_persistent_and_instant_needs_no_restore() {
    let root = TempDir::new().unwrap();
    let storage = LocalStorage::with_config(
        root.path(),
        LocalConfig {
            restore_delay_seconds: 3600,
            ..LocalConfig::default()
        },
    )
    .unwrap();
    let deep = ObjectRef::new("archive", "deep");
    storage
        .put_bytes(
            &deep,
            b"cold",
            &PutOptions::immutable(StorageClass::GlacierDeepArchive, BTreeMap::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        storage.restore_status(&deep).await.unwrap(),
        RestoreStatus::NotRequested
    );
    storage.restore(&deep, RestoreTier::Bulk, 1).await.unwrap();
    assert_eq!(
        storage.restore_status(&deep).await.unwrap(),
        RestoreStatus::Pending
    );
    storage.force_restore_ready(&deep).unwrap();
    assert_eq!(
        storage.restore_status(&deep).await.unwrap(),
        RestoreStatus::Available
    );

    let instant = ObjectRef::new("archive", "instant");
    storage
        .put_bytes(
            &instant,
            b"hot-cold",
            &PutOptions::immutable(StorageClass::GlacierInstantRetrieval, BTreeMap::new()),
        )
        .await
        .unwrap();
    assert_eq!(
        storage.restore_status(&instant).await.unwrap(),
        RestoreStatus::NotRequired
    );
}

#[test]
fn multipart_state_resumes_after_reopen() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("jobs.db");
    let object = ObjectRef::new("bucket", "pack");
    let mut state = MultipartState::new(&object, "upload-id", 64 * MIB as usize, 2 * GIB);
    state.parts.push(MultipartPart {
        part_number: 1,
        etag: "opaque".into(),
        size: 64 * MIB,
        checksum_sha256: None,
    });
    {
        let store = SqliteMultipartStore::open(&path).unwrap();
        store.save(&state).unwrap();
        assert_eq!(
            store
                .load("bucket", "pack")
                .unwrap()
                .unwrap()
                .next_part_number(),
            2
        );
    }
    let store = SqliteMultipartStore::open(&path).unwrap();
    assert_eq!(
        store
            .load("bucket", "pack")
            .unwrap()
            .unwrap()
            .uploaded_bytes(),
        64 * MIB
    );
    store.remove("bucket", "pack").unwrap();
    assert!(store.load("bucket", "pack").unwrap().is_none());
}

#[test]
fn multipart_resume_requires_the_same_generation_identity() {
    let root = TempDir::new().unwrap();
    let store = SqliteMultipartStore::open(&root.path().join("jobs.db")).unwrap();
    let object = ObjectRef::new("bucket", "pack");
    let plan = plan_upload(2 * GIB, 64 * MIB, 64 * MIB as usize).unwrap();
    let capsule = uuid::Uuid::new_v4();
    let snapshot = uuid::Uuid::new_v4();
    let manifest = MultipartManifest::new(2 * GIB, &plan, [9; 32], capsule, snapshot);
    let state = MultipartState::new(&object, "upload-id", 64 * MIB as usize, 2 * GIB)
        .with_manifest(Some(manifest.clone()));
    state
        .validate_resume(2 * GIB, &plan, Some(&manifest))
        .unwrap();
    store.save(&state).unwrap();
    let reopened = store.load("bucket", "pack").unwrap().unwrap();
    assert_eq!(reopened.manifest, Some(manifest.clone()));

    let mut changed_hash = manifest.clone();
    changed_hash.full_pack_checksum[0] ^= 1;
    assert!(
        reopened
            .validate_resume(2 * GIB, &plan, Some(&changed_hash))
            .is_err()
    );
    let changed_snapshot =
        MultipartManifest::new(2 * GIB, &plan, [9; 32], capsule, uuid::Uuid::new_v4());
    assert!(
        reopened
            .validate_resume(2 * GIB, &plan, Some(&changed_snapshot))
            .is_err()
    );
    assert!(reopened.validate_resume(2 * GIB, &plan, None).is_err());
    let other_plan = plan_upload(3 * GIB, 64 * MIB, 64 * MIB as usize).unwrap();
    assert!(
        reopened
            .validate_resume(3 * GIB, &other_plan, Some(&manifest))
            .is_err()
    );
}

#[tokio::test]
async fn faults_and_opaque_input_validation_are_enforced() {
    let root = TempDir::new().unwrap();
    let storage = LocalStorage::open(root.path()).unwrap();
    let object = ObjectRef::new("bucket", "opaque");
    storage.faults().fail(glacierfs::storage::op::PUT_BYTES);
    assert!(
        storage
            .put_bytes(&object, b"x", &PutOptions::new())
            .await
            .is_err()
    );
    storage.faults().heal(glacierfs::storage::op::PUT_BYTES);
    storage
        .put_bytes(&object, b"x", &PutOptions::new())
        .await
        .unwrap();
    for invalid in ["", "/absolute", "a/../b", "a//b", "a\\b"] {
        assert!(validate_key(invalid).is_err());
    }
    assert!(validate_metadata(&BTreeMap::from([("x".into(), "line\nfeed".into())])).is_err());
}
