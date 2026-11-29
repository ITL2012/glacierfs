use glacierfs::cache::{Cache, CacheTier};
use glacierfs::config::CacheConfig;
use glacierfs::keys::Keyring;
use glacierfs::storage::{LocalStorage, ObjectRef, ObjectStorage, PutOptions};
use sha2::{Digest, Sha256};
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;
use uuid::Uuid;

fn cache_config(root: &TempDir, maximum_bytes: u64) -> CacheConfig {
    CacheConfig {
        local_directory: root.path().join("cache"),
        maximum_bytes,
        maximum_age_days: 30,
        hot_cache_enabled: true,
        populate_hot_on_restore: false,
        cold_read_policy: glacierfs::config::ColdReadPolicy::PendingError,
        pin_new_content: false,
    }
}

#[tokio::test]
async fn local_and_remote_hits_round_trip_compressed_verified_content() {
    let root = TempDir::new().unwrap();
    let keys = Arc::new(Keyring::from_master(Uuid::new_v4(), [1; 32]));
    let storage = Arc::new(LocalStorage::open(root.path().join("objects")).unwrap());
    let cache = Cache::new(cache_config(&root, 1024 * 1024), keys.clone())
        .unwrap()
        .with_hot_layer(storage.clone(), "cache", "hot");
    let data = b"cache compression cache compression".repeat(10_000);
    let source = root.path().join("source");
    fs::write(&source, &data).unwrap();
    let content_id = Uuid::new_v4();
    let sha = Sha256::digest(&data).into();
    assert!(
        cache
            .put_hot_file(content_id, sha, data.len() as u64, &source, false)
            .await
            .unwrap()
    );
    let object = ObjectRef::new("cache", format!("hot/content/{content_id}.gph"));
    let head = storage.head(&object).await.unwrap();
    assert!(head.size < data.len() as u64);
    cache
        .put_hot_file(content_id, sha, data.len() as u64, &source, false)
        .await
        .unwrap();

    let local_dest = root.path().join("local-dest");
    assert_eq!(
        cache.get(content_id, &local_dest).await.unwrap(),
        Some(CacheTier::Local)
    );
    assert_eq!(fs::read(&local_dest).unwrap(), data);
    cache.invalidate(content_id).unwrap();
    let remote_dest = root.path().join("remote-dest");
    assert_eq!(
        cache.get(content_id, &remote_dest).await.unwrap(),
        Some(CacheTier::RemoteHot)
    );
    assert_eq!(fs::read(&remote_dest).unwrap(), data);
    assert_eq!(cache.verify_all().unwrap(), 1);
}

#[tokio::test]
async fn wrong_keys_and_remote_corruption_fail_without_output() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = Arc::new(Keyring::from_master(vault, [2; 32]));
    let storage = Arc::new(LocalStorage::open(root.path().join("objects")).unwrap());
    let cache = Cache::new(cache_config(&root, 1024 * 1024), keys)
        .unwrap()
        .with_hot_layer(storage.clone(), "cache", "hot");
    let data = b"authenticated hot cache".repeat(1000);
    let source = root.path().join("source");
    fs::write(&source, &data).unwrap();
    let content_id = Uuid::new_v4();
    let sha = Sha256::digest(&data).into();
    cache
        .put_hot_file(content_id, sha, data.len() as u64, &source, false)
        .await
        .unwrap();
    cache.invalidate(content_id).unwrap();

    let wrong = Cache::new(
        CacheConfig {
            local_directory: root.path().join("wrong-cache"),
            ..cache_config(&root, 1024 * 1024)
        },
        Arc::new(Keyring::from_master(vault, [3; 32])),
    )
    .unwrap()
    .with_hot_layer(storage.clone(), "cache", "hot");
    let wrong_dest = root.path().join("wrong-dest");
    assert!(wrong.get(content_id, &wrong_dest).await.is_err());
    assert!(!wrong_dest.exists());

    let object = ObjectRef::new("cache", format!("hot/content/{content_id}.gph"));
    let mut bytes = storage.get_bytes(&object, 1024 * 1024).await.unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    storage
        .put_bytes(&object, &bytes, &PutOptions::new())
        .await
        .unwrap();
    let damaged_dest = root.path().join("damaged-dest");
    assert!(cache.get(content_id, &damaged_dest).await.is_err());
    assert!(!damaged_dest.exists());
}

#[tokio::test]
async fn eviction_respects_capacity_and_pinning() {
    let root = TempDir::new().unwrap();
    let keys = Arc::new(Keyring::from_master(Uuid::new_v4(), [4; 32]));
    let cache = Cache::new(cache_config(&root, 1000), keys).unwrap();
    let first = root.path().join("first");
    let second = root.path().join("second");
    fs::write(&first, vec![1_u8; 700]).unwrap();
    fs::write(&second, vec![2_u8; 700]).unwrap();
    let first_id = Uuid::new_v4();
    let second_id = Uuid::new_v4();
    cache
        .put_file(
            first_id,
            Sha256::digest(vec![1_u8; 700]).into(),
            700,
            &first,
            true,
        )
        .unwrap();
    assert!(
        cache
            .put_file(
                second_id,
                Sha256::digest(vec![2_u8; 700]).into(),
                700,
                &second,
                false
            )
            .is_err()
    );
    let stats = cache.stats().unwrap();
    assert_eq!(stats.pinned_entries, 1);
    assert_eq!(stats.total_bytes, 700);
    cache.pin(first_id, false).unwrap();
    cache
        .put_file(
            second_id,
            Sha256::digest(vec![2_u8; 700]).into(),
            700,
            &second,
            false,
        )
        .unwrap();
    assert!(!cache.contains(first_id).unwrap());
    assert_eq!(cache.stats().unwrap().entries, 1);
}

#[tokio::test]
async fn oversized_files_are_not_cached_and_empty_files_round_trip() {
    let root = TempDir::new().unwrap();
    let keys = Arc::new(Keyring::from_master(Uuid::new_v4(), [5; 32]));
    let cache = Cache::new(cache_config(&root, 10), keys).unwrap();
    let source = root.path().join("large");
    fs::write(&source, [9_u8; 11]).unwrap();
    assert!(
        !cache
            .put_file(
                Uuid::new_v4(),
                Sha256::digest([9_u8; 11]).into(),
                11,
                &source,
                false
            )
            .unwrap()
    );
    let empty = root.path().join("empty");
    fs::write(&empty, []).unwrap();
    let empty_id = Uuid::new_v4();
    assert!(
        cache
            .put_file(empty_id, Sha256::digest([]).into(), 0, &empty, false)
            .unwrap()
    );
    let output = root.path().join("empty-out");
    assert_eq!(
        cache.get(empty_id, &output).await.unwrap(),
        Some(CacheTier::Local)
    );
    assert_eq!(fs::metadata(output).unwrap().len(), 0);
}
