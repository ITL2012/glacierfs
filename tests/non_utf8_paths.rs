#[cfg(unix)]
mod unix_paths {
    #[cfg(target_os = "linux")]
    use glacierfs::backup::backup_path;
    #[cfg(target_os = "linux")]
    use glacierfs::catalog::Catalog;
    #[cfg(target_os = "linux")]
    use glacierfs::config::Config;
    #[cfg(target_os = "linux")]
    use glacierfs::keys::Keyring;
    use glacierfs::path_encoding::{decode_logical_path, encode_logical_path};
    #[cfg(target_os = "linux")]
    use glacierfs::recovery::recover_latest_catalog;
    #[cfg(target_os = "linux")]
    use glacierfs::restore::{RestoreOptions, execute_restore, plan_restore};
    #[cfg(target_os = "linux")]
    use glacierfs::storage::LocalStorage;
    use std::ffi::{OsStr, OsString};
    #[cfg(target_os = "linux")]
    use std::fs;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::{Path, PathBuf};
    #[cfg(target_os = "linux")]
    use tempfile::TempDir;
    use uuid::Uuid;

    fn os(bytes: &[u8]) -> OsString {
        OsString::from_vec(bytes.to_vec())
    }

    #[test]
    fn reserved_names_and_invalid_bytes_round_trip_without_collisions() {
        let invalid = PathBuf::from(os(b"bad-\xff.bin"));
        let reserved = PathBuf::from("~gpk-path-v1~literal");
        for path in [&invalid, &reserved, Path::new("ordinary/unicode-2")] {
            let encoded = encode_logical_path(path).unwrap();
            assert_eq!(decode_logical_path(&encoded).unwrap(), *path);
        }
        assert_ne!(
            encode_logical_path(&invalid).unwrap(),
            encode_logical_path(&reserved).unwrap()
        );
        assert!(decode_logical_path("~gpk-path-v1~2e").is_err());
    }

    #[test]
    fn checkpoint_and_metadata_serde_preserve_non_utf8_paths() {
        let source_path = PathBuf::from(os(b"source-\xff/file-\xfe"));
        let symlink_target = PathBuf::from(os(b"target-\xfd"));
        let scanned = glacierfs::packing::ScannedFile {
            source_path: source_path.clone(),
            content_id: Uuid::new_v4(),
            plaintext_sha256: [7; 32],
            original_size: 42,
            metadata: glacierfs::model::FileMetadata {
                mode: 0o644,
                uid: 0,
                gid: 0,
                modified_unix: 0,
                modified_nanos: 0,
                created_unix: None,
                symlink_target: Some(symlink_target.clone()),
                extended_attributes: Vec::new(),
            },
            xl_part: None,
        };
        let json = serde_json::to_string(&scanned).unwrap();
        let decoded: glacierfs::packing::ScannedFile = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.source_path, source_path);
        assert_eq!(
            decoded
                .metadata
                .symlink_target
                .unwrap()
                .as_os_str()
                .as_bytes(),
            symlink_target.as_os_str().as_bytes()
        );
        let binary = bincode::serde::encode_to_vec(&scanned, bincode::config::standard()).unwrap();
        let (decoded, _): (glacierfs::packing::ScannedFile, usize) =
            bincode::serde::decode_from_slice(&binary, bincode::config::standard()).unwrap();
        assert_eq!(decoded.source_path, source_path);
        assert_eq!(
            decoded
                .metadata
                .symlink_target
                .unwrap()
                .as_os_str()
                .as_bytes(),
            symlink_target.as_os_str().as_bytes()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn backup_restore_and_clean_recovery_preserve_unix_names_and_targets() {
        let root = TempDir::new().unwrap();
        let vault = Uuid::new_v4();
        let home = root.path().join("home");
        let mut config = Config::new(&home, vault);
        config.buckets.archive = "archive".into();
        config.buckets.cache = "cache".into();
        config.buckets.catalog = "catalog".into();
        config.cache.hot_cache_enabled = false;
        config.packing.target_pack_size = 64 * 1024;
        config.packing.max_pack_size = 1024 * 1024;
        config.packing.compression_frame_size = 64 * 1024;
        config.restore.poll_seconds = 0;
        fs::create_dir_all(&home).unwrap();
        let keys = Keyring::from_master(vault, [141; 32]);
        let catalog = Catalog::open(&home.join("catalog.db"), vault, &[142; 32]).unwrap();
        let storage = LocalStorage::open(root.path().join("objects")).unwrap();
        let source = root.path().join("source");
        fs::create_dir_all(&source).unwrap();
        let invalid_name = os(b"bad-\xff.bin");
        let reserved_name = OsString::from("~gpk-path-v1~literal");
        fs::write(source.join(&invalid_name), b"invalid bytes").unwrap();
        fs::write(source.join(&reserved_name), b"reserved prefix").unwrap();
        let link_name = os(b"link-\xfd");
        std::os::unix::fs::symlink(&invalid_name, source.join(&link_name)).unwrap();

        let profile = glacierfs::profile::profile_path(&source).unwrap();
        let profile_json = serde_json::to_string(&profile).unwrap();
        let decoded_profile: glacierfs::profile::WorkloadProfile =
            serde_json::from_str(&profile_json).unwrap();
        assert_eq!(decoded_profile.files.len(), 2);

        let dataset = catalog.create_dataset("byte-paths", None, None).unwrap();
        let backup = backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .unwrap();
        assert_eq!(backup.logical_files, 2);
        let snapshot = catalog.get_snapshot(backup.snapshot_id).unwrap();
        let namespace = catalog
            .list_namespace(snapshot.root_directory_id, 32)
            .unwrap();
        assert_eq!(namespace.len(), 3);
        assert!(namespace.iter().all(|entry| entry.path.is_ascii()));
        assert_eq!(
            namespace
                .iter()
                .filter(|entry| entry.kind == glacierfs::catalog::EntryKind::File)
                .count(),
            2
        );

        let restored = root.path().join("restored");
        restore_snapshot(
            &catalog,
            &storage,
            &keys,
            &config,
            backup.snapshot_id,
            &restored,
        )
        .await;
        assert_eq!(
            fs::read(restored.join(&invalid_name)).unwrap(),
            b"invalid bytes"
        );
        assert_eq!(
            fs::read(restored.join(&reserved_name)).unwrap(),
            b"reserved prefix"
        );
        assert_eq!(
            fs::read_link(restored.join(&link_name))
                .unwrap()
                .as_os_str()
                .as_bytes(),
            invalid_name.as_bytes()
        );

        let recovered = Catalog::in_memory(vault, &[143; 32]).unwrap();
        recover_latest_catalog(
            &recovered,
            &storage,
            &keys,
            &config.buckets.catalog,
            &config.buckets.catalog_prefix,
        )
        .await
        .unwrap();
        let clean = root.path().join("clean-restored");
        restore_snapshot(
            &recovered,
            &storage,
            &keys,
            &config,
            backup.snapshot_id,
            &clean,
        )
        .await;
        assert_eq!(
            fs::read(clean.join(&invalid_name)).unwrap(),
            b"invalid bytes"
        );
        assert_eq!(
            fs::read_link(clean.join(&link_name))
                .unwrap()
                .as_os_str()
                .as_bytes(),
            invalid_name.as_bytes()
        );
    }

    #[cfg(target_os = "linux")]
    async fn restore_snapshot(
        catalog: &Catalog,
        storage: &LocalStorage,
        keys: &Keyring,
        config: &Config,
        snapshot_id: Uuid,
        destination: &Path,
    ) {
        let plan = plan_restore(catalog, storage, snapshot_id, None)
            .await
            .unwrap();
        let options = RestoreOptions::from_config(
            &config.restore,
            config.encryption.scratch_directory.clone(),
        )
        .unwrap();
        execute_restore(catalog, storage, keys, &plan, destination, &options)
            .await
            .unwrap();
    }

    #[test]
    fn encoded_fuse_names_use_original_operating_system_bytes() {
        let entry = glacierfs::catalog::NamespaceEntry {
            path: encode_logical_path(&PathBuf::from(os(b"bad-\xff"))).unwrap(),
            kind: glacierfs::catalog::EntryKind::File,
            directory_id: None,
            file_id: Some([1; 32]),
            content_id: Some(Uuid::new_v4()),
            plaintext_sha256: Some([2; 32]),
            original_size: Some(0),
            metadata: glacierfs::model::FileMetadata {
                mode: 0o644,
                uid: 0,
                gid: 0,
                modified_unix: 0,
                modified_nanos: 0,
                created_unix: None,
                symlink_target: None,
                extended_attributes: Vec::new(),
            },
        };
        let namespace = glacierfs::fuse::SnapshotNamespace::new(vec![entry]);
        assert!(
            namespace
                .lookup(1, OsStr::from_bytes(b"bad-\xff"))
                .is_some()
        );
    }
}
