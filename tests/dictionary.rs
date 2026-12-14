use glacierfs::catalog::Catalog;
use glacierfs::config::Config;
use glacierfs::keys::Keyring;
use glacierfs::model::{CompressionAlgorithm, FileMetadata};
use glacierfs::pack::{
    PackBuildInput, build_pack, build_pack_with_dictionary, extract_record, extract_record_range,
    extract_record_range_with_dictionary, read_index, scan_index, verify_pack,
};
use glacierfs::storage::LocalStorage;
use sha2::{Digest, Sha256};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn metadata() -> FileMetadata {
    FileMetadata {
        mode: 0o644,
        uid: 0,
        gid: 0,
        modified_unix: 0,
        modified_nanos: 0,
        created_unix: None,
        symlink_target: None,
        extended_attributes: vec![],
    }
}

fn input(root: &TempDir, name: &str, data: &[u8]) -> PackBuildInput {
    let path = root.path().join(name);
    fs::write(&path, data).unwrap();
    PackBuildInput {
        source_path: path,
        content_id: Uuid::new_v4(),
        plaintext_sha256: Sha256::digest(data).into(),
        original_size: data.len() as u64,
        metadata: metadata(),
        xl_part: None,
    }
}

fn similar_payloads() -> Vec<Vec<u8>> {
    let shared = b"common-prefix/common-text/record-number=1234567890;".repeat(4000);
    (0..3)
        .map(|index| {
            let mut data = shared.clone();
            data.extend_from_slice(format!("unique-tail-{index}").as_bytes());
            data
        })
        .collect()
}

#[test]
fn same_pack_dictionary_saves_space_and_round_trips() {
    let root = TempDir::new().unwrap();
    let keys = Keyring::from_master(Uuid::new_v4(), [31; 32]);
    let payloads = similar_payloads();
    let inputs: Vec<_> = payloads
        .iter()
        .enumerate()
        .map(|(index, data)| input(&root, &format!("similar-{index}.json"), data))
        .collect();
    let path = root.path().join("dictionary.gpk");
    let built = build_pack_with_dictionary(&path, &inputs, &keys, 3, 64 * 1024, true).unwrap();
    let dependent: Vec<_> = built
        .index
        .records
        .iter()
        .filter(|record| record.compression_algorithm == CompressionAlgorithm::ZstdDictionary)
        .collect();
    assert!(!dependent.is_empty());
    let base_id = built.index.records[0].record_id;
    assert!(
        dependent
            .iter()
            .all(|record| record.dictionary_record_id == Some(base_id))
    );
    let ordinary_path = root.path().join("ordinary.gpk");
    let ordinary = build_pack(&ordinary_path, &inputs, &keys, 3, 64 * 1024).unwrap();
    assert!(built.file_size < ordinary.file_size);

    assert_eq!(verify_pack(&path, &keys).unwrap(), built.index);
    assert_eq!(read_index(&path, &keys).unwrap(), built.index);
    assert_eq!(scan_index(&path).unwrap(), built.index);
    for (index, record) in built.index.records.iter().enumerate() {
        let output = root.path().join(format!("out-{index}"));
        extract_record(&path, &keys, record, &output).unwrap();
        assert_eq!(fs::read(output).unwrap(), payloads[index]);
    }
}

#[test]
fn dependent_range_requires_the_verified_base_dictionary() {
    let root = TempDir::new().unwrap();
    let keys = Keyring::from_master(Uuid::new_v4(), [32; 32]);
    let payloads = similar_payloads();
    let inputs: Vec<_> = payloads
        .iter()
        .enumerate()
        .map(|(index, data)| input(&root, &format!("range-{index}.json"), data))
        .collect();
    let path = root.path().join("range.gpk");
    let built = build_pack_with_dictionary(&path, &inputs, &keys, 3, 64 * 1024, true).unwrap();
    let base = &built.index.records[0];
    let base_plaintext = root.path().join("base-plaintext");
    extract_record(&path, &keys, base, &base_plaintext).unwrap();
    let dictionary = glacierfs::restore::read_dictionary_tail(&base_plaintext).unwrap();
    let dependent = built
        .index
        .records
        .iter()
        .find(|record| record.dictionary_record_id.is_some())
        .unwrap();
    let raw = fs::read(&path).unwrap();
    let start = dependent.record_offset as usize;
    let end = start + dependent.record_length as usize;
    let range = root.path().join("dependent.record");
    fs::write(&range, &raw[start..end]).unwrap();
    let mut local = dependent.clone();
    local.record_offset = 0;
    assert!(
        extract_record_range(&range, &keys, &local, &root.path().join("missing-dict")).is_err()
    );
    let output = root.path().join("range-output");
    extract_record_range_with_dictionary(&range, &keys, &local, &output, &dictionary).unwrap();
    let position = built
        .index
        .records
        .iter()
        .position(|record| record.record_id == dependent.record_id)
        .unwrap();
    assert_eq!(fs::read(&output).unwrap(), payloads[position]);
    let wrong_output = root.path().join("wrong-dict");
    assert!(
        extract_record_range_with_dictionary(&range, &keys, &local, &wrong_output, b"wrong")
            .is_err()
    );
}

#[tokio::test]
async fn backup_restore_downloads_dictionary_dependencies() {
    let root = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let home = root.path().join("home");
    let mut config = Config::new(&home, vault);
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.packing.target_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.packing.dictionary_enabled = true;
    fs::create_dir_all(&home).unwrap();
    let keys = Keyring::from_master(vault, [33; 32]);
    let catalog = Catalog::open(&home.join("catalog.db"), vault, &[34; 32]).unwrap();
    let storage = LocalStorage::open(root.path().join("objects")).unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let payloads = similar_payloads();
    for (index, data) in payloads.iter().enumerate() {
        fs::write(source.join(format!("file-{index}.json")), data).unwrap();
    }
    let dataset = catalog.create_dataset("dictionary", None, None).unwrap();
    let backup =
        glacierfs::backup::backup_path(&catalog, &keys, &storage, &config, dataset, &source)
            .await
            .unwrap();
    assert!(backup.dictionary_compressed_files > 0);
    let pack = catalog.list_packs().unwrap().remove(0);
    assert!(
        catalog
            .list_pack_records(pack.pack_id)
            .unwrap()
            .iter()
            .any(|record| record.dictionary_record_id.is_some())
    );

    let plan = glacierfs::restore::plan_restore(&catalog, &storage, backup.snapshot_id, None)
        .await
        .unwrap();
    assert!(!plan.packs[0].dictionary_records.is_empty());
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
    for (index, data) in payloads.iter().enumerate() {
        assert_eq!(
            fs::read(root.path().join(format!("restored/file-{index}.json"))).unwrap(),
            *data
        );
    }

    let dependent_file = plan
        .files
        .iter()
        .find(|file| {
            plan.packs[0]
                .records
                .iter()
                .find(|record| record.record_id == file.location.record_id)
                .is_some_and(|record| record.dictionary_record_id.is_some())
        })
        .unwrap();
    let dependent_record = plan.packs[0]
        .records
        .iter()
        .find(|record| record.record_id == dependent_file.location.record_id)
        .unwrap();
    let dictionary_id = dependent_record.dictionary_record_id.unwrap();
    let selected_plan = glacierfs::restore::plan_restore(
        &catalog,
        &storage,
        backup.snapshot_id,
        Some(&dependent_file.entry.path),
    )
    .await
    .unwrap();
    let selected_pack = &selected_plan.packs[0];
    assert_eq!(selected_plan.files.len(), 1);
    assert!(
        selected_pack
            .records
            .iter()
            .all(|record| record.record_id != dictionary_id)
    );
    assert!(
        selected_pack
            .dictionary_records
            .iter()
            .any(|record| record.record_id == dictionary_id)
    );
    let selected_destination = root.path().join("selectively-restored");
    glacierfs::restore::execute_restore(
        &catalog,
        &storage,
        &keys,
        &selected_plan,
        &selected_destination,
        &options,
    )
    .await
    .unwrap();
    assert_eq!(
        fs::read(selected_destination.join(&dependent_file.entry.path)).unwrap(),
        fs::read(source.join(&dependent_file.entry.path)).unwrap()
    );
}
