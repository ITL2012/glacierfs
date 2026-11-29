use glacierfs::capsule::{CapsuleCompression, CapsuleSpec, open_capsule, seal_capsule};
use glacierfs::catalog::{EntryKind, NamespaceEntry};
use glacierfs::keys::Keyring;
use glacierfs::model::{FileMetadata, ProtectionMode, StorageClass};
use glacierfs::pack::{DEFAULT_FRAME_SIZE, PackBuildInput, build_pack};
use glacierfs::storage::ObjectRef;
use sha2::{Digest, Sha256};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

fn metadata() -> FileMetadata {
    FileMetadata {
        mode: 0o640,
        uid: 10,
        gid: 20,
        modified_unix: 123,
        modified_nanos: 456,
        created_unix: None,
        symlink_target: None,
        extended_attributes: vec![],
    }
}

fn fixture() -> (TempDir, Keyring, glacierfs::pack::BuiltPack, CapsuleSpec) {
    let dir = TempDir::new().unwrap();
    let keys = Keyring::from_master(Uuid::new_v4(), [42; 32]);
    let data = b"capsule payload capsule payload capsule payload".repeat(100);
    let source = dir.path().join("source");
    fs::write(&source, &data).unwrap();
    let content_id = Uuid::new_v4();
    let digest = Sha256::digest(&data).into();
    let built = build_pack(
        &dir.path().join("pack.gpk"),
        &[PackBuildInput {
            source_path: source,
            content_id,
            plaintext_sha256: digest,
            original_size: data.len() as u64,
            metadata: metadata(),
            xl_part: None,
        }],
        &keys,
        3,
        DEFAULT_FRAME_SIZE,
    )
    .unwrap();
    let spec = CapsuleSpec {
        capsule_id: Uuid::new_v4(),
        object: ObjectRef::new("archive", "packs/opaque.gpk"),
        storage_class: StorageClass::GlacierDeepArchive,
        protection_mode: ProtectionMode::Protected,
        pack_file_size: built.file_size,
        pack_checksum: built.full_pack_checksum,
        aliases: vec![NamespaceEntry {
            path: "private/documents/report.txt".into(),
            kind: EntryKind::File,
            directory_id: None,
            file_id: Some([9; 32]),
            content_id: Some(content_id),
            plaintext_sha256: Some(digest),
            original_size: Some(data.len() as u64),
            metadata: metadata(),
        }],
        replicas: vec![],
    };
    (dir, keys, built, spec)
}

#[test]
fn compressed_capsule_round_trip_contains_private_aliases() {
    let (_dir, keys, built, spec) = fixture();
    let sealed = seal_capsule(&built.index, &spec, &keys, 3).unwrap();
    assert_eq!(sealed.compression, CapsuleCompression::Zstd);
    assert!(sealed.bytes.len() < sealed.plaintext_size as usize);
    assert!(!String::from_utf8_lossy(&sealed.bytes).contains("private/documents"));
    let opened = open_capsule(&sealed.bytes, &keys).unwrap();
    assert_eq!(opened.pack_id, built.index.pack_id);
    assert_eq!(opened.records, built.index.records);
    assert_eq!(opened.aliases[0].path, "private/documents/report.txt");
}

#[test]
fn wrong_key_tampering_and_truncation_are_rejected() {
    let (_dir, keys, built, spec) = fixture();
    let sealed = seal_capsule(&built.index, &spec, &keys, 3).unwrap();
    let wrong = Keyring::from_master(keys.vault_id(), [43; 32]);
    assert!(open_capsule(&sealed.bytes, &wrong).is_err());
    for index in [0, 10, 20, sealed.bytes.len() - 1] {
        let mut damaged = sealed.bytes.clone();
        damaged[index] ^= 0x80;
        assert!(
            open_capsule(&damaged, &keys).is_err(),
            "mutation {index} accepted"
        );
    }
    assert!(open_capsule(&sealed.bytes[..sealed.bytes.len() - 1], &keys).is_err());
}

#[test]
fn aliases_cannot_reference_another_pack() {
    let (_dir, keys, built, mut spec) = fixture();
    spec.aliases[0].content_id = Some(Uuid::new_v4());
    assert!(seal_capsule(&built.index, &spec, &keys, 3).is_err());
}

#[test]
fn malformed_decompressed_size_is_rejected() {
    let (_dir, keys, built, spec) = fixture();
    let sealed = seal_capsule(&built.index, &spec, &keys, 3).unwrap();
    let mut damaged = sealed.bytes;
    damaged[60..68].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(open_capsule(&damaged, &keys).is_err());
}
