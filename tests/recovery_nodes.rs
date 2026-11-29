use glacierfs::catalog::{
    Catalog, DatasetRecord, DirectoryId, EntryKind, LogicalEntry, RecoveryDirectory,
    SnapshotRecord, SnapshotSpec, SnapshotStatus, content_id_for,
};
use glacierfs::model::{CATALOG_FORMAT_VERSION, Durability, FileMetadata};
use glacierfs::{Error, Result};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use uuid::Uuid;

const DB_KEY: [u8; 32] = [0x42; 32];

fn metadata(mode: u32) -> FileMetadata {
    FileMetadata {
        mode,
        uid: 123,
        gid: 456,
        modified_unix: 1_700_000_000,
        modified_nanos: 987,
        created_unix: Some(1_699_999_999),
        symlink_target: None,
        extended_attributes: vec![("user.test".into(), b"metadata".to_vec())],
    }
}

fn source_snapshot(retained: bool) -> (Catalog, DatasetRecord, SnapshotRecord, Uuid) {
    let vault = Uuid::new_v4();
    let catalog = Catalog::in_memory(vault, &DB_KEY).unwrap();
    let dataset_id = catalog.create_dataset("streaming", None, None).unwrap();
    let payload = b"nested streaming recovery payload";
    let digest: [u8; 32] = Sha256::digest(payload).into();
    let content_id = content_id_for(vault, &digest, payload.len() as u64);
    let mut link_metadata = metadata(0o777);
    link_metadata.symlink_target = Some(PathBuf::from("data.bin"));
    let entries = vec![
        LogicalEntry::directory("empty", metadata(0o755)),
        LogicalEntry::file(
            "nested/data.bin",
            metadata(0o640),
            digest,
            payload.len() as u64,
        ),
        LogicalEntry::symlink("nested/link", link_metadata),
    ];
    let snapshot_id = Uuid::new_v4();
    let prepared = catalog
        .prepare_snapshot_with_id(
            snapshot_id,
            &SnapshotSpec {
                dataset_id,
                parent_snapshot_id: None,
                created_unix: 1_700_000_100,
                format_version: CATALOG_FORMAT_VERSION,
            },
            &entries,
        )
        .unwrap();
    let mut snapshot = catalog.get_snapshot(snapshot_id).unwrap();
    snapshot.status = SnapshotStatus::Complete;
    snapshot.committed_unix = Some(1_700_000_200);
    snapshot.retained = retained;
    assert_eq!(prepared.root_directory_id, snapshot.root_directory_id);
    let dataset = catalog.get_dataset(dataset_id).unwrap();
    (catalog, dataset, snapshot, content_id)
}

fn recovery_nodes(catalog: &Catalog, root: DirectoryId) -> Result<Vec<RecoveryDirectory>> {
    catalog
        .recovery_directory_ids(root)?
        .into_iter()
        .map(|directory_id| catalog.recovery_directory(directory_id))
        .collect()
}

fn fresh_destination(dataset: &DatasetRecord) -> Catalog {
    let catalog = Catalog::in_memory(dataset.vault_id, &DB_KEY).unwrap();
    catalog.import_dataset(dataset).unwrap();
    catalog
}

#[test]
fn nested_nodes_and_non_retained_snapshot_round_trip() {
    let (source, dataset, snapshot, content_id) = source_snapshot(false);
    let ids = source
        .recovery_directory_ids(snapshot.root_directory_id)
        .unwrap();
    assert_eq!(ids.len(), 3, "root, nested, and explicit empty directory");

    let nested = source
        .lookup_path(snapshot.root_directory_id, "nested")
        .unwrap()
        .unwrap()
        .directory_id
        .unwrap();
    let empty = source
        .lookup_path(snapshot.root_directory_id, "empty")
        .unwrap()
        .unwrap()
        .directory_id
        .unwrap();
    let position = |id| ids.iter().position(|candidate| *candidate == id).unwrap();
    assert!(position(nested) < position(snapshot.root_directory_id));
    assert!(position(empty) < position(snapshot.root_directory_id));
    assert_eq!(
        ids.iter().collect::<std::collections::HashSet<_>>().len(),
        3
    );

    let nodes = recovery_nodes(&source, snapshot.root_directory_id).unwrap();
    let destination = fresh_destination(&dataset);
    for node in &nodes {
        Catalog::validate_recovery_directory(node).unwrap();
        // Exercise the public serde representation used by the streaming format.
        let encoded = serde_json::to_vec(node).unwrap();
        let decoded: RecoveryDirectory = serde_json::from_slice(&encoded).unwrap();
        destination.import_recovery_directory(&decoded).unwrap();
    }

    let missing = destination.import_recovered_snapshot(&snapshot).unwrap();
    assert_eq!(missing, vec![content_id]);
    let stored = destination.get_snapshot(snapshot.snapshot_id).unwrap();
    assert_eq!(stored, snapshot);
    assert_eq!(stored.root_directory_id, snapshot.root_directory_id);
    assert_eq!(stored.manifest_checksum, snapshot.manifest_checksum);
    assert_eq!(stored.committed_unix, Some(1_700_000_200));
    assert_eq!(stored.status, SnapshotStatus::Complete);
    assert!(!stored.retained);
    assert_eq!(
        destination.get_content(content_id).unwrap().durability,
        Durability::LocalOnly
    );

    let original_namespace = source
        .list_namespace(snapshot.root_directory_id, 16)
        .unwrap();
    let recovered_namespace = destination
        .list_namespace(snapshot.root_directory_id, 16)
        .unwrap();
    let identity = |entries: &[glacierfs::catalog::NamespaceEntry]| {
        entries
            .iter()
            .map(|entry| {
                (
                    entry.path.clone(),
                    entry.kind,
                    entry.directory_id,
                    entry.file_id,
                    entry.content_id,
                    entry.plaintext_sha256,
                    entry.original_size,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        identity(&original_namespace),
        identity(&recovered_namespace)
    );
    let link = destination
        .lookup_path(snapshot.root_directory_id, "nested/link")
        .unwrap()
        .unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(
        link.metadata.symlink_target,
        Some(PathBuf::from("data.bin"))
    );
    assert_eq!(
        link.metadata.extended_attributes,
        original_namespace
            .iter()
            .find(|entry| entry.path == "nested/link")
            .unwrap()
            .metadata
            .extended_attributes
    );
    destination.integrity_check().unwrap();

    // Replaying the same nodes and snapshot is idempotent.
    for node in &nodes {
        destination.import_recovery_directory(node).unwrap();
    }
    assert_eq!(
        destination.import_recovered_snapshot(&snapshot).unwrap(),
        missing
    );
    assert_eq!(
        destination
            .list_snapshots(dataset.dataset_id)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn tampered_nodes_and_unsafe_entries_are_rejected() {
    let (source, dataset, snapshot, _) = source_snapshot(false);
    let nodes = recovery_nodes(&source, snapshot.root_directory_id).unwrap();
    let file_node = nodes
        .iter()
        .find(|node| {
            node.entries
                .iter()
                .any(|entry| entry.kind == EntryKind::File)
        })
        .unwrap();
    let mut bad_file_id = file_node.clone();
    bad_file_id
        .entries
        .iter_mut()
        .find(|entry| entry.kind == EntryKind::File)
        .unwrap()
        .reference[0] ^= 0x80;
    assert!(Catalog::validate_recovery_directory(&bad_file_id).is_err());
    let destination = fresh_destination(&dataset);
    assert!(destination.import_recovery_directory(&bad_file_id).is_err());

    let root = nodes.last().unwrap();
    let mut bad_directory_id = root.clone();
    bad_directory_id.directory_id[0] ^= 0x40;
    assert!(Catalog::validate_recovery_directory(&bad_directory_id).is_err());

    let mut unsafe_name = root.clone();
    unsafe_name.entries[0].name = "../escape".into();
    assert!(matches!(
        Catalog::validate_recovery_directory(&unsafe_name),
        Err(Error::InvalidPath(_))
    ));

    let mut unsorted = root.clone();
    unsorted.entries.swap(0, 1);
    assert!(Catalog::validate_recovery_directory(&unsorted).is_err());

    let mut bad_content_fields = file_node.clone();
    bad_content_fields
        .entries
        .iter_mut()
        .find(|entry| entry.kind == EntryKind::File)
        .unwrap()
        .original_size = None;
    assert!(Catalog::validate_recovery_directory(&bad_content_fields).is_err());

    let mut bad_symlink = file_node.clone();
    bad_symlink
        .entries
        .iter_mut()
        .find(|entry| entry.kind == EntryKind::Symlink)
        .unwrap()
        .metadata
        .symlink_target = None;
    assert!(Catalog::validate_recovery_directory(&bad_symlink).is_err());
}

#[test]
fn children_are_required_before_parent_import() {
    let (source, dataset, snapshot, _) = source_snapshot(false);
    let nodes = recovery_nodes(&source, snapshot.root_directory_id).unwrap();
    let destination = fresh_destination(&dataset);
    let error = destination
        .import_recovery_directory(nodes.last().unwrap())
        .unwrap_err();
    assert!(matches!(error, Error::Integrity(_)), "got {error:?}");
    assert!(
        destination
            .recovery_directory_ids(snapshot.root_directory_id)
            .is_err()
    );
    for node in nodes {
        destination.import_recovery_directory(&node).unwrap();
    }
    assert_eq!(
        destination
            .recovery_directory_ids(snapshot.root_directory_id)
            .unwrap()
            .last(),
        Some(&snapshot.root_directory_id)
    );
}

#[test]
fn repeated_directory_objects_count_at_every_namespace_occurrence() {
    let vault = Uuid::new_v4();
    let source = Catalog::in_memory(vault, &DB_KEY).unwrap();
    let dataset_id = source.create_dataset("dag", None, None).unwrap();
    let digest: [u8; 32] = Sha256::digest(b"same subtree").into();
    let entries = vec![
        LogicalEntry::file("one/shared/data.bin", metadata(0o640), digest, 12),
        LogicalEntry::file("two/shared/data.bin", metadata(0o640), digest, 12),
    ];
    let snapshot_id = Uuid::new_v4();
    source
        .prepare_snapshot_with_id(
            snapshot_id,
            &SnapshotSpec {
                dataset_id,
                parent_snapshot_id: None,
                created_unix: 1_700_000_100,
                format_version: CATALOG_FORMAT_VERSION,
            },
            &entries,
        )
        .unwrap();
    let mut snapshot = source.get_snapshot(snapshot_id).unwrap();
    snapshot.status = SnapshotStatus::Complete;
    snapshot.committed_unix = Some(1_700_000_200);
    snapshot.retained = false;
    let ids = source
        .recovery_directory_ids(snapshot.root_directory_id)
        .unwrap();
    assert_eq!(ids.len(), 3, "identical directory objects are shared");
    assert_eq!(snapshot.entry_count, 6);

    let destination = fresh_destination(&source.get_dataset(dataset_id).unwrap());
    for node in recovery_nodes(&source, snapshot.root_directory_id).unwrap() {
        destination.import_recovery_directory(&node).unwrap();
    }
    destination.import_recovered_snapshot(&snapshot).unwrap();
    assert_eq!(
        destination
            .list_namespace(snapshot.root_directory_id, 16)
            .unwrap()
            .len(),
        6
    );
}

#[test]
fn retained_snapshot_with_missing_content_is_not_inserted() {
    let (source, dataset, snapshot, content_id) = source_snapshot(true);
    let destination = fresh_destination(&dataset);
    for node in recovery_nodes(&source, snapshot.root_directory_id).unwrap() {
        destination.import_recovery_directory(&node).unwrap();
    }
    let error = destination
        .import_recovered_snapshot(&snapshot)
        .unwrap_err();
    assert!(matches!(error, Error::NotArchived(_)), "got {error:?}");
    assert!(error.to_string().contains(&content_id.to_string()));
    assert!(destination.get_snapshot(snapshot.snapshot_id).is_err());

    let mut bad_counts = snapshot.clone();
    bad_counts.retained = false;
    bad_counts.entry_count += 1;
    assert!(matches!(
        destination.import_recovered_snapshot(&bad_counts),
        Err(Error::Integrity(_))
    ));
    assert!(destination.get_snapshot(snapshot.snapshot_id).is_err());
}
