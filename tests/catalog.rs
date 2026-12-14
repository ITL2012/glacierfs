//! Integration tests for the SQLCipher local catalog and COW snapshot namespace.

use glacierfs::catalog::{
    Catalog, EntryKind, LogicalEntry, PackInsert, PackState, SnapshotSpec, SnapshotStatus,
    content_id_for, validate_logical_path,
};
use glacierfs::keys::Keyring;
use glacierfs::model::{FileMetadata, ProtectionMode, StorageClass};
use glacierfs::pack::{DEFAULT_FRAME_SIZE, PackBuildInput, build_pack};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use uuid::Uuid;

const DB_KEY: [u8; 32] = [7_u8; 32];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn metadata() -> FileMetadata {
    FileMetadata {
        mode: 0o644,
        uid: 0,
        gid: 0,
        modified_unix: 0,
        modified_nanos: 0,
        created_unix: None,
        symlink_target: None,
        extended_attributes: Vec::new(),
    }
}

fn dir_metadata() -> FileMetadata {
    FileMetadata {
        mode: 0o755,
        ..metadata()
    }
}

fn symlink_metadata(target: &str) -> FileMetadata {
    FileMetadata {
        mode: 0o777,
        symlink_target: Some(PathBuf::from(target)),
        ..metadata()
    }
}

fn keyring(vault: Uuid, seed: u8) -> Keyring {
    Keyring::from_master(vault, [seed; 32])
}

fn open_catalog(dir: &Path, vault: Uuid) -> Catalog {
    Catalog::open(&dir.join("catalog.db"), vault, &DB_KEY).expect("catalog should open")
}

struct ContentSpec {
    content_id: Uuid,
    sha: [u8; 32],
    data: Vec<u8>,
}

fn content(vault: Uuid, data: &[u8]) -> ContentSpec {
    let sha = sha256(data);
    ContentSpec {
        content_id: content_id_for(vault, &sha, data.len() as u64),
        sha,
        data: data.to_vec(),
    }
}

/// Build a real GPK pack for `contents`, then record it in the catalog.
fn build_and_insert(
    catalog: &Catalog,
    dir: &Path,
    keys: &Keyring,
    contents: &[ContentSpec],
    name: &str,
    state: PackState,
) -> Uuid {
    let mut inputs = Vec::new();
    for (index, item) in contents.iter().enumerate() {
        let source = dir.join(format!("{name}-{index}.bin"));
        fs::write(&source, &item.data).unwrap();
        inputs.push(PackBuildInput {
            source_path: source,
            content_id: item.content_id,
            plaintext_sha256: item.sha,
            original_size: item.data.len() as u64,
            metadata: metadata(),
            xl_part: None,
        });
    }
    let pack_path = dir.join(format!("{name}.gpk"));
    let built = build_pack(&pack_path, &inputs, keys, 3, DEFAULT_FRAME_SIZE).expect("pack builds");
    let mut insert = PackInsert::verified(
        "archive-bucket",
        format!("packs/{name}.gpk"),
        StorageClass::GlacierDeepArchive,
        ProtectionMode::Protected,
    );
    insert.state = state;
    catalog
        .insert_pack(&built.index, &insert)
        .expect("pack insert");
    built.index.pack_id
}

fn file_entry(path: &str, spec: &ContentSpec) -> LogicalEntry {
    LogicalEntry::file(path, metadata(), spec.sha, spec.data.len() as u64)
}

fn namespace_page_fixture(dir: &Path) -> (Catalog, [u8; 32]) {
    let vault = Uuid::new_v4();
    let catalog = open_catalog(dir, vault);
    let dataset = catalog.create_dataset("paged", None, None).unwrap();
    let payload = content(vault, b"paged namespace payload");
    let mut alpha_metadata = dir_metadata();
    alpha_metadata.modified_unix = 1_234;
    alpha_metadata.extended_attributes = vec![("user.preserved".into(), vec![0, 0xff])];
    let prepared = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[
                LogicalEntry::directory("alpha", alpha_metadata),
                file_entry("alpha/a.txt", &payload),
                LogicalEntry::directory("alpha/nested", dir_metadata()),
                file_entry("alpha/nested/b.txt", &payload),
                file_entry("alpha/nested/c.txt", &payload),
                file_entry("alpha/z-é.txt", &payload),
                LogicalEntry::directory("beta", dir_metadata()),
                file_entry("beta/a.txt", &payload),
                file_entry("middle.txt", &payload),
                file_entry("zeta.txt", &payload),
            ],
        )
        .unwrap();
    (catalog, prepared.root_directory_id)
}

// ---------------------------------------------------------------------------
// Database open and key handling
// ---------------------------------------------------------------------------

#[test]
fn wrong_database_key_is_rejected_and_right_key_reopens() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    {
        let catalog = open_catalog(tmp.path(), vault);
        catalog.create_dataset("first", None, None).unwrap();
    }
    let error = Catalog::open(&tmp.path().join("catalog.db"), vault, &[0xAB; 32]).unwrap_err();
    assert!(
        matches!(error, glacierfs::Error::Authentication),
        "wrong key should be an authentication failure, got {error:?}"
    );

    // The on-disk database must be SQLCipher-encrypted, not plaintext SQLite:
    // it cannot begin with the standard SQLite file magic.
    let bytes = fs::read(tmp.path().join("catalog.db")).unwrap();
    assert!(bytes.len() >= 16);
    assert_ne!(&bytes[..16], b"SQLite format 3\0");

    let catalog = open_catalog(tmp.path(), vault);
    assert_eq!(catalog.list_datasets().unwrap().len(), 1);
}

#[test]
fn in_memory_catalog_round_trips() {
    let vault = Uuid::new_v4();
    let catalog = Catalog::in_memory(vault, &DB_KEY).unwrap();
    let dataset = catalog.create_dataset("mem", None, None).unwrap();
    assert_eq!(catalog.get_dataset(dataset).unwrap().name, "mem");
    assert!(catalog.integrity_check().is_ok());
}

// ---------------------------------------------------------------------------
// Whole-file deduplication
// ---------------------------------------------------------------------------

#[test]
fn three_aliases_share_one_physical_location() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 5);
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("docs", None, None).unwrap();

    let data = b"the very same bytes".to_vec();
    let shared = content(vault, &data);
    let entries = vec![
        file_entry("alpha.txt", &shared),
        file_entry("nested/beta.txt", &shared),
        file_entry("nested/deep/gamma.txt", &shared),
    ];

    let prepared = catalog
        .prepare_snapshot(&SnapshotSpec::new(dataset), &entries)
        .unwrap();
    assert_eq!(
        prepared.required_contents.len(),
        1,
        "three aliases must require exactly one distinct content"
    );
    let content_id = prepared.required_contents[0].content_id;
    assert_eq!(content_id, shared.content_id);

    // Before archiving, nothing is findable as archived.
    assert!(
        catalog
            .find_archived_content(&shared.sha, data.len() as u64)
            .unwrap()
            .is_none()
    );

    let pack = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id,
            sha: shared.sha,
            data: data.clone(),
        }],
        "shared",
        PackState::Verified,
    );

    let snapshot = catalog.complete_snapshot(prepared.snapshot_id).unwrap();
    assert_eq!(snapshot.status, SnapshotStatus::Complete);

    let found = catalog
        .find_archived_content(&shared.sha, data.len() as u64)
        .unwrap()
        .expect("content is archived");
    assert_eq!(found.content_id, content_id);
    assert_eq!(
        found.durability,
        glacierfs::model::Durability::ArchivedAndVerified
    );
    let location = found.location.expect("archive location");
    assert_eq!(location.pack_id, pack);
    assert!(location.record_length > 0);

    // The pack physically holds one record; the namespace holds three aliases.
    assert_eq!(catalog.list_pack_contents(pack).unwrap().len(), 1);
    assert_eq!(catalog.list_pack_records(pack).unwrap().len(), 1);

    let namespace = catalog
        .list_namespace(prepared.root_directory_id, 16)
        .unwrap();
    let files: Vec<_> = namespace
        .iter()
        .filter(|entry| entry.kind == EntryKind::File)
        .collect();
    assert_eq!(files.len(), 3);
    for entry in &files {
        assert_eq!(entry.content_id, Some(content_id));
    }
    assert_eq!(
        catalog.required_pack_ids(snapshot.snapshot_id).unwrap(),
        vec![pack]
    );
}

// ---------------------------------------------------------------------------
// Modification, rename, deletion
// ---------------------------------------------------------------------------

#[test]
fn modification_creates_a_new_pack_and_the_old_snapshot_remains() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 11);
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("src", None, None).unwrap();

    let original = content(vault, b"version one");
    let first = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[file_entry("file.txt", &original)],
        )
        .unwrap();
    let pack_one = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: original.content_id,
            sha: original.sha,
            data: original.data.clone(),
        }],
        "v1",
        PackState::Verified,
    );
    let snapshot_one = catalog.complete_snapshot(first.snapshot_id).unwrap();

    let modified = content(vault, b"version two, longer");
    let second = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[file_entry("file.txt", &modified)],
        )
        .unwrap();
    // A modification requires a new content and a new pack.
    assert_eq!(second.required_contents.len(), 1);
    assert_eq!(second.required_contents[0].content_id, modified.content_id);
    let pack_two = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: modified.content_id,
            sha: modified.sha,
            data: modified.data.clone(),
        }],
        "v2",
        PackState::Verified,
    );
    let snapshot_two = catalog.complete_snapshot(second.snapshot_id).unwrap();

    assert_ne!(pack_one, pack_two);
    assert_ne!(
        snapshot_one.root_directory_id,
        snapshot_two.root_directory_id
    );

    // The old snapshot is untouched and still points at the old pack.
    let reloaded = catalog.get_snapshot(snapshot_one.snapshot_id).unwrap();
    assert_eq!(reloaded.status, SnapshotStatus::Complete);
    assert_eq!(reloaded.root_directory_id, snapshot_one.root_directory_id);
    assert_eq!(
        catalog.required_pack_ids(snapshot_one.snapshot_id).unwrap(),
        vec![pack_one]
    );
    assert_eq!(
        catalog.required_pack_ids(snapshot_two.snapshot_id).unwrap(),
        vec![pack_two]
    );

    // Both contents remain archived.
    assert!(
        catalog
            .find_archived_content(&original.sha, original.data.len() as u64)
            .unwrap()
            .is_some()
    );
    assert!(
        catalog
            .find_archived_content(&modified.sha, modified.data.len() as u64)
            .unwrap()
            .is_some()
    );
}

#[test]
fn rename_reuses_content_and_leaves_unchanged_directories_identical() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 13);
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("tree", None, None).unwrap();

    let a_content = content(vault, b"content A");
    let b_content = content(vault, b"content B");

    let first_entries = vec![
        LogicalEntry::directory("a", dir_metadata()),
        LogicalEntry::directory("b", dir_metadata()),
        file_entry("a/x.txt", &a_content),
        file_entry("b/y.txt", &b_content),
    ];
    let first = catalog
        .prepare_snapshot(&SnapshotSpec::new(dataset), &first_entries)
        .unwrap();
    build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[
            ContentSpec {
                content_id: a_content.content_id,
                sha: a_content.sha,
                data: a_content.data.clone(),
            },
            ContentSpec {
                content_id: b_content.content_id,
                sha: b_content.sha,
                data: b_content.data.clone(),
            },
        ],
        "tree-v1",
        PackState::Verified,
    );
    let snapshot_one = catalog.complete_snapshot(first.snapshot_id).unwrap();

    // Rename a/x.txt -> a/z.txt; b is untouched.
    let second_entries = vec![
        LogicalEntry::directory("a", dir_metadata()),
        LogicalEntry::directory("b", dir_metadata()),
        file_entry("a/z.txt", &a_content),
        file_entry("b/y.txt", &b_content),
    ];
    let second = catalog
        .prepare_snapshot(&SnapshotSpec::new(dataset), &second_entries)
        .unwrap();
    assert!(
        second.required_contents.is_empty(),
        "a rename must not require any new content"
    );
    let snapshot_two = catalog.complete_snapshot(second.snapshot_id).unwrap();

    // The root changed (a new name in directory a) but directory b is identical.
    assert_ne!(
        snapshot_one.root_directory_id,
        snapshot_two.root_directory_id
    );
    let b_one = catalog
        .lookup_path(snapshot_one.root_directory_id, "b")
        .unwrap()
        .unwrap();
    let b_two = catalog
        .lookup_path(snapshot_two.root_directory_id, "b")
        .unwrap()
        .unwrap();
    assert_eq!(
        b_one.directory_id, b_two.directory_id,
        "unchanged directory nodes must be reused"
    );
    let a_one = catalog
        .lookup_path(snapshot_one.root_directory_id, "a")
        .unwrap()
        .unwrap();
    let a_two = catalog
        .lookup_path(snapshot_two.root_directory_id, "a")
        .unwrap()
        .unwrap();
    assert_ne!(a_one.directory_id, a_two.directory_id);

    // The reused content points at the same single physical location.
    assert_eq!(
        catalog
            .find_archived_content(&a_content.sha, a_content.data.len() as u64)
            .unwrap()
            .unwrap()
            .content_id,
        a_content.content_id
    );
    assert_eq!(catalog.all_pack_ids().unwrap().len(), 1);
}

#[test]
fn deletion_does_not_delete_content() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 17);
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("shrinking", None, None).unwrap();

    let doomed = content(vault, b"to be removed from the namespace");
    let first = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[file_entry("doomed.txt", &doomed)],
        )
        .unwrap();
    let pack = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: doomed.content_id,
            sha: doomed.sha,
            data: doomed.data.clone(),
        }],
        "doomed",
        PackState::Verified,
    );
    catalog.complete_snapshot(first.snapshot_id).unwrap();

    // A second snapshot without the file completes with no new work.
    let second = catalog
        .prepare_snapshot(&SnapshotSpec::new(dataset), &[])
        .unwrap();
    assert!(second.required_contents.is_empty());
    catalog.complete_snapshot(second.snapshot_id).unwrap();

    // The content and its pack are still present and archived.
    let record = catalog
        .find_archived_content(&doomed.sha, doomed.data.len() as u64)
        .unwrap()
        .expect("content survives deletion from the namespace");
    assert_eq!(record.content_id, doomed.content_id);
    assert_eq!(record.location.unwrap().pack_id, pack);
    assert!(catalog.get_pack(pack).is_ok());
}

// ---------------------------------------------------------------------------
// Special entries and path validation
// ---------------------------------------------------------------------------

#[test]
fn empty_directories_and_symlinks_are_supported() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("specials", None, None).unwrap();

    let entries = vec![
        LogicalEntry::directory("empty", dir_metadata()),
        LogicalEntry::symlink("link", symlink_metadata("empty")),
    ];
    // No file contents: the snapshot needs no packs at all.
    let prepared = catalog
        .prepare_snapshot(&SnapshotSpec::new(dataset), &entries)
        .unwrap();
    assert!(prepared.required_contents.is_empty());
    let snapshot = catalog.complete_snapshot(prepared.snapshot_id).unwrap();
    assert_eq!(snapshot.status, SnapshotStatus::Complete);
    assert_eq!(snapshot.entry_count, 2);
    assert_eq!(snapshot.file_count, 1);

    let empty = catalog
        .lookup_path(prepared.root_directory_id, "empty")
        .unwrap()
        .unwrap();
    assert_eq!(empty.kind, EntryKind::Directory);
    assert!(empty.directory_id.is_some());

    let link = catalog
        .lookup_path(prepared.root_directory_id, "link")
        .unwrap()
        .unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.metadata.symlink_target, Some(PathBuf::from("empty")));

    let namespace = catalog
        .list_namespace(prepared.root_directory_id, 8)
        .unwrap();
    assert_eq!(namespace.len(), 2);
}

#[test]
fn invalid_and_colliding_paths_are_rejected() {
    let vault = Uuid::new_v4();
    let catalog = Catalog::in_memory(vault, &DB_KEY).unwrap();
    let dataset = catalog.create_dataset("paths", None, None).unwrap();
    let content_a = content(vault, b"payload");

    let rejects = |entries: Vec<LogicalEntry>| {
        let error = catalog
            .prepare_snapshot(&SnapshotSpec::new(dataset), &entries)
            .unwrap_err();
        assert!(
            matches!(error, glacierfs::Error::InvalidPath(_)),
            "expected InvalidPath, got {error:?}"
        );
    };

    rejects(vec![file_entry("/absolute/path", &content_a)]);
    rejects(vec![file_entry("a/../escape", &content_a)]);
    rejects(vec![file_entry("a//double", &content_a)]);
    rejects(vec![file_entry("trailing/", &content_a)]);
    rejects(vec![file_entry(".", &content_a)]);
    rejects(vec![
        file_entry("dup.txt", &content_a),
        file_entry("dup.txt", &content_a),
    ]);
    // A path cannot be both a file and a directory prefix.
    rejects(vec![
        file_entry("collide", &content_a),
        file_entry("collide/child", &content_a),
    ]);

    let deep = (0..(glacierfs::catalog::MAX_PATH_DEPTH + 1))
        .map(|index| format!("level{index}"))
        .collect::<Vec<_>>()
        .join("/");
    rejects(vec![file_entry(&deep, &content_a)]);

    // Direct validation is exposed as well.
    assert!(validate_logical_path("ok/fine.txt").is_ok());
    assert!(validate_logical_path("..").is_err());
    assert!(validate_logical_path("/root").is_err());
}

// ---------------------------------------------------------------------------
// Snapshot completion and reachability
// ---------------------------------------------------------------------------

#[test]
fn incomplete_pack_cannot_complete_a_snapshot() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 19);
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("pending", None, None).unwrap();

    let payload = content(vault, b"needs a verified pack");
    let prepared = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[file_entry("payload.bin", &payload)],
        )
        .unwrap();
    assert_eq!(prepared.required_contents.len(), 1);

    // No pack at all yet.
    let error = catalog.complete_snapshot(prepared.snapshot_id).unwrap_err();
    assert!(
        matches!(error, glacierfs::Error::NotArchived(_)),
        "expected NotArchived, got {error:?}"
    );

    // A pending (unverified) pack is recorded but is not enough.
    let pack = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: payload.content_id,
            sha: payload.sha,
            data: payload.data.clone(),
        }],
        "pending",
        PackState::Pending,
    );
    assert_eq!(catalog.get_pack(pack).unwrap().state, PackState::Pending);
    assert!(catalog.complete_snapshot(prepared.snapshot_id).is_err());

    // Only verification completes the snapshot.
    catalog.mark_pack_verified(pack).unwrap();
    let snapshot = catalog.complete_snapshot(prepared.snapshot_id).unwrap();
    assert_eq!(snapshot.status, SnapshotStatus::Complete);
    assert!(snapshot.committed_unix.is_some());
}

#[test]
fn required_packs_are_reachable_from_snapshots() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 23);
    let catalog = open_catalog(tmp.path(), vault);

    let dataset_a = catalog.create_dataset("a", None, None).unwrap();
    let dataset_b = catalog.create_dataset("b", None, None).unwrap();

    let content_a = content(vault, b"dataset A payload");
    let content_b = content(vault, b"dataset B payload");

    let prepared_a = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset_a),
            &[file_entry("a.dat", &content_a)],
        )
        .unwrap();
    let pack_a = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: content_a.content_id,
            sha: content_a.sha,
            data: content_a.data.clone(),
        }],
        "pack-a",
        PackState::Verified,
    );
    let snapshot_a = catalog.complete_snapshot(prepared_a.snapshot_id).unwrap();

    let prepared_b = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset_b),
            &[file_entry("b.dat", &content_b)],
        )
        .unwrap();
    let pack_b = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: content_b.content_id,
            sha: content_b.sha,
            data: content_b.data.clone(),
        }],
        "pack-b",
        PackState::Verified,
    );
    let snapshot_b = catalog.complete_snapshot(prepared_b.snapshot_id).unwrap();

    assert_eq!(
        catalog.required_pack_ids(snapshot_a.snapshot_id).unwrap(),
        vec![pack_a]
    );
    assert_eq!(
        catalog.required_pack_ids(snapshot_b.snapshot_id).unwrap(),
        vec![pack_b]
    );
    let mut all = catalog.required_pack_ids_all_retained().unwrap();
    all.sort();
    let mut expected = vec![pack_a, pack_b];
    expected.sort();
    assert_eq!(all, expected);

    // Walking the namespace recovers the same content set.
    let contents = catalog
        .snapshot_content_ids(snapshot_a.root_directory_id)
        .unwrap();
    assert_eq!(contents.len(), 1);
    assert!(contents.contains(&content_a.content_id));

    // Listing helpers agree.
    assert_eq!(
        catalog.latest_snapshot(dataset_a).unwrap(),
        Some(snapshot_a.snapshot_id)
    );
    assert_eq!(catalog.list_snapshots(dataset_a).unwrap().len(), 1);
    assert_eq!(catalog.list_retained_snapshots().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// Persistence and GC
// ---------------------------------------------------------------------------

#[test]
fn state_persists_across_reopen() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 29);

    let (dataset, snapshot_id, pack, content_id, sha) = {
        let catalog = open_catalog(tmp.path(), vault);
        let dataset = catalog
            .create_dataset("persisted", Some("/src"), Some("note"))
            .unwrap();
        let payload = content(vault, b"persist me");
        let prepared = catalog
            .prepare_snapshot(
                &SnapshotSpec::new(dataset),
                &[file_entry("keep.txt", &payload)],
            )
            .unwrap();
        let pack = build_and_insert(
            &catalog,
            tmp.path(),
            &keys,
            &[ContentSpec {
                content_id: payload.content_id,
                sha: payload.sha,
                data: payload.data.clone(),
            }],
            "persisted",
            PackState::Verified,
        );
        let snapshot = catalog.complete_snapshot(prepared.snapshot_id).unwrap();
        (
            dataset,
            snapshot.snapshot_id,
            pack,
            payload.content_id,
            payload.sha,
        )
    };

    let catalog = open_catalog(tmp.path(), vault);
    let datasets = catalog.list_datasets().unwrap();
    assert_eq!(datasets.len(), 1);
    assert_eq!(datasets[0].dataset_id, dataset);
    assert_eq!(datasets[0].source_root.as_deref(), Some("/src"));

    let snapshot = catalog.get_snapshot(snapshot_id).unwrap();
    assert_eq!(snapshot.status, SnapshotStatus::Complete);
    assert_eq!(catalog.get_pack(pack).unwrap().state, PackState::Verified);
    assert_eq!(
        catalog
            .find_archived_content(&sha, b"persist me".len() as u64)
            .unwrap()
            .unwrap()
            .content_id,
        content_id
    );
    let namespace = catalog
        .list_namespace(snapshot.root_directory_id, 8)
        .unwrap();
    assert_eq!(namespace.len(), 1);
    assert_eq!(
        catalog
            .lookup_path(snapshot.root_directory_id, "keep.txt")
            .unwrap()
            .unwrap()
            .content_id,
        Some(content_id)
    );
    assert!(
        catalog
            .find_paths(snapshot.root_directory_id, "keep")
            .unwrap()
            .len()
            == 1
    );

    let report = catalog.integrity_check().unwrap();
    assert!(report.directories_checked > 0);
    assert!(report.files_checked > 0);
    assert_eq!(report.snapshots_checked, 1);
    assert_eq!(report.packs_checked, 1);
}

#[test]
fn gc_reachability_is_not_reference_counting() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 31);
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("gc", None, None).unwrap();

    let live = content(vault, b"live content");
    let first = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[file_entry("live.txt", &live)],
        )
        .unwrap();
    let pack_live = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: live.content_id,
            sha: live.sha,
            data: live.data.clone(),
        }],
        "live",
        PackState::Verified,
    );
    let snapshot_live = catalog.complete_snapshot(first.snapshot_id).unwrap();

    // A second snapshot with no contents.
    let second = catalog
        .prepare_snapshot(&SnapshotSpec::new(dataset), &[])
        .unwrap();
    let snapshot_empty = catalog.complete_snapshot(second.snapshot_id).unwrap();

    // An orphan pack whose content is referenced by no snapshot.
    let orphan = content(vault, b"orphan content");
    let orphan_prepared = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[file_entry("orphan.txt", &orphan)],
        )
        .unwrap();
    let pack_orphan = build_and_insert(
        &catalog,
        tmp.path(),
        &keys,
        &[ContentSpec {
            content_id: orphan.content_id,
            sha: orphan.sha,
            data: orphan.data.clone(),
        }],
        "orphan",
        PackState::Verified,
    );

    // A prepared snapshot is an interrupted commit, not an orphan.
    assert!(catalog.unreachable_pack_ids().unwrap().is_empty());
    catalog.fail_snapshot(orphan_prepared.snapshot_id).unwrap();

    // The live pack is reachable because a retained snapshot references it.
    assert_eq!(catalog.unreachable_pack_ids().unwrap(), vec![pack_orphan]);

    // Dropping the snapshot that referenced the live pack makes it unreachable.
    catalog.delete_snapshot(snapshot_live.snapshot_id).unwrap();
    assert!(catalog.list_retained_snapshots().unwrap().len() == 1);
    let mut unreachable = catalog.unreachable_pack_ids().unwrap();
    unreachable.sort();
    let mut expected = vec![pack_live, pack_orphan];
    expected.sort();
    assert_eq!(unreachable, expected);
    let _ = snapshot_empty;

    // Reachability never deletes content: both contents remain archived.
    assert!(
        catalog
            .find_archived_content(&live.sha, live.data.len() as u64)
            .unwrap()
            .is_some()
    );
    assert!(
        catalog
            .find_archived_content(&orphan.sha, orphan.data.len() as u64)
            .unwrap()
            .is_some()
    );
    assert_eq!(catalog.all_pack_ids().unwrap().len(), 2);
}

// ---------------------------------------------------------------------------
// Replicas, capsules, jobs, generations
// ---------------------------------------------------------------------------

#[test]
fn replicas_capsules_and_jobs_are_persisted() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let keys = keyring(vault, 37);
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("aux", None, None).unwrap();

    let payload = content(vault, b"aux payload");
    let prepared = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[file_entry("aux.bin", &payload)],
        )
        .unwrap();

    let mut inputs = Vec::new();
    let source = tmp.path().join("aux.bin");
    fs::write(&source, &payload.data).unwrap();
    inputs.push(PackBuildInput {
        source_path: source,
        content_id: payload.content_id,
        plaintext_sha256: payload.sha,
        original_size: payload.data.len() as u64,
        metadata: metadata(),
        xl_part: None,
    });
    let built = build_pack(
        &tmp.path().join("aux.gpk"),
        &inputs,
        &keys,
        3,
        DEFAULT_FRAME_SIZE,
    )
    .unwrap();

    let capsule = glacierfs::catalog::CapsuleInput {
        capsule_id: Uuid::new_v4(),
        bucket: "catalog-bucket".into(),
        object_key: "capsules/aux.cap".into(),
        checksum: [3_u8; 32],
    };
    let mut insert = PackInsert::verified(
        "archive-bucket",
        "packs/aux.gpk",
        StorageClass::GlacierFlexibleRetrieval,
        ProtectionMode::Mirror,
    );
    insert.capsule = Some(capsule.clone());
    catalog.insert_pack(&built.index, &insert).unwrap();
    let pack = built.index.pack_id;

    let stored_capsule = catalog.get_capsule(pack).unwrap().unwrap();
    assert_eq!(stored_capsule.capsule_id, capsule.capsule_id);
    assert!(stored_capsule.verified);

    // Replica registration and status.
    let replica = catalog
        .register_replica(
            pack,
            "mirror-bucket",
            "mirror/aux.gpk",
            StorageClass::GlacierDeepArchive,
            PackState::Pending,
        )
        .unwrap();
    assert!(!catalog.has_sufficient_replicas(pack, 1).unwrap());
    catalog
        .set_replica_status(replica, PackState::Verified)
        .unwrap();
    assert!(catalog.has_sufficient_replicas(pack, 1).unwrap());
    let replicas = catalog.list_replicas(pack).unwrap();
    assert_eq!(replicas.len(), 1);
    assert_eq!(replicas[0].status, PackState::Verified);
    assert!(replicas[0].verified_unix.is_some());

    // Upload / multipart / restore / cache / retention / generations.
    let upload = catalog
        .create_upload_job(Some(pack), "archive-bucket", "packs/aux.gpk", 4096)
        .unwrap();
    catalog.update_upload_job(upload, 2048, "active").unwrap();
    assert_eq!(catalog.list_upload_jobs(Some("active")).unwrap().len(), 1);

    let multipart = catalog
        .create_multipart_job(
            Some(upload),
            "archive-bucket",
            "packs/aux.gpk",
            Some("s3-upload"),
            64 * 1024 * 1024,
        )
        .unwrap();
    catalog
        .update_multipart_job(multipart, Some("s3-upload"), "[{\"part\":1}]", "active")
        .unwrap();
    let job = catalog.get_multipart_job(multipart).unwrap();
    assert_eq!(job.parts_json, "[{\"part\":1}]");
    assert_eq!(catalog.list_multipart_jobs(None).unwrap().len(), 1);

    let restore = catalog
        .create_restore_job(pack, "archive-bucket", "packs/aux.gpk", "Bulk", 7)
        .unwrap();
    catalog
        .update_restore_job(restore, "available", Some(1_000_000))
        .unwrap();
    let restored = catalog.get_restore_job(restore).unwrap();
    assert_eq!(restored.status, "available");
    assert_eq!(
        catalog.list_restore_jobs(Some("available")).unwrap().len(),
        1
    );

    let cache_id = catalog
        .upsert_cache_entry(payload.content_id, "cache-bucket", "cache/aux", 12, true)
        .unwrap();
    assert_eq!(catalog.list_cache_entries().unwrap().len(), 1);
    let _ = cache_id;
    catalog.delete_cache_entry(payload.content_id).unwrap();
    assert!(catalog.list_cache_entries().unwrap().is_empty());

    catalog
        .add_retention_reference(pack, Some(prepared.snapshot_id), "hold for snapshot")
        .unwrap();
    assert_eq!(catalog.list_retention_references(pack).unwrap().len(), 1);

    let generation = catalog
        .record_generation(Some("catalog-bucket"), Some("metadata/g1"), &[9_u8; 32])
        .unwrap();
    let current = catalog.current_generation().unwrap().unwrap();
    assert_eq!(current.generation_id, generation);
    assert!(current.is_current);

    catalog
        .record_integrity_check("pack", &pack.to_string(), "ok", None)
        .unwrap();
    assert_eq!(
        catalog
            .list_integrity_checks("pack", &pack.to_string())
            .unwrap()
            .len(),
        1
    );

    catalog.complete_snapshot(prepared.snapshot_id).unwrap();
}

#[test]
fn persistent_search_index_matches_namespace_without_directory_traversal() {
    let tmp = TempDir::new().unwrap();
    let vault = Uuid::new_v4();
    let catalog = open_catalog(tmp.path(), vault);
    let dataset = catalog.create_dataset("search", None, None).unwrap();
    let payload = content(vault, b"indexed payload");
    let prepared = catalog
        .prepare_snapshot(
            &SnapshotSpec::new(dataset),
            &[
                file_entry("Documents/Report.TXT", &payload),
                file_entry("Documents/nested/other.txt", &payload),
                LogicalEntry::directory("Empty", metadata()),
            ],
        )
        .unwrap();
    let expected = catalog
        .find_paths(prepared.root_directory_id, "Report")
        .unwrap();
    assert_eq!(expected.len(), 1);
    assert_eq!(expected[0].path, "Documents/Report.TXT");
    let indexed: i64 = catalog
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM search_index WHERE root_directory_id = ?1",
            [prepared.root_directory_id.as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(indexed, 5);

    catalog
        .connection()
        .execute("DELETE FROM directory_entries", [])
        .unwrap();
    let indexed_result = catalog
        .find_paths(prepared.root_directory_id, "Report")
        .unwrap();
    assert_eq!(indexed_result[0].path, expected[0].path);
    assert_eq!(
        indexed_result[0].metadata.modified_unix,
        expected[0].metadata.modified_unix
    );
    let normalized = catalog
        .find_paths_normalized(prepared.root_directory_id, "report.txt")
        .unwrap();
    assert_eq!(normalized.len(), 1);
}

#[test]
fn namespace_pages_resume_by_path_without_overlap() {
    let tmp = TempDir::new().unwrap();
    let (catalog, root) = namespace_page_fixture(tmp.path());
    let expected = catalog.list_namespace(root, 256).unwrap();

    // Prove that paging reads the persistent derived index, not directory rows.
    catalog
        .connection()
        .execute("DELETE FROM directory_entries", [])
        .unwrap();
    let mut actual = Vec::new();
    let mut after = None;
    loop {
        let page = catalog
            .list_namespace_page(root, after.as_deref(), None, 3)
            .unwrap();
        assert!(page.len() <= 3);
        if page.is_empty() {
            break;
        }
        after = Some(page.last().unwrap().path.clone());
        actual.extend(page);
    }
    assert_eq!(
        serde_json::to_value(&actual).unwrap(),
        serde_json::to_value(&expected).unwrap()
    );

    let error = catalog
        .list_namespace_page(root, None, None, 0)
        .unwrap_err();
    assert!(matches!(error, glacierfs::Error::Configuration(_)));
}

#[test]
fn namespace_pages_apply_file_and_directory_selections() {
    let tmp = TempDir::new().unwrap();
    let (catalog, root) = namespace_page_fixture(tmp.path());
    let namespace = catalog.list_namespace(root, 256).unwrap();
    catalog
        .connection()
        .execute("DELETE FROM directory_entries", [])
        .unwrap();

    let selected_file = catalog
        .list_namespace_page(root, None, Some("alpha/nested/b.txt"), 128)
        .unwrap();
    let expected_file: Vec<_> = namespace
        .iter()
        .filter(|entry| entry.path == "alpha/nested/b.txt")
        .cloned()
        .collect();
    assert_eq!(
        serde_json::to_value(&selected_file).unwrap(),
        serde_json::to_value(&expected_file).unwrap()
    );
    assert!(
        catalog
            .list_namespace_page(
                root,
                Some("alpha/nested/b.txt"),
                Some("alpha/nested/b.txt"),
                1
            )
            .unwrap()
            .is_empty()
    );

    let expected_directory: Vec<_> = namespace
        .iter()
        .filter(|entry| entry.path == "alpha" || entry.path.starts_with("alpha/"))
        .cloned()
        .collect();
    let first = catalog
        .list_namespace_page(root, None, Some("alpha"), 2)
        .unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(first[0].path, "alpha");
    let second = catalog
        .list_namespace_page(root, Some(&first[1].path), Some("alpha"), 2)
        .unwrap();
    let remainder = catalog
        .list_namespace_page(root, Some(&second[1].path), Some("alpha"), 128)
        .unwrap();
    let actual_directory = [first, second, remainder].concat();
    assert_eq!(
        serde_json::to_value(&actual_directory).unwrap(),
        serde_json::to_value(&expected_directory).unwrap()
    );

    for path in ["missing", "../outside"] {
        let error = catalog
            .list_namespace_page(root, None, Some(path), 128)
            .unwrap_err();
        assert!(matches!(error, glacierfs::Error::InvalidPath(_)));
    }
}

#[test]
fn namespace_pages_fall_back_to_bounded_directory_walk() {
    let tmp = TempDir::new().unwrap();
    let (catalog, root) = namespace_page_fixture(tmp.path());
    let expected = catalog.list_namespace(root, 256).unwrap();
    catalog
        .connection()
        .execute("DELETE FROM search_index", [])
        .unwrap();

    let mut actual = Vec::new();
    let mut after = None;
    loop {
        let page = catalog
            .list_namespace_page(root, after.as_deref(), None, 2)
            .unwrap();
        if page.is_empty() {
            break;
        }
        after = Some(page.last().unwrap().path.clone());
        actual.extend(page);
    }
    assert_eq!(
        serde_json::to_value(&actual).unwrap(),
        serde_json::to_value(&expected).unwrap()
    );

    let first = catalog
        .list_namespace_page(root, None, Some("alpha"), 3)
        .unwrap();
    let second = catalog
        .list_namespace_page(root, Some(&first[2].path), Some("alpha"), 3)
        .unwrap();
    let selected: Vec<_> = [first, second]
        .concat()
        .into_iter()
        .map(|entry| entry.path)
        .collect();
    let expected_selected: Vec<_> = expected
        .iter()
        .filter(|entry| entry.path == "alpha" || entry.path.starts_with("alpha/"))
        .map(|entry| entry.path.clone())
        .collect();
    assert_eq!(selected, expected_selected);
}
