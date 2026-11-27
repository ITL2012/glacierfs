use glacierpack::catalog::{EntryKind, NamespaceEntry};
use glacierpack::fuse::SnapshotNamespace;
use glacierpack::model::FileMetadata;
use std::ffi::OsStr;
use uuid::Uuid;

fn metadata() -> FileMetadata {
    FileMetadata {
        mode: 0o644,
        uid: 1,
        gid: 2,
        modified_unix: 0,
        modified_nanos: 0,
        created_unix: None,
        symlink_target: None,
        extended_attributes: vec![],
    }
}

fn entry(path: &str, kind: EntryKind) -> NamespaceEntry {
    NamespaceEntry {
        path: path.into(),
        kind,
        directory_id: (kind == EntryKind::Directory).then_some([1; 32]),
        file_id: (kind != EntryKind::Directory).then_some([2; 32]),
        content_id: (kind == EntryKind::File).then_some(Uuid::new_v4()),
        plaintext_sha256: (kind == EntryKind::File).then_some([3; 32]),
        original_size: (kind == EntryKind::File).then_some(42),
        metadata: metadata(),
    }
}

#[test]
fn inode_namespace_resolves_only_direct_children() {
    let namespace = SnapshotNamespace::new(vec![
        entry("a/b/file.txt", EntryKind::File),
        entry("a", EntryKind::Directory),
        entry("root.txt", EntryKind::File),
        entry("a/b", EntryKind::Directory),
        entry("a/b/empty", EntryKind::Directory),
    ]);
    assert_eq!(namespace.len(), 5);
    let a = namespace.lookup(1, OsStr::new("a")).unwrap();
    let b = namespace.lookup(a.inode, OsStr::new("b")).unwrap();
    let file = namespace.lookup(b.inode, OsStr::new("file.txt")).unwrap();
    assert_eq!(file.entry.original_size, Some(42));
    assert!(namespace.lookup(a.inode, OsStr::new("file.txt")).is_none());
    assert_eq!(namespace.children(b.inode).len(), 2);
    assert_eq!(namespace.parent(file.inode), b.inode);
    assert_eq!(namespace.parent(1), 1);
}

#[test]
fn empty_snapshot_has_only_the_root() {
    let namespace = SnapshotNamespace::new(vec![]);
    assert!(namespace.is_empty());
    assert!(namespace.children(1).is_empty());
    assert!(namespace.lookup(1, OsStr::new("missing")).is_none());
}
