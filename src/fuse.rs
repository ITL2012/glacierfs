//! Linux read-only snapshot FUSE adapter with verified hot/cold read-through.

use crate::catalog::{EntryKind, NamespaceEntry};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SnapshotNode {
    pub inode: u64,
    pub parent: u64,
    pub entry: NamespaceEntry,
}

#[derive(Debug, Clone)]
pub struct SnapshotNamespace {
    nodes: BTreeMap<u64, SnapshotNode>,
    names: BTreeMap<(u64, OsString), u64>,
    children: BTreeMap<u64, Vec<u64>>,
}

impl SnapshotNamespace {
    #[must_use]
    pub fn new(mut entries: Vec<NamespaceEntry>) -> Self {
        entries.sort_by(|left, right| left.path.cmp(&right.path));
        let mut nodes = BTreeMap::new();
        let mut names = BTreeMap::new();
        let mut children: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut paths = BTreeMap::new();
        paths.insert(PathBuf::new(), 1_u64);
        for (index, entry) in entries.into_iter().enumerate() {
            let inode = index as u64 + 2;
            let path = crate::path_encoding::decode_logical_path(&entry.path)
                .expect("catalog namespace contains a valid encoded path");
            let parent_path = path.parent().unwrap_or(Path::new("")).to_path_buf();
            let parent = paths.get(&parent_path).copied().unwrap_or(1);
            let name = path.file_name().unwrap_or_default().to_os_string();
            names.insert((parent, name), inode);
            children.entry(parent).or_default().push(inode);
            paths.insert(path, inode);
            nodes.insert(
                inode,
                SnapshotNode {
                    inode,
                    parent,
                    entry,
                },
            );
        }
        Self {
            nodes,
            names,
            children,
        }
    }

    #[must_use]
    pub fn node(&self, inode: u64) -> Option<&SnapshotNode> {
        self.nodes.get(&inode)
    }

    #[must_use]
    pub fn lookup(&self, parent: u64, name: &std::ffi::OsStr) -> Option<&SnapshotNode> {
        self.names
            .get(&(parent, name.to_os_string()))
            .and_then(|inode| self.node(*inode))
    }

    #[must_use]
    pub fn children(&self, parent: u64) -> &[u64] {
        self.children.get(&parent).map_or(&[], Vec::as_slice)
    }

    #[must_use]
    pub fn parent(&self, inode: u64) -> u64 {
        self.node(inode).map_or(1, |node| node.parent)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

#[must_use]
pub fn file_kind(entry: &NamespaceEntry) -> &'static str {
    match entry.kind {
        EntryKind::File => "regular-file",
        EntryKind::Directory => "directory",
        EntryKind::Symlink => "symlink",
    }
}

#[cfg(all(feature = "fuse", target_os = "linux"))]
mod linux {
    use super::SnapshotNamespace;
    use crate::cache::Cache;
    use crate::catalog::Catalog;
    use crate::config::Config;
    use crate::keys::Keyring;
    use crate::restore::{RestoreOptions, execute_restore, plan_restore};
    use crate::storage::ObjectStorage;
    use crate::{Error, Result};
    use fuser::{
        FileAttr, FileType, Filesystem, MountOption, ReplyAttr, ReplyData, ReplyDirectory,
        ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, Request,
    };
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::fs::File;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, UNIX_EPOCH};
    use tokio::runtime::Handle;
    use uuid::Uuid;

    const TTL: Duration = Duration::from_secs(2);
    const ROOT_INODE: u64 = 1;

    struct OpenFile {
        file: File,
        size: u64,
    }

    pub struct GlacierFilesystem {
        catalog: Catalog,
        keys: Arc<Keyring>,
        storage: Arc<dyn ObjectStorage>,
        config: Config,
        snapshot_id: Uuid,
        namespace: SnapshotNamespace,
        cache: Cache,
        runtime: Handle,
        staging: PathBuf,
        handles: BTreeMap<u64, OpenFile>,
        next_handle: u64,
    }

    impl GlacierFilesystem {
        fn attr(&self, inode: u64) -> Option<FileAttr> {
            if inode == ROOT_INODE {
                return Some(file_attr(inode, FileType::Directory, 0, &root_metadata()));
            }
            let node = self.namespace.node(inode)?;
            let kind = match node.entry.kind {
                crate::catalog::EntryKind::File => FileType::RegularFile,
                crate::catalog::EntryKind::Directory => FileType::Directory,
                crate::catalog::EntryKind::Symlink => FileType::Symlink,
            };
            Some(file_attr(
                inode,
                kind,
                node.entry.original_size.unwrap_or(0),
                &node.entry.metadata,
            ))
        }

        fn materialize(&self, inode: u64) -> Result<PathBuf> {
            let node = self
                .namespace
                .node(inode)
                .ok_or_else(|| Error::InvalidPath(PathBuf::from("unknown inode")))?;
            let content_id = node
                .entry
                .content_id
                .ok_or_else(|| Error::NotArchived("only regular files can be opened".into()))?;
            let cached_path = self.staging.join(format!("read-{}.bin", Uuid::new_v4()));
            if let Some(_tier) = self.block(self.cache.get(content_id, &cached_path))? {
                return Ok(cached_path);
            }
            let plan = self.block(plan_restore(
                &self.catalog,
                self.storage.as_ref(),
                self.snapshot_id,
                Some(&node.entry.path),
            ))?;
            let mut options = RestoreOptions::from_config(
                &self.config.restore,
                self.config.encryption.scratch_directory.clone(),
            )?;
            options.cold_read_policy = self.config.cache.cold_read_policy;
            let restore_root = self.staging.join(format!("restore-{}", Uuid::new_v4()));
            self.block(execute_restore(
                &self.catalog,
                self.storage.as_ref(),
                &self.keys,
                &plan,
                &restore_root,
                &options,
            ))?;
            let plaintext =
                restore_root.join(crate::path_encoding::decode_logical_path(&node.entry.path)?);
            let content = self.catalog.get_content(content_id)?;
            if self.config.cache.populate_hot_on_restore {
                self.block(self.cache.put_hot_file(
                    content_id,
                    content.plaintext_sha256,
                    content.original_size,
                    &plaintext,
                    false,
                ))?;
            } else {
                self.cache.put_file(
                    content_id,
                    content.plaintext_sha256,
                    content.original_size,
                    &plaintext,
                    false,
                )?;
            }
            Ok(plaintext)
        }

        fn block<F: std::future::Future>(&self, future: F) -> F::Output {
            tokio::task::block_in_place(|| self.runtime.block_on(future))
        }
    }

    impl Filesystem for GlacierFilesystem {
        fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
            match self.namespace.lookup(parent, name) {
                Some(node) => reply.entry(&TTL, &self.attr(node.inode).unwrap(), 0),
                None => reply.error(libc::ENOENT),
            }
        }

        fn getattr(&mut self, _req: &Request<'_>, inode: u64, _fh: Option<u64>, reply: ReplyAttr) {
            match self.attr(inode) {
                Some(attr) => reply.attr(&TTL, &attr),
                None => reply.error(libc::ENOENT),
            }
        }

        fn readlink(&mut self, _req: &Request<'_>, inode: u64, reply: ReplyData) {
            let Some(node) = self.namespace.node(inode) else {
                reply.error(libc::ENOENT);
                return;
            };
            match node.entry.metadata.symlink_target.as_ref() {
                Some(target) => reply.data(target.as_os_str().as_encoded_bytes()),
                None => reply.error(libc::EINVAL),
            }
        }

        fn open(&mut self, _req: &Request<'_>, inode: u64, flags: i32, reply: ReplyOpen) {
            if flags & libc::O_ACCMODE != libc::O_RDONLY {
                reply.error(libc::EROFS);
                return;
            }
            let Some(node) = self.namespace.node(inode) else {
                reply.error(libc::ENOENT);
                return;
            };
            if node.entry.kind == crate::catalog::EntryKind::Directory {
                reply.error(libc::EISDIR);
                return;
            }
            if node.entry.kind != crate::catalog::EntryKind::File {
                reply.error(libc::ELOOP);
                return;
            }
            match self.materialize(inode).and_then(|path| {
                let file = File::open(&path).map_err(|e| Error::io(&path, e))?;
                Ok(OpenFile {
                    file,
                    size: node.entry.original_size.unwrap_or(0),
                })
            }) {
                Ok(opened) => {
                    let handle = self.next_handle;
                    self.next_handle += 1;
                    self.handles.insert(handle, opened);
                    reply.opened(handle, 0);
                }
                Err(Error::RestorePending(_)) => reply.error(libc::EAGAIN),
                Err(error) => {
                    tracing::warn!(%error, "FUSE read materialization failed");
                    reply.error(libc::EIO);
                }
            }
        }

        fn read(
            &mut self,
            _req: &Request<'_>,
            _inode: u64,
            handle: u64,
            offset: i64,
            size: u32,
            _flags: i32,
            _lock_owner: Option<u64>,
            reply: ReplyData,
        ) {
            use std::os::unix::fs::FileExt;
            if offset < 0 {
                reply.error(libc::EINVAL);
                return;
            }
            let Some(opened) = self.handles.get(&handle) else {
                reply.error(libc::EBADF);
                return;
            };
            let offset = offset as u64;
            if offset >= opened.size || size == 0 {
                reply.data(&[]);
                return;
            }
            let remaining = opened.size - offset;
            let length = usize::try_from(remaining.min(u64::from(size))).unwrap_or(0);
            let mut buffer = vec![0_u8; length];
            match opened.file.read_at(&mut buffer, offset) {
                Ok(count) => reply.data(&buffer[..count]),
                Err(_) => reply.error(libc::EIO),
            }
        }

        fn flush(
            &mut self,
            _req: &Request<'_>,
            _inode: u64,
            handle: u64,
            _lock_owner: u64,
            reply: ReplyEmpty,
        ) {
            if self.handles.contains_key(&handle) {
                reply.ok();
            } else {
                reply.error(libc::EBADF);
            }
        }

        fn release(
            &mut self,
            _req: &Request<'_>,
            _inode: u64,
            handle: u64,
            _flags: i32,
            _lock_owner: Option<u64>,
            _flush: bool,
            reply: ReplyEmpty,
        ) {
            if self.handles.remove(&handle).is_some() {
                reply.ok();
            } else {
                reply.error(libc::EBADF);
            }
        }

        fn readdir(
            &mut self,
            _req: &Request<'_>,
            inode: u64,
            _fh: u64,
            offset: i64,
            mut reply: ReplyDirectory,
        ) {
            if inode != ROOT_INODE
                && self
                    .namespace
                    .node(inode)
                    .is_none_or(|node| node.entry.kind != crate::catalog::EntryKind::Directory)
            {
                reply.error(libc::ENOTDIR);
                return;
            }
            let parent = self.namespace.parent(inode);
            let mut entries = vec![
                (inode, FileType::Directory, std::ffi::OsString::from(".")),
                (parent, FileType::Directory, std::ffi::OsString::from("..")),
            ];
            for child in self.namespace.children(inode) {
                if let Some(node) = self.namespace.node(*child) {
                    let kind = match node.entry.kind {
                        crate::catalog::EntryKind::File => FileType::RegularFile,
                        crate::catalog::EntryKind::Directory => FileType::Directory,
                        crate::catalog::EntryKind::Symlink => FileType::Symlink,
                    };
                    let path = PathBuf::from(&node.entry.path);
                    entries.push((
                        *child,
                        kind,
                        path.file_name().unwrap_or_default().to_os_string(),
                    ));
                }
            }
            for (index, (inode, kind, name)) in
                entries.into_iter().enumerate().skip(offset.max(0) as usize)
            {
                if reply.add(inode, index as i64 + 1, kind, name) {
                    break;
                }
            }
            reply.ok();
        }

        fn statfs(&mut self, _req: &Request<'_>, _inode: u64, reply: ReplyStatfs) {
            reply.statfs(0, 0, 0, 0, 0, 4096, 255, 4096);
        }
    }

    pub async fn mount_snapshot(
        catalog: Catalog,
        keys: Arc<Keyring>,
        storage: Arc<dyn ObjectStorage>,
        config: Config,
        snapshot_id: Uuid,
        mountpoint: &Path,
    ) -> Result<()> {
        let snapshot = catalog.get_snapshot(snapshot_id)?;
        let entries =
            catalog.list_namespace(snapshot.root_directory_id, crate::catalog::MAX_PATH_DEPTH)?;
        let namespace = SnapshotNamespace::new(entries);
        let staging = config
            .encryption
            .scratch_directory
            .join(format!("mount-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&staging).map_err(|e| Error::io(&staging, e))?;
        let mut cache = Cache::new(config.cache.clone(), keys.clone())?;
        if config.cache.hot_cache_enabled {
            cache = cache.with_hot_layer(
                storage.clone(),
                &config.buckets.cache,
                &config.buckets.cache_prefix,
            );
        }
        let runtime = Handle::current();
        let mountpoint = mountpoint.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let filesystem = GlacierFilesystem {
                catalog,
                keys,
                storage,
                config,
                snapshot_id,
                namespace,
                cache,
                runtime,
                staging,
                handles: BTreeMap::new(),
                next_handle: 1,
            };
            fuser::mount2(
                filesystem,
                &mountpoint,
                &[
                    MountOption::RO,
                    MountOption::FSName("glacierfs".into()),
                    MountOption::AutoUnmount,
                    MountOption::DefaultPermissions,
                ],
            )
            .map_err(Error::IoDirect)
        })
        .await
        .map_err(|error| Error::Other(error.into()))??;
        Ok(())
    }

    pub fn unmount(mountpoint: &Path) -> Result<()> {
        for program in ["fusermount3", "fusermount"] {
            match std::process::Command::new(program)
                .arg("-u")
                .arg(mountpoint)
                .output()
            {
                Ok(output) if output.status.success() => return Ok(()),
                Ok(output) => {
                    return Err(Error::UnsafeOperation(format!(
                        "{program} failed: {}",
                        String::from_utf8_lossy(&output.stderr)
                    )));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(Error::IoDirect(error)),
            }
        }
        Err(Error::Unsupported(
            "neither fusermount3 nor fusermount is installed".into(),
        ))
    }

    fn root_metadata() -> crate::model::FileMetadata {
        crate::model::FileMetadata {
            mode: 0o755,
            uid: 0,
            gid: 0,
            modified_unix: 0,
            modified_nanos: 0,
            created_unix: None,
            symlink_target: None,
            extended_attributes: Vec::new(),
        }
    }

    fn file_attr(
        inode: u64,
        kind: FileType,
        size: u64,
        metadata: &crate::model::FileMetadata,
    ) -> FileAttr {
        let modified = system_time(metadata.modified_unix, metadata.modified_nanos);
        FileAttr {
            ino: inode,
            size,
            blocks: size.div_ceil(512),
            atime: modified,
            mtime: modified,
            ctime: modified,
            crtime: metadata
                .created_unix
                .map_or(UNIX_EPOCH, |time| system_time(time, 0)),
            kind,
            perm: (metadata.mode & 0o7777) as u16,
            nlink: if kind == FileType::Directory { 2 } else { 1 },
            uid: metadata.uid,
            gid: metadata.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn system_time(seconds: i64, nanos: u32) -> std::time::SystemTime {
        if seconds >= 0 {
            UNIX_EPOCH + Duration::new(seconds as u64, nanos)
        } else {
            UNIX_EPOCH - Duration::new(seconds.unsigned_abs(), nanos)
        }
    }
}

#[cfg(all(feature = "fuse", target_os = "linux"))]
pub use linux::{mount_snapshot, unmount};
