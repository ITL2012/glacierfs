//! SQLCipher-backed local catalog and persistent copy-on-write snapshot namespace.
//!
//! The catalog is the authoritative local logical view of a vault. It stores:
//!
//! * vault/dataset/snapshot bookkeeping,
//! * a content-addressed, immutable directory namespace implementing persistent
//!   copy-on-write snapshots,
//! * whole-file content identity keyed by `(plaintext SHA-256, original size)`,
//! * physical pack locations, replicas, capsules, and job/audit tables.
//!
//! ## Namespace model
//!
//! A *directory node* is a set of named immediate entries. Its identity is the
//! SHA-256 of a canonical encoding of those entries, sorted by name:
//!
//! ```text
//! directory_id = SHA256("glacierpack/v1/dir-node" || u64(count) ||
//!     for each entry sorted by name bytes:
//!         u64(name_len) || name || kind_u8 || reference[32] || metadata_digest[32])
//! ```
//!
//! The `reference` is a deterministic file id for files/symlinks and a child
//! directory id for directories. A file id is derived from the entry kind, the
//! vault-scoped content UUID, the plaintext SHA-256, the original size, and a
//! digest of the file metadata, so re-scanning an unchanged file produces the
//! same file id and therefore the same parent directory id. Because directories
//! are content-addressed, unchanged directories are naturally reused across
//! snapshots; only directories on a changed path receive new nodes.
//!
//! ## Garbage-collection authority
//!
//! There are no mutable reference counts. The set of packs required by a
//! snapshot is reconstructed by walking that snapshot's directory tree; the set
//! required by the vault is the union over all retained, completed snapshots
//! ([`Catalog::required_pack_ids_all_retained`]). Anything outside that set is
//! unreachable and is a candidate for collection ([`Catalog::unreachable_pack_ids`]).

use crate::model::{
    CATALOG_FORMAT_VERSION, CompressionAlgorithm, Durability, EncryptionAlgorithm, FileMetadata,
    ProtectionMode, RecordLocation, StorageClass,
};
use crate::pack::{PackIndex, PackRecord};
use crate::{Error, Result};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Current catalog schema version, tracked through `PRAGMA user_version`.
pub const CATALOG_SCHEMA_VERSION: i64 = 1;
/// Maximum number of path components accepted in a logical path.
pub const MAX_PATH_DEPTH: usize = 256;
/// Maximum UTF-8 length in bytes accepted for a logical path.
pub const MAX_PATH_BYTES: usize = 4096;

const CONTENT_DOMAIN: &[u8] = b"glacierpack/v1/content-id";
const FILE_DOMAIN: &[u8] = b"glacierpack/v1/file-id";
const META_DOMAIN: &[u8] = b"glacierpack/v1/file-metadata";
const DIR_DOMAIN: &[u8] = b"glacierpack/v1/dir-node";
const MANIFEST_DOMAIN: &[u8] = b"glacierpack/v1/snapshot-manifest";

/// Content-addressed directory node identifier: the SHA-256 of the node's
/// canonical entry encoding.
pub type DirectoryId = [u8; 32];
/// Deterministic file/symlink node identifier derived from content and metadata.
pub type FileId = [u8; 32];

// ---------------------------------------------------------------------------
// Public data types
// ---------------------------------------------------------------------------

/// Kind of a logical namespace entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

impl EntryKind {
    const fn code(self) -> u8 {
        match self {
            Self::File => 0,
            Self::Directory => 1,
            Self::Symlink => 2,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
        }
    }

    fn from_name(name: &str) -> Result<Self> {
        match name {
            "file" => Ok(Self::File),
            "directory" => Ok(Self::Directory),
            "symlink" => Ok(Self::Symlink),
            other => Err(Error::Integrity(format!("unknown entry kind {other:?}"))),
        }
    }
}

/// A logical entry supplied by a scanner to build a snapshot.
///
/// For [`EntryKind::File`] the caller must provide `plaintext_sha256` and
/// `original_size`; `content_id` may be left `None`, in which case it is derived
/// deterministically from the vault and the whole-file identity. Directories and
/// symlinks must leave the content fields `None`. A symlink's target lives in
/// [`FileMetadata::symlink_target`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogicalEntry {
    pub path: String,
    pub kind: EntryKind,
    pub metadata: FileMetadata,
    pub content_id: Option<Uuid>,
    pub plaintext_sha256: Option<[u8; 32]>,
    pub original_size: Option<u64>,
}

/// A single content-addressed directory node used for streaming recovery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryDirectory {
    pub directory_id: DirectoryId,
    pub entries: Vec<RecoveryDirectoryEntry>,
}

/// An immediate namespace entry in a streaming recovery directory node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryDirectoryEntry {
    pub name: String,
    pub kind: EntryKind,
    /// Child directory id for directories, or deterministic file id otherwise.
    pub reference: [u8; 32],
    pub metadata: FileMetadata,
    pub content_id: Option<Uuid>,
    pub plaintext_sha256: Option<[u8; 32]>,
    pub original_size: Option<u64>,
}

impl LogicalEntry {
    /// A regular file entry; the content UUID is derived by the catalog.
    #[must_use]
    pub fn file(
        path: impl Into<String>,
        metadata: FileMetadata,
        plaintext_sha256: [u8; 32],
        original_size: u64,
    ) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::File,
            metadata,
            content_id: None,
            plaintext_sha256: Some(plaintext_sha256),
            original_size: Some(original_size),
        }
    }

    /// A directory entry (used to represent explicitly empty directories).
    #[must_use]
    pub fn directory(path: impl Into<String>, metadata: FileMetadata) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::Directory,
            metadata,
            content_id: None,
            plaintext_sha256: None,
            original_size: None,
        }
    }

    /// A symbolic-link entry; its target must be set in `metadata`.
    #[must_use]
    pub fn symlink(path: impl Into<String>, metadata: FileMetadata) -> Self {
        Self {
            path: path.into(),
            kind: EntryKind::Symlink,
            metadata,
            content_id: None,
            plaintext_sha256: None,
            original_size: None,
        }
    }
}

/// A stored whole-file content record together with its archive location.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentRecord {
    pub content_id: Uuid,
    pub plaintext_sha256: [u8; 32],
    pub original_size: u64,
    pub durability: Durability,
    pub location: Option<RecordLocation>,
    pub created_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XlContentPart {
    pub pack_id: Uuid,
    pub record_id: Uuid,
    pub record_offset: u64,
    pub record_length: u64,
    pub part_index: u32,
    pub part_count: u32,
    pub part_offset: u64,
    pub part_length: u64,
    pub part_sha256: [u8; 32],
    pub compressed_size: u64,
    pub compression_algorithm: CompressionAlgorithm,
    pub encryption_algorithm: EncryptionAlgorithm,
    pub key_reference: String,
    pub required_packs: Vec<crate::pack::XlPackReference>,
}

/// Lifecycle state of a physical pack in the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackState {
    /// Recorded but not yet verified; its contents are not considered archived.
    Pending,
    /// Uploaded and verified; its contents are archived-and-verified.
    Verified,
    /// Failed verification or upload.
    Failed,
}

impl PackState {
    const fn name(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verified => "verified",
            Self::Failed => "failed",
        }
    }

    fn from_name(name: &str) -> Result<Self> {
        match name {
            "pending" => Ok(Self::Pending),
            "verified" => Ok(Self::Verified),
            "failed" => Ok(Self::Failed),
            other => Err(Error::Integrity(format!("unknown pack state {other:?}"))),
        }
    }
}

/// A pack as recorded in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogPack {
    pub pack_id: Uuid,
    pub vault_id: Uuid,
    pub dataset_id: Option<Uuid>,
    pub bucket: String,
    pub object_key: String,
    pub storage_class: StorageClass,
    pub protection_mode: ProtectionMode,
    pub state: PackState,
    pub record_count: u64,
    pub total_plaintext_bytes: u64,
    pub total_compressed_bytes: u64,
    pub total_encrypted_bytes: u64,
    pub pack_checksum: [u8; 32],
    pub pack_file_size: Option<u64>,
    pub created_unix: i64,
    pub uploaded_unix: Option<i64>,
}

/// Capsule descriptor supplied when recording a verified pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleInput {
    pub capsule_id: Uuid,
    pub bucket: String,
    pub object_key: String,
    pub checksum: [u8; 32],
}

/// Stored capsule record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleRecord {
    pub capsule_id: Uuid,
    pub pack_id: Uuid,
    pub bucket: String,
    pub object_key: String,
    pub checksum: [u8; 32],
    pub created_unix: i64,
    pub verified: bool,
}

/// Parameters for recording a pack built from a [`PackIndex`].
#[derive(Debug, Clone)]
pub struct PackInsert {
    pub bucket: String,
    pub object_key: String,
    pub storage_class: StorageClass,
    pub protection_mode: ProtectionMode,
    pub state: PackState,
    pub dataset_id: Option<Uuid>,
    pub pack_file_size: Option<u64>,
    pub full_pack_checksum: Option<[u8; 32]>,
    pub capsule: Option<CapsuleInput>,
}

impl PackInsert {
    /// A verified pack insert; its contents become archived-and-verified.
    #[must_use]
    pub fn verified(
        bucket: impl Into<String>,
        object_key: impl Into<String>,
        storage_class: StorageClass,
        protection_mode: ProtectionMode,
    ) -> Self {
        Self {
            bucket: bucket.into(),
            object_key: object_key.into(),
            storage_class,
            protection_mode,
            state: PackState::Verified,
            dataset_id: None,
            pack_file_size: None,
            full_pack_checksum: None,
            capsule: None,
        }
    }
}

/// Status of a snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SnapshotStatus {
    /// Built and recorded; required packs may not all be present yet.
    Prepared,
    /// Every required pack is present and verified; the snapshot is committed.
    Complete,
    /// Explicitly abandoned.
    Failed,
}

impl SnapshotStatus {
    fn from_name(name: &str) -> Result<Self> {
        match name {
            "prepared" => Ok(Self::Prepared),
            "complete" => Ok(Self::Complete),
            "failed" => Ok(Self::Failed),
            other => Err(Error::Integrity(format!(
                "unknown snapshot status {other:?}"
            ))),
        }
    }
}

/// A snapshot record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: Uuid,
    pub vault_id: Uuid,
    pub dataset_id: Uuid,
    pub parent_snapshot_id: Option<Uuid>,
    pub created_unix: i64,
    pub committed_unix: Option<i64>,
    pub root_directory_id: DirectoryId,
    pub format_version: u16,
    pub manifest_checksum: [u8; 32],
    pub status: SnapshotStatus,
    pub retained: bool,
    pub entry_count: u64,
    pub file_count: u64,
    pub total_plaintext_bytes: u64,
}

/// Parameters for preparing a snapshot.
#[derive(Debug, Clone)]
pub struct SnapshotSpec {
    pub dataset_id: Uuid,
    /// Explicit parent, or `None` to chain onto the latest complete snapshot of
    /// the dataset.
    pub parent_snapshot_id: Option<Uuid>,
    pub created_unix: i64,
    pub format_version: u16,
}

impl SnapshotSpec {
    /// A spec for `dataset_id` timestamped now, chaining onto the dataset head.
    #[must_use]
    pub fn new(dataset_id: Uuid) -> Self {
        Self {
            dataset_id,
            parent_snapshot_id: None,
            created_unix: now_unix(),
            format_version: CATALOG_FORMAT_VERSION,
        }
    }
}

/// The result of preparing a snapshot: the namespace root plus the work still
/// required before the snapshot can be completed.
#[derive(Debug, Clone)]
pub struct PreparedSnapshot {
    pub snapshot_id: Uuid,
    pub root_directory_id: DirectoryId,
    pub manifest_checksum: [u8; 32],
    /// Contents referenced by the namespace that are not yet archived.
    pub required_contents: Vec<ContentRecord>,
    pub entry_count: u64,
    pub file_count: u64,
    pub total_plaintext_bytes: u64,
}

/// A namespace entry returned by listing and lookup operations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceEntry {
    /// Path relative to the queried root, `/`-separated.
    pub path: String,
    pub kind: EntryKind,
    pub directory_id: Option<DirectoryId>,
    pub file_id: Option<FileId>,
    pub content_id: Option<Uuid>,
    pub plaintext_sha256: Option<[u8; 32]>,
    pub original_size: Option<u64>,
    pub metadata: FileMetadata,
}

/// A dataset: a named logical source under the vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatasetRecord {
    pub dataset_id: Uuid,
    pub vault_id: Uuid,
    pub name: String,
    pub source_root: Option<String>,
    pub description: Option<String>,
    pub created_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatasetProfileRecord {
    pub dataset_id: Uuid,
    pub profile: crate::config::DatasetProfile,
}

/// The result of a catalog-wide integrity check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityReport {
    pub directories_checked: u64,
    pub files_checked: u64,
    pub snapshots_checked: u64,
    pub packs_checked: u64,
}

/// A mirror/replica copy of a pack in another bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackReplica {
    pub replica_id: Uuid,
    pub pack_id: Uuid,
    pub bucket: String,
    pub object_key: String,
    pub storage_class: StorageClass,
    pub status: PackState,
    pub created_unix: i64,
    pub verified_unix: Option<i64>,
}

/// A persisted upload job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadJob {
    pub upload_id: Uuid,
    pub pack_id: Option<Uuid>,
    pub bucket: String,
    pub object_key: String,
    pub total_bytes: u64,
    pub uploaded_bytes: u64,
    pub status: String,
    pub created_unix: i64,
    pub updated_unix: i64,
}

/// A persisted multipart upload job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartJob {
    pub multipart_id: Uuid,
    pub upload_id: Option<Uuid>,
    pub bucket: String,
    pub object_key: String,
    pub s3_upload_id: Option<String>,
    pub part_size: u64,
    pub parts_json: String,
    pub status: String,
    pub created_unix: i64,
    pub updated_unix: i64,
}

/// A persisted Glacier restore job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreJob {
    pub restore_id: Uuid,
    pub vault_id: Uuid,
    pub pack_id: Uuid,
    pub bucket: String,
    pub object_key: String,
    pub tier: String,
    pub days: u32,
    pub status: String,
    pub requested_unix: i64,
    pub available_until_unix: Option<i64>,
    pub updated_unix: i64,
}

/// A persisted local/hot cache entry descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEntry {
    pub cache_id: Uuid,
    pub content_id: Uuid,
    pub bucket: String,
    pub object_key: String,
    pub size_bytes: u64,
    pub pinned: bool,
    pub created_unix: i64,
    pub last_access_unix: i64,
}

/// A retention reference pinning a pack for a reason (optionally a snapshot).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionReference {
    pub reference_id: Uuid,
    pub pack_id: Uuid,
    pub snapshot_id: Option<Uuid>,
    pub reason: String,
    pub created_unix: i64,
}

/// A recorded integrity check outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegrityCheckRecord {
    pub check_id: Uuid,
    pub target_kind: String,
    pub target_id: String,
    pub outcome: String,
    pub details: Option<String>,
    pub performed_unix: i64,
}

/// A remote catalog generation pointer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogGeneration {
    pub generation_id: Uuid,
    pub vault_id: Uuid,
    pub bucket: Option<String>,
    pub object_key: Option<String>,
    pub manifest_checksum: [u8; 32],
    pub is_current: bool,
    pub created_unix: i64,
}

// ---------------------------------------------------------------------------
// Content / file / directory identity derivation
// ---------------------------------------------------------------------------

/// Derive the vault-scoped content UUID for a whole-file identity.
///
/// Whole-file identity is `(plaintext SHA-256, original size)`. Different
/// logical paths and metadata that reference the same bytes share this UUID.
#[must_use]
pub fn content_id_for(vault_id: Uuid, plaintext_sha256: &[u8; 32], original_size: u64) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(CONTENT_DOMAIN);
    hasher.update(vault_id.as_bytes());
    hasher.update(plaintext_sha256);
    hasher.update(original_size.to_le_bytes());
    uuid_from_digest(&hasher.finalize().into())
}

fn uuid_from_digest(digest: &[u8; 32]) -> Uuid {
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Shape the 128 bits into a RFC-4122-shaped (version 5, variant) identifier
    // so it round-trips through standard UUID tooling. The bits are otherwise
    // a plain SHA-256 truncation.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// A stable digest of file metadata, used inside file ids and directory nodes.
#[must_use]
pub fn metadata_digest(metadata: &FileMetadata) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(META_DOMAIN);
    hasher.update(metadata.mode.to_le_bytes());
    hasher.update(metadata.uid.to_le_bytes());
    hasher.update(metadata.gid.to_le_bytes());
    hasher.update(metadata.modified_unix.to_le_bytes());
    hasher.update(metadata.modified_nanos.to_le_bytes());
    match metadata.created_unix {
        Some(value) => {
            hasher.update([1]);
            hasher.update(value.to_le_bytes());
        }
        None => hasher.update([0]),
    }
    match &metadata.symlink_target {
        Some(target) => {
            let bytes = path_bytes(target);
            hasher.update([1]);
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        None => hasher.update([0]),
    }
    let mut xattrs: Vec<&(String, Vec<u8>)> = metadata.extended_attributes.iter().collect();
    xattrs.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    hasher.update((xattrs.len() as u64).to_le_bytes());
    for (name, value) in xattrs {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
        hasher.update((value.len() as u64).to_le_bytes());
        hasher.update(value);
    }
    hasher.finalize().into()
}

fn file_id_for(
    kind: EntryKind,
    content_id: Option<Uuid>,
    plaintext_sha256: Option<&[u8; 32]>,
    original_size: Option<u64>,
    meta_digest: &[u8; 32],
) -> FileId {
    let mut hasher = Sha256::new();
    hasher.update(FILE_DOMAIN);
    hasher.update([kind.code()]);
    match content_id {
        Some(id) => {
            hasher.update([1]);
            hasher.update(id.as_bytes());
        }
        None => hasher.update([0]),
    }
    match plaintext_sha256 {
        Some(digest) => {
            hasher.update([1]);
            hasher.update(digest);
        }
        None => hasher.update([0]),
    }
    match original_size {
        Some(size) => {
            hasher.update([1]);
            hasher.update(size.to_le_bytes());
        }
        None => hasher.update([0]),
    }
    hasher.update(meta_digest);
    hasher.finalize().into()
}

fn directory_id_from(entries: &[EncodedEntry]) -> DirectoryId {
    let mut hasher = Sha256::new();
    hasher.update(DIR_DOMAIN);
    hasher.update((entries.len() as u64).to_le_bytes());
    for entry in entries {
        let name = entry.name.as_bytes();
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name);
        hasher.update([entry.kind.code()]);
        hasher.update(entry.reference);
        hasher.update(metadata_digest(&entry.metadata));
    }
    hasher.finalize().into()
}

#[allow(clippy::too_many_arguments)]
fn manifest_checksum_for(
    dataset_id: Uuid,
    parent: Option<Uuid>,
    created_unix: i64,
    format_version: u16,
    root: &DirectoryId,
    entry_count: u64,
    file_count: u64,
    total_plaintext_bytes: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MANIFEST_DOMAIN);
    hasher.update(dataset_id.as_bytes());
    match parent {
        Some(parent) => {
            hasher.update([1]);
            hasher.update(parent.as_bytes());
        }
        None => hasher.update([0]),
    }
    hasher.update(created_unix.to_le_bytes());
    hasher.update(format_version.to_le_bytes());
    hasher.update(root);
    hasher.update(entry_count.to_le_bytes());
    hasher.update(file_count.to_le_bytes());
    hasher.update(total_plaintext_bytes.to_le_bytes());
    hasher.finalize().into()
}

struct EncodedEntry {
    name: String,
    kind: EntryKind,
    reference: [u8; 32],
    metadata: FileMetadata,
}

fn path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_encoded_bytes().to_vec()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

fn default_dir_metadata() -> FileMetadata {
    FileMetadata {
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

fn digest_from(value: Vec<u8>) -> Result<[u8; 32]> {
    value
        .try_into()
        .map_err(|_| Error::Integrity("stored digest has the wrong width".into()))
}

fn opt_digest(value: Option<Vec<u8>>) -> Result<Option<[u8; 32]>> {
    value.map(digest_from).transpose()
}

fn u64_to_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| Error::Integrity("value exceeds i64 range".into()))
}

fn i64_to_u64(value: i64) -> Result<u64> {
    u64::try_from(value)
        .map_err(|_| Error::Integrity("negative value where a size was expected".into()))
}

fn uuid_of(text: &str) -> Result<Uuid> {
    Uuid::parse_str(text).map_err(|e| Error::Integrity(format!("invalid UUID in catalog: {e}")))
}

fn opt_uuid(value: Option<String>) -> Result<Option<Uuid>> {
    value.as_deref().map(uuid_of).transpose()
}

fn durability_from(name: &str) -> Result<Durability> {
    match name {
        "local-only" => Ok(Durability::LocalOnly),
        "s3-staged" => Ok(Durability::S3Staged),
        "backup-pending" => Ok(Durability::BackupPending),
        "archived-and-verified" => Ok(Durability::ArchivedAndVerified),
        other => Err(Error::Integrity(format!("unknown durability {other:?}"))),
    }
}

fn durability_name(value: Durability) -> &'static str {
    match value {
        Durability::LocalOnly => "local-only",
        Durability::S3Staged => "s3-staged",
        Durability::BackupPending => "backup-pending",
        Durability::ArchivedAndVerified => "archived-and-verified",
    }
}

fn storage_class_name(value: StorageClass) -> &'static str {
    match value {
        StorageClass::GlacierFlexibleRetrieval => "glacier-flexible-retrieval",
        StorageClass::GlacierDeepArchive => "glacier-deep-archive",
        StorageClass::GlacierInstantRetrieval => "glacier-instant-retrieval",
    }
}

fn storage_class_from(name: &str) -> Result<StorageClass> {
    match name {
        "glacier-flexible-retrieval" => Ok(StorageClass::GlacierFlexibleRetrieval),
        "glacier-deep-archive" => Ok(StorageClass::GlacierDeepArchive),
        "glacier-instant-retrieval" => Ok(StorageClass::GlacierInstantRetrieval),
        other => Err(Error::Integrity(format!("unknown storage class {other:?}"))),
    }
}

fn protection_name(value: ProtectionMode) -> &'static str {
    match value {
        ProtectionMode::Single => "single",
        ProtectionMode::Protected => "protected",
        ProtectionMode::Mirror => "mirror",
    }
}

fn protection_from(name: &str) -> Result<ProtectionMode> {
    match name {
        "single" => Ok(ProtectionMode::Single),
        "protected" => Ok(ProtectionMode::Protected),
        "mirror" => Ok(ProtectionMode::Mirror),
        other => Err(Error::Integrity(format!(
            "unknown protection mode {other:?}"
        ))),
    }
}

fn compression_name(value: CompressionAlgorithm) -> &'static str {
    match value {
        CompressionAlgorithm::None => "none",
        CompressionAlgorithm::Zstd => "zstd",
        CompressionAlgorithm::ZstdDictionary => "zstd-dictionary",
    }
}

fn compression_from(name: &str) -> Result<CompressionAlgorithm> {
    match name {
        "none" => Ok(CompressionAlgorithm::None),
        "zstd" => Ok(CompressionAlgorithm::Zstd),
        "zstd-dictionary" => Ok(CompressionAlgorithm::ZstdDictionary),
        other => Err(Error::Integrity(format!(
            "unknown compression algorithm {other:?}"
        ))),
    }
}

fn encryption_name(value: EncryptionAlgorithm) -> &'static str {
    match value {
        EncryptionAlgorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
    }
}

fn encryption_from(name: &str) -> Result<EncryptionAlgorithm> {
    match name {
        "xchacha20-poly1305" => Ok(EncryptionAlgorithm::XChaCha20Poly1305),
        other => Err(Error::Integrity(format!(
            "unknown encryption algorithm {other:?}"
        ))),
    }
}

/// Validate and split a logical path into its components.
///
/// Rejects absolute paths, `.`/`..` components, empty components (including
/// doubled or trailing separators), embedded NUL, excessive depth, and
/// over-length paths.
pub fn validate_logical_path(path: &str) -> Result<Vec<String>> {
    let invalid = || Error::InvalidPath(PathBuf::from(path));
    if path.is_empty() || path.len() > MAX_PATH_BYTES || path.contains('\0') {
        return Err(invalid());
    }
    let components: Vec<&str> = path.split('/').collect();
    if components.len() > MAX_PATH_DEPTH {
        return Err(invalid());
    }
    let mut out = Vec::with_capacity(components.len());
    for component in components {
        if component.is_empty() || component == "." || component == ".." {
            return Err(invalid());
        }
        out.push(component.to_string());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// In-memory namespace tree used while building snapshots
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct DirectoryNode {
    metadata: FileMetadata,
    children: BTreeMap<String, TreeNode>,
}

#[derive(Debug)]
enum TreeNode {
    Directory(Box<DirectoryNode>),
    Leaf(LeafNode),
}

#[derive(Debug)]
struct LeafNode {
    kind: EntryKind,
    metadata: FileMetadata,
    content_id: Option<Uuid>,
    plaintext_sha256: Option<[u8; 32]>,
    original_size: Option<u64>,
    file_id: FileId,
}

#[derive(Default)]
struct TreeStats {
    entry_count: u64,
    file_count: u64,
    total_plaintext_bytes: u64,
    contents: BTreeSet<Uuid>,
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// A SQLCipher-encrypted local catalog.
pub struct Catalog {
    conn: Connection,
    vault_id: Uuid,
}

impl std::fmt::Debug for Catalog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Catalog")
            .field("vault_id", &self.vault_id)
            .finish_non_exhaustive()
    }
}

impl Catalog {
    // -- opening -----------------------------------------------------------

    /// Open (or create) an encrypted catalog database at `path`.
    ///
    /// The key is applied with `PRAGMA key = "x'<hex>'"` before any other
    /// statement. Overwrite/rename safety of `path` is the caller's concern.
    pub fn open(path: &Path, vault_id: Uuid, key: &[u8; 32]) -> Result<Self> {
        let conn = Connection::open(path)?;
        Self::initialize(conn, vault_id, key, false)
    }

    /// Open a private in-memory catalog (for tests and transient use).
    pub fn in_memory(vault_id: Uuid, key: &[u8; 32]) -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::initialize(conn, vault_id, key, true)
    }

    fn initialize(
        conn: Connection,
        vault_id: Uuid,
        key: &[u8; 32],
        in_memory: bool,
    ) -> Result<Self> {
        apply_key(&conn, key)?;
        // Authenticate the database with the key before any statement that reads
        // pages (journal_mode changes and schema queries would otherwise surface
        // the wrong-key failure as an opaque SQLite error).
        verify_readable(&conn)?;
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if !in_memory {
            conn.execute_batch("PRAGMA journal_mode = WAL;")?;
        }
        conn.execute_batch("PRAGMA synchronous = FULL;")?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        migrate(&conn)?;
        let catalog = Self { conn, vault_id };
        catalog.ensure_vault()?;
        Ok(catalog)
    }

    /// The vault identifier this catalog is bound to.
    #[must_use]
    pub const fn vault_id(&self) -> Uuid {
        self.vault_id
    }

    /// Access the underlying connection (read-only introspection, tests).
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        &self.conn
    }

    fn ensure_vault(&self) -> Result<()> {
        let existing: Option<String> = self
            .conn
            .query_row("SELECT vault_id FROM vaults LIMIT 1", [], |row| row.get(0))
            .optional()?;
        match existing {
            Some(existing) => {
                if uuid_of(&existing)? != self.vault_id {
                    return Err(Error::Configuration(
                        "catalog belongs to a different vault".into(),
                    ));
                }
            }
            None => {
                self.conn.execute(
                    "INSERT INTO vaults (vault_id, format_version, created_unix) VALUES (?1, ?2, ?3)",
                    params![
                        self.vault_id.to_string(),
                        i64::from(CATALOG_FORMAT_VERSION),
                        now_unix()
                    ],
                )?;
            }
        }
        Ok(())
    }

    pub(crate) fn in_transaction<T>(&self, body: impl FnOnce() -> Result<T>) -> Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match body() {
            Ok(value) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(value)
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    fn log_transaction(
        &self,
        operation: &str,
        kind: &str,
        id: &str,
        detail: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO transaction_log (operation, entity_kind, entity_id, detail, created_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![operation, kind, id, detail, now_unix()],
        )?;
        Ok(())
    }

    // -- datasets ----------------------------------------------------------

    /// Create a dataset, returning its UUID.
    pub fn create_dataset(
        &self,
        name: &str,
        source_root: Option<&str>,
        description: Option<&str>,
    ) -> Result<Uuid> {
        if name.is_empty() {
            return Err(Error::Configuration(
                "dataset name must not be empty".into(),
            ));
        }
        let dataset_id = Uuid::new_v4();
        self.in_transaction(|| {
            self.conn.execute(
                "INSERT INTO datasets (dataset_id, vault_id, name, source_root, description, created_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    dataset_id.to_string(),
                    self.vault_id.to_string(),
                    name,
                    source_root,
                    description,
                    now_unix()
                ],
            )?;
            self.log_transaction("create", "dataset", &dataset_id.to_string(), Some(name))
        })?;
        Ok(dataset_id)
    }

    /// Restore a dataset with its original identity during catalog recovery.
    pub fn import_dataset(&self, dataset: &DatasetRecord) -> Result<()> {
        if dataset.vault_id != self.vault_id {
            return Err(Error::Authentication);
        }
        self.in_transaction(|| {
            self.conn.execute(
                "INSERT INTO datasets (dataset_id, vault_id, name, source_root, description, created_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    dataset.dataset_id.to_string(),
                    dataset.vault_id.to_string(),
                    dataset.name,
                    dataset.source_root,
                    dataset.description,
                    dataset.created_unix,
                ],
            )?;
            self.log_transaction(
                "recover",
                "dataset",
                &dataset.dataset_id.to_string(),
                None,
            )
        })
    }

    pub fn set_dataset_profile(
        &self,
        dataset_id: Uuid,
        profile: &crate::config::DatasetProfile,
    ) -> Result<()> {
        let _ = self.get_dataset(dataset_id)?;
        self.conn.execute(
            "INSERT INTO dataset_profiles (dataset_id, profile_json) VALUES (?1, ?2) \
             ON CONFLICT(dataset_id) DO UPDATE SET profile_json = excluded.profile_json",
            params![dataset_id.to_string(), serde_json::to_string(profile)?],
        )?;
        Ok(())
    }

    pub fn dataset_profile(&self, dataset_id: Uuid) -> Result<Option<DatasetProfileRecord>> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT profile_json FROM dataset_profiles WHERE dataset_id = ?1",
                params![dataset_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|json| {
            Ok(DatasetProfileRecord {
                dataset_id,
                profile: serde_json::from_str(&json)?,
            })
        })
        .transpose()
    }

    pub fn delete_dataset_profile(&self, dataset_id: Uuid) -> Result<()> {
        self.conn.execute(
            "DELETE FROM dataset_profiles WHERE dataset_id = ?1",
            params![dataset_id.to_string()],
        )?;
        Ok(())
    }

    pub fn list_dataset_profiles(&self) -> Result<Vec<DatasetProfileRecord>> {
        let mut statement = self
            .conn
            .prepare("SELECT dataset_id, profile_json FROM dataset_profiles ORDER BY dataset_id")?;
        let rows = statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut records = Vec::new();
        for row in rows {
            let (dataset, json) = row?;
            records.push(DatasetProfileRecord {
                dataset_id: uuid_of(&dataset)?,
                profile: serde_json::from_str(&json)?,
            });
        }
        Ok(records)
    }

    /// Return true when no logical or physical user data has been imported.
    pub fn is_empty(&self) -> Result<bool> {
        let datasets: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM datasets", [], |row| row.get(0))?;
        let packs: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM packs", [], |row| row.get(0))?;
        let snapshots: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM snapshots", [], |row| row.get(0))?;
        Ok(datasets == 0 && packs == 0 && snapshots == 0)
    }

    /// Delete an empty synthetic dataset created during physical-only recovery.
    pub fn delete_empty_dataset(&self, dataset_id: Uuid) -> Result<()> {
        self.in_transaction(|| {
            let snapshots: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM snapshots WHERE dataset_id = ?1",
                params![dataset_id.to_string()],
                |row| row.get(0),
            )?;
            let packs: i64 = self.conn.query_row(
                "SELECT COUNT(*) FROM packs WHERE dataset_id = ?1",
                params![dataset_id.to_string()],
                |row| row.get(0),
            )?;
            if snapshots != 0 || packs != 0 {
                return Err(Error::UnsafeOperation(
                    "refusing to delete a dataset that still has snapshots or packs".into(),
                ));
            }
            self.conn.execute(
                "DELETE FROM datasets WHERE dataset_id = ?1",
                params![dataset_id.to_string()],
            )?;
            Ok(())
        })
    }

    /// Fetch a dataset by id.
    pub fn get_dataset(&self, dataset_id: Uuid) -> Result<DatasetRecord> {
        self.conn
            .query_row(
                "SELECT dataset_id, vault_id, name, source_root, description, created_unix \
                 FROM datasets WHERE dataset_id = ?1",
                params![dataset_id.to_string()],
                row_dataset,
            )
            .optional()?
            .ok_or_else(|| Error::Unsupported(format!("dataset {dataset_id} not found")))?
    }

    /// List datasets in this vault, ordered by name.
    pub fn list_datasets(&self) -> Result<Vec<DatasetRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT dataset_id, vault_id, name, source_root, description, created_unix \
             FROM datasets WHERE vault_id = ?1 ORDER BY name",
        )?;
        let rows = statement.query_map(params![self.vault_id.to_string()], row_dataset)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    // -- content -----------------------------------------------------------

    /// Find an archived-and-verified content by whole-file identity.
    pub fn find_archived_content(
        &self,
        plaintext_sha256: &[u8; 32],
        original_size: u64,
    ) -> Result<Option<ContentRecord>> {
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT content_id FROM file_contents \
                 WHERE vault_id = ?1 AND plaintext_sha256 = ?2 AND original_size = ?3 \
                 AND durability = 'archived-and-verified'",
                params![
                    self.vault_id.to_string(),
                    plaintext_sha256.as_slice(),
                    u64_to_i64(original_size)?
                ],
                |row| row.get(0),
            )
            .optional()?;
        match id {
            Some(text) => Ok(Some(self.get_content(uuid_of(&text)?)?)),
            None => Ok(None),
        }
    }

    /// Fetch a content record, including its archive location when present.
    pub fn get_content(&self, content_id: Uuid) -> Result<ContentRecord> {
        let (digest, size, durability, created): (Vec<u8>, i64, String, i64) = self
            .conn
            .query_row(
                "SELECT plaintext_sha256, original_size, durability, created_unix \
                 FROM file_contents WHERE content_id = ?1",
                params![content_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?
            .ok_or_else(|| {
                Error::NotArchived(format!("content {content_id} is not in the catalog"))
            })?;
        Ok(ContentRecord {
            content_id,
            plaintext_sha256: digest_from(digest)?,
            original_size: i64_to_u64(size)?,
            durability: durability_from(&durability)?,
            location: self.archive_location(content_id)?,
            created_unix: created,
        })
    }

    fn archive_location(&self, content_id: Uuid) -> Result<Option<RecordLocation>> {
        self.conn
            .query_row(
                "SELECT pack_id, record_id, record_offset, record_length FROM content_locations \
                 WHERE content_id = ?1 AND location_kind = 'archive'",
                params![content_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()?
            .map(|(pack, record, offset, length)| {
                Ok(RecordLocation {
                    pack_id: uuid_of(&pack)?,
                    record_id: uuid_of(&record)?,
                    record_offset: i64_to_u64(offset)?,
                    record_length: i64_to_u64(length)?,
                })
            })
            .transpose()
    }

    fn content_is_archived(&self, content_id: Uuid) -> Result<bool> {
        let durability: Option<String> = self
            .conn
            .query_row(
                "SELECT durability FROM file_contents WHERE content_id = ?1",
                params![content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if durability.as_deref() != Some("archived-and-verified") {
            return Ok(false);
        }
        let ordinary: Option<String> = self
            .conn
            .query_row(
                "SELECT p.state FROM content_locations cl JOIN packs p ON p.pack_id = cl.pack_id \
                 WHERE cl.content_id = ?1 AND cl.location_kind = 'archive'",
                params![content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if ordinary.as_deref() == Some("verified") {
            return Ok(true);
        }
        let part_count: Option<i64> = self
            .conn
            .query_row(
                "SELECT part_count FROM xl_parts WHERE content_id = ?1 LIMIT 1",
                params![content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(part_count) = part_count else {
            return Ok(false);
        };
        let verified_count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT xp.pack_id) FROM xl_parts xp JOIN packs p ON p.pack_id = xp.pack_id \
             WHERE xp.content_id = ?1 AND p.state = 'verified'",
            params![content_id.to_string()],
            |row| row.get(0),
        )?;
        Ok(verified_count == part_count)
    }

    /// All contents physically present in a pack.
    pub fn list_pack_contents(&self, pack_id: Uuid) -> Result<Vec<ContentRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT content_id FROM content_locations WHERE pack_id = ?1 AND location_kind = 'archive' \
             UNION SELECT content_id FROM xl_parts WHERE pack_id = ?1 ORDER BY content_id",
        )?;
        let rows =
            statement.query_map(params![pack_id.to_string()], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(self.get_content(uuid_of(&row?)?)?);
        }
        Ok(out)
    }

    /// Reconstruct the pack records physically stored in a pack.
    pub fn list_pack_records(&self, pack_id: Uuid) -> Result<Vec<PackRecord>> {
        if let Some(manifest) = self.xl_manifest(pack_id)? {
            let part = self
                .xl_parts_for_content(manifest.series_id)?
                .into_iter()
                .find(|part| part.pack_id == pack_id)
                .ok_or_else(|| Error::Integrity("XL current part row is missing".into()))?;
            return Ok(vec![PackRecord {
                record_id: part.record_id,
                content_id: manifest.series_id,
                plaintext_sha256: part.part_sha256,
                original_size: part.part_length,
                compressed_size: part.compressed_size,
                record_offset: part.record_offset,
                record_length: part.record_length,
                compression_algorithm: part.compression_algorithm,
                encryption_algorithm: part.encryption_algorithm,
                key_reference: part.key_reference,
                dictionary_record_id: None,
            }]);
        }
        let mut statement = self.conn.prepare(
            "SELECT cl.content_id, cl.record_id, cl.record_offset, cl.record_length, \
                    cl.compressed_size, cl.compression_algorithm, cl.encryption_algorithm, \
                    cl.key_reference, cl.dictionary_record_id, fc.plaintext_sha256, fc.original_size \
             FROM content_locations cl \
             JOIN file_contents fc ON fc.content_id = cl.content_id \
             WHERE cl.pack_id = ?1 AND cl.location_kind = 'archive' \
             ORDER BY cl.record_offset",
        )?;
        let rows = statement.query_map(params![pack_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Vec<u8>>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (
                content,
                record,
                offset,
                length,
                compressed,
                compression,
                encryption,
                key_ref,
                dictionary_id,
                digest,
                size,
            ) = row?;
            out.push(PackRecord {
                record_id: uuid_of(&record)?,
                content_id: uuid_of(&content)?,
                plaintext_sha256: digest_from(digest)?,
                original_size: i64_to_u64(size)?,
                compressed_size: i64_to_u64(compressed)?,
                record_offset: i64_to_u64(offset)?,
                record_length: i64_to_u64(length)?,
                compression_algorithm: compression_from(&compression)?,
                encryption_algorithm: encryption_from(&encryption)?,
                key_reference: key_ref,
                dictionary_record_id: dictionary_id.as_deref().map(uuid_of).transpose()?,
            });
        }
        Ok(out)
    }

    // -- packs -------------------------------------------------------------

    /// Record a pack and its physical record locations transactionally.
    ///
    /// When `insert.state` is [`PackState::Verified`], every content in the
    /// index is marked `archived-and-verified` and receives its archive
    /// location. Contents previously archived elsewhere are rejected rather
    /// than silently duplicated, preserving "one archive record per content".
    pub fn insert_pack(&self, index: &PackIndex, insert: &PackInsert) -> Result<()> {
        if index.vault_id != self.vault_id {
            return Err(Error::Authentication);
        }
        self.in_transaction(|| {
            self.conn.execute(
                "INSERT INTO packs (pack_id, vault_id, dataset_id, bucket, object_key, storage_class, \
                 protection_mode, state, record_count, total_plaintext_bytes, total_compressed_bytes, \
                 total_encrypted_bytes, pack_checksum, pack_file_size, created_unix, uploaded_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    index.pack_id.to_string(),
                    self.vault_id.to_string(),
                    insert.dataset_id.map(|id| id.to_string()),
                    insert.bucket,
                    insert.object_key,
                    storage_class_name(insert.storage_class),
                    protection_name(insert.protection_mode),
                    insert.state.name(),
                    u64_to_i64(index.records.len() as u64)?,
                    u64_to_i64(index.total_plaintext_bytes)?,
                    u64_to_i64(index.total_compressed_bytes)?,
                    u64_to_i64(index.total_encrypted_bytes)?,
                    insert.full_pack_checksum.unwrap_or(index.pack_checksum).as_slice(),
                    insert.pack_file_size.map(u64_to_i64).transpose()?,
                    index.created_unix,
                    (insert.state == PackState::Verified).then(now_unix),
                ],
            )?;
            let verified = insert.state == PackState::Verified;
            if let Some(manifest) = &index.xl_manifest
                && (index.records.len() != 1 || manifest.current()?.pack_id != index.pack_id)
            {
                return Err(Error::Integrity(
                    "XL index and current pack identity disagree".into(),
                ));
            }
            for record in &index.records {
                if let Some(manifest) = &index.xl_manifest {
                    self.xl_record_location(index.pack_id, record, manifest, verified)?;
                } else {
                    if self.xl_part_count(record.content_id)? > 0 {
                        return Err(Error::UnsafeOperation(format!(
                            "content {} already has XL archive parts",
                            record.content_id
                        )));
                    }
                    self.record_location(index.pack_id, record, verified)?;
                }
            }
            if let Some(capsule) = &insert.capsule {
                self.conn.execute(
                    "INSERT INTO pack_capsules (capsule_id, pack_id, bucket, object_key, checksum, created_unix, verified) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        capsule.capsule_id.to_string(),
                        index.pack_id.to_string(),
                        capsule.bucket,
                        capsule.object_key,
                        capsule.checksum.as_slice(),
                        now_unix(),
                        i64::from(verified),
                    ],
                )?;
            }
            self.log_transaction(
                "insert",
                "pack",
                &index.pack_id.to_string(),
                Some(insert.state.name()),
            )
        })
    }

    fn record_location(&self, pack_id: Uuid, record: &PackRecord, verified: bool) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO file_contents (content_id, vault_id, plaintext_sha256, original_size, durability, created_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.content_id.to_string(),
                self.vault_id.to_string(),
                record.plaintext_sha256.as_slice(),
                u64_to_i64(record.original_size)?,
                durability_name(Durability::LocalOnly),
                now_unix(),
            ],
        )?;
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT pack_id FROM content_locations WHERE content_id = ?1 AND location_kind = 'archive'",
                params![record.content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        match existing {
            Some(existing) if existing != pack_id.to_string() => {
                return Err(Error::UnsafeOperation(format!(
                    "content {} already has an archive location in pack {existing}",
                    record.content_id
                )));
            }
            Some(_) => {}
            None => {
                self.conn.execute(
                    "INSERT INTO content_locations (content_id, location_kind, pack_id, record_id, record_offset, \
                     record_length, compressed_size, compression_algorithm, encryption_algorithm, key_reference, dictionary_record_id, created_unix) \
                     VALUES (?1, 'archive', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        record.content_id.to_string(),
                        pack_id.to_string(),
                        record.record_id.to_string(),
                        u64_to_i64(record.record_offset)?,
                        u64_to_i64(record.record_length)?,
                        u64_to_i64(record.compressed_size)?,
                        compression_name(record.compression_algorithm),
                        encryption_name(record.encryption_algorithm),
                        record.key_reference,
                        record.dictionary_record_id.map(|id| id.to_string()),
                        now_unix(),
                    ],
                )?;
            }
        }
        if verified {
            self.conn.execute(
                "UPDATE file_contents SET durability = 'archived-and-verified' WHERE content_id = ?1",
                params![record.content_id.to_string()],
            )?;
        }
        Ok(())
    }

    fn xl_part_count(&self, content_id: Uuid) -> Result<i64> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM xl_parts WHERE content_id = ?1",
            params![content_id.to_string()],
            |row| row.get(0),
        )?)
    }

    fn xl_record_location(
        &self,
        pack_id: Uuid,
        record: &PackRecord,
        manifest: &crate::pack::XlPackManifest,
        verified: bool,
    ) -> Result<()> {
        manifest.validate_record(record)?;
        if manifest.current()?.pack_id != pack_id {
            return Err(Error::Integrity("XL record is in the wrong pack".into()));
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO file_contents (content_id, vault_id, plaintext_sha256, original_size, durability, created_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.content_id.to_string(),
                self.vault_id.to_string(),
                manifest.whole_file_sha256.as_slice(),
                u64_to_i64(manifest.whole_file_size)?,
                durability_name(Durability::LocalOnly),
                now_unix(),
            ],
        )?;
        let identity: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT plaintext_sha256, original_size FROM file_contents WHERE content_id = ?1",
                params![record.content_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if identity.as_ref().is_some_and(|(digest, size)| {
            digest.as_slice() != manifest.whole_file_sha256
                || i64_to_u64(*size).ok() != Some(manifest.whole_file_size)
        }) {
            return Err(Error::Integrity("XL whole-file identity mismatch".into()));
        }
        let ordinary: Option<String> = self
            .conn
            .query_row(
                "SELECT pack_id FROM content_locations WHERE content_id = ?1 AND location_kind = 'archive'",
                params![record.content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if ordinary.is_some() {
            return Err(Error::UnsafeOperation(format!(
                "content {} already has an ordinary archive record",
                record.content_id
            )));
        }
        let existing: Option<(String, String, i64, Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT pack_id, record_id, part_length, part_sha256, part_count FROM xl_parts \
                 WHERE content_id = ?1 AND part_index = ?2",
                params![record.content_id.to_string(), manifest.part.part_index],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        if let Some((existing_pack, existing_record, length, digest, count)) = existing {
            if existing_pack != pack_id.to_string()
                || existing_record != record.record_id.to_string()
                || i64_to_u64(length)? != manifest.current()?.part_length
                || digest.as_slice() != manifest.part_plaintext_sha256
                || u32::try_from(count).ok() != Some(manifest.part.part_count)
            {
                return Err(Error::UnsafeOperation(format!(
                    "content {} already has a different XL part layout",
                    record.content_id
                )));
            }
        } else {
            self.conn.execute(
                "INSERT INTO xl_parts (content_id, part_index, part_count, pack_id, record_id, record_offset, \
                 record_length, part_offset, part_length, part_sha256, whole_sha256, whole_size, compressed_size, \
                 compression_algorithm, encryption_algorithm, key_reference, required_json, created_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
                params![
                    record.content_id.to_string(),
                    manifest.part.part_index,
                    manifest.part.part_count,
                    pack_id.to_string(),
                    record.record_id.to_string(),
                    u64_to_i64(record.record_offset)?,
                    u64_to_i64(record.record_length)?,
                    u64_to_i64(manifest.part_offset)?,
                    u64_to_i64(manifest.current()?.part_length)?,
                    manifest.part_plaintext_sha256.as_slice(),
                    manifest.whole_file_sha256.as_slice(),
                    u64_to_i64(manifest.whole_file_size)?,
                    u64_to_i64(record.compressed_size)?,
                    compression_name(record.compression_algorithm),
                    encryption_name(record.encryption_algorithm),
                    record.key_reference,
                    serde_json::to_string(&manifest.required_packs)?,
                    now_unix(),
                ],
            )?;
        }
        if verified {
            self.refresh_xl_durability(record.content_id)?;
        }
        Ok(())
    }

    fn refresh_xl_durability(&self, content_id: Uuid) -> Result<()> {
        let part_count: Option<i64> = self
            .conn
            .query_row(
                "SELECT part_count FROM xl_parts WHERE content_id = ?1 LIMIT 1",
                params![content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        let Some(part_count) = part_count else {
            return Ok(());
        };
        let verified_count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT xp.pack_id) FROM xl_parts xp JOIN packs p ON p.pack_id = xp.pack_id \
             WHERE xp.content_id = ?1 AND p.state = 'verified'",
            params![content_id.to_string()],
            |row| row.get(0),
        )?;
        let durability = if verified_count == part_count {
            Durability::ArchivedAndVerified
        } else {
            Durability::BackupPending
        };
        self.conn.execute(
            "UPDATE file_contents SET durability = ?2 WHERE content_id = ?1",
            params![content_id.to_string(), durability_name(durability)],
        )?;
        Ok(())
    }

    pub fn xl_required_pack_ids(&self, content_id: Uuid) -> Result<Vec<Uuid>> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT required_json FROM xl_parts WHERE content_id = ?1 LIMIT 1",
                params![content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        json.map(|json| {
            let references: Vec<crate::pack::XlPackReference> = serde_json::from_str(&json)?;
            Ok(references
                .into_iter()
                .map(|reference| reference.pack_id)
                .collect())
        })
        .transpose()
        .map(|value| value.unwrap_or_default())
    }

    pub fn xl_parts_for_content(&self, content_id: Uuid) -> Result<Vec<XlContentPart>> {
        let mut statement = self.conn.prepare(
            "SELECT pack_id, record_id, record_offset, record_length, part_index, part_count, \
             part_offset, part_length, part_sha256, compressed_size, compression_algorithm, \
             encryption_algorithm, key_reference, required_json FROM xl_parts WHERE content_id = ?1 ORDER BY part_index",
        )?;
        let rows = statement.query_map(params![content_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, Vec<u8>>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, String>(11)?,
                row.get::<_, String>(12)?,
                row.get::<_, String>(13)?,
            ))
        })?;
        let mut parts = Vec::new();
        for row in rows {
            let (
                pack,
                record,
                record_offset,
                record_length,
                part_index,
                part_count,
                part_offset,
                part_length,
                part_sha256,
                compressed_size,
                compression,
                encryption,
                key_reference,
                required_json,
            ) = row?;
            parts.push(XlContentPart {
                pack_id: uuid_of(&pack)?,
                record_id: uuid_of(&record)?,
                record_offset: i64_to_u64(record_offset)?,
                record_length: i64_to_u64(record_length)?,
                part_index: u32::try_from(part_index)
                    .map_err(|_| Error::Integrity("negative XL part index".into()))?,
                part_count: u32::try_from(part_count)
                    .map_err(|_| Error::Integrity("negative XL part count".into()))?,
                part_offset: i64_to_u64(part_offset)?,
                part_length: i64_to_u64(part_length)?,
                part_sha256: digest_from(part_sha256)?,
                compressed_size: i64_to_u64(compressed_size)?,
                compression_algorithm: compression_from(&compression)?,
                encryption_algorithm: encryption_from(&encryption)?,
                key_reference,
                required_packs: serde_json::from_str(&required_json)?,
            });
        }
        Ok(parts)
    }

    pub fn xl_manifest(&self, pack_id: Uuid) -> Result<Option<crate::pack::XlPackManifest>> {
        let row = self
            .conn
            .query_row(
                "SELECT content_id, part_index, part_count, part_offset, part_sha256, whole_sha256, whole_size, required_json \
                 FROM xl_parts WHERE pack_id = ?1",
                params![pack_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, Vec<u8>>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, String>(7)?,
                    ))
                },
            )
            .optional()?;
        row.map(
            |(
                content,
                part_index,
                part_count,
                part_offset,
                part_sha,
                whole_sha,
                whole_size,
                required_json,
            )| {
                Ok(crate::pack::XlPackManifest {
                    series_id: uuid_of(&content)?,
                    whole_file_sha256: digest_from(whole_sha)?,
                    whole_file_size: i64_to_u64(whole_size)?,
                    part: crate::pack::XlPart {
                        part_index: u32::try_from(part_index)
                            .map_err(|_| Error::Integrity("invalid XL part index".into()))?,
                        part_count: u32::try_from(part_count)
                            .map_err(|_| Error::Integrity("invalid XL part count".into()))?,
                    },
                    part_offset: i64_to_u64(part_offset)?,
                    part_plaintext_sha256: digest_from(part_sha)?,
                    required_packs: serde_json::from_str(&required_json)?,
                })
            },
        )
        .transpose()
    }

    /// Promote a pending pack to verified, marking its contents archived.
    pub fn mark_pack_verified(&self, pack_id: Uuid) -> Result<()> {
        self.in_transaction(|| {
            let changed = self.conn.execute(
                "UPDATE packs SET state = 'verified', uploaded_unix = ?2 WHERE pack_id = ?1 AND state != 'verified'",
                params![pack_id.to_string(), now_unix()],
            )?;
            if changed == 0 {
                let exists: Option<String> = self
                    .conn
                    .query_row(
                        "SELECT pack_id FROM packs WHERE pack_id = ?1",
                        params![pack_id.to_string()],
                        |row| row.get(0),
                    )
                    .optional()?;
                if exists.is_none() {
                    return Err(Error::Unsupported(format!("pack {pack_id} not found")));
                }
            }
            self.conn.execute(
                "UPDATE file_contents SET durability = 'archived-and-verified' WHERE content_id IN \
                 (SELECT content_id FROM content_locations WHERE pack_id = ?1 AND location_kind = 'archive')",
                params![pack_id.to_string()],
            )?;
            let xl_contents = {
                let mut statement = self
                    .conn
                    .prepare("SELECT content_id FROM xl_parts WHERE pack_id = ?1")?;
                let rows = statement.query_map(params![pack_id.to_string()], |row| {
                    row.get::<_, String>(0)
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            for content in xl_contents {
                self.refresh_xl_durability(uuid_of(&content)?)?;
            }
            self.log_transaction("verify", "pack", &pack_id.to_string(), None)
        })
    }

    /// Fetch a pack record.
    pub fn get_pack(&self, pack_id: Uuid) -> Result<CatalogPack> {
        self.conn
            .query_row(
                "SELECT pack_id, vault_id, dataset_id, bucket, object_key, storage_class, protection_mode, \
                 state, record_count, total_plaintext_bytes, total_compressed_bytes, total_encrypted_bytes, \
                 pack_checksum, pack_file_size, created_unix, uploaded_unix FROM packs WHERE pack_id = ?1",
                params![pack_id.to_string()],
                row_pack,
            )
            .optional()?
            .ok_or_else(|| Error::Unsupported(format!("pack {pack_id} not found")))?
    }

    /// List all packs.
    pub fn list_packs(&self) -> Result<Vec<CatalogPack>> {
        let mut statement = self.conn.prepare(
            "SELECT pack_id, vault_id, dataset_id, bucket, object_key, storage_class, protection_mode, \
             state, record_count, total_plaintext_bytes, total_compressed_bytes, total_encrypted_bytes, \
             pack_checksum, pack_file_size, created_unix, uploaded_unix FROM packs ORDER BY created_unix",
        )?;
        let rows = statement.query_map([], row_pack)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Fetch a capsule record for a pack, if any.
    pub fn get_capsule(&self, pack_id: Uuid) -> Result<Option<CapsuleRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT capsule_id, pack_id, bucket, object_key, checksum, created_unix, verified \
                 FROM pack_capsules WHERE pack_id = ?1",
                params![pack_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()?;
        row.map(
            |(capsule, pack, bucket, key, checksum, created, verified)| {
                Ok(CapsuleRecord {
                    capsule_id: uuid_of(&capsule)?,
                    pack_id: uuid_of(&pack)?,
                    bucket,
                    object_key: key,
                    checksum: digest_from(checksum)?,
                    created_unix: created,
                    verified: verified != 0,
                })
            },
        )
        .transpose()
    }

    // -- snapshots ---------------------------------------------------------

    /// Build (prepare) a snapshot from logical entries.
    ///
    /// This validates and normalizes paths, composes the copy-on-write
    /// directory tree, persists the immutable nodes, and records a snapshot in
    /// the `prepared` state. The returned [`PreparedSnapshot`] lists the
    /// contents that still need archiving before [`Catalog::complete_snapshot`]
    /// will succeed.
    pub fn prepare_snapshot(
        &self,
        spec: &SnapshotSpec,
        entries: &[LogicalEntry],
    ) -> Result<PreparedSnapshot> {
        self.prepare_snapshot_with_id(Uuid::new_v4(), spec, entries)
    }

    /// Restore a snapshot with its original identity during catalog recovery.
    pub fn prepare_snapshot_with_id(
        &self,
        snapshot_id: Uuid,
        spec: &SnapshotSpec,
        entries: &[LogicalEntry],
    ) -> Result<PreparedSnapshot> {
        if spec.format_version != CATALOG_FORMAT_VERSION {
            return Err(Error::Unsupported(format!(
                "catalog format version {}",
                spec.format_version
            )));
        }
        // Ensure the dataset exists before touching the namespace.
        let _dataset = self.get_dataset(spec.dataset_id)?;
        let parent = match spec.parent_snapshot_id {
            Some(parent) => Some(parent),
            None => self.latest_complete_snapshot(spec.dataset_id)?,
        };
        if let Some(parent) = parent {
            let record = self.get_snapshot(parent)?;
            if record.dataset_id != spec.dataset_id {
                return Err(Error::Configuration(
                    "snapshot parent belongs to a different dataset".into(),
                ));
            }
        }

        let mut root = self.build_tree(entries)?;
        root.metadata = default_dir_metadata();

        self.in_transaction(|| {
            let mut stats = TreeStats::default();
            let root_id = self.persist_directory(&root, &mut stats)?;
            let namespace = self.list_namespace(root_id, MAX_PATH_DEPTH)?;
            self.rebuild_search_index(root_id, &namespace)?;
            let manifest_checksum = manifest_checksum_for(
                spec.dataset_id,
                parent,
                spec.created_unix,
                spec.format_version,
                &root_id,
                stats.entry_count,
                stats.file_count,
                stats.total_plaintext_bytes,
            );
            self.conn.execute(
                "INSERT INTO snapshots (snapshot_id, vault_id, dataset_id, parent_snapshot_id, created_unix, \
                 committed_unix, root_directory_id, format_version, manifest_checksum, status, retained, \
                 entry_count, file_count, total_plaintext_bytes) \
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, 'prepared', 1, ?9, ?10, ?11)",
                params![
                    snapshot_id.to_string(),
                    self.vault_id.to_string(),
                    spec.dataset_id.to_string(),
                    parent.map(|id| id.to_string()),
                    spec.created_unix,
                    root_id.as_slice(),
                    i64::from(spec.format_version),
                    manifest_checksum.as_slice(),
                    u64_to_i64(stats.entry_count)?,
                    u64_to_i64(stats.file_count)?,
                    u64_to_i64(stats.total_plaintext_bytes)?,
                ],
            )?;
            self.log_transaction("prepare", "snapshot", &snapshot_id.to_string(), None)?;

            let mut required = Vec::new();
            for content_id in &stats.contents {
                if !self.content_is_archived(*content_id)? {
                    required.push(self.get_content(*content_id)?);
                }
            }
            Ok(PreparedSnapshot {
                snapshot_id,
                root_directory_id: root_id,
                manifest_checksum,
                required_contents: required,
                entry_count: stats.entry_count,
                file_count: stats.file_count,
                total_plaintext_bytes: stats.total_plaintext_bytes,
            })
        })
    }

    /// Import a snapshot after its complete directory closure has been imported.
    ///
    /// The recursive namespace walk is performed in SQL and every authenticated
    /// manifest field is reproduced before the original snapshot record is
    /// inserted. The return value is the distinct set of contents that are not
    /// archived through verified packs.
    pub fn import_recovered_snapshot(&self, snapshot: &SnapshotRecord) -> Result<Vec<Uuid>> {
        if snapshot.vault_id != self.vault_id {
            return Err(Error::Authentication);
        }
        if snapshot.format_version != CATALOG_FORMAT_VERSION {
            return Err(Error::Unsupported(format!(
                "catalog format version {}",
                snapshot.format_version
            )));
        }

        self.in_transaction(|| {
            let dataset = self.get_dataset(snapshot.dataset_id)?;
            if dataset.vault_id != snapshot.vault_id {
                return Err(Error::Integrity(format!(
                    "snapshot {} dataset belongs to a different vault",
                    snapshot.snapshot_id
                )));
            }
            if let Some(parent_id) = snapshot.parent_snapshot_id {
                let parent = self.get_snapshot(parent_id)?;
                if parent.vault_id != snapshot.vault_id
                    || parent.dataset_id != snapshot.dataset_id
                {
                    return Err(Error::Integrity(format!(
                        "snapshot {parent_id} is not a parent from the same dataset"
                    )));
                }
            }

            let directory_rows = {
                let mut statement = self.conn.prepare(
                    "WITH RECURSIVE reachable(directory_id) AS ( \
                         SELECT ?1 \
                         UNION \
                         SELECT de.child_directory_id FROM directory_entries de \
                         JOIN reachable r ON r.directory_id = de.directory_id \
                         WHERE de.child_directory_id IS NOT NULL \
                     ) \
                     SELECT r.directory_id, d.vault_id, d.format_version, d.entry_count, \
                            (SELECT COUNT(*) FROM directory_entries counted \
                             WHERE counted.directory_id = r.directory_id) \
                     FROM reachable r \
                     LEFT JOIN directories d ON d.directory_id = r.directory_id \
                     ORDER BY r.directory_id",
                )?;
                let rows = statement.query_map(
                    params![snapshot.root_directory_id.as_slice()],
                    |row| {
                        Ok((
                            row.get::<_, Vec<u8>>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, Option<i64>>(2)?,
                            row.get::<_, Option<i64>>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    },
                )?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let directory_count = directory_rows.len();
            let mut present_directories = 0_usize;
            let mut closure = BTreeSet::new();
            for (id, vault, format_version, stored_entries, actual_entries) in directory_rows {
                let id = digest_from(id)?;
                if !closure.insert(id) {
                    return Err(Error::Integrity(format!(
                        "directory {} occurs more than once in the recursive closure",
                        hex::encode(id)
                    )));
                }
                let Some(vault) = vault else {
                    return Err(Error::Integrity(format!(
                        "reachable directory {} has not been imported",
                        hex::encode(id)
                    )));
                };
                present_directories += 1;
                if uuid_of(&vault)? != self.vault_id
                    || format_version != Some(i64::from(CATALOG_FORMAT_VERSION))
                {
                    return Err(Error::Integrity(format!(
                        "reachable directory {} has incompatible identity or format",
                        hex::encode(id)
                    )));
                }
                if stored_entries != Some(actual_entries) {
                    return Err(Error::Integrity(format!(
                        "reachable directory {} has an incorrect stored entry count",
                        hex::encode(id)
                    )));
                }
            }
            if directory_count == 0 || present_directories != directory_count {
                return Err(Error::Integrity(
                    "snapshot directory closure is incomplete".into(),
                ));
            }

            let (entry_count, file_count, total_bytes, missing_file_nodes) = self.conn.query_row(
                "WITH RECURSIVE reachable(directory_id) AS ( \
                     SELECT ?1 \
                     UNION ALL \
                     SELECT de.child_directory_id FROM directory_entries de \
                     JOIN reachable r ON r.directory_id = de.directory_id \
                     WHERE de.child_directory_id IS NOT NULL \
                 ) \
                 SELECT COUNT(de.name), \
                        COALESCE(SUM(CASE WHEN de.kind IN ('file','symlink') THEN 1 ELSE 0 END), 0), \
                        COALESCE(SUM(CASE WHEN de.kind = 'file' THEN f.original_size ELSE 0 END), 0), \
                        COALESCE(SUM(CASE WHEN de.kind IN ('file','symlink') AND f.file_id IS NULL THEN 1 ELSE 0 END), 0) \
                 FROM reachable r \
                 LEFT JOIN directory_entries de ON de.directory_id = r.directory_id \
                 LEFT JOIN files f ON f.file_id = de.file_id",
                params![snapshot.root_directory_id.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )?;
            if missing_file_nodes != 0 {
                return Err(Error::Integrity(format!(
                    "snapshot namespace has {missing_file_nodes} missing file node(s)"
                )));
            }
            let entry_count = i64_to_u64(entry_count)?;
            let file_count = i64_to_u64(file_count)?;
            let total_plaintext_bytes = i64_to_u64(total_bytes)?;
            if entry_count != snapshot.entry_count
                || file_count != snapshot.file_count
                || total_plaintext_bytes != snapshot.total_plaintext_bytes
            {
                return Err(Error::Integrity(format!(
                    "snapshot {} namespace counts do not match its manifest",
                    snapshot.snapshot_id
                )));
            }
            let expected_manifest = manifest_checksum_for(
                snapshot.dataset_id,
                snapshot.parent_snapshot_id,
                snapshot.created_unix,
                snapshot.format_version,
                &snapshot.root_directory_id,
                entry_count,
                file_count,
                total_plaintext_bytes,
            );
            if expected_manifest != snapshot.manifest_checksum {
                return Err(Error::Integrity(format!(
                    "snapshot {} does not match its immutable manifest checksum",
                    snapshot.snapshot_id
                )));
            }

            let content_ids = {
                let mut statement = self.conn.prepare(
                    "WITH RECURSIVE reachable(directory_id) AS ( \
                         SELECT ?1 \
                         UNION \
                         SELECT de.child_directory_id FROM directory_entries de \
                         JOIN reachable r ON r.directory_id = de.directory_id \
                         WHERE de.child_directory_id IS NOT NULL \
                     ) \
                     SELECT DISTINCT f.content_id FROM reachable r \
                     JOIN directory_entries de ON de.directory_id = r.directory_id \
                     JOIN files f ON f.file_id = de.file_id \
                     WHERE f.content_id IS NOT NULL ORDER BY f.content_id",
                )?;
                let rows = statement.query_map(
                    params![snapshot.root_directory_id.as_slice()],
                    |row| row.get::<_, String>(0),
                )?;
                rows.map(|row| uuid_of(&row?)).collect::<Result<Vec<_>>>()?
            };
            let mut missing = Vec::new();
            for content_id in content_ids {
                if !self.content_is_archived(content_id)? {
                    missing.push(content_id);
                }
            }
            if snapshot.retained && !missing.is_empty() {
                return Err(Error::NotArchived(format!(
                    "snapshot {} has {} unarchived content(s), first {}",
                    snapshot.snapshot_id,
                    missing.len(),
                    missing[0]
                )));
            }

            let existing = self
                .conn
                .query_row(
                    "SELECT snapshot_id, vault_id, dataset_id, parent_snapshot_id, created_unix, committed_unix, \
                     root_directory_id, format_version, manifest_checksum, status, retained, entry_count, \
                     file_count, total_plaintext_bytes FROM snapshots WHERE snapshot_id = ?1",
                    params![snapshot.snapshot_id.to_string()],
                    row_snapshot,
                )
                .optional()?
                .transpose()?;
            if let Some(existing) = existing {
                if existing != *snapshot {
                    return Err(Error::Integrity(format!(
                        "snapshot {} conflicts with its existing catalog record",
                        snapshot.snapshot_id
                    )));
                }
                return Ok(missing);
            }

            let status = match snapshot.status {
                SnapshotStatus::Prepared => "prepared",
                SnapshotStatus::Complete => "complete",
                SnapshotStatus::Failed => "failed",
            };
            self.conn.execute(
                "INSERT INTO snapshots (snapshot_id, vault_id, dataset_id, parent_snapshot_id, created_unix, \
                 committed_unix, root_directory_id, format_version, manifest_checksum, status, retained, \
                 entry_count, file_count, total_plaintext_bytes) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    snapshot.snapshot_id.to_string(),
                    snapshot.vault_id.to_string(),
                    snapshot.dataset_id.to_string(),
                    snapshot.parent_snapshot_id.map(|id| id.to_string()),
                    snapshot.created_unix,
                    snapshot.committed_unix,
                    snapshot.root_directory_id.as_slice(),
                    i64::from(snapshot.format_version),
                    snapshot.manifest_checksum.as_slice(),
                    status,
                    i64::from(snapshot.retained),
                    u64_to_i64(snapshot.entry_count)?,
                    u64_to_i64(snapshot.file_count)?,
                    u64_to_i64(snapshot.total_plaintext_bytes)?,
                ],
            )?;
            self.log_transaction(
                "recover",
                "snapshot",
                &snapshot.snapshot_id.to_string(),
                None,
            )?;
            let namespace = self.list_namespace(snapshot.root_directory_id, MAX_PATH_DEPTH)?;
            self.rebuild_search_index(snapshot.root_directory_id, &namespace)?;
            Ok(missing)
        })
    }

    /// Mark a prepared snapshot complete.
    ///
    /// Fails with [`Error::NotArchived`] unless every content reachable from the
    /// snapshot root is archived-and-verified through a verified pack.
    pub fn complete_snapshot(&self, snapshot_id: Uuid) -> Result<SnapshotRecord> {
        let snapshot = self.get_snapshot(snapshot_id)?;
        if snapshot.status == SnapshotStatus::Complete {
            return Ok(snapshot);
        }
        if snapshot.status != SnapshotStatus::Prepared {
            return Err(Error::Unsupported(format!(
                "snapshot {snapshot_id} is not prepared"
            )));
        }
        let mut missing = Vec::new();
        for content_id in self.snapshot_content_ids(snapshot.root_directory_id)? {
            if !self.content_is_archived(content_id)? {
                missing.push(content_id);
            }
        }
        if !missing.is_empty() {
            return Err(Error::NotArchived(format!(
                "snapshot {snapshot_id} has {} unarchived content(s), first {}",
                missing.len(),
                missing[0]
            )));
        }
        self.in_transaction(|| {
            self.conn.execute(
                "UPDATE snapshots SET status = 'complete', committed_unix = ?2 WHERE snapshot_id = ?1",
                params![snapshot_id.to_string(), now_unix()],
            )?;
            self.log_transaction("complete", "snapshot", &snapshot_id.to_string(), None)
        })?;
        self.get_snapshot(snapshot_id)
    }

    /// Fetch a snapshot.
    pub fn get_snapshot(&self, snapshot_id: Uuid) -> Result<SnapshotRecord> {
        self.conn
            .query_row(
                "SELECT snapshot_id, vault_id, dataset_id, parent_snapshot_id, created_unix, committed_unix, \
                 root_directory_id, format_version, manifest_checksum, status, retained, entry_count, \
                 file_count, total_plaintext_bytes FROM snapshots WHERE snapshot_id = ?1",
                params![snapshot_id.to_string()],
                row_snapshot,
            )
            .optional()?
            .ok_or_else(|| Error::Unsupported(format!("snapshot {snapshot_id} not found")))?
    }

    /// List snapshots for a dataset, oldest first.
    pub fn list_snapshots(&self, dataset_id: Uuid) -> Result<Vec<SnapshotRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT snapshot_id, vault_id, dataset_id, parent_snapshot_id, created_unix, committed_unix, \
             root_directory_id, format_version, manifest_checksum, status, retained, entry_count, \
             file_count, total_plaintext_bytes FROM snapshots WHERE dataset_id = ?1 ORDER BY created_unix, rowid",
        )?;
        let rows = statement.query_map(params![dataset_id.to_string()], row_snapshot)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// List every retained, completed snapshot in the vault.
    pub fn list_retained_snapshots(&self) -> Result<Vec<SnapshotRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT snapshot_id, vault_id, dataset_id, parent_snapshot_id, created_unix, committed_unix, \
             root_directory_id, format_version, manifest_checksum, status, retained, entry_count, \
             file_count, total_plaintext_bytes FROM snapshots \
             WHERE vault_id = ?1 AND status = 'complete' AND retained = 1 ORDER BY created_unix",
        )?;
        let rows = statement.query_map(params![self.vault_id.to_string()], row_snapshot)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// The latest complete snapshot for a dataset, if any.
    pub fn latest_complete_snapshot(&self, dataset_id: Uuid) -> Result<Option<Uuid>> {
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT snapshot_id FROM snapshots WHERE dataset_id = ?1 AND status = 'complete' \
                 ORDER BY created_unix DESC, rowid DESC LIMIT 1",
                params![dataset_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        id.as_deref().map(uuid_of).transpose()
    }

    /// Alias of [`Catalog::latest_complete_snapshot`] for convenience.
    pub fn latest_snapshot(&self, dataset_id: Uuid) -> Result<Option<Uuid>> {
        self.latest_complete_snapshot(dataset_id)
    }

    /// Mark a snapshot as failed/abandoned.
    pub fn fail_snapshot(&self, snapshot_id: Uuid) -> Result<()> {
        self.conn.execute(
            "UPDATE snapshots SET status = 'failed', retained = 0 WHERE snapshot_id = ?1 AND status = 'prepared'",
            params![snapshot_id.to_string()],
        )?;
        self.log_transaction("fail", "snapshot", &snapshot_id.to_string(), None)
    }

    /// Flag or unflag a completed snapshot as retained (GC eligibility hint).
    pub fn set_snapshot_retained(&self, snapshot_id: Uuid, retained: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE snapshots SET retained = ?2 WHERE snapshot_id = ?1",
            params![snapshot_id.to_string(), i64::from(retained)],
        )?;
        Ok(())
    }

    /// Mark a snapshot as deleted by releasing its retention flag.
    pub fn delete_snapshot(&self, snapshot_id: Uuid) -> Result<()> {
        self.conn.execute(
            "UPDATE snapshots SET retained = 0 WHERE snapshot_id = ?1",
            params![snapshot_id.to_string()],
        )?;
        self.log_transaction("delete", "snapshot", &snapshot_id.to_string(), None)
    }

    // -- namespace ---------------------------------------------------------

    /// Export one immutable directory node for streaming catalog recovery.
    pub fn recovery_directory(&self, directory_id: DirectoryId) -> Result<RecoveryDirectory> {
        self.ensure_directory_exists(directory_id)?;
        let entries = self
            .directory_entries(directory_id)?
            .into_iter()
            .map(|entry| {
                let reference = match entry.kind {
                    EntryKind::Directory => entry.child_directory_id,
                    EntryKind::File | EntryKind::Symlink => entry.file_id,
                }
                .ok_or_else(|| {
                    Error::Integrity(format!(
                        "directory entry {:?} has no {} reference",
                        entry.name,
                        entry.kind.name()
                    ))
                })?;
                Ok(RecoveryDirectoryEntry {
                    name: entry.name,
                    kind: entry.kind,
                    reference,
                    metadata: entry.metadata,
                    content_id: entry.content_id,
                    plaintext_sha256: entry.plaintext_sha256,
                    original_size: entry.original_size,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(RecoveryDirectory {
            directory_id,
            entries,
        })
    }

    /// Return the full reachable directory closure exactly once, children first.
    pub fn recovery_directory_ids(&self, root: DirectoryId) -> Result<Vec<DirectoryId>> {
        let mut output = Vec::new();
        let mut visited = HashSet::new();
        let mut active = HashSet::new();
        let mut stack = vec![(root, false)];
        while let Some((directory_id, children_done)) = stack.pop() {
            if children_done {
                active.remove(&directory_id);
                visited.insert(directory_id);
                output.push(directory_id);
                continue;
            }
            if visited.contains(&directory_id) {
                continue;
            }
            if !active.insert(directory_id) {
                return Err(Error::Integrity(
                    "cycle in content-addressed directory graph".into(),
                ));
            }
            self.ensure_directory_exists(directory_id)?;
            let entries = self.directory_entries(directory_id)?;
            stack.push((directory_id, true));
            for entry in entries.into_iter().rev() {
                if entry.kind == EntryKind::Directory {
                    let child = entry.child_directory_id.ok_or_else(|| {
                        Error::Integrity(format!(
                            "directory entry {:?} has no child reference",
                            entry.name
                        ))
                    })?;
                    stack.push((child, false));
                }
            }
        }
        Ok(output)
    }

    /// Validate all deterministic and structural invariants of a recovery node.
    ///
    /// This performs no database access and is suitable for checking a node
    /// before accepting it from an untrusted stream or Merkle path proof.
    pub fn validate_recovery_directory(node: &RecoveryDirectory) -> Result<()> {
        validated_recovery_entries(node).map(|_| ())
    }

    /// Import one immutable directory node after all of its children.
    ///
    /// Existing rows are reused, and in particular existing content durability
    /// and archive locations are never changed by namespace recovery.
    pub fn import_recovery_directory(&self, node: &RecoveryDirectory) -> Result<()> {
        let encoded = validated_recovery_entries(node)?;
        self.in_transaction(|| {
            for entry in &node.entries {
                if entry.kind == EntryKind::Directory {
                    self.ensure_directory_exists(entry.reference).map_err(|_| {
                        Error::Integrity(format!(
                            "child directory {} for {:?} must be imported first",
                            hex::encode(entry.reference),
                            entry.name
                        ))
                    })?;
                    continue;
                }

                let logical = LogicalEntry {
                    path: entry.name.clone(),
                    kind: entry.kind,
                    metadata: entry.metadata.clone(),
                    content_id: entry.content_id,
                    plaintext_sha256: entry.plaintext_sha256,
                    original_size: entry.original_size,
                };
                let leaf = build_leaf(self.vault_id, &logical)?;
                if let Some(content_id) = leaf.content_id {
                    let digest = leaf.plaintext_sha256.ok_or_else(|| {
                        Error::Integrity("validated file content has no digest".into())
                    })?;
                    let size = leaf.original_size.ok_or_else(|| {
                        Error::Integrity("validated file content has no size".into())
                    })?;
                    let existing: Option<(String, Vec<u8>, i64)> = self
                        .conn
                        .query_row(
                            "SELECT vault_id, plaintext_sha256, original_size \
                             FROM file_contents WHERE content_id = ?1",
                            params![content_id.to_string()],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        )
                        .optional()?;
                    if let Some((vault, stored_digest, stored_size)) = existing {
                        if uuid_of(&vault)? != self.vault_id
                            || digest_from(stored_digest)? != digest
                            || i64_to_u64(stored_size)? != size
                        {
                            return Err(Error::Integrity(format!(
                                "content {content_id} conflicts with its existing catalog record"
                            )));
                        }
                    } else {
                        let conflicting: Option<String> = self
                            .conn
                            .query_row(
                                "SELECT content_id FROM file_contents \
                                 WHERE vault_id = ?1 AND plaintext_sha256 = ?2 AND original_size = ?3",
                                params![
                                    self.vault_id.to_string(),
                                    digest.as_slice(),
                                    u64_to_i64(size)?
                                ],
                                |row| row.get(0),
                            )
                            .optional()?;
                        if let Some(conflicting) = conflicting {
                            return Err(Error::Integrity(format!(
                                "content identity is already cataloged as {conflicting}"
                            )));
                        }
                    }
                }
                let mut ignored_stats = TreeStats::default();
                self.persist_leaf(&leaf, &mut ignored_stats)?;
            }

            self.conn.execute(
                "INSERT OR IGNORE INTO directories (directory_id, vault_id, entry_count, format_version, created_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    node.directory_id.as_slice(),
                    self.vault_id.to_string(),
                    u64_to_i64(encoded.len() as u64)?,
                    i64::from(CATALOG_FORMAT_VERSION),
                    now_unix(),
                ],
            )?;
            for entry in &encoded {
                let (file_id, child_id) = match entry.kind {
                    EntryKind::Directory => (None, Some(entry.reference)),
                    EntryKind::File | EntryKind::Symlink => (Some(entry.reference), None),
                };
                self.conn.execute(
                    "INSERT OR IGNORE INTO directory_entries (directory_id, name, kind, file_id, child_directory_id, \
                     metadata_digest, metadata_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        node.directory_id.as_slice(),
                        entry.name,
                        entry.kind.name(),
                        file_id.as_ref().map(|id| id.as_slice()),
                        child_id.as_ref().map(|id| id.as_slice()),
                        metadata_digest(&entry.metadata).as_slice(),
                        serde_json::to_string(&entry.metadata)?,
                    ],
                )?;
            }

            let stored = self.recovery_directory(node.directory_id)?;
            if !same_recovery_directory(node, &stored)? {
                return Err(Error::Integrity(format!(
                    "existing directory {} conflicts with the recovery node",
                    hex::encode(node.directory_id)
                )));
            }
            Ok(())
        })
    }

    /// List the namespace under `root` using an explicit iterative walk.
    pub fn list_namespace(
        &self,
        root: DirectoryId,
        max_depth: usize,
    ) -> Result<Vec<NamespaceEntry>> {
        let mut out = Vec::new();
        let mut stack: Vec<(DirectoryId, String, usize)> = vec![(root, String::new(), 0)];
        while let Some((directory_id, prefix, depth)) = stack.pop() {
            if depth > max_depth {
                continue;
            }
            let entries = self.directory_entries(directory_id)?;
            let mut children: Vec<(DirectoryId, String)> = Vec::new();
            for entry in entries {
                let path = if prefix.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{prefix}/{}", entry.name)
                };
                if let Some(child) = entry.child_directory_id {
                    children.push((child, path.clone()));
                }
                out.push(NamespaceEntry {
                    path,
                    kind: entry.kind,
                    directory_id: entry.child_directory_id,
                    file_id: entry.file_id,
                    content_id: entry.content_id,
                    plaintext_sha256: entry.plaintext_sha256,
                    original_size: entry.original_size,
                    metadata: entry.metadata,
                });
            }
            for (child, path) in children.into_iter().rev() {
                stack.push((child, path, depth + 1));
            }
        }
        Ok(out)
    }

    /// List a bounded page in the same deterministic order as [`Self::list_namespace`].
    ///
    /// `after` is the last logical path returned by the preceding page. A selection
    /// restricts the walk to one file, or to a directory and its descendants. Cursors
    /// are selection-specific and must name an entry within that selection.
    pub fn list_namespace_page(
        &self,
        root: DirectoryId,
        after: Option<&str>,
        selection: Option<&str>,
        limit: usize,
    ) -> Result<Vec<NamespaceEntry>> {
        if limit == 0 {
            return Err(Error::Configuration(
                "namespace page limit must be nonzero".into(),
            ));
        }
        if let Some(path) = selection {
            validate_logical_path(path)?;
        }
        if let Some(path) = after {
            validate_logical_path(path)?;
        }

        let indexed: Option<i64> = self
            .conn
            .query_row(
                "SELECT entry_count FROM search_index_roots WHERE root_directory_id = ?1",
                params![root.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        let use_index = match indexed {
            None => false,
            Some(entry_count) if entry_count > 0 => self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM search_index WHERE root_directory_id = ?1)",
                params![root.as_slice()],
                |row| row.get(0),
            )?,
            Some(_) => true,
        };
        if use_index {
            self.list_indexed_namespace_page(root, after, selection, limit)
        } else {
            self.list_walked_namespace_page(root, after, selection, limit)
        }
    }

    fn list_indexed_namespace_page(
        &self,
        root: DirectoryId,
        after: Option<&str>,
        selection: Option<&str>,
        limit: usize,
    ) -> Result<Vec<NamespaceEntry>> {
        let selection_kind = selection
            .map(|path| {
                let kind: Option<String> = self
                    .conn
                    .query_row(
                        "SELECT kind FROM search_index WHERE root_directory_id = ?1 AND path = ?2",
                        params![root.as_slice(), path],
                        |row| row.get(0),
                    )
                    .optional()?;
                kind.map(|kind| EntryKind::from_name(&kind))
                    .transpose()?
                    .ok_or_else(|| Error::InvalidPath(PathBuf::from(path)))
            })
            .transpose()?;
        let after_order = after
            .map(|path| {
                self.conn
                    .query_row(
                        "SELECT traversal_order FROM search_index \
                         WHERE root_directory_id = ?1 AND path = ?2",
                        params![root.as_slice(), path],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()?
                    .ok_or_else(|| Error::InvalidPath(PathBuf::from(path)))
            })
            .transpose()?;
        validate_page_cursor_selection(after, selection, selection_kind)?;

        // A directory selection includes its own row and all rows below it. Prefix
        // matching uses substr rather than LIKE so logical '%' and '_' stay literal.
        let mut statement = self.conn.prepare(
            "SELECT path, kind, directory_id, file_id, content_id, plaintext_sha256, original_size, metadata_json \
             FROM search_index \
             WHERE root_directory_id = ?1 \
               AND (?2 IS NULL OR traversal_order > ?2) \
               AND (?3 IS NULL \
                    OR (?4 = 0 AND path = ?3) \
                    OR (?4 = 1 AND (path = ?3 OR substr(path, 1, length(?3) + 1) = ?3 || '/'))) \
             ORDER BY traversal_order LIMIT ?5",
        )?;
        let directory_selection = i64::from(selection_kind == Some(EntryKind::Directory));
        let capacity = limit.min(4096);
        let limit = i64::try_from(limit)
            .map_err(|_| Error::Configuration("namespace page limit is too large".into()))?;
        let rows = statement.query_map(
            params![
                root.as_slice(),
                after_order,
                selection,
                directory_selection,
                limit
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<Vec<u8>>>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, String>(7)?,
                ))
            },
        )?;
        let mut entries = Vec::with_capacity(capacity);
        for row in rows {
            let (path, kind, directory_id, file_id, content_id, digest, size, metadata) = row?;
            entries.push(NamespaceEntry {
                path,
                kind: EntryKind::from_name(&kind)?,
                directory_id: opt_digest(directory_id)?,
                file_id: opt_digest(file_id)?,
                content_id: opt_uuid(content_id)?,
                plaintext_sha256: opt_digest(digest)?,
                original_size: size.map(i64_to_u64).transpose()?,
                metadata: serde_json::from_str(&metadata)?,
            });
        }
        Ok(entries)
    }

    fn list_walked_namespace_page(
        &self,
        root: DirectoryId,
        after: Option<&str>,
        selection: Option<&str>,
        limit: usize,
    ) -> Result<Vec<NamespaceEntry>> {
        let selected = selection
            .map(|path| {
                self.lookup_path(root, path)?
                    .ok_or_else(|| Error::InvalidPath(PathBuf::from(path)))
            })
            .transpose()?;
        if let Some(path) = after
            && self.lookup_path(root, path)?.is_none()
        {
            return Err(Error::InvalidPath(PathBuf::from(path)));
        }
        let selection_kind = selected.as_ref().map(|entry| entry.kind);
        validate_page_cursor_selection(after, selection, selection_kind)?;

        if let Some(selected) = selected.as_ref()
            && selected.kind != EntryKind::Directory
        {
            return Ok(if after.is_some() {
                Vec::new()
            } else {
                vec![selected.clone()]
            });
        }

        let mut out = Vec::with_capacity(limit.min(4096));
        let mut stack: Vec<(DirectoryId, String, usize)> = Vec::new();
        let mut skipping_to = after;
        if let Some(selected) = selected {
            let directory_id = selected.directory_id.ok_or_else(|| {
                Error::Integrity("selected directory has no directory reference".into())
            })?;
            let depth = selected.path.split('/').count();
            if after == Some(selected.path.as_str()) {
                skipping_to = None;
            } else if after.is_none() {
                out.push(selected.clone());
                if out.len() == limit {
                    return Ok(out);
                }
            }
            stack.push((directory_id, selected.path, depth));
        } else {
            stack.push((root, String::new(), 0));
        }

        while out.len() < limit {
            let Some((directory_id, prefix, depth)) = stack.pop() else {
                break;
            };
            if depth > MAX_PATH_DEPTH {
                continue;
            }
            let entries = self.directory_entries(directory_id)?;
            let mut children = Vec::new();
            for entry in entries {
                let path = if prefix.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{prefix}/{}", entry.name)
                };
                if let Some(child) = entry.child_directory_id {
                    children.push((child, path.clone(), depth + 1));
                }
                if let Some(cursor) = skipping_to {
                    if path == cursor {
                        skipping_to = None;
                    }
                    continue;
                }
                out.push(NamespaceEntry {
                    path,
                    kind: entry.kind,
                    directory_id: entry.child_directory_id,
                    file_id: entry.file_id,
                    content_id: entry.content_id,
                    plaintext_sha256: entry.plaintext_sha256,
                    original_size: entry.original_size,
                    metadata: entry.metadata,
                });
                if out.len() == limit {
                    return Ok(out);
                }
            }
            for (child, path, depth) in children.into_iter().rev() {
                stack.push((child, path, depth));
            }
        }
        if let Some(path) = skipping_to {
            return Err(Error::InvalidPath(PathBuf::from(path)));
        }
        Ok(out)
    }

    /// Resolve a path relative to `root`.
    pub fn lookup_path(&self, root: DirectoryId, path: &str) -> Result<Option<NamespaceEntry>> {
        if path.is_empty() {
            return Ok(None);
        }
        let components = validate_logical_path(path)?;
        let mut current = root;
        let mut accumulated = String::new();
        let total = components.len();
        for (index, component) in components.into_iter().enumerate() {
            if !accumulated.is_empty() {
                accumulated.push('/');
            }
            accumulated.push_str(&component);
            let Some(entry) = self.directory_entry(current, &component)? else {
                return Ok(None);
            };
            if index + 1 == total {
                return Ok(Some(NamespaceEntry {
                    path: accumulated,
                    kind: entry.kind,
                    directory_id: entry.child_directory_id,
                    file_id: entry.file_id,
                    content_id: entry.content_id,
                    plaintext_sha256: entry.plaintext_sha256,
                    original_size: entry.original_size,
                    metadata: entry.metadata,
                }));
            }
            match entry.child_directory_id {
                Some(child) => current = child,
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    fn rebuild_search_index(&self, root: DirectoryId, namespace: &[NamespaceEntry]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM search_index WHERE root_directory_id = ?1",
            params![root.as_slice()],
        )?;
        self.conn.execute(
            "INSERT OR REPLACE INTO search_index_roots (root_directory_id, entry_count) VALUES (?1, ?2)",
            params![root.as_slice(), u64_to_i64(namespace.len() as u64)?],
        )?;
        for (position, entry) in namespace.iter().enumerate() {
            self.conn.execute(
                "INSERT INTO search_index (root_directory_id, path, normalized_path, traversal_order, \
                 kind, directory_id, file_id, content_id, plaintext_sha256, original_size, metadata_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    root.as_slice(),
                    entry.path,
                    entry.path.to_lowercase(),
                    u64_to_i64(position as u64)?,
                    entry.kind.name(),
                    entry.directory_id.as_ref().map(|id| id.as_slice()),
                    entry.file_id.as_ref().map(|id| id.as_slice()),
                    entry.content_id.map(|id| id.to_string()),
                    entry.plaintext_sha256.as_ref().map(|digest| digest.as_slice()),
                    entry.original_size.map(u64_to_i64).transpose()?,
                    serde_json::to_string(&entry.metadata)?,
                ],
            )?;
        }
        Ok(())
    }

    fn find_indexed_paths(
        &self,
        root: DirectoryId,
        needle: &str,
        normalized: bool,
    ) -> Result<Option<Vec<NamespaceEntry>>> {
        let indexed: Option<i64> = self
            .conn
            .query_row(
                "SELECT entry_count FROM search_index_roots WHERE root_directory_id = ?1",
                params![root.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        if indexed.is_none() {
            return Ok(None);
        }
        let (column, needle) = if normalized {
            ("normalized_path", needle.to_lowercase())
        } else {
            ("path", needle.to_string())
        };
        let sql = format!(
            "SELECT path, kind, directory_id, file_id, content_id, plaintext_sha256, original_size, metadata_json \
             FROM search_index WHERE root_directory_id = ?1 AND instr({column}, ?2) > 0 ORDER BY traversal_order"
        );
        let mut statement = self.conn.prepare(&sql)?;
        let rows = statement.query_map(params![root.as_slice(), needle], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Option<String>>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, String>(7)?,
            ))
        })?;
        let mut entries = Vec::new();
        for row in rows {
            let (path, kind, directory_id, file_id, content_id, digest, size, metadata) = row?;
            entries.push(NamespaceEntry {
                path,
                kind: EntryKind::from_name(&kind)?,
                directory_id: opt_digest(directory_id)?,
                file_id: opt_digest(file_id)?,
                content_id: opt_uuid(content_id)?,
                plaintext_sha256: opt_digest(digest)?,
                original_size: size.map(i64_to_u64).transpose()?,
                metadata: serde_json::from_str(&metadata)?,
            });
        }
        Ok(Some(entries))
    }

    /// Find namespace entries whose path contains `needle`.
    pub fn find_paths(&self, root: DirectoryId, needle: &str) -> Result<Vec<NamespaceEntry>> {
        if let Some(entries) = self.find_indexed_paths(root, needle, false)? {
            return Ok(entries);
        }
        Ok(self
            .list_namespace(root, MAX_PATH_DEPTH)?
            .into_iter()
            .filter(|entry| entry.path.contains(needle))
            .collect())
    }

    /// Case-insensitive search over the persistent normalized-path index.
    pub fn find_paths_normalized(
        &self,
        root: DirectoryId,
        needle: &str,
    ) -> Result<Vec<NamespaceEntry>> {
        if let Some(entries) = self.find_indexed_paths(root, needle, true)? {
            return Ok(entries);
        }
        let needle = needle.to_lowercase();
        Ok(self
            .list_namespace(root, MAX_PATH_DEPTH)?
            .into_iter()
            .filter(|entry| entry.path.to_lowercase().contains(&needle))
            .collect())
    }

    // -- reachability / GC -------------------------------------------------

    /// Pack ids required by a single snapshot, resolved by walking its tree.
    pub fn required_pack_ids(&self, snapshot_id: Uuid) -> Result<Vec<Uuid>> {
        let snapshot = self.get_snapshot(snapshot_id)?;
        let mut packs = BTreeSet::new();
        for content_id in self.snapshot_content_ids(snapshot.root_directory_id)? {
            if let Some(location) = self.archive_location(content_id)? {
                packs.insert(location.pack_id);
            } else {
                packs.extend(self.xl_required_pack_ids(content_id)?);
            }
        }
        Ok(packs.into_iter().collect())
    }

    /// Pack ids required by retained completed snapshots and recoverable prepared snapshots.
    ///
    /// This is the GC authority: reachability from the namespace, not a mutable
    /// reference count. Prepared snapshots remain protected until failed.
    pub fn required_pack_ids_all_retained(&self) -> Result<Vec<Uuid>> {
        let mut snapshots = self.list_retained_snapshots()?;
        for dataset in self.list_datasets()? {
            snapshots.extend(
                self.list_snapshots(dataset.dataset_id)?
                    .into_iter()
                    .filter(|snapshot| snapshot.status == SnapshotStatus::Prepared),
            );
        }
        let mut packs = BTreeSet::new();
        for snapshot in snapshots {
            for content_id in self.snapshot_content_ids(snapshot.root_directory_id)? {
                if let Some(location) = self.archive_location(content_id)? {
                    packs.insert(location.pack_id);
                }
            }
        }
        Ok(packs.into_iter().collect())
    }

    /// Every pack id recorded in the catalog.
    pub fn all_pack_ids(&self) -> Result<Vec<Uuid>> {
        let mut statement = self
            .conn
            .prepare("SELECT pack_id FROM packs ORDER BY created_unix")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(uuid_of(&row?)?);
        }
        Ok(out)
    }

    /// Packs recorded but not reachable from any retained snapshot.
    pub fn unreachable_pack_ids(&self) -> Result<Vec<Uuid>> {
        let reachable: BTreeSet<Uuid> =
            self.required_pack_ids_all_retained()?.into_iter().collect();
        let mut unreachable = Vec::new();
        for pack_id in self.all_pack_ids()? {
            if !reachable.contains(&pack_id) && self.get_pack(pack_id)?.state == PackState::Verified
            {
                unreachable.push(pack_id);
            }
        }
        Ok(unreachable)
    }

    /// The content UUIDs reachable from a directory node.
    pub fn snapshot_content_ids(&self, root: DirectoryId) -> Result<BTreeSet<Uuid>> {
        let mut contents = BTreeSet::new();
        let mut stack = vec![root];
        let mut visited = HashSet::new();
        while let Some(directory_id) = stack.pop() {
            if !visited.insert(directory_id) {
                continue;
            }
            let mut statement = self.conn.prepare(
                "SELECT de.file_id, f.content_id, de.child_directory_id \
                 FROM directory_entries de LEFT JOIN files f ON f.file_id = de.file_id \
                 WHERE de.directory_id = ?1",
            )?;
            let rows = statement.query_map(params![directory_id.as_slice()], |row| {
                Ok((
                    row.get::<_, Option<Vec<u8>>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            })?;
            for row in rows {
                let (_file_id, content_id, child) = row?;
                if let Some(content_id) = content_id {
                    contents.insert(uuid_of(&content_id)?);
                }
                if let Some(child) = child {
                    stack.push(digest_from(child)?);
                }
            }
        }
        Ok(contents)
    }

    // -- replicas ----------------------------------------------------------

    /// Register a replica object for a pack.
    pub fn register_replica(
        &self,
        pack_id: Uuid,
        bucket: &str,
        object_key: &str,
        storage_class: StorageClass,
        status: PackState,
    ) -> Result<Uuid> {
        let replica_id = Uuid::new_v4();
        self.conn.execute(
            "INSERT INTO pack_replicas (replica_id, pack_id, bucket, object_key, storage_class, status, \
             created_unix, verified_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                replica_id.to_string(),
                pack_id.to_string(),
                bucket,
                object_key,
                storage_class_name(storage_class),
                status.name(),
                now_unix(),
                (status == PackState::Verified).then(now_unix),
            ],
        )?;
        self.log_transaction("register", "replica", &replica_id.to_string(), Some(bucket))?;
        Ok(replica_id)
    }

    /// Update a replica's verification state.
    pub fn set_replica_status(&self, replica_id: Uuid, status: PackState) -> Result<()> {
        self.conn.execute(
            "UPDATE pack_replicas SET status = ?2, verified_unix = ?3 WHERE replica_id = ?1",
            params![
                replica_id.to_string(),
                status.name(),
                (status == PackState::Verified).then(now_unix),
            ],
        )?;
        Ok(())
    }

    /// List replicas for a pack.
    pub fn list_replicas(&self, pack_id: Uuid) -> Result<Vec<PackReplica>> {
        let mut statement = self.conn.prepare(
            "SELECT replica_id, pack_id, bucket, object_key, storage_class, status, created_unix, verified_unix \
             FROM pack_replicas WHERE pack_id = ?1 ORDER BY created_unix",
        )?;
        let rows = statement.query_map(params![pack_id.to_string()], row_replica)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// True when the pack has at least `required` verified replicas.
    pub fn has_sufficient_replicas(&self, pack_id: Uuid, required: usize) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM pack_replicas WHERE pack_id = ?1 AND status = 'verified'",
            params![pack_id.to_string()],
            |row| row.get(0),
        )?;
        Ok(count as usize >= required)
    }

    // -- jobs and auxiliary tables ----------------------------------------

    /// Create an upload job.
    pub fn create_upload_job(
        &self,
        pack_id: Option<Uuid>,
        bucket: &str,
        object_key: &str,
        total_bytes: u64,
    ) -> Result<Uuid> {
        let upload_id = Uuid::new_v4();
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO upload_jobs (upload_id, pack_id, bucket, object_key, total_bytes, uploaded_bytes, status, \
             created_unix, updated_unix) VALUES (?1, ?2, ?3, ?4, ?5, 0, 'pending', ?6, ?6)",
            params![
                upload_id.to_string(),
                pack_id.map(|id| id.to_string()),
                bucket,
                object_key,
                u64_to_i64(total_bytes)?,
                now,
            ],
        )?;
        Ok(upload_id)
    }

    /// Record progress on an upload job.
    pub fn update_upload_job(
        &self,
        upload_id: Uuid,
        uploaded_bytes: u64,
        status: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE upload_jobs SET uploaded_bytes = ?2, status = ?3, updated_unix = ?4 WHERE upload_id = ?1",
            params![
                upload_id.to_string(),
                u64_to_i64(uploaded_bytes)?,
                status,
                now_unix(),
            ],
        )?;
        Ok(())
    }

    /// List upload jobs, optionally filtered by status.
    pub fn list_upload_jobs(&self, status: Option<&str>) -> Result<Vec<UploadJob>> {
        let mut statement = self.conn.prepare(
            "SELECT upload_id, pack_id, bucket, object_key, total_bytes, uploaded_bytes, status, created_unix, \
             updated_unix FROM upload_jobs WHERE (?1 IS NULL OR status = ?1) ORDER BY created_unix",
        )?;
        let rows = statement.query_map(params![status], row_upload_job)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Create a multipart upload job.
    #[allow(clippy::too_many_arguments)]
    pub fn create_multipart_job(
        &self,
        upload_id: Option<Uuid>,
        bucket: &str,
        object_key: &str,
        s3_upload_id: Option<&str>,
        part_size: u64,
    ) -> Result<Uuid> {
        let multipart_id = Uuid::new_v4();
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO multipart_jobs (multipart_id, upload_id, bucket, object_key, s3_upload_id, part_size, \
             parts_json, status, created_unix, updated_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, '[]', 'pending', ?7, ?7)",
            params![
                multipart_id.to_string(),
                upload_id.map(|id| id.to_string()),
                bucket,
                object_key,
                s3_upload_id,
                u64_to_i64(part_size)?,
                now,
            ],
        )?;
        Ok(multipart_id)
    }

    /// Record multipart state (S3 upload id, serialized parts, status).
    pub fn update_multipart_job(
        &self,
        multipart_id: Uuid,
        s3_upload_id: Option<&str>,
        parts_json: &str,
        status: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE multipart_jobs SET s3_upload_id = COALESCE(?2, s3_upload_id), parts_json = ?3, status = ?4, \
             updated_unix = ?5 WHERE multipart_id = ?1",
            params![multipart_id.to_string(), s3_upload_id, parts_json, status, now_unix()],
        )?;
        Ok(())
    }

    /// Fetch a multipart job.
    pub fn get_multipart_job(&self, multipart_id: Uuid) -> Result<MultipartJob> {
        self.conn
            .query_row(
                "SELECT multipart_id, upload_id, bucket, object_key, s3_upload_id, part_size, parts_json, status, \
                 created_unix, updated_unix FROM multipart_jobs WHERE multipart_id = ?1",
                params![multipart_id.to_string()],
                row_multipart_job,
            )
            .optional()?
            .ok_or_else(|| Error::Unsupported(format!("multipart job {multipart_id} not found")))?
    }

    /// List multipart jobs, optionally filtered by status.
    pub fn list_multipart_jobs(&self, status: Option<&str>) -> Result<Vec<MultipartJob>> {
        let mut statement = self.conn.prepare(
            "SELECT multipart_id, upload_id, bucket, object_key, s3_upload_id, part_size, parts_json, status, \
             created_unix, updated_unix FROM multipart_jobs WHERE (?1 IS NULL OR status = ?1) ORDER BY created_unix",
        )?;
        let rows = statement.query_map(params![status], row_multipart_job)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Create a Glacier restore job.
    #[allow(clippy::too_many_arguments)]
    pub fn create_restore_job(
        &self,
        pack_id: Uuid,
        bucket: &str,
        object_key: &str,
        tier: &str,
        days: u32,
    ) -> Result<Uuid> {
        let restore_id = Uuid::new_v4();
        let now = now_unix();
        self.conn.execute(
            "INSERT INTO restore_jobs (restore_id, vault_id, pack_id, bucket, object_key, tier, days, status, \
             requested_unix, available_until_unix, updated_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'requested', ?8, NULL, ?8)",
            params![
                restore_id.to_string(),
                self.vault_id.to_string(),
                pack_id.to_string(),
                bucket,
                object_key,
                tier,
                i64::from(days),
                now,
            ],
        )?;
        Ok(restore_id)
    }

    /// Advance a restore job's status and restored-copy expiry.
    pub fn update_restore_job(
        &self,
        restore_id: Uuid,
        status: &str,
        available_until_unix: Option<i64>,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE restore_jobs SET status = ?2, available_until_unix = ?3, updated_unix = ?4 WHERE restore_id = ?1",
            params![restore_id.to_string(), status, available_until_unix, now_unix()],
        )?;
        Ok(())
    }

    /// Fetch a restore job.
    pub fn get_restore_job(&self, restore_id: Uuid) -> Result<RestoreJob> {
        self.conn
            .query_row(
                "SELECT restore_id, vault_id, pack_id, bucket, object_key, tier, days, status, requested_unix, \
                 available_until_unix, updated_unix FROM restore_jobs WHERE restore_id = ?1",
                params![restore_id.to_string()],
                row_restore_job,
            )
            .optional()?
            .ok_or_else(|| Error::Unsupported(format!("restore job {restore_id} not found")))?
    }

    /// List restore jobs, optionally filtered by status.
    pub fn list_restore_jobs(&self, status: Option<&str>) -> Result<Vec<RestoreJob>> {
        let mut statement = self.conn.prepare(
            "SELECT restore_id, vault_id, pack_id, bucket, object_key, tier, days, status, requested_unix, \
             available_until_unix, updated_unix FROM restore_jobs WHERE (?1 IS NULL OR status = ?1) ORDER BY requested_unix",
        )?;
        let rows = statement.query_map(params![status], row_restore_job)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Insert or refresh a cache entry for a content.
    pub fn upsert_cache_entry(
        &self,
        content_id: Uuid,
        bucket: &str,
        object_key: &str,
        size_bytes: u64,
        pinned: bool,
    ) -> Result<Uuid> {
        let now = now_unix();
        let existing: Option<String> = self
            .conn
            .query_row(
                "SELECT cache_id FROM cache_entries WHERE content_id = ?1",
                params![content_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        let cache_id = match existing {
            Some(text) => {
                let cache_id = uuid_of(&text)?;
                self.conn.execute(
                    "UPDATE cache_entries SET bucket = ?2, object_key = ?3, size_bytes = ?4, pinned = ?5, \
                     last_access_unix = ?6 WHERE cache_id = ?1",
                    params![
                        cache_id.to_string(),
                        bucket,
                        object_key,
                        u64_to_i64(size_bytes)?,
                        i64::from(pinned),
                        now
                    ],
                )?;
                cache_id
            }
            None => {
                let cache_id = Uuid::new_v4();
                self.conn.execute(
                    "INSERT INTO cache_entries (cache_id, content_id, bucket, object_key, size_bytes, pinned, \
                     created_unix, last_access_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                    params![
                        cache_id.to_string(),
                        content_id.to_string(),
                        bucket,
                        object_key,
                        u64_to_i64(size_bytes)?,
                        i64::from(pinned),
                        now,
                    ],
                )?;
                cache_id
            }
        };
        Ok(cache_id)
    }

    /// List cache entries, most recently accessed first.
    pub fn list_cache_entries(&self) -> Result<Vec<CacheEntry>> {
        let mut statement = self.conn.prepare(
            "SELECT cache_id, content_id, bucket, object_key, size_bytes, pinned, created_unix, last_access_unix \
             FROM cache_entries ORDER BY last_access_unix DESC",
        )?;
        let rows = statement.query_map([], row_cache_entry)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Remove a cache entry for a content.
    pub fn delete_cache_entry(&self, content_id: Uuid) -> Result<()> {
        self.conn.execute(
            "DELETE FROM cache_entries WHERE content_id = ?1",
            params![content_id.to_string()],
        )?;
        Ok(())
    }

    /// Add a retention reference pinning a pack.
    pub fn add_retention_reference(
        &self,
        pack_id: Uuid,
        snapshot_id: Option<Uuid>,
        reason: &str,
    ) -> Result<Uuid> {
        let reference_id = Uuid::new_v4();
        self.conn.execute(
            "INSERT INTO retention_references (reference_id, pack_id, snapshot_id, reason, created_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                reference_id.to_string(),
                pack_id.to_string(),
                snapshot_id.map(|id| id.to_string()),
                reason,
                now_unix(),
            ],
        )?;
        Ok(reference_id)
    }

    /// List retention references for a pack.
    pub fn list_retention_references(&self, pack_id: Uuid) -> Result<Vec<RetentionReference>> {
        let mut statement = self.conn.prepare(
            "SELECT reference_id, pack_id, snapshot_id, reason, created_unix FROM retention_references \
             WHERE pack_id = ?1 ORDER BY created_unix",
        )?;
        let rows = statement.query_map(params![pack_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (reference, pack, snapshot, reason, created) = row?;
            out.push(RetentionReference {
                reference_id: uuid_of(&reference)?,
                pack_id: uuid_of(&pack)?,
                snapshot_id: opt_uuid(snapshot)?,
                reason,
                created_unix: created,
            });
        }
        Ok(out)
    }

    /// Record the outcome of an integrity check on a target.
    pub fn record_integrity_check(
        &self,
        target_kind: &str,
        target_id: &str,
        outcome: &str,
        details: Option<&str>,
    ) -> Result<Uuid> {
        let check_id = Uuid::new_v4();
        self.conn.execute(
            "INSERT INTO integrity_checks (check_id, target_kind, target_id, outcome, details, performed_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                check_id.to_string(),
                target_kind,
                target_id,
                outcome,
                details,
                now_unix()
            ],
        )?;
        Ok(check_id)
    }

    /// List integrity checks recorded for a target.
    pub fn list_integrity_checks(
        &self,
        target_kind: &str,
        target_id: &str,
    ) -> Result<Vec<IntegrityCheckRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT check_id, target_kind, target_id, outcome, details, performed_unix FROM integrity_checks \
             WHERE target_kind = ?1 AND target_id = ?2 ORDER BY performed_unix",
        )?;
        let rows = statement.query_map(params![target_kind, target_id], |row| {
            let check_id = row.get::<_, String>(0)?;
            let target_kind = row.get::<_, String>(1)?;
            let target_id = row.get::<_, String>(2)?;
            let outcome = row.get::<_, String>(3)?;
            let details = row.get::<_, Option<String>>(4)?;
            let performed_unix = row.get::<_, i64>(5)?;
            Ok((|| -> Result<IntegrityCheckRecord> {
                Ok(IntegrityCheckRecord {
                    check_id: uuid_of(&check_id)?,
                    target_kind,
                    target_id,
                    outcome,
                    details,
                    performed_unix,
                })
            })())
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Record a remote catalog generation and mark it current.
    pub fn record_generation(
        &self,
        bucket: Option<&str>,
        object_key: Option<&str>,
        manifest_checksum: &[u8; 32],
    ) -> Result<Uuid> {
        self.record_generation_id(Uuid::new_v4(), bucket, object_key, manifest_checksum)
    }

    /// Record the remotely published generation after its root pointer commits.
    pub fn record_generation_id(
        &self,
        generation_id: Uuid,
        bucket: Option<&str>,
        object_key: Option<&str>,
        manifest_checksum: &[u8; 32],
    ) -> Result<Uuid> {
        self.in_transaction(|| {
            self.conn
                .execute("UPDATE catalog_generations SET is_current = 0 WHERE is_current = 1", [])?;
            self.conn.execute(
                "INSERT INTO catalog_generations (generation_id, vault_id, bucket, object_key, manifest_checksum, \
                 is_current, created_unix) VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6)",
                params![
                    generation_id.to_string(),
                    self.vault_id.to_string(),
                    bucket,
                    object_key,
                    manifest_checksum.as_slice(),
                    now_unix(),
                ],
            )?;
            Ok(())
        })?;
        Ok(generation_id)
    }

    /// The current remote catalog generation, if any.
    pub fn current_generation(&self) -> Result<Option<CatalogGeneration>> {
        self.conn
            .query_row(
                "SELECT generation_id, vault_id, bucket, object_key, manifest_checksum, is_current, created_unix \
                 FROM catalog_generations WHERE is_current = 1 LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Vec<u8>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                },
            )
            .optional()?
            .map(|(generation, vault, bucket, key, checksum, current, created)| {
                Ok(CatalogGeneration {
                    generation_id: uuid_of(&generation)?,
                    vault_id: uuid_of(&vault)?,
                    bucket,
                    object_key: key,
                    manifest_checksum: digest_from(checksum)?,
                    is_current: current != 0,
                    created_unix: created,
                })
            })
            .transpose()
    }

    // -- integrity ---------------------------------------------------------

    /// Run a full catalog integrity check.
    ///
    /// Performs SQLite `integrity_check` and `foreign_key_check`, verifies that
    /// every stored directory re-hashes to its id, that every file id matches
    /// its content and metadata, and that every completed snapshot's contents
    /// are archived through verified packs.
    pub fn integrity_check(&self) -> Result<IntegrityReport> {
        let sqlite: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if sqlite != "ok" {
            return Err(Error::Integrity(format!(
                "SQLite integrity_check: {sqlite}"
            )));
        }
        let mut statement = self.conn.prepare("PRAGMA foreign_key_check")?;
        let violations = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .count();
        if violations > 0 {
            return Err(Error::Integrity(format!(
                "{violations} foreign-key violation(s) in catalog"
            )));
        }

        let mut report = IntegrityReport {
            directories_checked: 0,
            files_checked: 0,
            snapshots_checked: 0,
            packs_checked: 0,
        };
        self.verify_directories(&mut report)?;
        self.verify_files(&mut report)?;
        for snapshot in self.list_retained_snapshots()? {
            for content_id in self.snapshot_content_ids(snapshot.root_directory_id)? {
                if !self.content_is_archived(content_id)? {
                    return Err(Error::Integrity(format!(
                        "complete snapshot {} references unarchived content {content_id}",
                        snapshot.snapshot_id
                    )));
                }
            }
            report.snapshots_checked += 1;
        }
        report.packs_checked = self.all_pack_ids()?.len() as u64;
        Ok(report)
    }

    fn verify_directories(&self, report: &mut IntegrityReport) -> Result<()> {
        let mut statement = self.conn.prepare("SELECT directory_id FROM directories")?;
        let rows = statement.query_map([], |row| row.get::<_, Vec<u8>>(0))?;
        let mut ids = Vec::new();
        for row in rows {
            ids.push(digest_from(row?)?);
        }
        for id in ids {
            let entries = self.directory_entries(id)?;
            let encoded: Vec<EncodedEntry> = entries
                .iter()
                .map(|entry| {
                    let reference =
                        entry.file_id.or(entry.child_directory_id).ok_or_else(|| {
                            Error::Integrity("directory entry has no reference".into())
                        })?;
                    Ok(EncodedEntry {
                        name: entry.name.clone(),
                        kind: entry.kind,
                        reference,
                        metadata: entry.metadata.clone(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            if directory_id_from(&encoded) != id {
                return Err(Error::Integrity(format!(
                    "directory {} does not match its entry encoding",
                    hex::encode(id)
                )));
            }
            report.directories_checked += 1;
        }
        Ok(())
    }

    fn verify_files(&self, report: &mut IntegrityReport) -> Result<()> {
        let mut statement = self.conn.prepare(
            "SELECT f.file_id, f.kind, f.content_id, f.plaintext_sha256, f.original_size, f.metadata_digest \
             FROM files f",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
            ))
        })?;
        let mut pending = Vec::new();
        for row in rows {
            pending.push(row?);
        }
        for (file, kind, content, digest, size, meta_digest) in pending {
            let kind = EntryKind::from_name(&kind)?;
            let content_id = opt_uuid(content)?;
            let plaintext = opt_digest(digest)?;
            let original = size.map(i64_to_u64).transpose()?;
            let expected = file_id_for(
                kind,
                content_id,
                plaintext.as_ref(),
                original,
                &digest_from(meta_digest)?,
            );
            if expected != digest_from(file)? {
                return Err(Error::Integrity(
                    "file id does not match its derivation".into(),
                ));
            }
            report.files_checked += 1;
        }
        Ok(())
    }

    // -- internal namespace helpers ---------------------------------------

    fn build_tree(&self, entries: &[LogicalEntry]) -> Result<DirectoryNode> {
        let mut explicit: HashMap<String, &LogicalEntry> = HashMap::new();
        let mut kinds: BTreeMap<String, EntryKind> = BTreeMap::new();
        for entry in entries {
            let components = validate_logical_path(&entry.path)?;
            let canonical = components.join("/");
            if explicit.insert(canonical.clone(), entry).is_some() {
                return Err(Error::InvalidPath(PathBuf::from(&entry.path)));
            }
            kinds.insert(canonical, entry.kind);
        }
        // Materialize implied parent directories and detect collisions.
        for entry in entries {
            let components = validate_logical_path(&entry.path)?;
            for depth in 1..components.len() {
                let prefix = components[..depth].join("/");
                match kinds.get(&prefix) {
                    Some(kind) if *kind != EntryKind::Directory => {
                        return Err(Error::InvalidPath(PathBuf::from(&entry.path)));
                    }
                    Some(_) => {}
                    None => {
                        kinds.insert(prefix, EntryKind::Directory);
                    }
                }
            }
        }

        let mut root = DirectoryNode {
            metadata: default_dir_metadata(),
            children: BTreeMap::new(),
        };
        for (canonical, kind) in &kinds {
            let components: Vec<&str> = canonical.split('/').collect();
            let name = (*components
                .last()
                .ok_or_else(|| Error::InvalidPath(PathBuf::from(canonical)))?)
            .to_string();
            let parent = directory_at_mut(&mut root, &components[..components.len() - 1])?;
            match kind {
                EntryKind::Directory => {
                    let metadata = explicit
                        .get(canonical)
                        .map_or_else(default_dir_metadata, |entry| entry.metadata.clone());
                    parent.children.insert(
                        name,
                        TreeNode::Directory(Box::new(DirectoryNode {
                            metadata,
                            children: BTreeMap::new(),
                        })),
                    );
                }
                EntryKind::File | EntryKind::Symlink => {
                    let entry = explicit
                        .get(canonical)
                        .ok_or_else(|| Error::InvalidPath(PathBuf::from(canonical)))?;
                    let leaf = build_leaf(self.vault_id, entry)?;
                    parent.children.insert(name, TreeNode::Leaf(leaf));
                }
            }
        }
        Ok(root)
    }

    fn persist_directory(
        &self,
        node: &DirectoryNode,
        stats: &mut TreeStats,
    ) -> Result<DirectoryId> {
        let mut encoded = Vec::with_capacity(node.children.len());
        for (name, child) in &node.children {
            match child {
                TreeNode::Directory(directory) => {
                    let child_id = self.persist_directory(directory, stats)?;
                    encoded.push(EncodedEntry {
                        name: name.clone(),
                        kind: EntryKind::Directory,
                        reference: child_id,
                        metadata: directory.metadata.clone(),
                    });
                }
                TreeNode::Leaf(leaf) => {
                    self.persist_leaf(leaf, stats)?;
                    encoded.push(EncodedEntry {
                        name: name.clone(),
                        kind: leaf.kind,
                        reference: leaf.file_id,
                        metadata: leaf.metadata.clone(),
                    });
                }
            }
        }
        let directory_id = directory_id_from(&encoded);
        self.conn.execute(
            "INSERT OR IGNORE INTO directories (directory_id, vault_id, entry_count, format_version, created_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                directory_id.as_slice(),
                self.vault_id.to_string(),
                u64_to_i64(encoded.len() as u64)?,
                i64::from(CATALOG_FORMAT_VERSION),
                now_unix(),
            ],
        )?;
        for entry in &encoded {
            let (file_id, child_id) = match entry.kind {
                EntryKind::Directory => (None, Some(entry.reference)),
                EntryKind::File | EntryKind::Symlink => (Some(entry.reference), None),
            };
            self.conn.execute(
                "INSERT OR IGNORE INTO directory_entries (directory_id, name, kind, file_id, child_directory_id, \
                 metadata_digest, metadata_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    directory_id.as_slice(),
                    entry.name,
                    entry.kind.name(),
                    file_id.as_ref().map(|id| id.as_slice()),
                    child_id.as_ref().map(|id| id.as_slice()),
                    metadata_digest(&entry.metadata).as_slice(),
                    serde_json::to_string(&entry.metadata)?,
                ],
            )?;
        }
        stats.entry_count += encoded.len() as u64;
        Ok(directory_id)
    }

    fn persist_leaf(&self, leaf: &LeafNode, stats: &mut TreeStats) -> Result<()> {
        let meta_digest = metadata_digest(&leaf.metadata);
        // The content row must exist before the file row that references it.
        if let Some(content_id) = leaf.content_id {
            self.conn.execute(
                "INSERT OR IGNORE INTO file_contents (content_id, vault_id, plaintext_sha256, original_size, \
                 durability, created_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    content_id.to_string(),
                    self.vault_id.to_string(),
                    leaf.plaintext_sha256
                        .ok_or_else(|| Error::Integrity("file content has no digest".into()))?
                        .as_slice(),
                    u64_to_i64(
                        leaf.original_size
                            .ok_or_else(|| Error::Integrity("file content has no size".into()))?
                    )?,
                    durability_name(Durability::LocalOnly),
                    now_unix(),
                ],
            )?;
            stats.contents.insert(content_id);
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO files (file_id, vault_id, kind, content_id, plaintext_sha256, original_size, \
             metadata_digest, created_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                leaf.file_id.as_slice(),
                self.vault_id.to_string(),
                leaf.kind.name(),
                leaf.content_id.map(|id| id.to_string()),
                leaf.plaintext_sha256.as_ref().map(|digest| digest.as_slice()),
                leaf.original_size.map(u64_to_i64).transpose()?,
                meta_digest.as_slice(),
                now_unix(),
            ],
        )?;
        let symlink_target = leaf
            .metadata
            .symlink_target
            .as_ref()
            .map(|target| target.to_string_lossy().into_owned());
        self.conn.execute(
            "INSERT OR IGNORE INTO file_metadata (file_id, mode, uid, gid, modified_unix, modified_nanos, \
             created_unix, symlink_target, xattrs) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                leaf.file_id.as_slice(),
                i64::from(leaf.metadata.mode),
                i64::from(leaf.metadata.uid),
                i64::from(leaf.metadata.gid),
                leaf.metadata.modified_unix,
                i64::from(leaf.metadata.modified_nanos),
                leaf.metadata.created_unix,
                symlink_target,
                serde_json::to_string(&leaf.metadata.extended_attributes)?,
            ],
        )?;
        stats.file_count += 1;
        stats.total_plaintext_bytes += leaf.original_size.unwrap_or(0);
        Ok(())
    }

    fn ensure_directory_exists(&self, directory_id: DirectoryId) -> Result<()> {
        let vault: Option<String> = self
            .conn
            .query_row(
                "SELECT vault_id FROM directories WHERE directory_id = ?1",
                params![directory_id.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        match vault {
            Some(vault) if uuid_of(&vault)? == self.vault_id => Ok(()),
            Some(_) => Err(Error::Authentication),
            None => Err(Error::Integrity(format!(
                "directory {} not found",
                hex::encode(directory_id)
            ))),
        }
    }

    fn directory_entries(&self, directory_id: DirectoryId) -> Result<Vec<EntryRow>> {
        let mut statement = self.conn.prepare(
            "SELECT de.name, de.kind, de.file_id, de.child_directory_id, de.metadata_json, \
                    f.content_id, f.plaintext_sha256, f.original_size \
             FROM directory_entries de LEFT JOIN files f ON f.file_id = de.file_id \
             WHERE de.directory_id = ?1 ORDER BY de.name",
        )?;
        let rows = statement.query_map(params![directory_id.as_slice()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
                row.get::<_, Option<Vec<u8>>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<Vec<u8>>>(6)?,
                row.get::<_, Option<i64>>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (name, kind, file, child, metadata, content, digest, size) = row?;
            out.push(EntryRow {
                name,
                kind: EntryKind::from_name(&kind)?,
                file_id: opt_digest(file)?,
                child_directory_id: opt_digest(child)?,
                metadata: serde_json::from_str(&metadata)?,
                content_id: opt_uuid(content)?,
                plaintext_sha256: opt_digest(digest)?,
                original_size: size.map(i64_to_u64).transpose()?,
            });
        }
        Ok(out)
    }

    fn directory_entry(&self, directory_id: DirectoryId, name: &str) -> Result<Option<EntryRow>> {
        let row = self
            .conn
            .query_row(
                "SELECT de.name, de.kind, de.file_id, de.child_directory_id, de.metadata_json, \
                        f.content_id, f.plaintext_sha256, f.original_size \
                 FROM directory_entries de LEFT JOIN files f ON f.file_id = de.file_id \
                 WHERE de.directory_id = ?1 AND de.name = ?2",
                params![directory_id.as_slice(), name],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, Option<Vec<u8>>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, Option<Vec<u8>>>(6)?,
                        row.get::<_, Option<i64>>(7)?,
                    ))
                },
            )
            .optional()?;
        row.map(
            |(name, kind, file, child, metadata, content, digest, size)| {
                Ok(EntryRow {
                    name,
                    kind: EntryKind::from_name(&kind)?,
                    file_id: opt_digest(file)?,
                    child_directory_id: opt_digest(child)?,
                    metadata: serde_json::from_str(&metadata)?,
                    content_id: opt_uuid(content)?,
                    plaintext_sha256: opt_digest(digest)?,
                    original_size: size.map(i64_to_u64).transpose()?,
                })
            },
        )
        .transpose()
    }
}

fn validate_page_cursor_selection(
    after: Option<&str>,
    selection: Option<&str>,
    selection_kind: Option<EntryKind>,
) -> Result<()> {
    let (Some(after), Some(selection), Some(kind)) = (after, selection, selection_kind) else {
        return Ok(());
    };
    let within_directory = kind == EntryKind::Directory
        && after
            .strip_prefix(selection)
            .is_some_and(|suffix| suffix.starts_with('/'));
    if after != selection && !within_directory {
        return Err(Error::InvalidPath(PathBuf::from(after)));
    }
    Ok(())
}

struct EntryRow {
    name: String,
    kind: EntryKind,
    file_id: Option<FileId>,
    child_directory_id: Option<DirectoryId>,
    metadata: FileMetadata,
    content_id: Option<Uuid>,
    plaintext_sha256: Option<[u8; 32]>,
    original_size: Option<u64>,
}

fn build_leaf(vault_id: Uuid, entry: &LogicalEntry) -> Result<LeafNode> {
    match entry.kind {
        EntryKind::File => {
            let plaintext_sha256 = entry.plaintext_sha256.ok_or_else(|| {
                Error::Configuration(format!("file entry {} has no digest", entry.path))
            })?;
            let original_size = entry.original_size.ok_or_else(|| {
                Error::Configuration(format!("file entry {} has no size", entry.path))
            })?;
            let content_id = entry
                .content_id
                .unwrap_or_else(|| content_id_for(vault_id, &plaintext_sha256, original_size));
            let meta_digest = metadata_digest(&entry.metadata);
            let file_id = file_id_for(
                EntryKind::File,
                Some(content_id),
                Some(&plaintext_sha256),
                Some(original_size),
                &meta_digest,
            );
            Ok(LeafNode {
                kind: EntryKind::File,
                metadata: entry.metadata.clone(),
                content_id: Some(content_id),
                plaintext_sha256: Some(plaintext_sha256),
                original_size: Some(original_size),
                file_id,
            })
        }
        EntryKind::Symlink => {
            if entry.metadata.symlink_target.is_none() {
                return Err(Error::Configuration(format!(
                    "symlink entry {} has no target",
                    entry.path
                )));
            }
            let meta_digest = metadata_digest(&entry.metadata);
            let file_id = file_id_for(EntryKind::Symlink, None, None, None, &meta_digest);
            Ok(LeafNode {
                kind: EntryKind::Symlink,
                metadata: entry.metadata.clone(),
                content_id: None,
                plaintext_sha256: None,
                original_size: None,
                file_id,
            })
        }
        EntryKind::Directory => Err(Error::Configuration(format!(
            "directory entry {} cannot be a leaf",
            entry.path
        ))),
    }
}

fn validated_recovery_entries(node: &RecoveryDirectory) -> Result<Vec<EncodedEntry>> {
    let mut previous_name: Option<&[u8]> = None;
    let mut encoded = Vec::with_capacity(node.entries.len());
    for entry in &node.entries {
        let components = validate_logical_path(&entry.name)?;
        if components.len() != 1 {
            return Err(Error::InvalidPath(PathBuf::from(&entry.name)));
        }
        if previous_name.is_some_and(|previous| previous >= entry.name.as_bytes()) {
            return Err(Error::Integrity(format!(
                "recovery directory names must be sorted and unique; {:?} is out of order or repeated",
                entry.name
            )));
        }
        previous_name = Some(entry.name.as_bytes());

        let content_fields_valid = match entry.kind {
            EntryKind::File => {
                entry.content_id.is_some()
                    && entry.plaintext_sha256.is_some()
                    && entry.original_size.is_some()
            }
            EntryKind::Directory | EntryKind::Symlink => {
                entry.content_id.is_none()
                    && entry.plaintext_sha256.is_none()
                    && entry.original_size.is_none()
            }
        };
        if !content_fields_valid {
            return Err(Error::Integrity(format!(
                "recovery entry {:?} has content fields incompatible with {:?}",
                entry.name, entry.kind
            )));
        }

        if entry.kind != EntryKind::Directory {
            let logical = LogicalEntry {
                path: entry.name.clone(),
                kind: entry.kind,
                metadata: entry.metadata.clone(),
                content_id: entry.content_id,
                plaintext_sha256: entry.plaintext_sha256,
                original_size: entry.original_size,
            };
            // A validated file always supplies its original content UUID, so
            // build_leaf never consults this placeholder vault id.
            let leaf = build_leaf(Uuid::nil(), &logical)?;
            if leaf.file_id != entry.reference {
                return Err(Error::Integrity(format!(
                    "recovery entry {:?} has an incorrect deterministic file id",
                    entry.name
                )));
            }
        }
        encoded.push(EncodedEntry {
            name: entry.name.clone(),
            kind: entry.kind,
            reference: entry.reference,
            metadata: entry.metadata.clone(),
        });
    }
    let expected = directory_id_from(&encoded);
    if expected != node.directory_id {
        return Err(Error::Integrity(format!(
            "recovery directory id {} does not match its canonical entries (expected {})",
            hex::encode(node.directory_id),
            hex::encode(expected)
        )));
    }
    Ok(encoded)
}

fn same_recovery_directory(
    expected: &RecoveryDirectory,
    actual: &RecoveryDirectory,
) -> Result<bool> {
    if expected.directory_id != actual.directory_id
        || expected.entries.len() != actual.entries.len()
    {
        return Ok(false);
    }
    for (expected, actual) in expected.entries.iter().zip(&actual.entries) {
        if expected.name != actual.name
            || expected.kind != actual.kind
            || expected.reference != actual.reference
            || expected.content_id != actual.content_id
            || expected.plaintext_sha256 != actual.plaintext_sha256
            || expected.original_size != actual.original_size
            || serde_json::to_value(&expected.metadata)? != serde_json::to_value(&actual.metadata)?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn directory_at_mut<'a>(
    root: &'a mut DirectoryNode,
    components: &[&str],
) -> Result<&'a mut DirectoryNode> {
    let mut current = root;
    for component in components {
        match current.children.get_mut(*component) {
            Some(TreeNode::Directory(directory)) => current = directory,
            _ => {
                return Err(Error::Integrity(format!(
                    "namespace is missing intermediate directory {component:?}"
                )));
            }
        }
    }
    Ok(current)
}

// ---------------------------------------------------------------------------
// Row mappers
// ---------------------------------------------------------------------------

fn row_dataset(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<DatasetRecord>> {
    let dataset_id = row.get::<_, String>(0)?;
    let vault_id = row.get::<_, String>(1)?;
    let name = row.get::<_, String>(2)?;
    let source_root = row.get::<_, Option<String>>(3)?;
    let description = row.get::<_, Option<String>>(4)?;
    let created_unix = row.get::<_, i64>(5)?;
    Ok((|| {
        Ok(DatasetRecord {
            dataset_id: uuid_of(&dataset_id)?,
            vault_id: uuid_of(&vault_id)?,
            name,
            source_root,
            description,
            created_unix,
        })
    })())
}

fn row_snapshot(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<SnapshotRecord>> {
    let snapshot_id = row.get::<_, String>(0)?;
    let vault_id = row.get::<_, String>(1)?;
    let dataset_id = row.get::<_, String>(2)?;
    let parent = row.get::<_, Option<String>>(3)?;
    let created_unix = row.get::<_, i64>(4)?;
    let committed_unix = row.get::<_, Option<i64>>(5)?;
    let root = row.get::<_, Vec<u8>>(6)?;
    let format_version = row.get::<_, i64>(7)?;
    let manifest = row.get::<_, Vec<u8>>(8)?;
    let status = row.get::<_, String>(9)?;
    let retained = row.get::<_, i64>(10)?;
    let entry_count = row.get::<_, i64>(11)?;
    let file_count = row.get::<_, i64>(12)?;
    let total_plaintext_bytes = row.get::<_, i64>(13)?;
    Ok((|| {
        Ok(SnapshotRecord {
            snapshot_id: uuid_of(&snapshot_id)?,
            vault_id: uuid_of(&vault_id)?,
            dataset_id: uuid_of(&dataset_id)?,
            parent_snapshot_id: opt_uuid(parent)?,
            created_unix,
            committed_unix,
            root_directory_id: digest_from(root)?,
            format_version: u16::try_from(format_version)
                .map_err(|_| Error::Integrity("snapshot format version out of range".into()))?,
            manifest_checksum: digest_from(manifest)?,
            status: SnapshotStatus::from_name(&status)?,
            retained: retained != 0,
            entry_count: i64_to_u64(entry_count)?,
            file_count: i64_to_u64(file_count)?,
            total_plaintext_bytes: i64_to_u64(total_plaintext_bytes)?,
        })
    })())
}

fn row_pack(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<CatalogPack>> {
    let pack_id = row.get::<_, String>(0)?;
    let vault_id = row.get::<_, String>(1)?;
    let dataset_id = row.get::<_, Option<String>>(2)?;
    let bucket = row.get::<_, String>(3)?;
    let object_key = row.get::<_, String>(4)?;
    let storage_class = row.get::<_, String>(5)?;
    let protection_mode = row.get::<_, String>(6)?;
    let state = row.get::<_, String>(7)?;
    let record_count = row.get::<_, i64>(8)?;
    let total_plaintext = row.get::<_, i64>(9)?;
    let total_compressed = row.get::<_, i64>(10)?;
    let total_encrypted = row.get::<_, i64>(11)?;
    let checksum = row.get::<_, Vec<u8>>(12)?;
    let file_size = row.get::<_, Option<i64>>(13)?;
    let created_unix = row.get::<_, i64>(14)?;
    let uploaded_unix = row.get::<_, Option<i64>>(15)?;
    Ok((|| {
        Ok(CatalogPack {
            pack_id: uuid_of(&pack_id)?,
            vault_id: uuid_of(&vault_id)?,
            dataset_id: opt_uuid(dataset_id)?,
            bucket,
            object_key,
            storage_class: storage_class_from(&storage_class)?,
            protection_mode: protection_from(&protection_mode)?,
            state: PackState::from_name(&state)?,
            record_count: i64_to_u64(record_count)?,
            total_plaintext_bytes: i64_to_u64(total_plaintext)?,
            total_compressed_bytes: i64_to_u64(total_compressed)?,
            total_encrypted_bytes: i64_to_u64(total_encrypted)?,
            pack_checksum: digest_from(checksum)?,
            pack_file_size: file_size.map(i64_to_u64).transpose()?,
            created_unix,
            uploaded_unix,
        })
    })())
}

fn row_replica(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<PackReplica>> {
    let replica_id = row.get::<_, String>(0)?;
    let pack_id = row.get::<_, String>(1)?;
    let bucket = row.get::<_, String>(2)?;
    let object_key = row.get::<_, String>(3)?;
    let storage_class = row.get::<_, String>(4)?;
    let status = row.get::<_, String>(5)?;
    let created_unix = row.get::<_, i64>(6)?;
    let verified_unix = row.get::<_, Option<i64>>(7)?;
    Ok((|| {
        Ok(PackReplica {
            replica_id: uuid_of(&replica_id)?,
            pack_id: uuid_of(&pack_id)?,
            bucket,
            object_key,
            storage_class: storage_class_from(&storage_class)?,
            status: PackState::from_name(&status)?,
            created_unix,
            verified_unix,
        })
    })())
}

fn row_upload_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<UploadJob>> {
    let upload_id = row.get::<_, String>(0)?;
    let pack_id = row.get::<_, Option<String>>(1)?;
    let bucket = row.get::<_, String>(2)?;
    let object_key = row.get::<_, String>(3)?;
    let total_bytes = row.get::<_, i64>(4)?;
    let uploaded_bytes = row.get::<_, i64>(5)?;
    let status = row.get::<_, String>(6)?;
    let created_unix = row.get::<_, i64>(7)?;
    let updated_unix = row.get::<_, i64>(8)?;
    Ok((|| {
        Ok(UploadJob {
            upload_id: uuid_of(&upload_id)?,
            pack_id: opt_uuid(pack_id)?,
            bucket,
            object_key,
            total_bytes: i64_to_u64(total_bytes)?,
            uploaded_bytes: i64_to_u64(uploaded_bytes)?,
            status,
            created_unix,
            updated_unix,
        })
    })())
}

fn row_multipart_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<MultipartJob>> {
    let multipart_id = row.get::<_, String>(0)?;
    let upload_id = row.get::<_, Option<String>>(1)?;
    let bucket = row.get::<_, String>(2)?;
    let object_key = row.get::<_, String>(3)?;
    let s3_upload_id = row.get::<_, Option<String>>(4)?;
    let part_size = row.get::<_, i64>(5)?;
    let parts_json = row.get::<_, String>(6)?;
    let status = row.get::<_, String>(7)?;
    let created_unix = row.get::<_, i64>(8)?;
    let updated_unix = row.get::<_, i64>(9)?;
    Ok((|| {
        Ok(MultipartJob {
            multipart_id: uuid_of(&multipart_id)?,
            upload_id: opt_uuid(upload_id)?,
            bucket,
            object_key,
            s3_upload_id,
            part_size: i64_to_u64(part_size)?,
            parts_json,
            status,
            created_unix,
            updated_unix,
        })
    })())
}

fn row_restore_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<RestoreJob>> {
    let restore_id = row.get::<_, String>(0)?;
    let vault_id = row.get::<_, String>(1)?;
    let pack_id = row.get::<_, String>(2)?;
    let bucket = row.get::<_, String>(3)?;
    let object_key = row.get::<_, String>(4)?;
    let tier = row.get::<_, String>(5)?;
    let days = row.get::<_, i64>(6)?;
    let status = row.get::<_, String>(7)?;
    let requested_unix = row.get::<_, i64>(8)?;
    let available_until_unix = row.get::<_, Option<i64>>(9)?;
    let updated_unix = row.get::<_, i64>(10)?;
    Ok((|| {
        Ok(RestoreJob {
            restore_id: uuid_of(&restore_id)?,
            vault_id: uuid_of(&vault_id)?,
            pack_id: uuid_of(&pack_id)?,
            bucket,
            object_key,
            tier,
            days: u32::try_from(days)
                .map_err(|_| Error::Integrity("restore days out of range".into()))?,
            status,
            requested_unix,
            available_until_unix,
            updated_unix,
        })
    })())
}

fn row_cache_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<CacheEntry>> {
    let cache_id = row.get::<_, String>(0)?;
    let content_id = row.get::<_, String>(1)?;
    let bucket = row.get::<_, String>(2)?;
    let object_key = row.get::<_, String>(3)?;
    let size_bytes = row.get::<_, i64>(4)?;
    let pinned = row.get::<_, i64>(5)?;
    let created_unix = row.get::<_, i64>(6)?;
    let last_access_unix = row.get::<_, i64>(7)?;
    Ok((|| {
        Ok(CacheEntry {
            cache_id: uuid_of(&cache_id)?,
            content_id: uuid_of(&content_id)?,
            bucket,
            object_key,
            size_bytes: i64_to_u64(size_bytes)?,
            pinned: pinned != 0,
            created_unix,
            last_access_unix,
        })
    })())
}

// ---------------------------------------------------------------------------
// Connection setup, key handling, migrations
// ---------------------------------------------------------------------------

fn apply_key(conn: &Connection, key: &[u8; 32]) -> Result<()> {
    let hex_key = hex::encode(key);
    conn.execute_batch(&format!("PRAGMA key = \"x'{hex_key}'\";"))?;
    Ok(())
}

fn verify_readable(conn: &Connection) -> Result<()> {
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(error, _))
            if error.code == rusqlite::ErrorCode::NotADatabase =>
        {
            Err(Error::Authentication)
        }
        Err(other) => Err(other.into()),
    }
}

fn migrate(conn: &Connection) -> Result<()> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > CATALOG_SCHEMA_VERSION {
        return Err(Error::Unsupported(format!(
            "catalog schema version {version} is newer than supported {CATALOG_SCHEMA_VERSION}"
        )));
    }
    conn.execute_batch(CATALOG_SCHEMA_V1)?;
    if version < 1 {
        conn.execute_batch(&format!("PRAGMA user_version = {CATALOG_SCHEMA_VERSION};"))?;
    }
    ensure_column(conn, "content_locations", "dictionary_record_id TEXT")?;
    ensure_column(conn, "compaction_record_moves", "dictionary_record_id TEXT")?;
    ensure_column(conn, "compaction_jobs", "replacement_bytes INTEGER")?;
    ensure_column(
        conn,
        "compaction_jobs",
        "measured_first_year_net_savings REAL",
    )?;
    Ok(())
}

fn ensure_column(conn: &Connection, table: &str, definition: &str) -> Result<()> {
    let column = definition
        .split_whitespace()
        .next()
        .ok_or_else(|| Error::Configuration("invalid catalog column definition".into()))?;
    let mut statement = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = statement.query_map([], |row| row.get::<_, String>(1))?;
    let mut present = false;
    for name in columns {
        if name? == column {
            present = true;
            break;
        }
    }
    drop(statement);
    if !present {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {definition}"))?;
    }
    Ok(())
}

const CATALOG_SCHEMA_V1: &str = "\
CREATE TABLE IF NOT EXISTS vaults (
    vault_id TEXT NOT NULL PRIMARY KEY,
    format_version INTEGER NOT NULL,
    created_unix INTEGER NOT NULL,
    name TEXT
);
CREATE TABLE IF NOT EXISTS datasets (
    dataset_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    name TEXT NOT NULL,
    source_root TEXT,
    description TEXT,
    created_unix INTEGER NOT NULL,
    UNIQUE (vault_id, name)
);
CREATE TABLE IF NOT EXISTS dataset_profiles (
    dataset_id TEXT NOT NULL PRIMARY KEY REFERENCES datasets(dataset_id),
    profile_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS file_contents (
    content_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    plaintext_sha256 BLOB NOT NULL,
    original_size INTEGER NOT NULL,
    durability TEXT NOT NULL CHECK (durability IN ('local-only','s3-staged','backup-pending','archived-and-verified')),
    created_unix INTEGER NOT NULL,
    UNIQUE (vault_id, plaintext_sha256, original_size)
);
CREATE INDEX IF NOT EXISTS idx_file_contents_identity ON file_contents(plaintext_sha256, original_size);
CREATE TABLE IF NOT EXISTS files (
    file_id BLOB NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    kind TEXT NOT NULL CHECK (kind IN ('file','symlink')),
    content_id TEXT REFERENCES file_contents(content_id),
    plaintext_sha256 BLOB,
    original_size INTEGER,
    metadata_digest BLOB NOT NULL,
    created_unix INTEGER NOT NULL,
    CHECK (
        (kind = 'file' AND content_id IS NOT NULL AND plaintext_sha256 IS NOT NULL AND original_size IS NOT NULL)
        OR (kind = 'symlink' AND content_id IS NULL AND plaintext_sha256 IS NULL AND original_size IS NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_files_content ON files(content_id);
CREATE TABLE IF NOT EXISTS file_metadata (
    file_id BLOB NOT NULL PRIMARY KEY REFERENCES files(file_id),
    mode INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    gid INTEGER NOT NULL,
    modified_unix INTEGER NOT NULL,
    modified_nanos INTEGER NOT NULL,
    created_unix INTEGER,
    symlink_target TEXT,
    xattrs TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS directories (
    directory_id BLOB NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    entry_count INTEGER NOT NULL,
    format_version INTEGER NOT NULL,
    created_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS directory_entries (
    directory_id BLOB NOT NULL REFERENCES directories(directory_id),
    name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('file','directory','symlink')),
    file_id BLOB REFERENCES files(file_id),
    child_directory_id BLOB REFERENCES directories(directory_id),
    metadata_digest BLOB NOT NULL,
    metadata_json TEXT NOT NULL,
    PRIMARY KEY (directory_id, name),
    CHECK (
        (kind = 'directory' AND child_directory_id IS NOT NULL AND file_id IS NULL)
        OR (kind IN ('file','symlink') AND file_id IS NOT NULL AND child_directory_id IS NULL)
    )
);
CREATE INDEX IF NOT EXISTS idx_directory_entries_file ON directory_entries(file_id);
CREATE INDEX IF NOT EXISTS idx_directory_entries_child ON directory_entries(child_directory_id);
CREATE TABLE IF NOT EXISTS search_index_roots (
    root_directory_id BLOB NOT NULL PRIMARY KEY,
    entry_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS search_index (
    root_directory_id BLOB NOT NULL,
    path TEXT NOT NULL,
    normalized_path TEXT NOT NULL,
    traversal_order INTEGER NOT NULL,
    kind TEXT NOT NULL,
    directory_id BLOB,
    file_id BLOB,
    content_id TEXT,
    plaintext_sha256 BLOB,
    original_size INTEGER,
    metadata_json TEXT NOT NULL,
    PRIMARY KEY (root_directory_id, path)
);
CREATE INDEX IF NOT EXISTS idx_search_index_normalized ON search_index(root_directory_id, normalized_path);
CREATE INDEX IF NOT EXISTS idx_search_index_order ON search_index(root_directory_id, traversal_order);
CREATE TABLE IF NOT EXISTS snapshots (
    snapshot_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    parent_snapshot_id TEXT REFERENCES snapshots(snapshot_id),
    created_unix INTEGER NOT NULL,
    committed_unix INTEGER,
    root_directory_id BLOB NOT NULL,
    format_version INTEGER NOT NULL,
    manifest_checksum BLOB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('prepared','complete','failed')),
    retained INTEGER NOT NULL DEFAULT 1 CHECK (retained IN (0,1)),
    entry_count INTEGER NOT NULL DEFAULT 0,
    file_count INTEGER NOT NULL DEFAULT 0,
    total_plaintext_bytes INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_snapshots_dataset ON snapshots(dataset_id, created_unix);
CREATE INDEX IF NOT EXISTS idx_snapshots_parent ON snapshots(parent_snapshot_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_status ON snapshots(status, retained);
CREATE TABLE IF NOT EXISTS packs (
    pack_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    dataset_id TEXT REFERENCES datasets(dataset_id),
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    storage_class TEXT NOT NULL,
    protection_mode TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','verified','failed')),
    record_count INTEGER NOT NULL,
    total_plaintext_bytes INTEGER NOT NULL,
    total_compressed_bytes INTEGER NOT NULL,
    total_encrypted_bytes INTEGER NOT NULL,
    pack_checksum BLOB NOT NULL,
    pack_file_size INTEGER,
    created_unix INTEGER NOT NULL,
    uploaded_unix INTEGER,
    UNIQUE (bucket, object_key)
);
CREATE INDEX IF NOT EXISTS idx_packs_vault ON packs(vault_id);
CREATE INDEX IF NOT EXISTS idx_packs_state ON packs(state);
CREATE TABLE IF NOT EXISTS content_locations (
    location_id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    content_id TEXT NOT NULL REFERENCES file_contents(content_id),
    location_kind TEXT NOT NULL CHECK (location_kind IN ('archive','cache','replica')),
    pack_id TEXT REFERENCES packs(pack_id),
    record_id TEXT,
    record_offset INTEGER,
    record_length INTEGER,
    compressed_size INTEGER,
    compression_algorithm TEXT,
    encryption_algorithm TEXT,
    key_reference TEXT,
    dictionary_record_id TEXT,
    created_unix INTEGER NOT NULL,
    CHECK (
        (location_kind IN ('archive','replica') AND pack_id IS NOT NULL AND record_id IS NOT NULL
            AND record_offset IS NOT NULL AND record_length IS NOT NULL)
        OR (location_kind = 'cache')
    )
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_content_locations_archive ON content_locations(content_id) WHERE location_kind = 'archive';
CREATE INDEX IF NOT EXISTS idx_content_locations_pack ON content_locations(pack_id);
CREATE TABLE IF NOT EXISTS xl_parts (
    content_id TEXT NOT NULL REFERENCES file_contents(content_id),
    part_index INTEGER NOT NULL,
    part_count INTEGER NOT NULL,
    pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    record_id TEXT NOT NULL,
    record_offset INTEGER NOT NULL,
    record_length INTEGER NOT NULL,
    part_offset INTEGER NOT NULL,
    part_length INTEGER NOT NULL,
    part_sha256 BLOB NOT NULL,
    whole_sha256 BLOB NOT NULL,
    whole_size INTEGER NOT NULL,
    compressed_size INTEGER NOT NULL,
    compression_algorithm TEXT NOT NULL,
    encryption_algorithm TEXT NOT NULL,
    key_reference TEXT NOT NULL,
    required_json TEXT NOT NULL,
    created_unix INTEGER NOT NULL,
    PRIMARY KEY (content_id, part_index),
    UNIQUE (pack_id),
    UNIQUE (record_id)
);
CREATE INDEX IF NOT EXISTS idx_xl_parts_content ON xl_parts(content_id, part_index);
CREATE TABLE IF NOT EXISTS pack_replicas (
    replica_id TEXT NOT NULL PRIMARY KEY,
    pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    storage_class TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','verified','failed')),
    created_unix INTEGER NOT NULL,
    verified_unix INTEGER,
    UNIQUE (pack_id, bucket, object_key)
);
CREATE INDEX IF NOT EXISTS idx_pack_replicas_pack ON pack_replicas(pack_id);
CREATE TABLE IF NOT EXISTS pack_capsules (
    capsule_id TEXT NOT NULL PRIMARY KEY,
    pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    checksum BLOB NOT NULL,
    created_unix INTEGER NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),
    UNIQUE (pack_id, bucket)
);
CREATE INDEX IF NOT EXISTS idx_pack_capsules_pack ON pack_capsules(pack_id);
CREATE TABLE IF NOT EXISTS upload_jobs (
    upload_id TEXT NOT NULL PRIMARY KEY,
    pack_id TEXT REFERENCES packs(pack_id),
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    uploaded_bytes INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK (status IN ('pending','active','completed','failed','aborted')),
    created_unix INTEGER NOT NULL,
    updated_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_upload_jobs_status ON upload_jobs(status);
CREATE TABLE IF NOT EXISTS multipart_jobs (
    multipart_id TEXT NOT NULL PRIMARY KEY,
    upload_id TEXT REFERENCES upload_jobs(upload_id),
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    s3_upload_id TEXT,
    part_size INTEGER NOT NULL,
    parts_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK (status IN ('pending','active','completed','failed','aborted')),
    created_unix INTEGER NOT NULL,
    updated_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_multipart_jobs_status ON multipart_jobs(status);
CREATE TABLE IF NOT EXISTS restore_jobs (
    restore_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    tier TEXT NOT NULL,
    days INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('requested','in-progress','available','failed','expired')),
    requested_unix INTEGER NOT NULL,
    available_until_unix INTEGER,
    updated_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_restore_jobs_status ON restore_jobs(status);
CREATE INDEX IF NOT EXISTS idx_restore_jobs_pack ON restore_jobs(pack_id);
CREATE TABLE IF NOT EXISTS retention_references (
    reference_id TEXT NOT NULL PRIMARY KEY,
    pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    snapshot_id TEXT REFERENCES snapshots(snapshot_id),
    reason TEXT NOT NULL,
    created_unix INTEGER NOT NULL,
    UNIQUE (pack_id, snapshot_id)
);
CREATE INDEX IF NOT EXISTS idx_retention_references_pack ON retention_references(pack_id);
CREATE TABLE IF NOT EXISTS cache_entries (
    cache_id TEXT NOT NULL PRIMARY KEY,
    content_id TEXT NOT NULL REFERENCES file_contents(content_id),
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0,1)),
    created_unix INTEGER NOT NULL,
    last_access_unix INTEGER NOT NULL,
    UNIQUE (content_id)
);
CREATE INDEX IF NOT EXISTS idx_cache_entries_access ON cache_entries(last_access_unix);
CREATE TABLE IF NOT EXISTS integrity_checks (
    check_id TEXT NOT NULL PRIMARY KEY,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('ok','failed')),
    details TEXT,
    performed_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_integrity_checks_target ON integrity_checks(target_kind, target_id);
CREATE TABLE IF NOT EXISTS integrity_record_verification (
    record_id TEXT NOT NULL PRIMARY KEY,
    content_id TEXT NOT NULL,
    last_verified_unix INTEGER NOT NULL,
    result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_integrity_record_time ON integrity_record_verification(last_verified_unix);
CREATE TABLE IF NOT EXISTS integrity_mode_runs (
    mode TEXT NOT NULL PRIMARY KEY,
    last_completed_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS transaction_log (
    entry_id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    operation TEXT NOT NULL,
    entity_kind TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    detail TEXT,
    created_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_transaction_log_created ON transaction_log(created_unix);
CREATE TABLE IF NOT EXISTS catalog_generations (
    generation_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    bucket TEXT,
    object_key TEXT,
    manifest_checksum BLOB NOT NULL,
    is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0,1)),
    created_unix INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_catalog_generations_current ON catalog_generations(is_current) WHERE is_current = 1;
CREATE TABLE IF NOT EXISTS compaction_jobs (
    job_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL REFERENCES vaults(vault_id),
    old_pack_id TEXT NOT NULL UNIQUE REFERENCES packs(pack_id),
    target_snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
    state TEXT NOT NULL CHECK (state IN ('prepared','evacuated','local-committed','published')),
    expected_root_etag TEXT,
    live_records INTEGER NOT NULL,
    obsolete_records INTEGER NOT NULL,
    live_bytes INTEGER NOT NULL,
    obsolete_bytes INTEGER NOT NULL,
    created_unix INTEGER NOT NULL,
    updated_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS compaction_new_packs (
    job_id TEXT NOT NULL REFERENCES compaction_jobs(job_id),
    pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    position INTEGER NOT NULL,
    PRIMARY KEY (job_id, pack_id),
    UNIQUE (job_id, position)
);
CREATE TABLE IF NOT EXISTS compaction_record_moves (
    job_id TEXT NOT NULL REFERENCES compaction_jobs(job_id),
    content_id TEXT NOT NULL REFERENCES file_contents(content_id),
    old_pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    old_record_id TEXT NOT NULL,
    new_pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    new_record_id TEXT NOT NULL,
    new_offset INTEGER NOT NULL,
    new_length INTEGER NOT NULL,
    compressed_size INTEGER NOT NULL,
    compression_algorithm TEXT NOT NULL,
    encryption_algorithm TEXT NOT NULL,
    key_reference TEXT NOT NULL,
    dictionary_record_id TEXT,
    PRIMARY KEY (job_id, content_id)
);
CREATE INDEX IF NOT EXISTS idx_compaction_moves_old_pack ON compaction_record_moves(old_pack_id);
CREATE INDEX IF NOT EXISTS idx_compaction_moves_new_pack ON compaction_record_moves(new_pack_id);
CREATE TABLE IF NOT EXISTS compaction_deletions (
    job_id TEXT NOT NULL PRIMARY KEY REFERENCES compaction_jobs(job_id),
    old_pack_id TEXT NOT NULL REFERENCES packs(pack_id),
    deleted_unix INTEGER NOT NULL,
    versions_deleted INTEGER NOT NULL,
    bytes_reclaimed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pack_repairs (
    repair_id TEXT NOT NULL PRIMARY KEY,
    pack_id TEXT NOT NULL UNIQUE REFERENCES packs(pack_id),
    source_replica_id TEXT NOT NULL REFERENCES pack_replicas(replica_id),
    replacement_bucket TEXT NOT NULL,
    replacement_key TEXT NOT NULL,
    capsule_id TEXT NOT NULL,
    full_pack_checksum BLOB NOT NULL,
    target_snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
    created_unix INTEGER NOT NULL,
    published INTEGER NOT NULL DEFAULT 0,
    generation_id TEXT
);
CREATE TABLE IF NOT EXISTS scan_evidence (
    source_root BLOB NOT NULL,
    source_path BLOB NOT NULL,
    device TEXT NOT NULL,
    inode TEXT NOT NULL,
    size INTEGER NOT NULL,
    mtime_unix INTEGER NOT NULL,
    mtime_nanos INTEGER NOT NULL,
    ctime_unix INTEGER NOT NULL,
    ctime_nanos INTEGER NOT NULL,
    file_json TEXT NOT NULL,
    last_full_hash_unix INTEGER NOT NULL,
    PRIMARY KEY (source_root, source_path)
);
CREATE INDEX IF NOT EXISTS idx_scan_evidence_root ON scan_evidence(source_root);
CREATE TABLE IF NOT EXISTS backup_jobs (
    job_id TEXT NOT NULL PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    snapshot_id TEXT NOT NULL REFERENCES snapshots(snapshot_id),
    source_root BLOB NOT NULL,
    root_etag TEXT,
    state TEXT NOT NULL,
    skipped_files INTEGER NOT NULL,
    skipped_bytes INTEGER NOT NULL,
    created_unix INTEGER NOT NULL,
    updated_unix INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_backup_jobs_fingerprint ON backup_jobs(fingerprint, state);
CREATE TABLE IF NOT EXISTS backup_entries (
    job_id TEXT NOT NULL REFERENCES backup_jobs(job_id),
    entry_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS backup_file_records (
    job_id TEXT NOT NULL REFERENCES backup_jobs(job_id),
    content_id TEXT NOT NULL,
    source_path BLOB NOT NULL,
    file_json TEXT NOT NULL,
    PRIMARY KEY (job_id, content_id)
);
CREATE TABLE IF NOT EXISTS backup_pack_jobs (
    job_id TEXT NOT NULL REFERENCES backup_jobs(job_id),
    sequence INTEGER NOT NULL,
    pack_id TEXT NOT NULL,
    state TEXT NOT NULL,
    built_json TEXT,
    pending_json TEXT,
    PRIMARY KEY (job_id, sequence)
);
CREATE INDEX IF NOT EXISTS idx_backup_pack_jobs_pack ON backup_pack_jobs(pack_id);
";
