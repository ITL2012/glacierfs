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

    fn in_transaction<T>(&self, body: impl FnOnce() -> Result<T>) -> Result<T> {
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
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT fc.durability, p.state \
                 FROM file_contents fc \
                 JOIN content_locations cl ON cl.content_id = fc.content_id AND cl.location_kind = 'archive' \
                 JOIN packs p ON p.pack_id = cl.pack_id \
                 WHERE fc.content_id = ?1",
                params![content_id.to_string()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(matches!(
            row,
            Some((ref durability, ref state))
                if durability == "archived-and-verified" && state == "verified"
        ))
    }

    /// All contents physically present in a pack.
    pub fn list_pack_contents(&self, pack_id: Uuid) -> Result<Vec<ContentRecord>> {
        let mut statement = self.conn.prepare(
            "SELECT content_id FROM content_locations WHERE pack_id = ?1 AND location_kind = 'archive' ORDER BY record_offset",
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
            for record in &index.records {
                self.record_location(index.pack_id, record, verified)?;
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

    /// Find namespace entries whose path contains `needle`.
    pub fn find_paths(&self, root: DirectoryId, needle: &str) -> Result<Vec<NamespaceEntry>> {
        Ok(self
            .list_namespace(root, MAX_PATH_DEPTH)?
            .into_iter()
            .filter(|entry| entry.path.contains(needle))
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
";
