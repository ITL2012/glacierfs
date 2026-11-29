//! Object storage backends.
//!
//! This module defines an async [`ObjectStorage`] abstraction over opaque
//! objects plus two implementations:
//!
//! * [`S3Storage`] — the production Amazon S3 backend (requires the `aws`
//!   feature). It uses the standard AWS configuration provider chain and never
//!   accepts credentials through [`crate::config::Config`].
//! * [`LocalStorage`] — an explicitly test-only filesystem backend used for
//!   local end-to-end and failure-injection tests. It is never represented as
//!   S3 and is not a durability target.
//!
//! Safety properties enforced here:
//!
//! * Keys are opaque. Traversal, backslashes, control characters, empty path
//!   segments and oversized keys are rejected before any I/O.
//! * User metadata is opaque and byte-capped; only supplied fields are sent.
//! * ETags are treated as opaque identifiers, never as content MD5 digests.
//! * Multipart state is persisted after every part so an interrupted upload can
//!   be resumed, and failed *new* uploads are aborted.
//! * Deletes distinguish a logical delete marker from physical version
//!   reclamation.
//! * Error messages never contain local filesystem paths or secrets.

use crate::model::{MAX_S3_MULTIPART_PARTS, MAX_S3_OBJECT_SIZE, StorageClass};
use crate::{Error, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

/// Smallest S3 multipart part size (5 MiB).
pub const MIN_MULTIPART_PART_SIZE: usize = 5 * 1024 * 1024;
/// Largest S3 multipart part size (5 GiB).
pub const MAX_MULTIPART_PART_SIZE: usize = 5 * 1024 * 1024 * 1024;
/// Default size above which uploads switch to multipart (64 MiB).
pub const DEFAULT_MULTIPART_THRESHOLD: u64 = 64 * 1024 * 1024;
/// Default multipart part size (64 MiB).
pub const DEFAULT_MULTIPART_PART_SIZE: usize = 64 * 1024 * 1024;
/// Maximum accepted object key length in bytes.
pub const MAX_KEY_LEN: usize = 1024;
/// Maximum accepted bucket name length in bytes.
pub const MAX_BUCKET_LEN: usize = 255;
/// Maximum total size of user metadata in bytes (S3 caps this at 2 KiB).
pub const MAX_USER_METADATA_BYTES: usize = 2048;
/// Maximum number of user metadata entries.
pub const MAX_METADATA_KEYS: usize = 64;
/// Maximum length of a single user metadata key.
pub const MAX_METADATA_KEY_LEN: usize = 128;
/// Maximum length of a single user metadata value.
pub const MAX_METADATA_VALUE_LEN: usize = 512;
/// Prefix of storage errors that represent a missing object.
const NOT_FOUND_PREFIX: &str = "not found";
/// Prefix of storage errors that represent a failed precondition.
const PRECONDITION_PREFIX: &str = "precondition failed";

// ---------------------------------------------------------------------------
// Fault-injection operation names
// ---------------------------------------------------------------------------

/// Named operations that [`FaultInjector`] can be configured to fail.
pub mod op {
    pub const PUT_BYTES: &str = "put_bytes";
    pub const PUT_FILE: &str = "put_file";
    pub const GET_BYTES: &str = "get_bytes";
    pub const GET_RANGE: &str = "get_range";
    pub const HEAD: &str = "head";
    pub const LIST: &str = "list";
    pub const RESTORE: &str = "restore";
    pub const DELETE: &str = "delete";
    pub const MULTIPART_PART: &str = "multipart_part";
    pub const MULTIPART_COMPLETE: &str = "multipart_complete";
}

// ---------------------------------------------------------------------------
// Error helpers
// ---------------------------------------------------------------------------

/// Construct a storage error meaning "the object does not exist".
#[must_use]
pub fn not_found(what: &str) -> Error {
    Error::Storage(format!("{NOT_FOUND_PREFIX}: {what}"))
}

/// True when the error denotes a missing object.
#[must_use]
pub fn is_not_found(error: &Error) -> bool {
    matches!(error, Error::Storage(message) if message.starts_with(NOT_FOUND_PREFIX))
}

/// Construct a storage error meaning "a conditional request failed".
#[must_use]
pub fn precondition_failed(what: &str) -> Error {
    Error::Storage(format!("{PRECONDITION_PREFIX}: {what}"))
}

/// True when the error denotes a failed precondition (HTTP 412 equivalent).
#[must_use]
pub fn is_precondition_failed(error: &Error) -> bool {
    matches!(error, Error::Storage(message) if message.starts_with(PRECONDITION_PREFIX))
}

/// Current wall-clock time as Unix seconds (0 if the clock predates the epoch).
#[must_use]
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Base64-encoded SHA-256 digest of `data`, matching the S3 checksum encoding.
#[must_use]
pub fn checksum_sha256_b64(data: &[u8]) -> String {
    use base64::Engine as _;
    let digest = Sha256::digest(data);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Lowercase hex SHA-256 digest of `data`.
#[must_use]
pub fn checksum_sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Reject object keys that could escape an opaque namespace or carry control
/// bytes. Keys with `..`, absolute leading slashes, backslashes, empty path
/// segments or control characters are refused.
pub fn validate_key(key: &str) -> Result<()> {
    if key.is_empty() {
        return Err(Error::UnsafeOperation(
            "object key must not be empty".into(),
        ));
    }
    if key.len() > MAX_KEY_LEN {
        return Err(Error::UnsafeOperation(format!(
            "object key exceeds {MAX_KEY_LEN} bytes"
        )));
    }
    if key.starts_with('/') || key.ends_with('/') {
        return Err(Error::UnsafeOperation(
            "object key must not begin or end with '/'".into(),
        ));
    }
    if key.contains('\\') {
        return Err(Error::UnsafeOperation(
            "object key must not contain backslashes".into(),
        ));
    }
    if key.chars().any(char::is_control) {
        return Err(Error::UnsafeOperation(
            "object key must not contain control characters".into(),
        ));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::UnsafeOperation(
                "object key must not contain empty or relative path segments".into(),
            ));
        }
    }
    Ok(())
}

/// Reject bucket names that could escape the storage namespace.
pub fn validate_bucket(bucket: &str) -> Result<()> {
    if bucket.is_empty() {
        return Err(Error::UnsafeOperation("bucket must not be empty".into()));
    }
    if bucket.len() > MAX_BUCKET_LEN {
        return Err(Error::UnsafeOperation(format!(
            "bucket exceeds {MAX_BUCKET_LEN} bytes"
        )));
    }
    if bucket == "." || bucket == ".." {
        return Err(Error::UnsafeOperation(
            "bucket must not be a relative path".into(),
        ));
    }
    if bucket.contains('/') || bucket.contains('\\') {
        return Err(Error::UnsafeOperation(
            "bucket must not contain path separators".into(),
        ));
    }
    if bucket.chars().any(char::is_control) {
        return Err(Error::UnsafeOperation(
            "bucket must not contain control characters".into(),
        ));
    }
    Ok(())
}

/// Reject user metadata that is too large or contains control characters.
pub fn validate_metadata(metadata: &BTreeMap<String, String>) -> Result<()> {
    if metadata.len() > MAX_METADATA_KEYS {
        return Err(Error::UnsafeOperation(format!(
            "user metadata exceeds {MAX_METADATA_KEYS} entries"
        )));
    }
    let mut total = 0_usize;
    for (key, value) in metadata {
        if key.is_empty() || key.len() > MAX_METADATA_KEY_LEN {
            return Err(Error::UnsafeOperation(
                "user metadata key is empty or too long".into(),
            ));
        }
        if value.len() > MAX_METADATA_VALUE_LEN {
            return Err(Error::UnsafeOperation(
                "user metadata value is too long".into(),
            ));
        }
        if !key.is_ascii() || key.chars().any(char::is_control) {
            return Err(Error::UnsafeOperation(
                "user metadata key must be printable ASCII".into(),
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(Error::UnsafeOperation(
                "user metadata value must not contain control characters".into(),
            ));
        }
        total = total.saturating_add(key.len() + value.len());
    }
    if total > MAX_USER_METADATA_BYTES {
        return Err(Error::UnsafeOperation(format!(
            "user metadata exceeds {MAX_USER_METADATA_BYTES} bytes"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Core value types
// ---------------------------------------------------------------------------

/// An opaque object reference: a bucket and a key. Bucket and key are never
/// derived from plaintext paths by this module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRef {
    pub bucket: String,
    pub key: String,
}

impl ObjectRef {
    #[must_use]
    pub fn new(bucket: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into(),
            key: key.into(),
        }
    }

    /// Validate both bucket and key.
    pub fn validate(&self) -> Result<()> {
        validate_bucket(&self.bucket)?;
        validate_key(&self.key)
    }

    /// A stable identifier for logs. Contains no credentials and no local paths.
    #[must_use]
    pub fn display_id(&self) -> String {
        format!("s3://{}/{}", self.bucket, self.key)
    }
}

/// Options controlling an upload.
#[derive(Debug, Clone)]
pub struct PutOptions {
    /// Storage class to request; `None` leaves the bucket default in effect.
    pub storage_class: Option<StorageClass>,
    /// Opaque user metadata; only these fields are sent.
    pub metadata: BTreeMap<String, String>,
    /// Switch to multipart above this many bytes.
    pub multipart_threshold: u64,
    /// Multipart part size in bytes.
    pub multipart_part_size: usize,
    /// Require the object to not already exist (S3 `If-None-Match: *`).
    pub if_none_match: bool,
    /// Require the current object ETag to match before writing (S3 `If-Match`).
    pub expected_etag: Option<String>,
    /// Immutable identity required when resuming a multipart pack upload.
    pub multipart_manifest: Option<MultipartManifest>,
}

impl Default for PutOptions {
    fn default() -> Self {
        Self {
            storage_class: None,
            metadata: BTreeMap::new(),
            multipart_threshold: DEFAULT_MULTIPART_THRESHOLD,
            multipart_part_size: DEFAULT_MULTIPART_PART_SIZE,
            if_none_match: false,
            expected_etag: None,
            multipart_manifest: None,
        }
    }
}

impl PutOptions {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Options for writing an immutable pack: refuse to clobber an existing key.
    #[must_use]
    pub fn immutable(storage_class: StorageClass, metadata: BTreeMap<String, String>) -> Self {
        Self {
            storage_class: Some(storage_class),
            metadata,
            if_none_match: true,
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_storage_class(mut self, storage_class: StorageClass) -> Self {
        self.storage_class = Some(storage_class);
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, metadata: BTreeMap<String, String>) -> Self {
        self.metadata = metadata;
        self
    }

    #[must_use]
    pub fn with_if_none_match(mut self, if_none_match: bool) -> Self {
        self.if_none_match = if_none_match;
        self
    }

    #[must_use]
    pub fn with_expected_etag(mut self, expected_etag: impl Into<String>) -> Self {
        self.expected_etag = Some(expected_etag.into());
        self
    }

    #[must_use]
    pub fn with_multipart(mut self, threshold: u64, part_size: usize) -> Self {
        self.multipart_threshold = threshold;
        self.multipart_part_size = part_size;
        self
    }

    #[must_use]
    pub fn with_multipart_manifest(mut self, manifest: MultipartManifest) -> Self {
        self.multipart_manifest = Some(manifest);
        self
    }
}

/// The identity of a stored or downloaded object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectIdentity {
    pub size: u64,
    pub version_id: Option<String>,
    /// Opaque checksum reference when the service provided one.
    pub checksum_sha256: Option<String>,
    /// Opaque ETag. Never interpreted as a content digest.
    pub etag: Option<String>,
}

/// Restore state of an archived object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreStatus {
    /// The object's storage class needs no restore.
    NotRequired,
    /// Archived but no restore has been requested.
    NotRequested,
    /// A restore request is in progress.
    Pending,
    /// A temporary restored copy is available.
    Available,
}

impl RestoreStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not-required",
            Self::NotRequested => "not-requested",
            Self::Pending => "pending",
            Self::Available => "available",
        }
    }
}

/// Retrieval tier for [`ObjectStorage::restore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreTier {
    Bulk,
    Standard,
    Expedited,
}

impl RestoreTier {
    #[must_use]
    pub const fn s3_name(self) -> &'static str {
        match self {
            Self::Bulk => "Bulk",
            Self::Standard => "Standard",
            Self::Expedited => "Expedited",
        }
    }
}

/// Detailed information about a stored object.
#[derive(Debug, Clone)]
pub struct ObjectInfo {
    pub r#ref: ObjectRef,
    pub size: u64,
    pub version_id: Option<String>,
    /// Opaque ETag. Never interpreted as a content digest.
    pub etag: Option<String>,
    pub checksum_sha256: Option<String>,
    /// The object's storage class when it is one of the archival classes.
    pub storage_class: Option<StorageClass>,
    pub restore: RestoreStatus,
    /// Opaque user metadata returned by the backend.
    pub user_metadata: BTreeMap<String, String>,
    pub last_modified_unix: Option<i64>,
}

/// A single entry in a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectSummary {
    pub r#ref: ObjectRef,
    pub size: u64,
    pub etag: Option<String>,
    pub storage_class: Option<StorageClass>,
    pub last_modified_unix: Option<i64>,
}

/// A request for one page of a listing.
#[derive(Debug, Clone)]
pub struct ListRequest {
    pub bucket: String,
    pub prefix: String,
    /// Maximum entries in this page. Backends cap this to the S3 limit (1000).
    pub max_keys: Option<usize>,
    /// Opaque continuation token returned by a previous page.
    pub continuation_token: Option<String>,
}

impl ListRequest {
    #[must_use]
    pub fn new(bucket: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into(),
            prefix: String::new(),
            max_keys: None,
            continuation_token: None,
        }
    }

    #[must_use]
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = prefix.into();
        self
    }

    #[must_use]
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = Some(max_keys);
        self
    }

    #[must_use]
    pub fn with_continuation_token(mut self, token: impl Into<String>) -> Self {
        self.continuation_token = Some(token.into());
        self
    }
}

/// One page of a listing.
#[derive(Debug, Clone)]
pub struct ListPage {
    pub objects: Vec<ObjectSummary>,
    pub next_continuation_token: Option<String>,
    pub truncated: bool,
}

/// The outcome of a delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteOutcome {
    pub bucket: String,
    pub key: String,
    /// The version that was addressed by the request, if any.
    pub version_id: Option<String>,
    /// True when the delete created a logical delete marker rather than
    /// reclaiming physical data.
    pub delete_marker: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectVersion {
    pub version_id: String,
    pub size: u64,
    pub delete_marker: bool,
}

/// Which backend produced a result. [`BackendKind::Local`] is test-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    S3,
    S3Compatible,
    Local,
}

impl BackendKind {
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::S3Compatible => "s3-compatible",
            Self::Local => "local (test-only)",
        }
    }

    /// Whether this backend is a real S3 service rather than a local stand-in.
    #[must_use]
    pub const fn is_s3(self) -> bool {
        matches!(self, Self::S3)
    }
}

// ---------------------------------------------------------------------------
// Multipart planning
// ---------------------------------------------------------------------------

/// A plan for how an upload of a given size should be performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartPlan {
    pub multipart: bool,
    pub part_size: usize,
    pub part_count: u32,
}

/// Decide whether a payload of `size` bytes must use multipart upload, and with
/// what part size. Enforces the 5 MiB..5 GiB part bound, the 10 000 part limit
/// and the maximum S3 object size.
pub fn plan_upload(size: u64, threshold: u64, part_size: usize) -> Result<MultipartPlan> {
    if size > MAX_S3_OBJECT_SIZE {
        return Err(Error::UnsafeOperation(format!(
            "object size {size} exceeds the maximum S3 object size {MAX_S3_OBJECT_SIZE}"
        )));
    }
    if size == 0 || size < threshold {
        return Ok(MultipartPlan {
            multipart: false,
            part_size,
            part_count: u32::from(size > 0),
        });
    }
    if !(MIN_MULTIPART_PART_SIZE..=MAX_MULTIPART_PART_SIZE).contains(&part_size) {
        return Err(Error::Configuration(format!(
            "multipart part size must be between {MIN_MULTIPART_PART_SIZE} and {MAX_MULTIPART_PART_SIZE} bytes"
        )));
    }
    let mut effective_part_size = part_size;
    let mut part_count = size.div_ceil(effective_part_size as u64);
    if part_count > MAX_S3_MULTIPART_PARTS as u64 {
        let alignment = MIN_MULTIPART_PART_SIZE as u64;
        let required = size.div_ceil(MAX_S3_MULTIPART_PARTS as u64);
        effective_part_size =
            usize::try_from(required.div_ceil(alignment) * alignment).map_err(|_| {
                Error::Configuration("multipart part size exceeds this platform".into())
            })?;
        if effective_part_size > MAX_MULTIPART_PART_SIZE {
            return Err(Error::Configuration(
                "object cannot be uploaded within S3's size and part-count limits".into(),
            ));
        }
        part_count = size.div_ceil(effective_part_size as u64);
    }
    Ok(MultipartPlan {
        multipart: true,
        part_size: effective_part_size,
        part_count: u32::try_from(part_count).unwrap_or(u32::MAX),
    })
}

/// One recorded multipart part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartPart {
    pub part_number: i32,
    /// Opaque part ETag returned by the service.
    pub etag: String,
    pub size: u64,
    /// Opaque per-part SHA-256 checksum when the service returned one.
    pub checksum_sha256: Option<String>,
}

/// Immutable generation identity persisted alongside multipart progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartManifest {
    pub schema_version: u16,
    pub object_size: u64,
    pub part_size: usize,
    pub part_count: u32,
    pub full_pack_checksum: [u8; 32],
    pub capsule_id: Uuid,
    pub source_snapshot_id: Uuid,
}

impl MultipartManifest {
    #[must_use]
    pub fn new(
        object_size: u64,
        plan: &MultipartPlan,
        full_pack_checksum: [u8; 32],
        capsule_id: Uuid,
        source_snapshot_id: Uuid,
    ) -> Self {
        Self {
            schema_version: 1,
            object_size,
            part_size: plan.part_size,
            part_count: plan.part_count,
            full_pack_checksum,
            capsule_id,
            source_snapshot_id,
        }
    }

    pub fn validate(&self, object_size: u64, plan: &MultipartPlan) -> Result<()> {
        if self.schema_version != 1
            || self.object_size != object_size
            || self.part_size != plan.part_size
            || self.part_count != plan.part_count
        {
            return Err(Error::UnsafeOperation(
                "multipart generation identity or geometry changed; refusing implicit resumption"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Serializable multipart upload state. Persisted after every part so an
/// interrupted upload can be resumed, and so it can later be bound to the
/// global catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartState {
    pub bucket: String,
    pub key: String,
    pub upload_id: String,
    pub part_size: usize,
    pub total_size: u64,
    pub parts: Vec<MultipartPart>,
    pub created_unix: i64,
    #[serde(default)]
    pub manifest: Option<MultipartManifest>,
}

impl MultipartState {
    #[must_use]
    pub fn new(
        r: &ObjectRef,
        upload_id: impl Into<String>,
        part_size: usize,
        total_size: u64,
    ) -> Self {
        Self {
            bucket: r.bucket.clone(),
            key: r.key.clone(),
            upload_id: upload_id.into(),
            part_size,
            total_size,
            parts: Vec::new(),
            created_unix: now_unix(),
            manifest: None,
        }
    }

    #[must_use]
    pub fn with_manifest(mut self, manifest: Option<MultipartManifest>) -> Self {
        self.manifest = manifest;
        self
    }

    pub fn validate_resume(
        &self,
        total_size: u64,
        plan: &MultipartPlan,
        manifest: Option<&MultipartManifest>,
    ) -> Result<()> {
        if self.total_size != total_size
            || self.part_size != plan.part_size
            || self.manifest.as_ref() != manifest
        {
            return Err(Error::UnsafeOperation(
                "multipart upload identity changed; explicit abandonment is required before starting a new generation".into(),
            ));
        }
        if let Some(manifest) = manifest {
            manifest.validate(total_size, plan)?;
        }
        Ok(())
    }

    /// The next part number to upload, assuming contiguous parts from 1.
    #[must_use]
    pub fn next_part_number(&self) -> i32 {
        self.parts
            .iter()
            .map(|part| part.part_number)
            .max()
            .map_or(1, |max| max.saturating_add(1))
    }

    /// Total bytes already uploaded.
    #[must_use]
    pub fn uploaded_bytes(&self) -> u64 {
        self.parts.iter().map(|part| part.size).sum()
    }

    /// Serialize to JSON for durable storage or tests.
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Parse from JSON.
    pub fn from_json(text: &str) -> Result<Self> {
        Ok(serde_json::from_str(text)?)
    }
}

/// Durable persistence for in-progress multipart uploads.
pub trait MultipartStore: Send + Sync {
    fn save(&self, state: &MultipartState) -> Result<()>;
    fn load(&self, bucket: &str, key: &str) -> Result<Option<MultipartState>>;
    fn remove(&self, bucket: &str, key: &str) -> Result<()>;
}

/// A small SQLite-backed [`MultipartStore`]. The schema is intentionally
/// self-contained so it can later be attached to the global catalog database.
pub struct SqliteMultipartStore {
    conn: Mutex<rusqlite::Connection>,
}

impl SqliteMultipartStore {
    /// Open (creating if needed) a store at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = rusqlite::Connection::open(path)?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init()?;
        Ok(store)
    }

    /// Open a transient in-memory store (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = rusqlite::Connection::open_in_memory()?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init()?;
        Ok(store)
    }

    fn init(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| Error::Storage("multipart store lock poisoned".into()))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS multipart_uploads (
                 bucket       TEXT NOT NULL,
                 key          TEXT NOT NULL,
                 upload_id    TEXT NOT NULL,
                 part_size    INTEGER NOT NULL,
                 total_size   INTEGER NOT NULL,
                 parts_json   TEXT NOT NULL,
                 created_unix INTEGER NOT NULL,
                 manifest_json TEXT,
                 PRIMARY KEY (bucket, key)
             );",
        )?;
        let has_manifest = {
            let mut statement = conn.prepare("PRAGMA table_info(multipart_uploads)")?;
            let columns = statement.query_map([], |row| row.get::<_, String>(1))?;
            let mut found = false;
            for column in columns {
                if column? == "manifest_json" {
                    found = true;
                }
            }
            found
        };
        if !has_manifest {
            conn.execute(
                "ALTER TABLE multipart_uploads ADD COLUMN manifest_json TEXT",
                [],
            )?;
        }
        Ok(())
    }
}

impl MultipartStore for SqliteMultipartStore {
    fn save(&self, state: &MultipartState) -> Result<()> {
        let parts_json = serde_json::to_string(&state.parts)?;
        let manifest_json = state
            .manifest
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| Error::Storage("multipart store lock poisoned".into()))?;
        conn.execute(
            "INSERT INTO multipart_uploads
                 (bucket, key, upload_id, part_size, total_size, parts_json, created_unix, manifest_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(bucket, key) DO UPDATE SET
                 upload_id = excluded.upload_id,
                 part_size = excluded.part_size,
                 total_size = excluded.total_size,
                 parts_json = excluded.parts_json,
                 created_unix = excluded.created_unix,
                 manifest_json = excluded.manifest_json",
            rusqlite::params![
                state.bucket,
                state.key,
                state.upload_id,
                i64::try_from(state.part_size).unwrap_or(i64::MAX),
                i64::try_from(state.total_size).unwrap_or(i64::MAX),
                parts_json,
                state.created_unix,
                manifest_json,
            ],
        )?;
        Ok(())
    }

    fn load(&self, bucket: &str, key: &str) -> Result<Option<MultipartState>> {
        use rusqlite::OptionalExtension as _;
        let conn = self
            .conn
            .lock()
            .map_err(|_| Error::Storage("multipart store lock poisoned".into()))?;
        let row: Option<(String, i64, i64, String, i64, Option<String>)> = conn
            .query_row(
                "SELECT upload_id, part_size, total_size, parts_json, created_unix, manifest_json
                 FROM multipart_uploads WHERE bucket = ?1 AND key = ?2",
                rusqlite::params![bucket, key],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()?;
        row.map(
            |(upload_id, part_size, total_size, parts_json, created_unix, manifest_json)| {
                Ok(MultipartState {
                    bucket: bucket.to_string(),
                    key: key.to_string(),
                    upload_id,
                    part_size: usize::try_from(part_size).unwrap_or(usize::MAX),
                    total_size: u64::try_from(total_size).unwrap_or(u64::MAX),
                    parts: serde_json::from_str(&parts_json)?,
                    created_unix,
                    manifest: manifest_json
                        .as_deref()
                        .map(serde_json::from_str)
                        .transpose()?,
                })
            },
        )
        .transpose()
    }

    fn remove(&self, bucket: &str, key: &str) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| Error::Storage("multipart store lock poisoned".into()))?;
        conn.execute(
            "DELETE FROM multipart_uploads WHERE bucket = ?1 AND key = ?2",
            rusqlite::params![bucket, key],
        )?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Fault injection
// ---------------------------------------------------------------------------

/// A test hook that can make named operations fail. It is safe to share across
/// threads and cheap to consult on every operation.
#[derive(Debug, Default)]
pub struct FaultInjector {
    failing: Mutex<BTreeSet<String>>,
}

impl FaultInjector {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark `operation` as failing.
    pub fn fail(&self, operation: &str) {
        if let Ok(mut failing) = self.failing.lock() {
            failing.insert(operation.to_string());
        }
    }

    /// Stop failing `operation`.
    pub fn heal(&self, operation: &str) {
        if let Ok(mut failing) = self.failing.lock() {
            failing.remove(operation);
        }
    }

    /// Stop failing every operation.
    pub fn clear(&self) {
        if let Ok(mut failing) = self.failing.lock() {
            failing.clear();
        }
    }

    /// Whether `operation` is currently configured to fail.
    #[must_use]
    pub fn is_failing(&self, operation: &str) -> bool {
        self.failing
            .lock()
            .map(|failing| failing.contains(operation))
            .unwrap_or(false)
    }

    /// Return an injected failure if `operation` is configured to fail.
    pub fn check(&self, operation: &str) -> Result<()> {
        if self.is_failing(operation) {
            return Err(Error::Storage(format!(
                "injected fault: {operation} failed"
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The storage trait
// ---------------------------------------------------------------------------

/// An asynchronous, opaque object store.
///
/// Backends must never fabricate an S3 success: a result is only ever produced
/// by the backend that actually performed the work.
#[async_trait]
pub trait ObjectStorage: Send + Sync {
    /// Which backend this is.
    fn kind(&self) -> BackendKind;

    /// A human-readable backend label that never claims S3 for a local store.
    fn describe(&self) -> &'static str {
        self.kind().describe()
    }

    /// Store an in-memory payload.
    async fn put_bytes(
        &self,
        r: &ObjectRef,
        data: &[u8],
        options: &PutOptions,
    ) -> Result<ObjectIdentity>;

    /// Store a file, streaming it and using multipart above the threshold.
    async fn put_file(
        &self,
        r: &ObjectRef,
        path: &Path,
        options: &PutOptions,
    ) -> Result<ObjectIdentity>;

    /// Read a whole object into memory, refusing to exceed `max_bytes`.
    async fn get_bytes(&self, r: &ObjectRef, max_bytes: u64) -> Result<Vec<u8>>;

    /// Download `length` bytes starting at `offset` into `dest` without loading
    /// the whole object. Returns the identity of the downloaded range.
    async fn get_range(
        &self,
        r: &ObjectRef,
        offset: u64,
        length: u64,
        dest: &Path,
    ) -> Result<ObjectIdentity>;

    /// Read object metadata.
    async fn head(&self, r: &ObjectRef) -> Result<ObjectInfo>;

    /// List one page of objects under a prefix.
    async fn list(&self, request: &ListRequest) -> Result<ListPage>;

    /// Request a temporary restored copy of an archived object.
    async fn restore(&self, r: &ObjectRef, tier: RestoreTier, days: u32) -> Result<()>;

    /// Report the restore state of an object.
    async fn restore_status(&self, r: &ObjectRef) -> Result<RestoreStatus>;

    /// Delete an object. When `version_id` is supplied the addressed version is
    /// physically reclaimed; otherwise the result reports whether a delete
    /// marker was created.
    async fn delete(&self, r: &ObjectRef, version_id: Option<&str>) -> Result<DeleteOutcome>;

    /// Enumerate every stored version and delete marker for one exact key.
    async fn list_versions(&self, r: &ObjectRef) -> Result<Vec<ObjectVersion>>;

    /// Whether the backend can read and write S3 object annotations. Returns
    /// `false` when the capability is unavailable, so callers can fall back to
    /// sidecars.
    async fn annotations_supported(&self) -> bool {
        false
    }

    /// Read an object annotation payload if the backend supports them.
    ///
    /// The selected `aws-sdk-s3` release does not expose object annotation
    /// APIs, so no backend invents one; both return an honest error.
    async fn read_annotation(&self, _r: &ObjectRef) -> Result<Option<String>> {
        Err(Error::Unsupported(
            "S3 object annotations are not available in this SDK build".into(),
        ))
    }

    /// Write an object annotation payload if the backend supports them.
    async fn put_annotation(&self, _r: &ObjectRef, _payload: &str) -> Result<()> {
        Err(Error::Unsupported(
            "S3 object annotations are not available in this SDK build".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Local backend (test-only)
// ---------------------------------------------------------------------------

/// Configuration for [`LocalStorage`].
#[derive(Debug, Clone)]
pub struct LocalConfig {
    /// Keep superseded generations instead of replacing them.
    pub versioning: bool,
    /// Simulated delay before a restore becomes available, in seconds. Zero
    /// makes restores available immediately.
    pub restore_delay_seconds: u64,
    /// Default listing page size.
    pub page_size: usize,
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            versioning: true,
            restore_delay_seconds: 0,
            page_size: 1000,
        }
    }
}

/// A stored generation of a local object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalVersion {
    pub version_id: String,
    pub sequence: u64,
    pub size: u64,
    pub delete_marker: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalVersionMeta {
    sequence: u64,
    size: u64,
    etag: String,
    checksum_sha256: Option<String>,
    storage_class: Option<StorageClass>,
    user_metadata: BTreeMap<String, String>,
    last_modified_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalCurrent {
    deleted: bool,
    version_id: Option<String>,
    sequence: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalRestore {
    tier: String,
    days: u32,
    ready_unix: i64,
}

/// An explicitly test-only filesystem object store.
///
/// Layout under the root is `root/<bucket>/objects/<hex(key)>/`, where the key
/// is hex-encoded so that arbitrary validated keys map to a flat, collision-free
/// directory name. Writes are staged in a private temporary file and atomically
/// renamed, and sidecars are created with mode `0600` on Unix. This backend is
/// never a durability guarantee and never represents itself as S3.
pub struct LocalStorage {
    root: PathBuf,
    config: LocalConfig,
    faults: Arc<FaultInjector>,
    lock: Mutex<()>,
}

impl LocalStorage {
    /// Open (creating if needed) a local store rooted at `root`.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self> {
        Self::with_config(root, LocalConfig::default())
    }

    /// Open a local store with explicit configuration.
    pub fn with_config(root: impl Into<PathBuf>, config: LocalConfig) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)
            .map_err(|e| Error::Storage(format!("local backend could not create its root: {e}")))?;
        Ok(Self {
            root,
            config,
            faults: Arc::new(FaultInjector::new()),
            lock: Mutex::new(()),
        })
    }

    /// The shared fault injector for this store.
    #[must_use]
    pub fn faults(&self) -> &Arc<FaultInjector> {
        &self.faults
    }

    /// The active configuration.
    #[must_use]
    pub fn config(&self) -> &LocalConfig {
        &self.config
    }

    fn guard(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.lock
            .lock()
            .map_err(|_| Error::Storage("local backend lock poisoned".into()))
    }

    fn bucket_dir(&self, bucket: &str) -> PathBuf {
        self.root.join(bucket)
    }

    fn object_dir(&self, r: &ObjectRef) -> PathBuf {
        self.bucket_dir(&r.bucket)
            .join("objects")
            .join(encode_key(&r.key))
    }

    fn version_bytes_path(&self, r: &ObjectRef, version_id: &str) -> PathBuf {
        self.object_dir(r).join("versions").join(version_id)
    }

    fn version_meta_path(&self, r: &ObjectRef, version_id: &str) -> PathBuf {
        self.object_dir(r)
            .join("versions")
            .join(format!("{version_id}.json"))
    }

    fn current_path(&self, r: &ObjectRef) -> PathBuf {
        self.object_dir(r).join("current.json")
    }

    fn deleted_path(&self, r: &ObjectRef) -> PathBuf {
        self.object_dir(r).join("deleted")
    }

    fn restore_path(&self, r: &ObjectRef) -> PathBuf {
        self.object_dir(r).join("restore.json")
    }

    fn read_current(&self, r: &ObjectRef) -> Result<Option<LocalCurrent>> {
        let path = self.current_path(r);
        if !path.exists() {
            return Ok(None);
        }
        let data = fs::read(&path)
            .map_err(|e| Error::Storage(format!("local backend read failed for {}: {e}", r.key)))?;
        let current: LocalCurrent = serde_json::from_slice(&data)?;
        Ok(Some(current))
    }

    fn read_version_meta(&self, r: &ObjectRef, version_id: &str) -> Result<LocalVersionMeta> {
        let path = self.version_meta_path(r, version_id);
        if !path.exists() {
            return Err(not_found(&r.display_id()));
        }
        let data = fs::read(&path)
            .map_err(|e| Error::Storage(format!("local backend read failed for {}: {e}", r.key)))?;
        Ok(serde_json::from_slice(&data)?)
    }

    fn current_version_id(&self, r: &ObjectRef) -> Result<String> {
        let current = self
            .read_current(r)?
            .filter(|c| !c.deleted)
            .ok_or_else(|| not_found(&r.display_id()))?;
        current.version_id.ok_or_else(|| not_found(&r.display_id()))
    }

    /// List all stored generations of an object, including a leading delete
    /// marker when the current state is a tombstone.
    pub fn list_versions(&self, r: &ObjectRef) -> Result<Vec<LocalVersion>> {
        r.validate()?;
        let _guard = self.guard()?;
        let mut versions = Vec::new();
        let dir = self.object_dir(r).join("versions");
        if dir.is_dir() {
            let entries = fs::read_dir(&dir)
                .map_err(|e| Error::Storage(format!("local backend read failed: {e}")))?;
            for entry in entries.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !name.ends_with(".json") {
                    continue;
                }
                let version_id = name.trim_end_matches(".json").to_string();
                let meta = self.read_version_meta(r, &version_id)?;
                versions.push(LocalVersion {
                    version_id,
                    sequence: meta.sequence,
                    size: meta.size,
                    delete_marker: false,
                });
            }
        }
        if let Some(current) = self.read_current(r)?
            && current.deleted
        {
            versions.push(LocalVersion {
                version_id: format!("delete-marker-{}", current.sequence),
                sequence: current.sequence,
                size: 0,
                delete_marker: true,
            });
        }
        versions.sort_by_key(|version| version.sequence);
        Ok(versions)
    }

    /// Test hook: force a pending restore of `r` to become available.
    pub fn force_restore_ready(&self, r: &ObjectRef) -> Result<()> {
        r.validate()?;
        let _guard = self.guard()?;
        let path = self.restore_path(r);
        if !path.exists() {
            return Err(Error::Storage(format!(
                "no restore is pending for {}",
                r.display_id()
            )));
        }
        let data = fs::read(&path)
            .map_err(|e| Error::Storage(format!("local backend read failed for {}: {e}", r.key)))?;
        let mut restore: LocalRestore = serde_json::from_slice(&data)?;
        restore.ready_unix = now_unix();
        write_atomic_private(&path, &serde_json::to_vec(&restore)?)
    }

    fn check_conditions(
        &self,
        r: &ObjectRef,
        options: &PutOptions,
        current: &Option<LocalCurrent>,
    ) -> Result<()> {
        let live = current.as_ref().filter(|c| !c.deleted);
        if options.if_none_match && live.is_some() {
            return Err(precondition_failed(&format!(
                "{} already exists",
                r.display_id()
            )));
        }
        if let Some(expected) = &options.expected_etag {
            let Some(current) = live else {
                return Err(precondition_failed(&format!(
                    "{} does not exist for a conditional write",
                    r.display_id()
                )));
            };
            let version_id = current.version_id.clone().unwrap_or_default();
            let meta = self.read_version_meta(r, &version_id)?;
            if &meta.etag != expected {
                return Err(precondition_failed(&format!(
                    "current version of {} does not match the expected ETag",
                    r.display_id()
                )));
            }
        }
        Ok(())
    }

    fn stage_and_commit(
        &self,
        r: &ObjectRef,
        options: &PutOptions,
        mut reader: impl Read,
        declared_size: Option<u64>,
    ) -> Result<ObjectIdentity> {
        validate_metadata(&options.metadata)?;
        let _guard = self.guard()?;
        let current = self.read_current(r)?;
        self.check_conditions(r, options, &current)?;

        let object_dir = self.object_dir(r);
        let versions_dir = object_dir.join("versions");
        fs::create_dir_all(&versions_dir).map_err(|e| {
            Error::Storage(format!("local backend could not create a directory: {e}"))
        })?;

        // Stage into a private temporary file while hashing.
        let temp = versions_dir.join(format!(".staging-{}", uuid::Uuid::new_v4()));
        let mut hasher = Sha256::new();
        let mut size = 0_u64;
        {
            let mut file = open_private_new(&temp)?;
            let mut buffer = vec![0_u8; 128 * 1024];
            loop {
                let read = reader
                    .read(&mut buffer)
                    .map_err(|e| Error::Storage(format!("local backend read failed: {e}")))?;
                if read == 0 {
                    break;
                }
                hasher.update(&buffer[..read]);
                size = size
                    .checked_add(read as u64)
                    .ok_or_else(|| Error::Storage("object size overflow".into()))?;
                if size > MAX_S3_OBJECT_SIZE {
                    let _ = fs::remove_file(&temp);
                    return Err(Error::UnsafeOperation(format!(
                        "object exceeds the maximum S3 object size {MAX_S3_OBJECT_SIZE}"
                    )));
                }
                file.write_all(&buffer[..read])
                    .map_err(|e| Error::Storage(format!("local backend write failed: {e}")))?;
            }
            file.sync_all()
                .map_err(|e| Error::Storage(format!("local backend sync failed: {e}")))?;
        }
        if let Some(expected) = declared_size
            && expected != size
        {
            let _ = fs::remove_file(&temp);
            return Err(Error::Integrity(format!(
                "declared size {expected} does not match the {size} bytes supplied"
            )));
        }

        let digest = hasher.finalize();
        let etag = hex::encode(digest);
        let checksum_sha256 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(digest)
        };

        let version_id = uuid::Uuid::new_v4().to_string();
        let sequence = current.as_ref().map_or(1, |c| c.sequence.saturating_add(1));
        let meta = LocalVersionMeta {
            sequence,
            size,
            etag: etag.clone(),
            checksum_sha256: Some(checksum_sha256.clone()),
            storage_class: options.storage_class,
            user_metadata: options.metadata.clone(),
            last_modified_unix: now_unix(),
        };

        // Commit the version bytes and sidecar first, then swing current.json.
        fs::rename(&temp, self.version_bytes_path(r, &version_id))
            .map_err(|e| Error::Storage(format!("local backend commit failed: {e}")))?;
        write_atomic_private(
            &self.version_meta_path(r, &version_id),
            &serde_json::to_vec(&meta)?,
        )?;
        let pointer = LocalCurrent {
            deleted: false,
            version_id: Some(version_id.clone()),
            sequence,
        };
        write_atomic_private(&self.current_path(r), &serde_json::to_vec(&pointer)?)?;
        let deleted_marker = self.deleted_path(r);
        if deleted_marker.exists() {
            let _ = fs::remove_file(&deleted_marker);
        }

        if !self.config.versioning {
            // Retain only the newest generation.
            if let Ok(entries) = fs::read_dir(&versions_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    if name.starts_with(&version_id) {
                        continue;
                    }
                    if name.ends_with(".json") || !name.starts_with('.') {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
        }

        Ok(ObjectIdentity {
            size,
            version_id: Some(version_id),
            checksum_sha256: Some(checksum_sha256),
            etag: Some(etag),
        })
    }
}

#[async_trait]
impl ObjectStorage for LocalStorage {
    fn kind(&self) -> BackendKind {
        BackendKind::Local
    }

    async fn put_bytes(
        &self,
        r: &ObjectRef,
        data: &[u8],
        options: &PutOptions,
    ) -> Result<ObjectIdentity> {
        r.validate()?;
        self.faults.check(op::PUT_BYTES)?;
        let declared = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.stage_and_commit(r, options, data, Some(declared))
    }

    async fn put_file(
        &self,
        r: &ObjectRef,
        path: &Path,
        options: &PutOptions,
    ) -> Result<ObjectIdentity> {
        r.validate()?;
        self.faults.check(op::PUT_FILE)?;
        let metadata = fs::metadata(path)
            .map_err(|e| Error::Storage(format!("local backend could not read the source: {e}")))?;
        if !metadata.is_file() {
            return Err(Error::Storage(
                "local backend requires a regular file source".into(),
            ));
        }
        let file = fs::File::open(path)
            .map_err(|e| Error::Storage(format!("local backend could not open the source: {e}")))?;
        self.stage_and_commit(r, options, file, Some(metadata.len()))
    }

    async fn get_bytes(&self, r: &ObjectRef, max_bytes: u64) -> Result<Vec<u8>> {
        r.validate()?;
        self.faults.check(op::GET_BYTES)?;
        let _guard = self.guard()?;
        let version_id = self.current_version_id(r)?;
        let path = self.version_bytes_path(r, &version_id);
        let metadata = fs::metadata(&path)
            .map_err(|e| Error::Storage(format!("local backend read failed for {}: {e}", r.key)))?;
        if metadata.len() > max_bytes {
            return Err(Error::Storage(format!(
                "object {} is {} bytes, exceeding the {max_bytes} byte read limit",
                r.display_id(),
                metadata.len()
            )));
        }
        fs::read(&path)
            .map_err(|e| Error::Storage(format!("local backend read failed for {}: {e}", r.key)))
    }

    async fn get_range(
        &self,
        r: &ObjectRef,
        offset: u64,
        length: u64,
        dest: &Path,
    ) -> Result<ObjectIdentity> {
        r.validate()?;
        self.faults.check(op::GET_RANGE)?;
        if dest.exists() {
            return Err(Error::UnsafeOperation(
                "refusing to overwrite an existing download destination".into(),
            ));
        }
        let _guard = self.guard()?;
        let version_id = self.current_version_id(r)?;
        let path = self.version_bytes_path(r, &version_id);
        let metadata = fs::metadata(&path)
            .map_err(|e| Error::Storage(format!("local backend read failed for {}: {e}", r.key)))?;
        let end = offset
            .checked_add(length)
            .ok_or_else(|| Error::UnsafeOperation("range offset plus length overflowed".into()))?;
        if end > metadata.len() {
            return Err(Error::UnsafeOperation(format!(
                "range {offset}..{end} exceeds object size {}",
                metadata.len()
            )));
        }
        let parent = dest.parent().ok_or_else(|| {
            Error::UnsafeOperation("range destination has no parent directory".into())
        })?;
        fs::create_dir_all(parent)
            .map_err(|e| Error::Storage(format!("local backend write failed: {e}")))?;
        let temporary = parent.join(format!(".range-{}", uuid::Uuid::new_v4()));
        {
            let mut file = fs::File::open(&path).map_err(|e| {
                Error::Storage(format!("local backend read failed for {}: {e}", r.key))
            })?;
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| Error::Storage(format!("local backend seek failed: {e}")))?;
            let mut output = open_private_new(&temporary)?;
            let copied = std::io::copy(&mut file.take(length), &mut output)
                .map_err(|e| Error::Storage(format!("local backend range read failed: {e}")))?;
            if copied != length {
                return Err(Error::Storage(
                    "local backend returned a short range".into(),
                ));
            }
            output
                .sync_all()
                .map_err(|e| Error::Storage(format!("local backend sync failed: {e}")))?;
        }
        fs::hard_link(&temporary, dest).map_err(|e| {
            Error::Storage(format!("local backend could not commit the range: {e}"))
        })?;
        let _ = fs::remove_file(&temporary);
        Ok(ObjectIdentity {
            size: length,
            version_id: Some(version_id),
            checksum_sha256: None,
            etag: None,
        })
    }

    async fn head(&self, r: &ObjectRef) -> Result<ObjectInfo> {
        r.validate()?;
        self.faults.check(op::HEAD)?;
        let _guard = self.guard()?;
        let current = self
            .read_current(r)?
            .filter(|c| !c.deleted)
            .ok_or_else(|| not_found(&r.display_id()))?;
        let version_id = current
            .version_id
            .ok_or_else(|| not_found(&r.display_id()))?;
        let meta = self.read_version_meta(r, &version_id)?;
        let restore = self.restore_status_locked(r)?.unwrap_or({
            match meta.storage_class {
                Some(StorageClass::GlacierInstantRetrieval) | None => RestoreStatus::NotRequired,
                Some(_) => RestoreStatus::NotRequested,
            }
        });
        Ok(ObjectInfo {
            r#ref: r.clone(),
            size: meta.size,
            version_id: Some(version_id),
            etag: Some(meta.etag),
            checksum_sha256: meta.checksum_sha256,
            storage_class: meta.storage_class,
            restore,
            user_metadata: meta.user_metadata,
            last_modified_unix: Some(meta.last_modified_unix),
        })
    }

    async fn list(&self, request: &ListRequest) -> Result<ListPage> {
        self.faults.check(op::LIST)?;
        validate_bucket(&request.bucket)?;
        if request.prefix.chars().any(char::is_control) || request.prefix.contains('\\') {
            return Err(Error::UnsafeOperation("invalid listing prefix".into()));
        }
        let _guard = self.guard()?;
        let objects_dir = self.bucket_dir(&request.bucket).join("objects");
        let mut keys: Vec<String> = Vec::new();
        if objects_dir.is_dir() {
            let entries = fs::read_dir(&objects_dir)
                .map_err(|e| Error::Storage(format!("local backend list failed: {e}")))?;
            for entry in entries.flatten() {
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let Ok(key) = decode_key(&name) else {
                    continue;
                };
                if !key.starts_with(&request.prefix) {
                    continue;
                }
                let r = ObjectRef::new(request.bucket.clone(), key);
                let current = self.read_current(&r)?;
                if current.as_ref().is_none_or(|c| c.deleted) {
                    continue;
                }
                keys.push(r.key);
            }
        }
        keys.sort();
        let limit = request
            .max_keys
            .unwrap_or(self.config.page_size)
            .clamp(1, 1000);
        let start = match &request.continuation_token {
            None => 0,
            Some(token) => keys.partition_point(|key| key.as_str() <= token.as_str()),
        };
        let mut objects = Vec::new();
        for key in keys.iter().skip(start).take(limit) {
            let r = ObjectRef::new(request.bucket.clone(), key.clone());
            let version_id = self.current_version_id(&r)?;
            let meta = self.read_version_meta(&r, &version_id)?;
            objects.push(ObjectSummary {
                r#ref: r,
                size: meta.size,
                etag: Some(meta.etag),
                storage_class: meta.storage_class,
                last_modified_unix: Some(meta.last_modified_unix),
            });
        }
        let consumed = start.saturating_add(objects.len());
        let truncated = consumed < keys.len();
        let next_continuation_token = if truncated {
            objects.last().map(|summary| summary.r#ref.key.clone())
        } else {
            None
        };
        Ok(ListPage {
            objects,
            next_continuation_token,
            truncated,
        })
    }

    async fn restore(&self, r: &ObjectRef, tier: RestoreTier, days: u32) -> Result<()> {
        r.validate()?;
        self.faults.check(op::RESTORE)?;
        let _guard = self.guard()?;
        let version_id = self.current_version_id(r)?;
        let meta = self.read_version_meta(r, &version_id)?;
        if meta.storage_class.is_none() {
            return Err(Error::Unsupported(format!(
                "restore is only meaningful for archival storage classes ({})",
                r.display_id()
            )));
        }
        let requested = now_unix();
        let ready_unix =
            requested.saturating_add(i64::try_from(self.config.restore_delay_seconds).unwrap_or(0));
        let restore = LocalRestore {
            tier: tier.s3_name().to_string(),
            days,
            ready_unix,
        };
        write_atomic_private(&self.restore_path(r), &serde_json::to_vec(&restore)?)
    }

    async fn restore_status(&self, r: &ObjectRef) -> Result<RestoreStatus> {
        r.validate()?;
        let _guard = self.guard()?;
        let version_id = self.current_version_id(r)?;
        let meta = self.read_version_meta(r, &version_id)?;
        if let Some(status) = self.restore_status_locked(r)? {
            return Ok(status);
        }
        Ok(match meta.storage_class {
            Some(StorageClass::GlacierInstantRetrieval) | None => RestoreStatus::NotRequired,
            Some(_) => RestoreStatus::NotRequested,
        })
    }

    async fn delete(&self, r: &ObjectRef, version_id: Option<&str>) -> Result<DeleteOutcome> {
        r.validate()?;
        self.faults.check(op::DELETE)?;
        let _guard = self.guard()?;

        if let Some(version_id) = version_id {
            validate_version_id(version_id)?;
            if version_id.starts_with("delete-marker-") {
                let current = self.read_current(r)?;
                let expected = current
                    .as_ref()
                    .map(|current| format!("delete-marker-{}", current.sequence));
                if !current.as_ref().is_some_and(|current| current.deleted)
                    || expected.as_deref() != Some(version_id)
                {
                    return Err(not_found(&format!(
                        "{} delete marker {version_id}",
                        r.display_id()
                    )));
                }
                let versions_dir = self.object_dir(r).join("versions");
                let has_versions = fs::read_dir(&versions_dir)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .any(|entry| {
                        entry
                            .path()
                            .extension()
                            .is_some_and(|extension| extension == "json")
                    });
                if has_versions {
                    self.recompute_current(r)?;
                } else {
                    let _ = fs::remove_file(self.current_path(r));
                    let _ = fs::remove_file(self.deleted_path(r));
                }
                return Ok(DeleteOutcome {
                    bucket: r.bucket.clone(),
                    key: r.key.clone(),
                    version_id: Some(version_id.to_string()),
                    delete_marker: false,
                });
            }
            let meta_path = self.version_meta_path(r, version_id);
            if !meta_path.exists() {
                return Err(not_found(&format!(
                    "{} version {version_id}",
                    r.display_id()
                )));
            }
            let _ = fs::remove_file(self.version_bytes_path(r, version_id));
            let _ = fs::remove_file(&meta_path);

            let current = self.read_current(r)?;
            if current.as_ref().and_then(|c| c.version_id.as_deref()) == Some(version_id) {
                self.recompute_current(r)?;
            }
            return Ok(DeleteOutcome {
                bucket: r.bucket.clone(),
                key: r.key.clone(),
                version_id: Some(version_id.to_string()),
                delete_marker: false,
            });
        }

        if self.config.versioning {
            // Logical delete: tombstone the current pointer, keep the data.
            let sequence = self
                .read_current(r)?
                .map_or(1, |c| c.sequence.saturating_add(1));
            let pointer = LocalCurrent {
                deleted: true,
                version_id: None,
                sequence,
            };
            write_atomic_private(&self.current_path(r), &serde_json::to_vec(&pointer)?)?;
            write_atomic_private(&self.deleted_path(r), b"delete-marker")?;
            return Ok(DeleteOutcome {
                bucket: r.bucket.clone(),
                key: r.key.clone(),
                version_id: None,
                delete_marker: true,
            });
        }

        // Unversioned: reclaim the data outright.
        let object_dir = self.object_dir(r);
        if object_dir.exists() {
            fs::remove_dir_all(&object_dir)
                .map_err(|e| Error::Storage(format!("local backend delete failed: {e}")))?;
        }
        Ok(DeleteOutcome {
            bucket: r.bucket.clone(),
            key: r.key.clone(),
            version_id: None,
            delete_marker: false,
        })
    }

    async fn list_versions(&self, r: &ObjectRef) -> Result<Vec<ObjectVersion>> {
        Ok(LocalStorage::list_versions(self, r)?
            .into_iter()
            .map(|version| ObjectVersion {
                version_id: version.version_id,
                size: version.size,
                delete_marker: version.delete_marker,
            })
            .collect())
    }
}

impl LocalStorage {
    fn restore_status_locked(&self, r: &ObjectRef) -> Result<Option<RestoreStatus>> {
        let path = self.restore_path(r);
        if !path.exists() {
            return Ok(None);
        }
        let data = fs::read(&path)
            .map_err(|e| Error::Storage(format!("local backend read failed for {}: {e}", r.key)))?;
        let restore: LocalRestore = serde_json::from_slice(&data)?;
        let now = now_unix();
        let expires = restore
            .ready_unix
            .saturating_add(i64::from(restore.days).saturating_mul(86_400));
        Ok(Some(if now >= expires {
            RestoreStatus::NotRequested
        } else if now >= restore.ready_unix {
            RestoreStatus::Available
        } else {
            RestoreStatus::Pending
        }))
    }

    /// After removing a version, select the newest remaining generation, or
    /// leave a tombstone when nothing is left.
    fn recompute_current(&self, r: &ObjectRef) -> Result<()> {
        let dir = self.object_dir(r).join("versions");
        let mut best: Option<(u64, String)> = None;
        if dir.is_dir()
            && let Ok(entries) = fs::read_dir(&dir)
        {
            for entry in entries.flatten() {
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let Some(version_id) = name.strip_suffix(".json") else {
                    continue;
                };
                let Ok(meta) = self.read_version_meta(r, version_id) else {
                    continue;
                };
                if best.as_ref().is_none_or(|(seq, _)| meta.sequence >= *seq) {
                    best = Some((meta.sequence, version_id.to_string()));
                }
            }
        }
        let pointer = match best {
            Some((sequence, version_id)) => LocalCurrent {
                deleted: false,
                version_id: Some(version_id),
                sequence,
            },
            None => LocalCurrent {
                deleted: true,
                version_id: None,
                sequence: self.read_current(r)?.map_or(1, |c| c.sequence),
            },
        };
        write_atomic_private(&self.current_path(r), &serde_json::to_vec(&pointer)?)
    }
}

fn validate_version_id(version_id: &str) -> Result<()> {
    if version_id.is_empty()
        || version_id.len() > 128
        || version_id.contains('/')
        || version_id.contains('\\')
        || version_id == "."
        || version_id == ".."
        || version_id.chars().any(char::is_control)
    {
        return Err(Error::UnsafeOperation("invalid version identifier".into()));
    }
    Ok(())
}

fn encode_key(key: &str) -> String {
    hex::encode(key.as_bytes())
}

fn decode_key(encoded: &str) -> Result<String> {
    let bytes = hex::decode(encoded)
        .map_err(|_| Error::Storage("local backend encountered an unreadable key".into()))?;
    String::from_utf8(bytes)
        .map_err(|_| Error::Storage("local backend encountered a non-UTF-8 key".into()))
}

fn open_private_new(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|e| {
        Error::Storage(format!(
            "local backend could not create a staging file: {e}"
        ))
    })
}

fn write_atomic_private(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| Error::Storage("local backend received an invalid destination".into()))?;
    fs::create_dir_all(parent)
        .map_err(|e| Error::Storage(format!("local backend could not create a directory: {e}")))?;
    let temp = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    {
        let mut file = open_private_new(&temp)?;
        file.write_all(data)
            .map_err(|e| Error::Storage(format!("local backend write failed: {e}")))?;
        file.sync_all()
            .map_err(|e| Error::Storage(format!("local backend sync failed: {e}")))?;
    }
    fs::rename(&temp, path).map_err(|e| Error::Storage(format!("local backend commit failed: {e}")))
}

// ---------------------------------------------------------------------------
// S3 backend
// ---------------------------------------------------------------------------

#[cfg(feature = "aws")]
pub use s3::S3Storage;

#[cfg(feature = "aws")]
mod s3 {
    use super::{
        BackendKind, DeleteOutcome, FaultInjector, ListPage, ListRequest, MultipartPart,
        MultipartPlan, MultipartState, MultipartStore, ObjectIdentity, ObjectInfo, ObjectRef,
        ObjectStorage, ObjectSummary, PutOptions, RestoreStatus, RestoreTier, SqliteMultipartStore,
        checksum_sha256_b64, not_found, op, plan_upload, precondition_failed, validate_bucket,
        validate_metadata, validate_version_id, write_atomic_private,
    };
    use crate::config::Config;
    use crate::model::{MAX_S3_OBJECT_SIZE, StorageClass};
    use crate::{Error, Result};
    use async_trait::async_trait;
    use aws_sdk_s3::Client;
    use aws_sdk_s3::error::SdkError;
    use aws_sdk_s3::operation::create_multipart_upload::builders::CreateMultipartUploadFluentBuilder;
    use aws_sdk_s3::operation::get_object::GetObjectError;
    use aws_sdk_s3::operation::head_object::HeadObjectError;
    use aws_sdk_s3::operation::put_object::PutObjectError;
    use aws_sdk_s3::operation::put_object::builders::PutObjectFluentBuilder;
    use aws_sdk_s3::primitives::{ByteStream, DateTime};
    use aws_sdk_s3::types::{
        ChecksumAlgorithm, CompletedMultipartUpload, CompletedPart, GlacierJobParameters,
        ObjectStorageClass, RestoreRequest, StorageClass as S3StorageClass, Tier,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    /// Format an SDK error without ever including credentials or local paths.
    fn s3_error<E, R>(context: &str, r: &ObjectRef, error: &SdkError<E, R>) -> Error
    where
        E: std::fmt::Debug,
        R: std::fmt::Debug,
    {
        Error::Storage(format!(
            "s3 {context} failed for {}: {error:?}",
            r.display_id()
        ))
    }

    fn map_head_error(r: &ObjectRef, error: &SdkError<HeadObjectError>) -> Error {
        if http_status(error) == Some(404)
            || matches!(error.as_service_error(), Some(HeadObjectError::NotFound(_)))
        {
            return not_found(&r.display_id());
        }
        s3_error("head_object", r, error)
    }

    fn map_get_error(r: &ObjectRef, error: &SdkError<GetObjectError>) -> Error {
        if http_status(error) == Some(404)
            || matches!(error.as_service_error(), Some(GetObjectError::NoSuchKey(_)))
        {
            return not_found(&r.display_id());
        }
        if matches!(
            error.as_service_error(),
            Some(GetObjectError::InvalidObjectState(_))
        ) {
            return Error::NotArchived(format!(
                "{} must be restored before it can be read",
                r.display_id()
            ));
        }
        s3_error("get_object", r, error)
    }

    fn map_put_error(r: &ObjectRef, error: &SdkError<PutObjectError>) -> Error {
        if http_status(error) == Some(412) {
            return precondition_failed(&format!("conditional write to {} failed", r.display_id()));
        }
        if http_status(error) == Some(404) {
            return not_found(&r.display_id());
        }
        s3_error("put_object", r, error)
    }

    /// Read the HTTP status from an SDK error's raw response, if any. The raw
    /// response type defaults to `HttpResponse`, so `status()` is available.
    fn http_status<E>(error: &SdkError<E>) -> Option<u16> {
        error
            .raw_response()
            .map(|response| response.status().as_u16())
    }

    /// The production Amazon S3 backend.
    ///
    /// Configuration is obtained from the standard AWS provider chain (shared
    /// profile files, environment, instance/task roles). [`Config`] only selects
    /// the region and optional profile name; it never carries credentials.
    pub struct S3Storage {
        client: Client,
        multipart: Arc<dyn MultipartStore>,
        faults: Arc<FaultInjector>,
        backend_kind: BackendKind,
    }

    impl S3Storage {
        /// Load AWS configuration using the standard provider chain plus the
        /// region and optional profile from `config`, and build a client.
        pub async fn from_config(config: &Config) -> Result<Self> {
            let signing_region = config
                .network
                .signing_region
                .as_deref()
                .unwrap_or(&config.network.region);
            let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
                .region(aws_config::Region::new(signing_region.to_string()));
            if let Some(profile) = &config.network.aws_profile {
                loader = loader.profile_name(profile.clone());
            }
            let shared = loader.load().await;
            let mut s3_builder = aws_sdk_s3::config::Builder::from(&shared);
            if let Some(endpoint) = &config.network.endpoint_url {
                s3_builder = s3_builder
                    .endpoint_url(endpoint)
                    .force_path_style(config.network.force_path_style);
            }
            let s3_config = s3_builder.build();
            let store = Arc::new(SqliteMultipartStore::open(&multipart_state_path(config))?);
            Ok(Self {
                client: Client::from_conf(s3_config),
                multipart: store,
                faults: Arc::new(FaultInjector::new()),
                backend_kind: if config.network.backend_label == "amazon-s3" {
                    BackendKind::S3
                } else {
                    BackendKind::S3Compatible
                },
            })
        }

        /// Build a backend from an existing client and multipart store.
        #[must_use]
        pub fn with_store(client: Client, multipart: Arc<dyn MultipartStore>) -> Self {
            Self {
                client,
                multipart,
                faults: Arc::new(FaultInjector::new()),
                backend_kind: BackendKind::S3,
            }
        }

        /// The shared fault injector (test hook).
        #[must_use]
        pub fn faults(&self) -> &Arc<FaultInjector> {
            &self.faults
        }

        fn apply_put_options(
            builder: PutObjectFluentBuilder,
            options: &PutOptions,
        ) -> PutObjectFluentBuilder {
            let mut builder = builder
                .set_metadata(Some(to_hash_map(&options.metadata)))
                .checksum_algorithm(ChecksumAlgorithm::Sha256);
            if let Some(class) = options.storage_class {
                builder = builder.storage_class(to_s3_class(class));
            }
            if options.if_none_match {
                builder = builder.if_none_match("*");
            }
            if let Some(etag) = &options.expected_etag {
                builder = builder.if_match(etag);
            }
            builder
        }

        fn apply_multipart_options(
            builder: CreateMultipartUploadFluentBuilder,
            options: &PutOptions,
        ) -> CreateMultipartUploadFluentBuilder {
            let mut builder = builder
                .set_metadata(Some(to_hash_map(&options.metadata)))
                .checksum_algorithm(ChecksumAlgorithm::Sha256);
            if let Some(class) = options.storage_class {
                builder = builder.storage_class(to_s3_class(class));
            }
            builder
        }

        async fn head_with_restore(&self, r: &ObjectRef) -> Result<ObjectInfo> {
            let output = self
                .client
                .head_object()
                .bucket(&r.bucket)
                .key(&r.key)
                .send()
                .await
                .map_err(|error| map_head_error(r, &error))?;
            let storage_class = output.storage_class().and_then(from_s3_class);
            let restore = match (output.restore(), storage_class) {
                (Some(header), _) => parse_restore_header(header),
                (None, Some(StorageClass::GlacierInstantRetrieval)) => RestoreStatus::NotRequired,
                (None, Some(_)) => RestoreStatus::NotRequested,
                (None, None) => RestoreStatus::NotRequired,
            };
            Ok(ObjectInfo {
                r#ref: r.clone(),
                size: u64::try_from(output.content_length().unwrap_or(0)).unwrap_or(0),
                version_id: output.version_id().map(ToString::to_string),
                etag: output.e_tag().map(ToString::to_string),
                checksum_sha256: output.checksum_sha256().map(ToString::to_string),
                storage_class,
                restore,
                user_metadata: from_hash_map(output.metadata()),
                last_modified_unix: None,
            })
        }

        /// Confirm a completed upload by HEAD: the size must match and any
        /// non-composite opaque checksum must agree with the local digest.
        async fn verify_upload(
            &self,
            r: &ObjectRef,
            expected_size: u64,
            local_checksum: Option<&str>,
        ) -> Result<ObjectIdentity> {
            let info = self.head_with_restore(r).await?;
            if info.size != expected_size {
                return Err(Error::Integrity(format!(
                    "uploaded size {} does not match the expected {}",
                    info.size, expected_size
                )));
            }
            if let (Some(local), Some(remote)) = (local_checksum, info.checksum_sha256.as_deref())
                && !remote.contains('-')
                && !local.contains('-')
                && remote != local
            {
                return Err(Error::Integrity(
                    "uploaded object checksum does not match the local SHA-256".into(),
                ));
            }
            Ok(ObjectIdentity {
                size: info.size,
                version_id: info.version_id,
                checksum_sha256: info.checksum_sha256,
                etag: info.etag,
            })
        }

        async fn send_conditional_put(
            &self,
            builder: PutObjectFluentBuilder,
            r: &ObjectRef,
        ) -> Result<()> {
            builder
                .send()
                .await
                .map(|_| ())
                .map_err(|error| map_put_error(r, &error))
        }

        async fn put_single_file(
            &self,
            r: &ObjectRef,
            path: &Path,
            options: &PutOptions,
            size: u64,
        ) -> Result<ObjectIdentity> {
            let body = ByteStream::from_path(path)
                .await
                .map_err(|e| Error::Storage(format!("s3 could not stream the source: {e}")))?;
            let builder = Self::apply_put_options(
                self.client
                    .put_object()
                    .bucket(&r.bucket)
                    .key(&r.key)
                    .body(body),
                options,
            );
            self.send_conditional_put(builder, r).await?;
            let local = local_file_checksum(path)?;
            self.verify_upload(r, size, Some(&local)).await
        }

        async fn put_multipart_file(
            &self,
            r: &ObjectRef,
            path: &Path,
            options: &PutOptions,
            size: u64,
            plan: MultipartPlan,
        ) -> Result<ObjectIdentity> {
            if let Some(manifest) = &options.multipart_manifest {
                manifest.validate(size, &plan)?;
            }
            let mut state = match self.multipart.load(&r.bucket, &r.key)? {
                Some(existing) => {
                    existing.validate_resume(size, &plan, options.multipart_manifest.as_ref())?;
                    existing
                }
                None => {
                    let upload_id = self.create_upload(r, options).await?;
                    MultipartState::new(r, upload_id, plan.part_size, size)
                        .with_manifest(options.multipart_manifest.clone())
                }
            };

            let mut created_new = state.parts.is_empty();
            if !state.parts.is_empty() {
                match self.reconcile_parts(r, &mut state).await {
                    Ok(()) => created_new = false,
                    Err(_) => {
                        self.abort_upload(r, &state.upload_id).await;
                        self.multipart.remove(&r.bucket, &r.key)?;
                        let upload_id = self.create_upload(r, options).await?;
                        state = MultipartState::new(r, upload_id, plan.part_size, size)
                            .with_manifest(options.multipart_manifest.clone());
                        created_new = true;
                    }
                }
            }
            self.multipart.save(&state)?;

            if let Err(error) = self.upload_parts(r, path, &plan, &mut state).await {
                if created_new {
                    self.abort_upload(r, &state.upload_id).await;
                    let _ = self.multipart.remove(&r.bucket, &r.key);
                }
                return Err(error);
            }

            self.faults.check(op::MULTIPART_COMPLETE)?;
            let completed = CompletedMultipartUpload::builder()
                .set_parts(Some(
                    state
                        .parts
                        .iter()
                        .map(|part| {
                            CompletedPart::builder()
                                .part_number(part.part_number)
                                .e_tag(part.etag.clone())
                                .set_checksum_sha256(part.checksum_sha256.clone())
                                .build()
                        })
                        .collect(),
                ))
                .build();
            let output = match self
                .client
                .complete_multipart_upload()
                .bucket(&r.bucket)
                .key(&r.key)
                .upload_id(&state.upload_id)
                .multipart_upload(completed)
                .send()
                .await
            {
                Ok(output) => output,
                Err(error) => {
                    if created_new {
                        self.abort_upload(r, &state.upload_id).await;
                        let _ = self.multipart.remove(&r.bucket, &r.key);
                    }
                    return Err(s3_error("complete_multipart_upload", r, &error));
                }
            };
            self.multipart.remove(&r.bucket, &r.key)?;

            let local = composite_checksum(&state.parts);
            let verified = self.verify_upload(r, size, local.as_deref()).await?;
            Ok(ObjectIdentity {
                size: verified.size,
                version_id: output
                    .version_id()
                    .map(ToString::to_string)
                    .or(verified.version_id),
                checksum_sha256: verified.checksum_sha256,
                etag: output.e_tag().map(ToString::to_string).or(verified.etag),
            })
        }

        async fn create_upload(&self, r: &ObjectRef, options: &PutOptions) -> Result<String> {
            let builder = Self::apply_multipart_options(
                self.client
                    .create_multipart_upload()
                    .bucket(&r.bucket)
                    .key(&r.key),
                options,
            );
            let output = builder
                .send()
                .await
                .map_err(|error| s3_error("create_multipart_upload", r, &error))?;
            output
                .upload_id()
                .map(ToString::to_string)
                .ok_or_else(|| Error::Storage("s3 returned no multipart upload id".into()))
        }

        async fn list_uploaded_parts(&self, r: &ObjectRef, upload_id: &str) -> Result<Vec<i32>> {
            let output = self
                .client
                .list_parts()
                .bucket(&r.bucket)
                .key(&r.key)
                .upload_id(upload_id)
                .send()
                .await
                .map_err(|error| s3_error("list_parts", r, &error))?;
            Ok(output
                .parts()
                .iter()
                .filter_map(|part| part.part_number())
                .collect())
        }

        async fn reconcile_parts(&self, r: &ObjectRef, state: &mut MultipartState) -> Result<()> {
            let present = self.list_uploaded_parts(r, &state.upload_id).await?;
            state
                .parts
                .retain(|part| present.contains(&part.part_number));
            // Require contiguous parts from 1 so completion will succeed.
            state.parts.sort_by_key(|part| part.part_number);
            for (index, part) in state.parts.iter().enumerate() {
                if part.part_number != index as i32 + 1 {
                    return Err(Error::Storage(
                        "existing multipart upload has missing parts".into(),
                    ));
                }
            }
            Ok(())
        }

        async fn upload_parts(
            &self,
            r: &ObjectRef,
            path: &Path,
            plan: &MultipartPlan,
            state: &mut MultipartState,
        ) -> Result<()> {
            let part_size = plan.part_size as u64;
            let mut file = tokio::fs::File::open(path)
                .await
                .map_err(|e| Error::Storage(format!("s3 could not open the source: {e}")))?;
            let mut buffer = vec![0_u8; plan.part_size];
            for part_number in state.next_part_number()..=plan.part_count as i32 {
                let offset = (part_number as u64 - 1)
                    .checked_mul(part_size)
                    .ok_or_else(|| Error::Storage("multipart offset overflowed".into()))?;
                let this_len = (state.total_size - offset).min(part_size);
                let this_len_usize = usize::try_from(this_len)
                    .map_err(|_| Error::Storage("multipart part is too large".into()))?;
                file.seek(std::io::SeekFrom::Start(offset))
                    .await
                    .map_err(|e| Error::Storage(format!("s3 multipart seek failed: {e}")))?;
                file.read_exact(&mut buffer[..this_len_usize])
                    .await
                    .map_err(|e| Error::Storage(format!("s3 multipart read failed: {e}")))?;
                self.faults.check(op::MULTIPART_PART)?;
                let chunk = &buffer[..this_len_usize];
                let sha = checksum_sha256_b64(chunk);
                let output = self
                    .client
                    .upload_part()
                    .bucket(&r.bucket)
                    .key(&r.key)
                    .upload_id(&state.upload_id)
                    .part_number(part_number)
                    .body(ByteStream::from(chunk.to_vec()))
                    .content_length(this_len as i64)
                    .checksum_algorithm(ChecksumAlgorithm::Sha256)
                    .checksum_sha256(sha.clone())
                    .send()
                    .await
                    .map_err(|error| s3_error("upload_part", r, &error))?;
                let etag = output
                    .e_tag()
                    .ok_or_else(|| Error::Storage("s3 upload_part returned no ETag".into()))?
                    .to_string();
                state.parts.push(MultipartPart {
                    part_number,
                    etag,
                    size: this_len,
                    checksum_sha256: output
                        .checksum_sha256()
                        .map(ToString::to_string)
                        .or(Some(sha)),
                });
                // Persist after every part so the job can be resumed.
                self.multipart.save(state)?;
            }
            Ok(())
        }

        async fn abort_upload(&self, r: &ObjectRef, upload_id: &str) {
            let _ = self
                .client
                .abort_multipart_upload()
                .bucket(&r.bucket)
                .key(&r.key)
                .upload_id(upload_id)
                .send()
                .await;
        }
    }

    #[async_trait]
    impl ObjectStorage for S3Storage {
        fn kind(&self) -> BackendKind {
            self.backend_kind
        }

        async fn put_bytes(
            &self,
            r: &ObjectRef,
            data: &[u8],
            options: &PutOptions,
        ) -> Result<ObjectIdentity> {
            r.validate()?;
            validate_metadata(&options.metadata)?;
            let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
            if size > MAX_S3_OBJECT_SIZE {
                return Err(Error::UnsafeOperation(format!(
                    "object exceeds the maximum S3 object size of {MAX_S3_OBJECT_SIZE} bytes"
                )));
            }
            let local = checksum_sha256_b64(data);
            let builder = Self::apply_put_options(
                self.client
                    .put_object()
                    .bucket(&r.bucket)
                    .key(&r.key)
                    .body(ByteStream::from(data.to_vec()))
                    .content_length(size as i64)
                    .checksum_sha256(local.clone()),
                options,
            );
            self.send_conditional_put(builder, r).await?;
            self.verify_upload(r, size, Some(&local)).await
        }

        async fn put_file(
            &self,
            r: &ObjectRef,
            path: &Path,
            options: &PutOptions,
        ) -> Result<ObjectIdentity> {
            r.validate()?;
            validate_metadata(&options.metadata)?;
            let metadata = tokio::fs::metadata(path)
                .await
                .map_err(|e| Error::Storage(format!("s3 could not read the source: {e}")))?;
            if !metadata.is_file() {
                return Err(Error::Storage(
                    "put_file requires a regular file source".into(),
                ));
            }
            let size = metadata.len();
            let plan = plan_upload(
                size,
                options.multipart_threshold,
                options.multipart_part_size,
            )?;
            if plan.multipart {
                self.put_multipart_file(r, path, options, size, plan).await
            } else {
                self.put_single_file(r, path, options, size).await
            }
        }

        async fn get_bytes(&self, r: &ObjectRef, max_bytes: u64) -> Result<Vec<u8>> {
            r.validate()?;
            let info = self.head_with_restore(r).await?;
            if info.size > max_bytes {
                return Err(Error::Storage(format!(
                    "object {} is {} bytes, exceeding the {max_bytes} byte read limit",
                    r.display_id(),
                    info.size
                )));
            }
            let output = self
                .client
                .get_object()
                .bucket(&r.bucket)
                .key(&r.key)
                .send()
                .await
                .map_err(|error| map_get_error(r, &error))?;
            let aggregated = output
                .body
                .collect()
                .await
                .map_err(|e| Error::Storage(format!("s3 body read failed: {e}")))?;
            let bytes = aggregated.into_bytes();
            if bytes.len() as u64 > max_bytes {
                return Err(Error::Storage(format!(
                    "object {} exceeded the read limit while streaming",
                    r.display_id()
                )));
            }
            Ok(bytes.to_vec())
        }

        async fn get_range(
            &self,
            r: &ObjectRef,
            offset: u64,
            length: u64,
            dest: &Path,
        ) -> Result<ObjectIdentity> {
            r.validate()?;
            if dest.exists() {
                return Err(Error::UnsafeOperation(
                    "refusing to overwrite an existing download destination".into(),
                ));
            }
            if length == 0 {
                write_atomic_private(dest, &[])?;
                return Ok(ObjectIdentity {
                    size: 0,
                    version_id: None,
                    checksum_sha256: None,
                    etag: None,
                });
            }
            let end = offset
                .checked_add(length)
                .and_then(|value| value.checked_sub(1))
                .ok_or_else(|| {
                    Error::UnsafeOperation("range offset plus length overflowed".into())
                })?;
            let output = self
                .client
                .get_object()
                .bucket(&r.bucket)
                .key(&r.key)
                .range(format!("bytes={offset}-{end}"))
                .send()
                .await
                .map_err(|error| map_get_error(r, &error))?;
            let version_id = output.version_id().map(ToString::to_string);
            let etag = output.e_tag().map(ToString::to_string);
            let parent = dest
                .parent()
                .ok_or_else(|| Error::Storage("invalid download destination".into()))?;
            let temp = parent.join(format!(".download-{}", uuid::Uuid::new_v4()));
            let mut writer = tokio::fs::File::create(&temp).await.map_err(|e| {
                Error::Storage(format!("s3 could not create the download file: {e}"))
            })?;
            let mut reader = output.body.into_async_read();
            let written = tokio::io::copy(&mut reader, &mut writer)
                .await
                .map_err(|e| Error::Storage(format!("s3 download failed: {e}")))?;
            writer
                .sync_all()
                .await
                .map_err(|e| Error::Storage(format!("s3 download sync failed: {e}")))?;
            drop(writer);
            if written != length {
                let _ = tokio::fs::remove_file(&temp).await;
                return Err(Error::Integrity(format!(
                    "expected {length} range bytes but received {written}"
                )));
            }
            tokio::fs::rename(&temp, dest)
                .await
                .map_err(|e| Error::Storage(format!("s3 download commit failed: {e}")))?;
            Ok(ObjectIdentity {
                size: written,
                version_id,
                checksum_sha256: None,
                etag,
            })
        }

        async fn head(&self, r: &ObjectRef) -> Result<ObjectInfo> {
            r.validate()?;
            self.faults.check(op::HEAD)?;
            self.head_with_restore(r).await
        }

        async fn list(&self, request: &ListRequest) -> Result<ListPage> {
            validate_bucket(&request.bucket)?;
            let mut builder = self
                .client
                .list_objects_v2()
                .bucket(&request.bucket)
                .prefix(request.prefix.clone());
            if let Some(max_keys) = request.max_keys {
                builder = builder.max_keys(i32::try_from(max_keys.min(1000)).unwrap_or(1000));
            }
            if let Some(token) = &request.continuation_token {
                builder = builder.continuation_token(token);
            }
            let output = builder
                .send()
                .await
                .map_err(|error| Error::Storage(format!("s3 list_objects_v2 failed: {error:?}")))?;
            let mut objects = Vec::new();
            for object in output.contents() {
                let Some(key) = object.key() else {
                    continue;
                };
                objects.push(ObjectSummary {
                    r#ref: ObjectRef::new(request.bucket.clone(), key),
                    size: u64::try_from(object.size().unwrap_or(0)).unwrap_or(0),
                    etag: object.e_tag().map(ToString::to_string),
                    storage_class: object.storage_class().and_then(from_s3_object_class),
                    last_modified_unix: object.last_modified().map(DateTime::secs),
                });
            }
            Ok(ListPage {
                objects,
                next_continuation_token: output.next_continuation_token().map(ToString::to_string),
                truncated: output.is_truncated().unwrap_or(false),
            })
        }

        async fn restore(&self, r: &ObjectRef, tier: RestoreTier, days: u32) -> Result<()> {
            r.validate()?;
            self.faults.check(op::RESTORE)?;
            let params = GlacierJobParameters::builder()
                .tier(to_s3_tier(tier))
                .build()
                .map_err(|e| Error::Configuration(format!("invalid restore parameters: {e}")))?;
            let request = RestoreRequest::builder()
                .days(i32::try_from(days).unwrap_or(i32::MAX))
                .glacier_job_parameters(params)
                .build();
            self.client
                .restore_object()
                .bucket(&r.bucket)
                .key(&r.key)
                .restore_request(request)
                .send()
                .await
                .map_err(|error| s3_error("restore_object", r, &error))?;
            Ok(())
        }

        async fn restore_status(&self, r: &ObjectRef) -> Result<RestoreStatus> {
            r.validate()?;
            Ok(self.head_with_restore(r).await?.restore)
        }

        async fn delete(&self, r: &ObjectRef, version_id: Option<&str>) -> Result<DeleteOutcome> {
            r.validate()?;
            self.faults.check(op::DELETE)?;
            let mut builder = self.client.delete_object().bucket(&r.bucket).key(&r.key);
            if let Some(version_id) = version_id {
                validate_version_id(version_id)?;
                builder = builder.version_id(version_id);
            }
            let output = builder
                .send()
                .await
                .map_err(|error| s3_error("delete_object", r, &error))?;
            Ok(DeleteOutcome {
                bucket: r.bucket.clone(),
                key: r.key.clone(),
                version_id: output
                    .version_id()
                    .map(ToString::to_string)
                    .or_else(|| version_id.map(ToString::to_string)),
                delete_marker: output.delete_marker().unwrap_or(false),
            })
        }

        async fn list_versions(&self, r: &ObjectRef) -> Result<Vec<super::ObjectVersion>> {
            r.validate()?;
            let mut versions = Vec::new();
            let mut key_marker = None;
            let mut version_marker = None;
            let mut seen = std::collections::BTreeSet::new();
            loop {
                let output = self
                    .client
                    .list_object_versions()
                    .bucket(&r.bucket)
                    .prefix(&r.key)
                    .max_keys(1000)
                    .set_key_marker(key_marker.clone())
                    .set_version_id_marker(version_marker.clone())
                    .send()
                    .await
                    .map_err(|error| s3_error("list_object_versions", r, &error))?;
                for version in output.versions() {
                    if version.key() != Some(r.key.as_str()) {
                        continue;
                    }
                    let id = version.version_id().ok_or_else(|| {
                        Error::Storage("S3 returned an object version without an ID".into())
                    })?;
                    versions.push(super::ObjectVersion {
                        version_id: id.into(),
                        size: u64::try_from(version.size().unwrap_or(0)).map_err(|_| {
                            Error::Integrity("negative S3 object-version size".into())
                        })?,
                        delete_marker: false,
                    });
                }
                for marker in output.delete_markers() {
                    if marker.key() != Some(r.key.as_str()) {
                        continue;
                    }
                    let id = marker.version_id().ok_or_else(|| {
                        Error::Storage("S3 returned a delete marker without an ID".into())
                    })?;
                    versions.push(super::ObjectVersion {
                        version_id: id.into(),
                        size: 0,
                        delete_marker: true,
                    });
                }
                if output.is_truncated() != Some(true) {
                    break;
                }
                key_marker = output.next_key_marker.clone();
                version_marker = output.next_version_id_marker.clone();
                if !seen.insert((key_marker.clone(), version_marker.clone())) {
                    return Err(Error::Storage("S3 version pagination loop".into()));
                }
            }
            Ok(versions)
        }
    }

    fn multipart_state_path(config: &Config) -> PathBuf {
        config
            .encryption
            .local_catalog
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
            .join("multipart-uploads.db")
    }

    fn to_hash_map(metadata: &BTreeMap<String, String>) -> HashMap<String, String> {
        metadata
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }

    fn from_hash_map(metadata: Option<&HashMap<String, String>>) -> BTreeMap<String, String> {
        metadata
            .map(|map| {
                map.iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn to_s3_class(class: StorageClass) -> S3StorageClass {
        match class {
            StorageClass::GlacierFlexibleRetrieval => S3StorageClass::Glacier,
            StorageClass::GlacierDeepArchive => S3StorageClass::DeepArchive,
            StorageClass::GlacierInstantRetrieval => S3StorageClass::GlacierIr,
        }
    }

    fn from_s3_class(class: &S3StorageClass) -> Option<StorageClass> {
        match class {
            S3StorageClass::Glacier => Some(StorageClass::GlacierFlexibleRetrieval),
            S3StorageClass::DeepArchive => Some(StorageClass::GlacierDeepArchive),
            S3StorageClass::GlacierIr => Some(StorageClass::GlacierInstantRetrieval),
            _ => None,
        }
    }

    fn from_s3_object_class(class: &ObjectStorageClass) -> Option<StorageClass> {
        match class {
            ObjectStorageClass::Glacier => Some(StorageClass::GlacierFlexibleRetrieval),
            ObjectStorageClass::DeepArchive => Some(StorageClass::GlacierDeepArchive),
            ObjectStorageClass::GlacierIr => Some(StorageClass::GlacierInstantRetrieval),
            _ => None,
        }
    }

    fn to_s3_tier(tier: RestoreTier) -> Tier {
        match tier {
            RestoreTier::Bulk => Tier::Bulk,
            RestoreTier::Standard => Tier::Standard,
            RestoreTier::Expedited => Tier::Expedited,
        }
    }

    /// Parse the S3 `x-amz-restore` header.
    fn parse_restore_header(header: &str) -> RestoreStatus {
        for field in header.split(',') {
            let field = field.trim();
            if let Some(value) = field.strip_prefix("ongoing-request=") {
                if value.trim().trim_matches('"').eq_ignore_ascii_case("true") {
                    return RestoreStatus::Pending;
                }
                return RestoreStatus::Available;
            }
        }
        RestoreStatus::Pending
    }

    /// Compute the S3 composite checksum for a multipart upload from the
    /// per-part base64 SHA-256 digests: `base64(sha256(concat(digests)))-N`.
    fn composite_checksum(parts: &[MultipartPart]) -> Option<String> {
        use base64::Engine as _;
        use sha2::{Digest as _, Sha256};
        if parts.is_empty() {
            return None;
        }
        let mut raw = Vec::with_capacity(parts.len() * 32);
        for part in parts {
            let checksum = part.checksum_sha256.as_deref()?;
            if checksum.contains('-') {
                return None;
            }
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(checksum.as_bytes())
                .ok()?;
            if decoded.len() != 32 {
                return None;
            }
            raw.extend_from_slice(&decoded);
        }
        let digest = Sha256::digest(&raw);
        let encoded = base64::engine::general_purpose::STANDARD.encode(digest);
        Some(format!("{encoded}-{}", parts.len()))
    }

    /// Stream a file through SHA-256 to get its base64 digest.
    fn local_file_checksum(path: &Path) -> Result<String> {
        use base64::Engine as _;
        let mut file = std::fs::File::open(path)
            .map_err(|e| Error::Storage(format!("s3 could not re-read the source: {e}")))?;
        let (digest, _) = crate::crypto::hash_reader(&mut file)
            .map_err(|e| Error::Storage(format!("s3 could not hash the source: {e}")))?;
        Ok(base64::engine::general_purpose::STANDARD.encode(digest))
    }
}
