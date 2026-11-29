//! Verified local LRU cache and optional encrypted S3 Standard hot content.

use crate::config::CacheConfig;
use crate::crypto::{frame_aad, frame_nonce, hash_reader, open, random_nonce, seal};
use crate::keys::Keyring;
use crate::storage::{ObjectRef, ObjectStorage, PutOptions, is_not_found, now_unix};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const HOT_MAGIC: &[u8; 8] = b"GPKHOT1\0";
const HOT_HEADER_LEN: usize = 128;
const HOT_FRAME_SIZE: usize = 1024 * 1024;
const HOT_FORMAT_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CacheTier {
    Local,
    RemoteHot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStats {
    pub entries: u64,
    pub total_bytes: u64,
    pub pinned_entries: u64,
    pub pinned_bytes: u64,
    pub maximum_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalEntry {
    content_id: Uuid,
    plaintext_sha256: [u8; 32],
    original_size: u64,
    pinned: bool,
    created_unix: i64,
    last_access_unix: i64,
}

pub struct Cache {
    config: CacheConfig,
    keys: Arc<Keyring>,
    hot: Option<HotLayer>,
    local_lock: Mutex<()>,
}

#[derive(Clone)]
struct HotLayer {
    storage: Arc<dyn ObjectStorage>,
    bucket: String,
    prefix: String,
}

impl Cache {
    pub fn new(config: CacheConfig, keys: Arc<Keyring>) -> Result<Self> {
        fs::create_dir_all(&config.local_directory)
            .map_err(|e| Error::io(&config.local_directory, e))?;
        fs::create_dir_all(config.local_directory.join("objects"))
            .map_err(|e| Error::io(&config.local_directory, e))?;
        fs::create_dir_all(config.local_directory.join("scratch"))
            .map_err(|e| Error::io(&config.local_directory, e))?;
        Ok(Self {
            config,
            keys,
            hot: None,
            local_lock: Mutex::new(()),
        })
    }

    #[must_use]
    pub fn with_hot_layer(
        mut self,
        storage: Arc<dyn ObjectStorage>,
        bucket: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Self {
        self.hot = Some(HotLayer {
            storage,
            bucket: bucket.into(),
            prefix: prefix.into(),
        });
        self
    }

    pub fn put_file(
        &self,
        content_id: Uuid,
        plaintext_sha256: [u8; 32],
        original_size: u64,
        source: &Path,
        pinned: bool,
    ) -> Result<bool> {
        let mut input = File::open(source).map_err(|e| Error::io(source, e))?;
        let (actual_hash, actual_size) =
            hash_reader(&mut input).map_err(|e| Error::io(source, e))?;
        if actual_hash != plaintext_sha256 || actual_size != original_size {
            return Err(Error::Integrity("cache source identity mismatch".into()));
        }
        if original_size > self.config.maximum_bytes {
            return Ok(false);
        }
        self.evict_for(original_size, Some(content_id))?;
        let data_path = self.data_path(content_id);
        let temporary = self
            .config
            .local_directory
            .join("scratch")
            .join(format!("local-{}.tmp", Uuid::new_v4()));
        {
            let mut input = File::open(source).map_err(|e| Error::io(source, e))?;
            let mut output = private_new(&temporary)?;
            std::io::copy(&mut input, &mut output).map_err(|e| Error::io(&temporary, e))?;
            output.sync_all().map_err(|e| Error::io(&temporary, e))?;
        }
        replace_file(&temporary, &data_path)?;
        let now = now_unix();
        let entry = LocalEntry {
            content_id,
            plaintext_sha256,
            original_size,
            pinned,
            created_unix: now,
            last_access_unix: now,
        };
        self.write_entry(&entry)?;
        Ok(true)
    }

    pub async fn get(&self, content_id: Uuid, destination: &Path) -> Result<Option<CacheTier>> {
        if destination.symlink_metadata().is_ok() {
            return Err(Error::UnsafeOperation(format!(
                "refusing to overwrite cache destination {}",
                destination.display()
            )));
        }
        if let Some(entry) = self.read_entry(content_id)? {
            let path = self.data_path(content_id);
            if self.verify_local(&entry).is_ok() {
                copy_new(&path, destination)?;
                self.touch(content_id)?;
                return Ok(Some(CacheTier::Local));
            }
            self.invalidate(content_id)?;
        }
        let Some(hot) = &self.hot else {
            return Ok(None);
        };
        let object = self.hot_object(content_id)?;
        let head = match hot.storage.head(&object).await {
            Ok(head) => head,
            Err(error) if is_not_found(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        if head.size > self.config.maximum_bytes.saturating_add(64 * 1024 * 1024) {
            return Err(Error::Integrity(
                "hot cache object exceeds configured limit".into(),
            ));
        }
        let encrypted_path = self
            .config
            .local_directory
            .join("scratch")
            .join(format!("hot-{}.gph", Uuid::new_v4()));
        hot.storage
            .get_range(&object, 0, head.size, &encrypted_path)
            .await?;
        let plaintext_path = self
            .config
            .local_directory
            .join("scratch")
            .join(format!("hot-{}.plain", Uuid::new_v4()));
        let header = decode_hot_file(&encrypted_path, &self.keys, &plaintext_path, content_id)?;
        let stored = self.put_file(
            content_id,
            header.plaintext_sha256,
            header.original_size,
            &plaintext_path,
            false,
        )?;
        if !stored {
            copy_new(&plaintext_path, destination)?;
        } else {
            copy_new(&self.data_path(content_id), destination)?;
        }
        let _ = fs::remove_file(&encrypted_path);
        let _ = fs::remove_file(&plaintext_path);
        Ok(Some(CacheTier::RemoteHot))
    }

    pub fn invalidate(&self, content_id: Uuid) -> Result<bool> {
        let _guard = self.lock()?;
        let data = self.data_path(content_id);
        let entry = self.entry_path(content_id);
        let existed = data.exists() || entry.exists();
        if data.exists() {
            fs::remove_file(&data).map_err(|e| Error::io(&data, e))?;
        }
        if entry.exists() {
            fs::remove_file(&entry).map_err(|e| Error::io(&entry, e))?;
        }
        Ok(existed)
    }

    pub async fn invalidate_remote(&self, content_id: Uuid) -> Result<bool> {
        let Some(hot) = &self.hot else {
            return Ok(false);
        };
        let object = self.hot_object(content_id)?;
        match hot.storage.delete(&object, None).await {
            Ok(_) => Ok(true),
            Err(error) if is_not_found(&error) => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn pin(&self, content_id: Uuid, pinned: bool) -> Result<()> {
        let _guard = self.lock()?;
        let mut entry = self.read_entry_unlocked(content_id)?.ok_or_else(|| {
            Error::NotArchived(format!("cache entry {content_id} does not exist"))
        })?;
        entry.pinned = pinned;
        self.write_entry(&entry)
    }

    pub fn contains(&self, content_id: Uuid) -> Result<bool> {
        Ok(self.read_entry(content_id)?.is_some())
    }

    pub fn stats(&self) -> Result<CacheStats> {
        let mut stats = CacheStats {
            entries: 0,
            total_bytes: 0,
            pinned_entries: 0,
            pinned_bytes: 0,
            maximum_bytes: self.config.maximum_bytes,
        };
        for entry in self.entries()? {
            stats.entries += 1;
            stats.total_bytes = stats.total_bytes.saturating_add(entry.original_size);
            if entry.pinned {
                stats.pinned_entries += 1;
                stats.pinned_bytes = stats.pinned_bytes.saturating_add(entry.original_size);
            }
        }
        Ok(stats)
    }

    pub fn evict_expired(&self) -> Result<u64> {
        let now = now_unix();
        let maximum_age = i64::from(self.config.maximum_age_days).saturating_mul(86_400);
        let mut evicted = 0;
        for entry in self.entries()? {
            if !entry.pinned && now.saturating_sub(entry.last_access_unix) > maximum_age {
                evicted += u64::from(self.invalidate(entry.content_id)?);
            }
        }
        Ok(evicted)
    }

    pub fn verify_all(&self) -> Result<u64> {
        let entries = self.entries()?;
        for entry in &entries {
            self.verify_local(entry)?;
        }
        Ok(entries.len() as u64)
    }

    fn evict_for(&self, required: u64, keep: Option<Uuid>) -> Result<()> {
        self.evict_expired()?;
        let mut entries: Vec<LocalEntry> = self
            .entries()?
            .into_iter()
            .filter(|entry| Some(entry.content_id) != keep)
            .collect();
        entries.sort_by_key(|entry| entry.last_access_unix);
        let mut total = self.stats()?.total_bytes;
        if let Some(keep) = keep
            && let Some(existing) = self.read_entry(keep)?
        {
            total = total.saturating_sub(existing.original_size);
        }
        for entry in entries {
            if total.saturating_add(required) <= self.config.maximum_bytes {
                break;
            }
            if entry.pinned {
                continue;
            }
            total = total.saturating_sub(entry.original_size);
            self.invalidate(entry.content_id)?;
        }
        if total.saturating_add(required) > self.config.maximum_bytes {
            return Err(Error::UnsafeOperation(
                "cache capacity is exhausted by pinned entries".into(),
            ));
        }
        Ok(())
    }

    fn entries(&self) -> Result<Vec<LocalEntry>> {
        let mut entries = Vec::new();
        let directory = self.config.local_directory.join("entries");
        if !directory.is_dir() {
            return Ok(entries);
        }
        for item in fs::read_dir(&directory).map_err(|e| Error::io(&directory, e))? {
            let item = item.map_err(Error::IoDirect)?;
            if item
                .path()
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                let bytes = fs::read(item.path()).map_err(|e| Error::io(item.path(), e))?;
                entries.push(serde_json::from_slice(&bytes)?);
            }
        }
        Ok(entries)
    }

    fn verify_local(&self, entry: &LocalEntry) -> Result<()> {
        let path = self.data_path(entry.content_id);
        let mut file = File::open(&path).map_err(|e| Error::io(&path, e))?;
        let (digest, size) = hash_reader(&mut file).map_err(|e| Error::io(&path, e))?;
        if digest != entry.plaintext_sha256 || size != entry.original_size {
            return Err(Error::Integrity(format!(
                "local cache entry {} failed verification",
                entry.content_id
            )));
        }
        Ok(())
    }

    fn touch(&self, content_id: Uuid) -> Result<()> {
        let _guard = self.lock()?;
        if let Some(mut entry) = self.read_entry_unlocked(content_id)? {
            entry.last_access_unix = now_unix();
            self.write_entry(&entry)?;
        }
        Ok(())
    }

    fn read_entry(&self, content_id: Uuid) -> Result<Option<LocalEntry>> {
        let _guard = self.lock()?;
        self.read_entry_unlocked(content_id)
    }

    fn read_entry_unlocked(&self, content_id: Uuid) -> Result<Option<LocalEntry>> {
        let path = self.entry_path(content_id);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|e| Error::io(&path, e))?;
        let entry: LocalEntry = serde_json::from_slice(&bytes)?;
        if entry.content_id != content_id {
            return Err(Error::Integrity("cache sidecar identity mismatch".into()));
        }
        Ok(Some(entry))
    }

    fn write_entry(&self, entry: &LocalEntry) -> Result<()> {
        let directory = self.config.local_directory.join("entries");
        fs::create_dir_all(&directory).map_err(|e| Error::io(&directory, e))?;
        let path = self.entry_path(entry.content_id);
        let temporary = directory.join(format!(".{}.tmp", Uuid::new_v4()));
        {
            let mut file = private_new(&temporary)?;
            file.write_all(&serde_json::to_vec(entry)?)
                .map_err(|e| Error::io(&temporary, e))?;
            file.sync_all().map_err(|e| Error::io(&temporary, e))?;
        }
        replace_file(&temporary, &path)
    }

    fn data_path(&self, content_id: Uuid) -> PathBuf {
        self.config
            .local_directory
            .join("objects")
            .join(content_id.to_string())
    }

    fn entry_path(&self, content_id: Uuid) -> PathBuf {
        self.config
            .local_directory
            .join("entries")
            .join(format!("{content_id}.json"))
    }

    fn hot_object(&self, content_id: Uuid) -> Result<ObjectRef> {
        let hot = self
            .hot
            .as_ref()
            .ok_or_else(|| Error::Configuration("remote hot cache is not configured".into()))?;
        let object = ObjectRef::new(
            &hot.bucket,
            format!("{}/content/{content_id}.gph", hot.prefix),
        );
        object.validate()?;
        Ok(object)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ()>> {
        self.local_lock
            .lock()
            .map_err(|_| Error::Storage("local cache lock poisoned".into()))
    }

    pub async fn put_hot_file(
        &self,
        content_id: Uuid,
        plaintext_sha256: [u8; 32],
        original_size: u64,
        source: &Path,
        pinned: bool,
    ) -> Result<bool> {
        let stored = self.put_file(content_id, plaintext_sha256, original_size, source, pinned)?;
        if stored {
            let entry = self
                .read_entry(content_id)?
                .ok_or_else(|| Error::Integrity("new local cache entry is missing".into()))?;
            let hot = self
                .hot
                .as_ref()
                .ok_or_else(|| Error::Configuration("remote hot cache is not configured".into()))?;
            self.upload_hot(
                hot.storage.as_ref(),
                &hot.bucket,
                &hot.prefix,
                &entry,
                &self.data_path(content_id),
            )
            .await?;
        }
        Ok(stored)
    }

    async fn upload_hot(
        &self,
        storage: &dyn ObjectStorage,
        bucket: &str,
        prefix: &str,
        entry: &LocalEntry,
        source: &Path,
    ) -> Result<()> {
        self.upload_hot_shared(storage, bucket, prefix, entry, source, None, 3)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_hot_shared(
        &self,
        storage: &dyn ObjectStorage,
        bucket: &str,
        prefix: &str,
        entry: &LocalEntry,
        source: &Path,
        shared: Option<&crate::spool::CompressionSpool>,
        compression_level: i32,
    ) -> Result<()> {
        let encrypted = self
            .config
            .local_directory
            .join("scratch")
            .join(format!("upload-{}.gph", Uuid::new_v4()));
        let size = encode_hot_file(
            source,
            &encrypted,
            &self.keys,
            entry.content_id,
            entry.plaintext_sha256,
            entry.original_size,
            compression_level,
            shared,
        )?;
        let object = ObjectRef::new(bucket, format!("{prefix}/content/{}.gph", entry.content_id));
        object.validate()?;
        match storage
            .put_file(
                &object,
                &encrypted,
                &PutOptions::new().with_if_none_match(true),
            )
            .await
        {
            Ok(_) => {}
            Err(error) if crate::storage::is_precondition_failed(&error) => {
                let head = storage.head(&object).await?;
                let existing = self
                    .config
                    .local_directory
                    .join("scratch")
                    .join(format!("existing-{}.gph", Uuid::new_v4()));
                let plaintext = self
                    .config
                    .local_directory
                    .join("scratch")
                    .join(format!("existing-{}.plain", Uuid::new_v4()));
                storage.get_range(&object, 0, head.size, &existing).await?;
                let verified =
                    decode_hot_file(&existing, &self.keys, &plaintext, entry.content_id)?;
                if verified.plaintext_sha256 != entry.plaintext_sha256
                    || verified.original_size != entry.original_size
                {
                    return Err(Error::Integrity(
                        "existing hot object belongs to different content".into(),
                    ));
                }
                let _ = fs::remove_file(&existing);
                let _ = fs::remove_file(&plaintext);
                let _ = fs::remove_file(&encrypted);
                return Ok(());
            }
            Err(error) => return Err(error),
        }
        let head = storage.head(&object).await?;
        if head.size != size {
            return Err(Error::Integrity("hot cache upload size mismatch".into()));
        }
        let _ = fs::remove_file(encrypted);
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn stage_hot_file(
    config: &CacheConfig,
    keys: Arc<Keyring>,
    storage: &dyn ObjectStorage,
    bucket: &str,
    prefix: &str,
    content_id: Uuid,
    plaintext_sha256: [u8; 32],
    original_size: u64,
    source: &Path,
    pinned: bool,
) -> Result<Option<u64>> {
    stage_hot_file_with_spool(
        config,
        keys,
        storage,
        bucket,
        prefix,
        content_id,
        plaintext_sha256,
        original_size,
        source,
        pinned,
        None,
        3,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn stage_hot_file_with_spool(
    config: &CacheConfig,
    keys: Arc<Keyring>,
    storage: &dyn ObjectStorage,
    bucket: &str,
    prefix: &str,
    content_id: Uuid,
    plaintext_sha256: [u8; 32],
    original_size: u64,
    source: &Path,
    pinned: bool,
    shared: Option<&crate::spool::CompressionSpool>,
    compression_level: i32,
) -> Result<Option<u64>> {
    let cache = Cache::new(config.clone(), keys)?;
    let plaintext_source = shared
        .filter(|spool| {
            spool.matches(
                content_id,
                plaintext_sha256,
                original_size,
                compression_level,
            )
        })
        .map_or(source, |spool| spool.raw_path());
    if !cache.put_file(
        content_id,
        plaintext_sha256,
        original_size,
        plaintext_source,
        pinned,
    )? {
        return Ok(None);
    }
    let entry = cache
        .read_entry(content_id)?
        .ok_or_else(|| Error::Integrity("staged cache entry is missing".into()))?;
    cache
        .upload_hot_shared(
            storage,
            bucket,
            prefix,
            &entry,
            &cache.data_path(content_id),
            shared,
            compression_level,
        )
        .await?;
    let object = ObjectRef::new(bucket, format!("{prefix}/content/{content_id}.gph"));
    let head = storage.head(&object).await?;
    Ok(Some(head.size))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HotCompression {
    None,
    Zstd,
}

#[derive(Debug)]
struct HotHeader {
    plaintext_sha256: [u8; 32],
    original_size: u64,
    compressed_size: u64,
    compression: HotCompression,
    frame_count: u32,
    nonce: [u8; 24],
}

impl HotHeader {
    fn encode(&self, content_id: Uuid) -> [u8; HOT_HEADER_LEN] {
        let mut bytes = [0_u8; HOT_HEADER_LEN];
        bytes[..8].copy_from_slice(HOT_MAGIC);
        bytes[8..10].copy_from_slice(&HOT_FORMAT_VERSION.to_le_bytes());
        bytes[10] = match self.compression {
            HotCompression::None => 0,
            HotCompression::Zstd => 1,
        };
        bytes[12..28].copy_from_slice(content_id.as_bytes());
        bytes[28..36].copy_from_slice(&self.original_size.to_le_bytes());
        bytes[36..68].copy_from_slice(&self.plaintext_sha256);
        bytes[68..76].copy_from_slice(&self.compressed_size.to_le_bytes());
        bytes[76..80].copy_from_slice(&(HOT_FRAME_SIZE as u32).to_le_bytes());
        bytes[80..84].copy_from_slice(&self.frame_count.to_le_bytes());
        bytes[84..108].copy_from_slice(&self.nonce);
        bytes[108..112].copy_from_slice(&1_u32.to_le_bytes());
        bytes
    }

    fn decode(bytes: &[u8; HOT_HEADER_LEN], content_id: Uuid) -> Result<Self> {
        if &bytes[..8] != HOT_MAGIC
            || u16::from_le_bytes([bytes[8], bytes[9]]) != HOT_FORMAT_VERSION
            || bytes[11] != 0
            || bytes[12..28] != content_id.as_bytes()[..]
            || bytes[112..].iter().any(|byte| *byte != 0)
        {
            return Err(Error::Integrity("invalid hot cache header".into()));
        }
        let compression = match bytes[10] {
            0 => HotCompression::None,
            1 => HotCompression::Zstd,
            other => {
                return Err(Error::Unsupported(format!("hot cache compression {other}")));
            }
        };
        let frame_size = u32::from_le_bytes(
            bytes[76..80]
                .try_into()
                .map_err(|_| Error::Integrity("invalid hot cache frame size".into()))?,
        );
        if frame_size as usize != HOT_FRAME_SIZE || bytes[108..112] != [1, 0, 0, 0] {
            return Err(Error::Unsupported("hot cache framing version".into()));
        }
        Ok(Self {
            plaintext_sha256: bytes[36..68]
                .try_into()
                .map_err(|_| Error::Integrity("invalid hot cache digest".into()))?,
            original_size: u64::from_le_bytes(
                bytes[28..36]
                    .try_into()
                    .map_err(|_| Error::Integrity("invalid hot cache size".into()))?,
            ),
            compressed_size: u64::from_le_bytes(
                bytes[68..76]
                    .try_into()
                    .map_err(|_| Error::Integrity("invalid hot cache compressed size".into()))?,
            ),
            compression,
            frame_count: u32::from_le_bytes(
                bytes[80..84]
                    .try_into()
                    .map_err(|_| Error::Integrity("invalid hot cache frame count".into()))?,
            ),
            nonce: bytes[84..108]
                .try_into()
                .map_err(|_| Error::Integrity("invalid hot cache nonce".into()))?,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_hot_file(
    source: &Path,
    destination: &Path,
    keys: &Keyring,
    content_id: Uuid,
    plaintext_sha256: [u8; 32],
    original_size: u64,
    compression_level: i32,
    shared: Option<&crate::spool::CompressionSpool>,
) -> Result<u64> {
    if destination.exists() {
        return Err(Error::UnsafeOperation(
            "hot cache output already exists".into(),
        ));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| Error::Configuration("hot cache output has no parent directory".into()))?;
    let shared = shared.filter(|spool| {
        spool.matches(
            content_id,
            plaintext_sha256,
            original_size,
            compression_level,
        )
    });
    let mut compressed_spool = None;
    let (use_compression, payload_path, payload_size) = if let Some(spool) = shared {
        if let (Some(path), Some(size)) = (spool.compressed_path(), spool.compressed_size) {
            (true, path.to_path_buf(), size)
        } else {
            (false, spool.raw_path().to_path_buf(), original_size)
        }
    } else {
        let mut compressed = tempfile::Builder::new()
            .prefix("gpk-hot-zstd")
            .tempfile_in(parent)
            .map_err(Error::IoDirect)?;
        {
            let input = File::open(source).map_err(|e| Error::io(source, e))?;
            zstd::stream::copy_encode(input, compressed.as_file_mut(), compression_level)
                .map_err(|e| Error::io(source, e))?;
        }
        let compressed_size = compressed
            .as_file()
            .metadata()
            .map_err(Error::IoDirect)?
            .len();
        let use_compression = compressed_size < original_size;
        let path = if use_compression {
            compressed.path().to_path_buf()
        } else {
            source.to_path_buf()
        };
        let size = if use_compression {
            compressed_size
        } else {
            original_size
        };
        compressed_spool = Some(compressed);
        (use_compression, path, size)
    };
    let _compressed_spool = compressed_spool;
    let frame_count = if payload_size == 0 {
        1
    } else {
        u32::try_from(payload_size.div_ceil(HOT_FRAME_SIZE as u64))
            .map_err(|_| Error::Integrity("hot cache has too many frames".into()))?
    };
    let header = HotHeader {
        plaintext_sha256,
        original_size,
        compressed_size: payload_size,
        compression: if use_compression {
            HotCompression::Zstd
        } else {
            HotCompression::None
        },
        frame_count,
        nonce: random_nonce(),
    };
    let header_bytes = header.encode(content_id);
    let key = keys.cache_key(content_id);
    let mut output = private_new(destination)?;
    output
        .write_all(&header_bytes)
        .map_err(|e| Error::io(destination, e))?;
    let mut input: Box<dyn Read> =
        Box::new(File::open(&payload_path).map_err(|e| Error::io(&payload_path, e))?);
    let mut remaining = payload_size;
    for index in 0..frame_count {
        let expected = remaining.min(HOT_FRAME_SIZE as u64) as usize;
        let mut plaintext = Vec::with_capacity(expected);
        input
            .by_ref()
            .take(expected as u64)
            .read_to_end(&mut plaintext)
            .map_err(|e| Error::io(source, e))?;
        if plaintext.len() != expected {
            return Err(Error::Integrity(
                "hot cache input changed during encoding".into(),
            ));
        }
        let last = index + 1 == frame_count;
        let nonce = frame_nonce(&header.nonce, index);
        let ciphertext = seal(
            &key,
            &nonce,
            &frame_aad(&header_bytes, index, expected as u32, last),
            &plaintext,
        )?;
        output
            .write_all(&ciphertext)
            .map_err(|e| Error::io(destination, e))?;
        remaining -= expected as u64;
    }
    if remaining != 0 {
        return Err(Error::Integrity("hot cache payload length mismatch".into()));
    }
    output.sync_all().map_err(|e| Error::io(destination, e))?;
    Ok(output
        .metadata()
        .map_err(|e| Error::io(destination, e))?
        .len())
}

fn decode_hot_file(
    source: &Path,
    keys: &Keyring,
    destination: &Path,
    content_id: Uuid,
) -> Result<HotHeader> {
    let mut input = File::open(source).map_err(|e| Error::io(source, e))?;
    let input_size = input.metadata().map_err(|e| Error::io(source, e))?.len();
    let mut header_bytes = [0_u8; HOT_HEADER_LEN];
    input
        .read_exact(&mut header_bytes)
        .map_err(|e| Error::io(source, e))?;
    let header = HotHeader::decode(&header_bytes, content_id)?;
    let expected_frames = if header.compressed_size == 0 {
        1
    } else {
        header.compressed_size.div_ceil(HOT_FRAME_SIZE as u64)
    };
    if u64::from(header.frame_count) != expected_frames {
        return Err(Error::Integrity("hot cache frame count mismatch".into()));
    }
    let expected_size = (HOT_HEADER_LEN as u64)
        .checked_add(header.compressed_size)
        .and_then(|size| size.checked_add(u64::from(header.frame_count) * 16))
        .ok_or_else(|| Error::Integrity("hot cache size overflow".into()))?;
    if input_size != expected_size {
        return Err(Error::Integrity("hot cache object length mismatch".into()));
    }
    let parent = destination
        .parent()
        .ok_or_else(|| Error::Configuration("hot cache destination has no parent".into()))?;
    let mut spool = tempfile::Builder::new()
        .prefix("gpk-hot-decrypt")
        .tempfile_in(parent)
        .map_err(Error::IoDirect)?;
    let key = keys.cache_key(content_id);
    let mut remaining = header.compressed_size;
    for index in 0..header.frame_count {
        let plaintext_len = remaining.min(HOT_FRAME_SIZE as u64) as usize;
        let mut ciphertext = vec![0_u8; plaintext_len + 16];
        input
            .read_exact(&mut ciphertext)
            .map_err(|e| Error::io(source, e))?;
        let nonce = frame_nonce(&header.nonce, index);
        let plaintext = open(
            &key,
            &nonce,
            &frame_aad(
                &header_bytes,
                index,
                plaintext_len as u32,
                index + 1 == header.frame_count,
            ),
            &ciphertext,
        )?;
        spool.write_all(&plaintext).map_err(Error::IoDirect)?;
        remaining -= plaintext_len as u64;
    }
    spool
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(Error::IoDirect)?;
    let result = decode_hot_plaintext(&header, spool.as_file_mut(), destination);
    if result.is_err() {
        let _ = fs::remove_file(destination);
    }
    result.map(|()| header)
}

fn decode_hot_plaintext(header: &HotHeader, input: &mut File, destination: &Path) -> Result<()> {
    let mut reader: Box<dyn Read> = match header.compression {
        HotCompression::None => Box::new(input),
        HotCompression::Zstd => Box::new(
            zstd::Decoder::new(input)
                .map_err(|_| Error::Integrity("hot cache zstd decoder".into()))?,
        ),
    };
    let mut output = private_new(destination)?;
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = vec![0_u8; 128 * 1024];
    loop {
        let count = reader.read(&mut buffer).map_err(Error::IoDirect)?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| Error::Integrity("hot cache plaintext size overflow".into()))?;
        if total > header.original_size {
            return Err(Error::Integrity(
                "hot cache expands beyond its declared size".into(),
            ));
        }
        hasher.update(&buffer[..count]);
        output
            .write_all(&buffer[..count])
            .map_err(|e| Error::io(destination, e))?;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if total != header.original_size || digest != header.plaintext_sha256 {
        return Err(Error::Integrity(
            "hot cache plaintext verification failed".into(),
        ));
    }
    output.sync_all().map_err(|e| Error::io(destination, e))?;
    Ok(())
}

fn private_new(path: &Path) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map_err(|e| Error::io(path, e))
}

fn copy_new(source: &Path, destination: &Path) -> Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    let mut input = File::open(source).map_err(|e| Error::io(source, e))?;
    let mut output = private_new(destination)?;
    std::io::copy(&mut input, &mut output).map_err(|e| Error::io(destination, e))?;
    output.sync_all().map_err(|e| Error::io(destination, e))?;
    Ok(())
}

fn replace_file(source: &Path, destination: &Path) -> Result<()> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    fs::rename(source, destination).map_err(|e| Error::io(destination, e))
}
