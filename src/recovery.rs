//! Encrypted remote catalogs, conditional commits, and clean-catalog recovery.

use crate::capsule::open_capsule;
use crate::catalog::{
    CapsuleInput, CapsuleRecord, Catalog, DatasetRecord, DirectoryId, EntryKind, LogicalEntry,
    MAX_PATH_DEPTH, NamespaceEntry, PackInsert, RecoveryDirectory, RecoveryDirectoryEntry,
    SnapshotRecord, SnapshotSpec, SnapshotStatus,
};
use crate::crypto::{NONCE_LEN, open, random_nonce, seal};
use crate::keys::Keyring;
use crate::model::{CATALOG_FORMAT_VERSION, ProtectionMode, StorageClass};
use crate::pack::PackIndex;
use crate::storage::{
    ListRequest, ObjectRef, ObjectStorage, PutOptions, is_not_found, is_precondition_failed,
    now_unix,
};
use crate::{Error, Result};
use rusqlite::{OptionalExtension, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const CATALOG_MAGIC: &[u8; 8] = b"GPKCAT1\0";
const SNAPSHOT_MAGIC: &[u8; 8] = b"GPKSNP1\0";
const DIRECTORY_MAGIC: &[u8; 8] = b"GPKDIR1\0";
const ENVELOPE_HEADER_LEN: usize = 8 + 2 + 1 + 1 + 16 + 16 + 8 + 8 + NONCE_LEN;
const MAX_CATALOG_PLAINTEXT: usize = 512 * 1024 * 1024;
const MAX_SNAPSHOT_PLAINTEXT: usize = 128 * 1024 * 1024;
const MAX_DIRECTORY_PLAINTEXT: usize = 16 * 1024 * 1024;
const MAX_REMOTE_OBJECT: u64 = 600 * 1024 * 1024;
const MAX_DIRECTORY_OBJECT: u64 = 20 * 1024 * 1024;
const CATALOG_AAD: &[u8] = b"glacierpack/v1/remote-catalog";
const SNAPSHOT_AAD: &[u8] = b"glacierpack/v1/snapshot-manifest";
const DIRECTORY_AAD: &[u8] = b"glacierpack/v1/recovery-directory";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub snapshot: SnapshotRecord,
    pub entries: Vec<NamespaceEntry>,
    #[serde(default)]
    pub directories: Vec<RecoveryDirectoryReference>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryDirectoryReference {
    pub directory_id: DirectoryId,
    pub checksum: [u8; 32],
    pub entry_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryProofStep {
    pub directory: RecoveryDirectory,
    pub target_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceProof {
    pub snapshot_id: Uuid,
    pub root_directory_id: DirectoryId,
    pub path: String,
    pub steps: Vec<DirectoryProofStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacySnapshotManifest {
    snapshot: SnapshotRecord,
    entries: Vec<NamespaceEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotReference {
    pub snapshot_id: Uuid,
    pub manifest_checksum: [u8; 32],
    pub retained: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryPack {
    pub dataset_id: Option<Uuid>,
    pub object: ObjectRef,
    pub storage_class: StorageClass,
    pub protection_mode: ProtectionMode,
    pub pack_file_size: u64,
    pub index: PackIndex,
    pub capsule: Option<CapsuleRecord>,
    pub replicas: Vec<crate::catalog::PackReplica>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCatalog {
    pub format_version: u16,
    pub generation_id: Uuid,
    pub vault_id: Uuid,
    pub created_unix: i64,
    pub datasets: Vec<DatasetRecord>,
    pub manifests: Vec<SnapshotManifest>,
    #[serde(default)]
    pub snapshot_references: Vec<SnapshotReference>,
    pub packs: Vec<RecoveryPack>,
    #[serde(default)]
    pub dataset_profiles: Vec<crate::catalog::DatasetProfileRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LegacyRemoteCatalog {
    format_version: u16,
    generation_id: Uuid,
    vault_id: Uuid,
    created_unix: i64,
    datasets: Vec<DatasetRecord>,
    manifests: Vec<SnapshotManifest>,
    #[serde(default)]
    snapshot_references: Vec<SnapshotReference>,
    packs: Vec<RecoveryPack>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogPointer {
    pub format_version: u16,
    pub vault_id: Uuid,
    pub generation_id: Uuid,
    pub object: ObjectRef,
    pub checksum: [u8; 32],
    pub committed_snapshot_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedCatalog {
    pub generation_id: Uuid,
    pub object: ObjectRef,
    pub checksum: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub complete_logical_recovery: bool,
    pub generation_id: Option<Uuid>,
    pub datasets_recovered: u64,
    pub snapshots_recovered: u64,
    pub packs_recovered: u64,
    pub aliases_available: u64,
    pub missing_capsules: Vec<Uuid>,
    pub duplicate_packs: Vec<Uuid>,
    pub invalid_capsules: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
enum EnvelopeCompression {
    None,
    Zstd,
}

#[derive(Debug, Clone, Copy)]
enum EnvelopeEncoding {
    Json,
    Bincode,
}

fn envelope_aad(domain: &[u8], vault_id: Uuid, object_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(domain.len() + 34);
    aad.extend_from_slice(domain);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(object_id.as_bytes());
    aad.extend_from_slice(&CATALOG_FORMAT_VERSION.to_le_bytes());
    aad
}

#[allow(clippy::too_many_arguments)]
fn seal_envelope<T: Serialize>(
    magic: &[u8; 8],
    domain: &[u8],
    object_id: Uuid,
    vault_id: Uuid,
    value: &T,
    key: &[u8; 32],
    compression_level: i32,
    maximum_plaintext: usize,
) -> Result<Vec<u8>> {
    let plaintext = bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|error| Error::Other(error.into()))?;
    if plaintext.len() > maximum_plaintext {
        return Err(Error::UnsafeOperation(format!(
            "encrypted metadata exceeds its {maximum_plaintext} byte format limit"
        )));
    }
    let compressed = zstd::bulk::compress(&plaintext, compression_level)
        .map_err(|error| Error::Other(error.into()))?;
    let (compression, payload) = if compressed.len() < plaintext.len() {
        (EnvelopeCompression::Zstd, compressed)
    } else {
        (EnvelopeCompression::None, plaintext.clone())
    };
    let nonce = random_nonce();
    let ciphertext = seal(
        key,
        &nonce,
        &envelope_aad(domain, vault_id, object_id),
        &payload,
    )?;
    let mut bytes = Vec::with_capacity(ENVELOPE_HEADER_LEN + ciphertext.len());
    bytes.extend_from_slice(magic);
    bytes.extend_from_slice(&CATALOG_FORMAT_VERSION.to_le_bytes());
    bytes.push(match compression {
        EnvelopeCompression::None => 0,
        EnvelopeCompression::Zstd => 1,
    });
    bytes.push(1);
    bytes.extend_from_slice(object_id.as_bytes());
    bytes.extend_from_slice(vault_id.as_bytes());
    bytes.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ciphertext);
    Ok(bytes)
}

fn open_envelope(
    expected_magic: &[u8; 8],
    domain: &[u8],
    bytes: &[u8],
    keyring: &Keyring,
    key_for_id: impl FnOnce(Uuid) -> zeroize::Zeroizing<[u8; 32]>,
    maximum_plaintext: usize,
) -> Result<(Uuid, Vec<u8>, EnvelopeEncoding)> {
    if bytes.len() < ENVELOPE_HEADER_LEN + 16 || &bytes[..8] != expected_magic {
        return Err(Error::Integrity(
            "invalid encrypted metadata envelope".into(),
        ));
    }
    let version = u16::from_le_bytes(
        bytes[8..10]
            .try_into()
            .map_err(|_| Error::Integrity("truncated metadata version".into()))?,
    );
    if version != CATALOG_FORMAT_VERSION {
        return Err(Error::Unsupported(format!(
            "remote metadata format version {version}"
        )));
    }
    let encoding = match bytes[11] {
        0 => EnvelopeEncoding::Json,
        1 => EnvelopeEncoding::Bincode,
        other => {
            return Err(Error::Unsupported(format!(
                "remote metadata encoding {other}"
            )));
        }
    };
    let compression = match bytes[10] {
        0 => EnvelopeCompression::None,
        1 => EnvelopeCompression::Zstd,
        other => {
            return Err(Error::Unsupported(format!(
                "remote metadata compression {other}"
            )));
        }
    };
    let object_id = uuid_at(bytes, 12)?;
    let vault_id = uuid_at(bytes, 28)?;
    if vault_id != keyring.vault_id() {
        return Err(Error::Authentication);
    }
    let plaintext_size = usize::try_from(u64_at(bytes, 44)?)
        .map_err(|_| Error::Integrity("metadata size does not fit this platform".into()))?;
    let payload_size = usize::try_from(u64_at(bytes, 52)?)
        .map_err(|_| Error::Integrity("metadata payload does not fit this platform".into()))?;
    if plaintext_size > maximum_plaintext || payload_size > maximum_plaintext || payload_size == 0 {
        return Err(Error::Integrity(
            "encrypted metadata size limit exceeded".into(),
        ));
    }
    if bytes.len() != ENVELOPE_HEADER_LEN + payload_size + 16 {
        return Err(Error::Integrity(
            "encrypted metadata length mismatch".into(),
        ));
    }
    let nonce: [u8; NONCE_LEN] = bytes[60..60 + NONCE_LEN]
        .try_into()
        .map_err(|_| Error::Integrity("truncated metadata nonce".into()))?;
    let key = key_for_id(object_id);
    let payload = open(
        &key,
        &nonce,
        &envelope_aad(domain, vault_id, object_id),
        &bytes[ENVELOPE_HEADER_LEN..],
    )?;
    let plaintext = match compression {
        EnvelopeCompression::None => payload.to_vec(),
        EnvelopeCompression::Zstd => zstd::bulk::decompress(&payload, plaintext_size)
            .map_err(|_| Error::Integrity("remote metadata decompression failed".into()))?,
    };
    if plaintext.len() != plaintext_size {
        return Err(Error::Integrity(
            "remote metadata plaintext length mismatch".into(),
        ));
    }
    Ok((object_id, plaintext, encoding))
}

fn decode_envelope_value<T: DeserializeOwned>(
    encoding: EnvelopeEncoding,
    plaintext: &[u8],
) -> Result<T> {
    match encoding {
        EnvelopeEncoding::Json => Ok(serde_json::from_slice(plaintext)?),
        EnvelopeEncoding::Bincode => {
            let (value, consumed) =
                bincode::serde::decode_from_slice(plaintext, bincode::config::standard())
                    .map_err(|error| Error::Other(error.into()))?;
            if consumed != plaintext.len() {
                return Err(Error::Integrity(
                    "bincode metadata contains trailing bytes".into(),
                ));
            }
            Ok(value)
        }
    }
}

pub fn open_remote_catalog(bytes: &[u8], keys: &Keyring) -> Result<RemoteCatalog> {
    let (generation_id, plaintext, encoding) = open_envelope(
        CATALOG_MAGIC,
        CATALOG_AAD,
        bytes,
        keys,
        |id| keys.catalog_key(id),
        MAX_CATALOG_PLAINTEXT,
    )?;
    let catalog = match decode_envelope_value::<RemoteCatalog>(encoding, &plaintext) {
        Ok(catalog) => catalog,
        Err(new_format_error) => {
            let legacy: LegacyRemoteCatalog =
                decode_envelope_value(encoding, &plaintext).map_err(|_| new_format_error)?;
            RemoteCatalog {
                format_version: legacy.format_version,
                generation_id: legacy.generation_id,
                vault_id: legacy.vault_id,
                created_unix: legacy.created_unix,
                datasets: legacy.datasets,
                manifests: legacy.manifests,
                snapshot_references: legacy.snapshot_references,
                packs: legacy.packs,
                dataset_profiles: Vec::new(),
            }
        }
    };
    if catalog.generation_id != generation_id
        || catalog.vault_id != keys.vault_id()
        || catalog.format_version != CATALOG_FORMAT_VERSION
    {
        return Err(Error::Integrity("remote catalog identity mismatch".into()));
    }
    Ok(catalog)
}

pub fn open_snapshot_manifest(bytes: &[u8], keys: &Keyring) -> Result<SnapshotManifest> {
    let (snapshot_id, plaintext, encoding) = open_envelope(
        SNAPSHOT_MAGIC,
        SNAPSHOT_AAD,
        bytes,
        keys,
        |id| keys.snapshot_key(id),
        MAX_SNAPSHOT_PLAINTEXT,
    )?;
    let manifest = match decode_envelope_value::<SnapshotManifest>(encoding, &plaintext) {
        Ok(manifest) => manifest,
        Err(new_format_error) => {
            let legacy: LegacySnapshotManifest =
                decode_envelope_value(encoding, &plaintext).map_err(|_| new_format_error)?;
            SnapshotManifest {
                snapshot: legacy.snapshot,
                entries: legacy.entries,
                directories: Vec::new(),
            }
        }
    };
    if manifest.snapshot.snapshot_id != snapshot_id
        || manifest.snapshot.vault_id != keys.vault_id()
        || manifest.snapshot.format_version != CATALOG_FORMAT_VERSION
    {
        return Err(Error::Integrity(
            "snapshot manifest identity mismatch".into(),
        ));
    }
    let mut unique = BTreeSet::new();
    for directory in &manifest.directories {
        if !unique.insert(directory.directory_id) {
            return Err(Error::Integrity(
                "duplicate directory reference in snapshot manifest".into(),
            ));
        }
    }
    if !manifest.directories.is_empty()
        && manifest
            .directories
            .last()
            .is_none_or(|root| root.directory_id != manifest.snapshot.root_directory_id)
    {
        return Err(Error::Integrity(
            "directory manifest does not end at the authenticated snapshot root".into(),
        ));
    }
    Ok(manifest)
}

fn directory_object_id(snapshot_id: Uuid, directory_id: &DirectoryId) -> Uuid {
    let digest = Sha256::new()
        .chain_update(b"glacierpack/v1/recovery-directory-id")
        .chain_update(snapshot_id.as_bytes())
        .chain_update(directory_id)
        .finalize();
    Uuid::from_bytes(digest[..16].try_into().expect("SHA-256 prefix is 16 bytes"))
}

fn directory_object(
    bucket: &str,
    prefix: &str,
    snapshot_id: Uuid,
    directory_id: &DirectoryId,
) -> ObjectRef {
    ObjectRef::new(
        bucket,
        format!(
            "{prefix}/d/{}.gpd",
            directory_object_id(snapshot_id, directory_id)
        ),
    )
}

fn seal_recovery_directory(
    node: &RecoveryDirectory,
    snapshot_id: Uuid,
    keys: &Keyring,
    compression_level: i32,
) -> Result<Vec<u8>> {
    seal_envelope(
        DIRECTORY_MAGIC,
        DIRECTORY_AAD,
        directory_object_id(snapshot_id, &node.directory_id),
        keys.vault_id(),
        node,
        &keys.snapshot_key(snapshot_id),
        compression_level,
        MAX_DIRECTORY_PLAINTEXT,
    )
}

pub fn open_recovery_directory(
    bytes: &[u8],
    keys: &Keyring,
    snapshot_id: Uuid,
    expected_directory_id: &DirectoryId,
) -> Result<RecoveryDirectory> {
    let (object_id, plaintext, encoding) = open_envelope(
        DIRECTORY_MAGIC,
        DIRECTORY_AAD,
        bytes,
        keys,
        |_| keys.snapshot_key(snapshot_id),
        MAX_DIRECTORY_PLAINTEXT,
    )?;
    if object_id != directory_object_id(snapshot_id, expected_directory_id) {
        return Err(Error::Integrity(
            "recovery directory identity mismatch".into(),
        ));
    }
    let node: RecoveryDirectory = decode_envelope_value(encoding, &plaintext)?;
    Catalog::validate_recovery_directory(&node)?;
    if &node.directory_id != expected_directory_id {
        return Err(Error::Integrity(
            "recovery directory does not match its reference".into(),
        ));
    }
    Ok(node)
}

pub async fn load_recovery_directory(
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
    snapshot_id: Uuid,
    reference: &RecoveryDirectoryReference,
) -> Result<RecoveryDirectory> {
    let object = directory_object(bucket, prefix, snapshot_id, &reference.directory_id);
    let bytes = storage.get_bytes(&object, MAX_DIRECTORY_OBJECT).await?;
    if Sha256::digest(&bytes).as_slice() != reference.checksum {
        return Err(Error::Integrity(
            "recovery directory ciphertext checksum mismatch".into(),
        ));
    }
    let node = open_recovery_directory(&bytes, keys, snapshot_id, &reference.directory_id)?;
    if node.entries.len() as u64 != reference.entry_count {
        return Err(Error::Integrity(
            "recovery directory entry count mismatch".into(),
        ));
    }
    Ok(node)
}

fn uuid_at(bytes: &[u8], offset: usize) -> Result<Uuid> {
    Ok(Uuid::from_bytes(
        bytes
            .get(offset..offset + 16)
            .ok_or_else(|| Error::Integrity("truncated metadata UUID".into()))?
            .try_into()
            .map_err(|_| Error::Integrity("invalid metadata UUID".into()))?,
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or_else(|| Error::Integrity("truncated metadata length".into()))?
            .try_into()
            .map_err(|_| Error::Integrity("invalid metadata length".into()))?,
    ))
}

pub fn export_catalog(
    catalog: &Catalog,
    generation_id: Uuid,
    committed_snapshot_id: Uuid,
) -> Result<RemoteCatalog> {
    let datasets = catalog.list_datasets()?;
    let mut manifests = Vec::new();
    let mut snapshot_references = Vec::new();
    for dataset in &datasets {
        for mut snapshot in catalog.list_snapshots(dataset.dataset_id)? {
            if snapshot.snapshot_id == committed_snapshot_id
                && snapshot.status == SnapshotStatus::Prepared
            {
                snapshot.status = SnapshotStatus::Complete;
                snapshot.committed_unix = Some(now_unix());
            }
            if snapshot.status != SnapshotStatus::Complete {
                continue;
            }
            if snapshot.snapshot_id == committed_snapshot_id {
                let entries = catalog.list_namespace(snapshot.root_directory_id, MAX_PATH_DEPTH)?;
                manifests.push(SnapshotManifest {
                    snapshot,
                    entries,
                    directories: Vec::new(),
                });
            } else {
                snapshot_references.push(SnapshotReference {
                    snapshot_id: snapshot.snapshot_id,
                    manifest_checksum: snapshot.manifest_checksum,
                    retained: snapshot.retained,
                });
            }
        }
    }
    if !manifests
        .iter()
        .any(|manifest| manifest.snapshot.snapshot_id == committed_snapshot_id)
    {
        return Err(Error::NotArchived(
            "committed snapshot is absent from the export".into(),
        ));
    }
    let mut packs = Vec::new();
    for pack in catalog.list_packs()? {
        if pack.state != crate::catalog::PackState::Verified {
            continue;
        }
        let migration_state: Option<String> = catalog
            .connection()
            .query_row(
                "SELECT state FROM compaction_jobs WHERE old_pack_id = ?1",
                params![pack.pack_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if migration_state
            .as_deref()
            .is_some_and(crate::compaction::state_is_migrated)
        {
            continue;
        }
        packs.push(RecoveryPack {
            dataset_id: pack.dataset_id,
            object: ObjectRef::new(pack.bucket, pack.object_key),
            storage_class: pack.storage_class,
            protection_mode: pack.protection_mode,
            pack_file_size: pack.pack_file_size.unwrap_or(0),
            index: PackIndex {
                pack_id: pack.pack_id,
                vault_id: pack.vault_id,
                created_unix: pack.created_unix,
                records: catalog.list_pack_records(pack.pack_id)?,
                total_plaintext_bytes: pack.total_plaintext_bytes,
                total_compressed_bytes: pack.total_compressed_bytes,
                total_encrypted_bytes: pack.total_encrypted_bytes,
                pack_checksum: pack.pack_checksum,
                xl_manifest: catalog.xl_manifest(pack.pack_id)?,
            },
            capsule: catalog.get_capsule(pack.pack_id)?,
            replicas: catalog.list_replicas(pack.pack_id)?,
        });
    }
    Ok(RemoteCatalog {
        format_version: CATALOG_FORMAT_VERSION,
        generation_id,
        vault_id: catalog.vault_id(),
        created_unix: now_unix(),
        datasets,
        manifests,
        snapshot_references,
        packs,
        dataset_profiles: catalog.list_dataset_profiles()?,
    })
}

pub async fn catalog_root_etag(
    storage: &dyn ObjectStorage,
    bucket: &str,
    prefix: &str,
) -> Result<Option<String>> {
    let pointer_ref = ObjectRef::new(bucket, format!("{prefix}/pointers/catalog-root.json"));
    match storage.head(&pointer_ref).await {
        Ok(head) => Ok(Some(head.etag.ok_or_else(|| {
            Error::Storage("catalog root has no ETag for conditional commit".into())
        })?)),
        Err(error) if is_not_found(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

async fn publish_target_directories(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
    snapshot: &SnapshotRecord,
    compression_level: i32,
) -> Result<Vec<RecoveryDirectoryReference>> {
    let mut references = Vec::new();
    for directory_id in catalog.recovery_directory_ids(snapshot.root_directory_id)? {
        let node = catalog.recovery_directory(directory_id)?;
        let object = directory_object(bucket, prefix, snapshot.snapshot_id, &directory_id);
        let mut bytes =
            seal_recovery_directory(&node, snapshot.snapshot_id, keys, compression_level)?;
        if let Err(error) = put_new_bytes(storage, &object, &bytes).await {
            if !is_precondition_failed(&error) {
                return Err(error);
            }
            bytes = storage.get_bytes(&object, MAX_DIRECTORY_OBJECT).await?;
            open_recovery_directory(&bytes, keys, snapshot.snapshot_id, &directory_id)?;
        }
        references.push(RecoveryDirectoryReference {
            directory_id,
            checksum: Sha256::digest(&bytes).into(),
            entry_count: node.entries.len() as u64,
        });
    }
    Ok(references)
}

#[allow(clippy::too_many_arguments)]
pub async fn publish_catalog(
    catalog: &Catalog,
    keys: &Keyring,
    storage: &dyn ObjectStorage,
    bucket: &str,
    prefix: &str,
    committed_snapshot_id: Uuid,
    compression_level: i32,
    expected_root_etag: Option<String>,
) -> Result<PublishedCatalog> {
    for pack_id in catalog.required_pack_ids(committed_snapshot_id)? {
        let pack = catalog.get_pack(pack_id)?;
        if pack.state != crate::catalog::PackState::Verified {
            return Err(Error::NotArchived(format!(
                "required pack {pack_id} is not verified"
            )));
        }
        if catalog.get_capsule(pack_id)?.is_none() {
            return Err(Error::NotArchived(format!(
                "required pack {pack_id} has no recovery capsule"
            )));
        }
    }
    let generation_id = Uuid::new_v4();
    let mut remote = export_catalog(catalog, generation_id, committed_snapshot_id)?;
    let target_index = remote
        .manifests
        .iter()
        .position(|manifest| manifest.snapshot.snapshot_id == committed_snapshot_id)
        .ok_or_else(|| Error::Integrity("target snapshot manifest missing".into()))?;
    let mut target = remote.manifests.remove(target_index);
    target.directories = publish_target_directories(
        catalog,
        storage,
        keys,
        bucket,
        prefix,
        &target.snapshot,
        compression_level,
    )
    .await?;
    target.entries.clear();
    let mut manifest_bytes = seal_envelope(
        SNAPSHOT_MAGIC,
        SNAPSHOT_AAD,
        committed_snapshot_id,
        keys.vault_id(),
        &target,
        &keys.snapshot_key(committed_snapshot_id),
        compression_level,
        MAX_SNAPSHOT_PLAINTEXT,
    )?;
    let manifest_ref = ObjectRef::new(
        bucket,
        format!("{prefix}/snapshots/{committed_snapshot_id}.gps"),
    );
    if let Err(error) = put_new_bytes(storage, &manifest_ref, &manifest_bytes).await {
        if !is_precondition_failed(&error) {
            return Err(error);
        }
        let existing = storage.get_bytes(&manifest_ref, MAX_REMOTE_OBJECT).await?;
        let opened = open_snapshot_manifest(&existing, keys)?;
        if opened.snapshot.manifest_checksum != target.snapshot.manifest_checksum
            || opened.snapshot.root_directory_id != target.snapshot.root_directory_id
        {
            return Err(Error::Integrity(
                "existing snapshot manifest does not match the committed namespace".into(),
            ));
        }
        manifest_bytes = existing;
    }
    remote.manifests.clear();
    remote.snapshot_references.push(SnapshotReference {
        snapshot_id: target.snapshot.snapshot_id,
        manifest_checksum: target.snapshot.manifest_checksum,
        retained: target.snapshot.retained,
    });

    let catalog_bytes = seal_envelope(
        CATALOG_MAGIC,
        CATALOG_AAD,
        generation_id,
        keys.vault_id(),
        &remote,
        &keys.catalog_key(generation_id),
        compression_level,
        MAX_CATALOG_PLAINTEXT,
    )?;
    let checksum = Sha256::digest(&catalog_bytes).into();
    let catalog_ref = ObjectRef::new(bucket, format!("{prefix}/catalog/{generation_id}.gpg"));
    put_new_bytes(storage, &catalog_ref, &catalog_bytes).await?;

    let commit_ref = ObjectRef::new(
        bucket,
        format!("{prefix}/commits/{committed_snapshot_id}-{generation_id}.json"),
    );
    let commit_bytes = serde_json::to_vec(&serde_json::json!({
        "format_version": CATALOG_FORMAT_VERSION,
        "vault_id": keys.vault_id(),
        "snapshot_id": committed_snapshot_id,
        "generation_id": generation_id,
        "manifest_sha256": hex::encode(Sha256::digest(&manifest_bytes)),
        "catalog_sha256": hex::encode(checksum),
    }))?;
    put_new_bytes(storage, &commit_ref, &commit_bytes).await?;

    let pointer = CatalogPointer {
        format_version: CATALOG_FORMAT_VERSION,
        vault_id: keys.vault_id(),
        generation_id,
        object: catalog_ref.clone(),
        checksum,
        committed_snapshot_id,
    };
    let pointer_ref = ObjectRef::new(bucket, format!("{prefix}/pointers/catalog-root.json"));
    let pointer_bytes = serde_json::to_vec(&pointer)?;
    let mut options = PutOptions::new();
    if let Some(etag) = expected_root_etag {
        options.expected_etag = Some(etag);
    } else {
        options.if_none_match = true;
    }
    storage
        .put_bytes(&pointer_ref, &pointer_bytes, &options)
        .await
        .map_err(|error| {
            if is_precondition_failed(&error) {
                Error::Storage(
                    "catalog root changed concurrently; snapshot was not locally committed".into(),
                )
            } else {
                error
            }
        })?;
    Ok(PublishedCatalog {
        generation_id,
        object: catalog_ref,
        checksum,
    })
}

async fn put_new_bytes(
    storage: &dyn ObjectStorage,
    object: &ObjectRef,
    bytes: &[u8],
) -> Result<()> {
    storage
        .put_bytes(object, bytes, &PutOptions::new().with_if_none_match(true))
        .await?;
    let head = storage.head(object).await?;
    if head.size != bytes.len() as u64 {
        return Err(Error::Integrity(
            "remote metadata upload size mismatch".into(),
        ));
    }
    Ok(())
}

pub async fn load_latest_catalog_metadata(
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
) -> Result<(RemoteCatalog, CatalogPointer)> {
    let pointer_ref = ObjectRef::new(bucket, format!("{prefix}/pointers/catalog-root.json"));
    let pointer_bytes = storage.get_bytes(&pointer_ref, 1024 * 1024).await?;
    let pointer: CatalogPointer = serde_json::from_slice(&pointer_bytes)?;
    if pointer.format_version != CATALOG_FORMAT_VERSION || pointer.vault_id != keys.vault_id() {
        return Err(Error::Authentication);
    }
    pointer.object.validate()?;
    let bytes = storage
        .get_bytes(&pointer.object, MAX_REMOTE_OBJECT)
        .await?;
    let actual: [u8; 32] = Sha256::digest(&bytes).into();
    if actual != pointer.checksum {
        return Err(Error::Integrity("remote catalog checksum mismatch".into()));
    }
    let catalog = open_remote_catalog(&bytes, keys)?;
    if catalog.generation_id != pointer.generation_id {
        return Err(Error::Integrity(
            "catalog pointer generation mismatch".into(),
        ));
    }
    Ok((catalog, pointer))
}

pub async fn load_snapshot_manifest(
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
    reference: &SnapshotReference,
) -> Result<SnapshotManifest> {
    let object = ObjectRef::new(
        bucket,
        format!("{prefix}/snapshots/{}.gps", reference.snapshot_id),
    );
    let bytes = storage.get_bytes(&object, MAX_REMOTE_OBJECT).await?;
    let mut manifest = open_snapshot_manifest(&bytes, keys)?;
    manifest.snapshot.retained = reference.retained;
    if manifest.snapshot.snapshot_id != reference.snapshot_id
        || manifest.snapshot.manifest_checksum != reference.manifest_checksum
    {
        return Err(Error::Integrity(format!(
            "snapshot reference {} does not match its immutable manifest",
            reference.snapshot_id
        )));
    }
    Ok(manifest)
}

fn flatten_recovery_directories(
    root: DirectoryId,
    nodes: &BTreeMap<DirectoryId, RecoveryDirectory>,
) -> Result<Vec<NamespaceEntry>> {
    fn visit(
        directory_id: DirectoryId,
        prefix: &str,
        depth: usize,
        nodes: &BTreeMap<DirectoryId, RecoveryDirectory>,
        visited: &mut BTreeSet<DirectoryId>,
        output: &mut Vec<NamespaceEntry>,
    ) -> Result<()> {
        if depth > MAX_PATH_DEPTH {
            return Err(Error::Integrity("recovery directory depth exceeded".into()));
        }
        visited.insert(directory_id);
        let node = nodes.get(&directory_id).ok_or_else(|| {
            Error::Integrity("snapshot references a missing recovery directory".into())
        })?;
        for entry in &node.entries {
            let path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            output.push(NamespaceEntry {
                path: path.clone(),
                kind: entry.kind,
                directory_id: (entry.kind == EntryKind::Directory).then_some(entry.reference),
                file_id: (entry.kind != EntryKind::Directory).then_some(entry.reference),
                content_id: entry.content_id,
                plaintext_sha256: entry.plaintext_sha256,
                original_size: entry.original_size,
                metadata: entry.metadata.clone(),
            });
            if entry.kind == EntryKind::Directory {
                visit(entry.reference, &path, depth + 1, nodes, visited, output)?;
            }
        }
        Ok(())
    }

    let mut visited = BTreeSet::new();
    let mut output = Vec::new();
    visit(root, "", 0, nodes, &mut visited, &mut output)?;
    if visited.len() != nodes.len() {
        return Err(Error::Integrity(
            "snapshot contains unreferenced recovery directories".into(),
        ));
    }
    Ok(output)
}

pub async fn hydrate_snapshot_manifest(
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
    manifest: &mut SnapshotManifest,
) -> Result<()> {
    if manifest.directories.is_empty() {
        return Ok(());
    }
    let mut nodes = BTreeMap::new();
    for reference in &manifest.directories {
        let node = load_recovery_directory(
            storage,
            keys,
            bucket,
            prefix,
            manifest.snapshot.snapshot_id,
            reference,
        )
        .await?;
        nodes.insert(reference.directory_id, node);
    }
    manifest.entries = flatten_recovery_directories(manifest.snapshot.root_directory_id, &nodes)?;
    Ok(())
}

pub async fn hydrate_remote_catalog(
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
    catalog: &mut RemoteCatalog,
) -> Result<()> {
    let references = catalog.snapshot_references.clone();
    for reference in references {
        let mut manifest =
            load_snapshot_manifest(storage, keys, bucket, prefix, &reference).await?;
        hydrate_snapshot_manifest(storage, keys, bucket, prefix, &mut manifest).await?;
        catalog.manifests.push(manifest);
    }
    catalog.manifests.sort_by(|left, right| {
        left.snapshot
            .created_unix
            .cmp(&right.snapshot.created_unix)
            .then_with(|| left.snapshot.snapshot_id.cmp(&right.snapshot.snapshot_id))
    });
    Ok(())
}

pub async fn load_latest_catalog(
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
) -> Result<(RemoteCatalog, CatalogPointer)> {
    let (mut catalog, pointer) =
        load_latest_catalog_metadata(storage, keys, bucket, prefix).await?;
    hydrate_remote_catalog(storage, keys, bucket, prefix, &mut catalog).await?;
    Ok((catalog, pointer))
}

fn begin_remote_import(catalog: &Catalog, remote: &RemoteCatalog) -> Result<RecoveryReport> {
    if !catalog.is_empty()? {
        return Err(Error::UnsafeOperation(
            "catalog recovery requires an empty destination catalog".into(),
        ));
    }
    validate_remote_catalog(remote, catalog.vault_id())?;
    let mut report = RecoveryReport {
        complete_logical_recovery: true,
        generation_id: Some(remote.generation_id),
        datasets_recovered: 0,
        snapshots_recovered: 0,
        packs_recovered: 0,
        aliases_available: 0,
        missing_capsules: Vec::new(),
        duplicate_packs: Vec::new(),
        invalid_capsules: Vec::new(),
        warnings: Vec::new(),
    };
    for dataset in &remote.datasets {
        catalog.import_dataset(dataset)?;
        report.datasets_recovered += 1;
    }
    for profile in &remote.dataset_profiles {
        catalog.set_dataset_profile(profile.dataset_id, &profile.profile)?;
    }
    for pack in &remote.packs {
        let mut insert = PackInsert::verified(
            pack.object.bucket.clone(),
            pack.object.key.clone(),
            pack.storage_class,
            pack.protection_mode,
        );
        insert.dataset_id = pack.dataset_id;
        insert.pack_file_size = (pack.pack_file_size > 0).then_some(pack.pack_file_size);
        insert.full_pack_checksum = Some(pack.index.pack_checksum);
        insert.capsule = pack.capsule.as_ref().map(|capsule| CapsuleInput {
            capsule_id: capsule.capsule_id,
            bucket: capsule.bucket.clone(),
            object_key: capsule.object_key.clone(),
            checksum: capsule.checksum,
        });
        if insert.capsule.is_none() {
            report.missing_capsules.push(pack.index.pack_id);
        }
        catalog.insert_pack(&pack.index, &insert)?;
        for replica in &pack.replicas {
            catalog.register_replica(
                pack.index.pack_id,
                &replica.bucket,
                &replica.object_key,
                replica.storage_class,
                replica.status,
            )?;
        }
        report.packs_recovered += 1;
    }
    Ok(report)
}

fn finish_remote_import(
    catalog: &Catalog,
    remote: &RemoteCatalog,
    pointer: &CatalogPointer,
    mut report: RecoveryReport,
) -> Result<RecoveryReport> {
    catalog.integrity_check()?;
    catalog.record_generation_id(
        remote.generation_id,
        Some(&pointer.object.bucket),
        Some(&pointer.object.key),
        &pointer.checksum,
    )?;
    if !report.missing_capsules.is_empty() {
        report.warnings.push(
            "logical recovery succeeded, but some packs lack an independent recovery capsule"
                .into(),
        );
    }
    Ok(report)
}

fn import_legacy_manifest(
    catalog: &Catalog,
    manifest: &SnapshotManifest,
    report: &mut RecoveryReport,
) -> Result<()> {
    let snapshot = &manifest.snapshot;
    if snapshot.status != SnapshotStatus::Complete {
        return Err(Error::Integrity(
            "remote catalog contains an incomplete committed manifest".into(),
        ));
    }
    let entries: Vec<LogicalEntry> = manifest
        .entries
        .iter()
        .map(|entry| LogicalEntry {
            path: entry.path.clone(),
            kind: entry.kind,
            metadata: entry.metadata.clone(),
            content_id: (entry.kind == EntryKind::File)
                .then_some(entry.content_id)
                .flatten(),
            plaintext_sha256: (entry.kind == EntryKind::File)
                .then_some(entry.plaintext_sha256)
                .flatten(),
            original_size: (entry.kind == EntryKind::File)
                .then_some(entry.original_size)
                .flatten(),
        })
        .collect();
    let prepared = catalog.prepare_snapshot_with_id(
        snapshot.snapshot_id,
        &SnapshotSpec {
            dataset_id: snapshot.dataset_id,
            parent_snapshot_id: snapshot.parent_snapshot_id,
            created_unix: snapshot.created_unix,
            format_version: snapshot.format_version,
        },
        &entries,
    )?;
    if prepared.root_directory_id != snapshot.root_directory_id
        || prepared.manifest_checksum != snapshot.manifest_checksum
    {
        return Err(Error::Integrity(format!(
            "snapshot {} does not reproduce its authenticated namespace checksum",
            snapshot.snapshot_id
        )));
    }
    if snapshot.retained && !prepared.required_contents.is_empty() {
        return Err(Error::NotArchived(format!(
            "snapshot {} references packs absent from the remote catalog",
            snapshot.snapshot_id
        )));
    }
    if !snapshot.retained && !prepared.required_contents.is_empty() {
        report.warnings.push(format!(
            "non-retained snapshot {} is a namespace tombstone; some historical content is no longer present",
            snapshot.snapshot_id
        ));
    }
    if snapshot.retained {
        catalog.complete_snapshot(snapshot.snapshot_id)?;
    } else {
        catalog.connection().execute(
            "UPDATE snapshots SET status = 'complete', committed_unix = ?2, retained = 0 WHERE snapshot_id = ?1",
            params![snapshot.snapshot_id.to_string(), snapshot.committed_unix],
        )?;
    }
    catalog.set_snapshot_retained(snapshot.snapshot_id, snapshot.retained)?;
    catalog.connection().execute(
        "UPDATE snapshots SET committed_unix = ?2 WHERE snapshot_id = ?1",
        params![snapshot.snapshot_id.to_string(), snapshot.committed_unix],
    )?;
    report.snapshots_recovered += 1;
    report.aliases_available += manifest.entries.len() as u64;
    Ok(())
}

pub fn import_remote_catalog(
    catalog: &Catalog,
    remote: &RemoteCatalog,
    pointer: &CatalogPointer,
) -> Result<RecoveryReport> {
    let mut report = begin_remote_import(catalog, remote)?;
    let mut pending: Vec<SnapshotManifest> = remote.manifests.clone();
    let mut imported = BTreeSet::new();
    while !pending.is_empty() {
        let before = pending.len();
        let mut deferred = Vec::new();
        for manifest in pending {
            let snapshot = &manifest.snapshot;
            if snapshot
                .parent_snapshot_id
                .is_some_and(|parent| !imported.contains(&parent))
            {
                deferred.push(manifest);
                continue;
            }
            import_legacy_manifest(catalog, &manifest, &mut report)?;
            imported.insert(snapshot.snapshot_id);
        }
        pending = deferred;
        if pending.len() == before {
            return Err(Error::Integrity(
                "snapshot parent graph is incomplete or cyclic".into(),
            ));
        }
    }
    finish_remote_import(catalog, remote, pointer, report)
}

pub async fn recover_latest_catalog(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
) -> Result<RecoveryReport> {
    let (remote, pointer) = load_latest_catalog_metadata(storage, keys, bucket, prefix).await?;
    import_remote_catalog_streaming(catalog, storage, keys, bucket, prefix, &remote, &pointer).await
}

pub async fn import_remote_catalog_streaming(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
    remote: &RemoteCatalog,
    pointer: &CatalogPointer,
) -> Result<RecoveryReport> {
    let mut report = begin_remote_import(catalog, remote)?;
    let mut pending = remote.manifests.clone();
    for reference in &remote.snapshot_references {
        pending.push(load_snapshot_manifest(storage, keys, bucket, prefix, reference).await?);
    }
    pending.sort_by(|left, right| {
        left.snapshot
            .created_unix
            .cmp(&right.snapshot.created_unix)
            .then_with(|| left.snapshot.snapshot_id.cmp(&right.snapshot.snapshot_id))
    });
    let mut imported = BTreeSet::new();
    while !pending.is_empty() {
        let before = pending.len();
        let mut deferred = Vec::new();
        for manifest in pending {
            let snapshot = &manifest.snapshot;
            if snapshot
                .parent_snapshot_id
                .is_some_and(|parent| !imported.contains(&parent))
            {
                deferred.push(manifest);
                continue;
            }
            if snapshot.status != SnapshotStatus::Complete {
                return Err(Error::Integrity(
                    "remote catalog contains an incomplete committed manifest".into(),
                ));
            }
            if manifest.directories.is_empty() {
                import_legacy_manifest(catalog, &manifest, &mut report)?;
            } else {
                for reference in &manifest.directories {
                    let node = load_recovery_directory(
                        storage,
                        keys,
                        bucket,
                        prefix,
                        snapshot.snapshot_id,
                        reference,
                    )
                    .await?;
                    report.aliases_available += node.entries.len() as u64;
                    catalog.import_recovery_directory(&node)?;
                }
                let missing = catalog.import_recovered_snapshot(snapshot)?;
                if !snapshot.retained && !missing.is_empty() {
                    report.warnings.push(format!(
                        "non-retained snapshot {} is a namespace tombstone; some historical content is no longer present",
                        snapshot.snapshot_id
                    ));
                }
                report.snapshots_recovered += 1;
            }
            imported.insert(snapshot.snapshot_id);
        }
        pending = deferred;
        if pending.len() == before {
            return Err(Error::Integrity(
                "snapshot parent graph is incomplete or cyclic".into(),
            ));
        }
    }
    finish_remote_import(catalog, remote, pointer, report)
}

pub fn prove_namespace_path(
    catalog: &Catalog,
    snapshot_id: Uuid,
    path: &str,
) -> Result<NamespaceProof> {
    let snapshot = catalog.get_snapshot(snapshot_id)?;
    let components = crate::catalog::validate_logical_path(path)?;
    let mut current = snapshot.root_directory_id;
    let mut steps = Vec::new();
    for (index, component) in components.iter().enumerate() {
        let directory = catalog.recovery_directory(current)?;
        let entry = directory
            .entries
            .iter()
            .find(|entry| &entry.name == component)
            .ok_or_else(|| Error::InvalidPath(path.into()))?;
        if index + 1 < components.len() && entry.kind != EntryKind::Directory {
            return Err(Error::InvalidPath(path.into()));
        }
        current = entry.reference;
        steps.push(DirectoryProofStep {
            directory,
            target_name: component.clone(),
        });
    }
    Ok(NamespaceProof {
        snapshot_id,
        root_directory_id: snapshot.root_directory_id,
        path: components.join("/"),
        steps,
    })
}

pub async fn load_namespace_proof(
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
    manifest: &SnapshotManifest,
    path: &str,
) -> Result<NamespaceProof> {
    if manifest.directories.is_empty() {
        return Err(Error::Unsupported(
            "legacy flat manifests require hydration before path proofs".into(),
        ));
    }
    let components = crate::catalog::validate_logical_path(path)?;
    let references: BTreeMap<DirectoryId, &RecoveryDirectoryReference> = manifest
        .directories
        .iter()
        .map(|reference| (reference.directory_id, reference))
        .collect();
    let mut current = manifest.snapshot.root_directory_id;
    let mut steps = Vec::new();
    for (index, component) in components.iter().enumerate() {
        let reference = references
            .get(&current)
            .ok_or_else(|| Error::Integrity("path proof references a missing directory".into()))?;
        let directory = load_recovery_directory(
            storage,
            keys,
            bucket,
            prefix,
            manifest.snapshot.snapshot_id,
            reference,
        )
        .await?;
        let entry = directory
            .entries
            .iter()
            .find(|entry| &entry.name == component)
            .ok_or_else(|| Error::InvalidPath(path.into()))?;
        if index + 1 < components.len() && entry.kind != EntryKind::Directory {
            return Err(Error::InvalidPath(path.into()));
        }
        current = entry.reference;
        steps.push(DirectoryProofStep {
            directory,
            target_name: component.clone(),
        });
    }
    Ok(NamespaceProof {
        snapshot_id: manifest.snapshot.snapshot_id,
        root_directory_id: manifest.snapshot.root_directory_id,
        path: components.join("/"),
        steps,
    })
}

pub fn verify_namespace_path_proof(proof: &NamespaceProof) -> Result<RecoveryDirectoryEntry> {
    let components = crate::catalog::validate_logical_path(&proof.path)?;
    if components.len() != proof.steps.len() || proof.steps.is_empty() {
        return Err(Error::Integrity(
            "namespace proof path length mismatch".into(),
        ));
    }
    let mut expected_directory = proof.root_directory_id;
    let mut target = None;
    for (index, step) in proof.steps.iter().enumerate() {
        if step.target_name != components[index]
            || step.directory.directory_id != expected_directory
        {
            return Err(Error::Integrity(
                "namespace proof hash chain mismatch".into(),
            ));
        }
        Catalog::validate_recovery_directory(&step.directory)?;
        let entry = step
            .directory
            .entries
            .iter()
            .find(|entry| entry.name == step.target_name)
            .ok_or_else(|| Error::Integrity("namespace proof target is absent".into()))?;
        if index + 1 < proof.steps.len() && entry.kind != EntryKind::Directory {
            return Err(Error::Integrity(
                "namespace proof traverses a non-directory".into(),
            ));
        }
        expected_directory = entry.reference;
        target = Some(entry.clone());
    }
    target.ok_or_else(|| Error::Integrity("namespace proof has no target".into()))
}

fn validate_remote_catalog(remote: &RemoteCatalog, vault_id: Uuid) -> Result<()> {
    if remote.format_version != CATALOG_FORMAT_VERSION || remote.vault_id != vault_id {
        return Err(Error::Authentication);
    }
    let datasets: BTreeSet<Uuid> = remote.datasets.iter().map(|d| d.dataset_id).collect();
    if datasets.len() != remote.datasets.len() {
        return Err(Error::Integrity(
            "duplicate dataset in remote catalog".into(),
        ));
    }
    let mut profile_ids = BTreeSet::new();
    for profile in &remote.dataset_profiles {
        if !datasets.contains(&profile.dataset_id) || !profile_ids.insert(profile.dataset_id) {
            return Err(Error::Integrity(
                "dataset profile is duplicated or references an unknown dataset".into(),
            ));
        }
    }
    let snapshots: BTreeSet<Uuid> = remote
        .manifests
        .iter()
        .map(|manifest| manifest.snapshot.snapshot_id)
        .collect();
    if snapshots.len() != remote.manifests.len() {
        return Err(Error::Integrity(
            "duplicate snapshot in remote catalog".into(),
        ));
    }
    let packs: BTreeSet<Uuid> = remote.packs.iter().map(|pack| pack.index.pack_id).collect();
    if packs.len() != remote.packs.len() {
        return Err(Error::Integrity("duplicate pack in remote catalog".into()));
    }
    let mut contents = BTreeSet::new();
    let mut ordinary_contents = BTreeSet::new();
    let mut xl_present: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    let mut xl_required: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
    for pack in &remote.packs {
        pack.object.validate()?;
        if pack.index.vault_id != vault_id
            || pack.dataset_id.is_some_and(|id| !datasets.contains(&id))
        {
            return Err(Error::Integrity("pack identity or dataset mismatch".into()));
        }
        if pack.index.records.is_empty() {
            return Err(Error::Integrity(
                "empty archive pack in remote catalog".into(),
            ));
        }
        if let Some(manifest) = &pack.index.xl_manifest {
            if pack.index.records.len() != 1 || manifest.current()?.pack_id != pack.index.pack_id {
                return Err(Error::Integrity("remote XL pack identity mismatch".into()));
            }
            manifest.validate_record(&pack.index.records[0])?;
            if ordinary_contents.contains(&manifest.series_id) {
                return Err(Error::Integrity(
                    "content has both ordinary and XL physical records".into(),
                ));
            }
            xl_present
                .entry(manifest.series_id)
                .or_default()
                .insert(pack.index.pack_id);
            xl_required.insert(
                manifest.series_id,
                manifest
                    .required_packs
                    .iter()
                    .map(|reference| reference.pack_id)
                    .collect(),
            );
            contents.insert(manifest.series_id);
        } else {
            for record in &pack.index.records {
                if xl_present.contains_key(&record.content_id) {
                    return Err(Error::Integrity(
                        "content has both ordinary and XL physical records".into(),
                    ));
                }
                ordinary_contents.insert(record.content_id);
                if !contents.insert(record.content_id) {
                    return Err(Error::Integrity(format!(
                        "content {} occurs in multiple physical packs",
                        record.content_id
                    )));
                }
            }
        }
        if let Some(capsule) = &pack.capsule
            && capsule.pack_id != pack.index.pack_id
        {
            return Err(Error::Integrity("capsule references the wrong pack".into()));
        }
    }
    for (series, required) in xl_required {
        if xl_present.get(&series) != Some(&required) {
            return Err(Error::NotArchived(format!(
                "XL series {series} is missing required packs"
            )));
        }
    }
    for manifest in &remote.manifests {
        let snapshot = &manifest.snapshot;
        if snapshot.vault_id != vault_id || !datasets.contains(&snapshot.dataset_id) {
            return Err(Error::Integrity(
                "snapshot identity or dataset mismatch".into(),
            ));
        }
        for entry in &manifest.entries {
            crate::catalog::validate_logical_path(&entry.path)?;
            if entry.kind == EntryKind::File && snapshot.retained {
                let content = entry.content_id.ok_or_else(|| {
                    Error::Integrity("snapshot file has no content identity".into())
                })?;
                if !contents.contains(&content) {
                    return Err(Error::NotArchived(format!(
                        "snapshot file content {content} has no physical pack"
                    )));
                }
            }
        }
    }
    Ok(())
}

pub async fn rebuild_from_capsules(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    bucket: &str,
    prefix: &str,
) -> Result<RecoveryReport> {
    if !catalog.is_empty()? {
        return Err(Error::UnsafeOperation(
            "capsule recovery requires an empty destination catalog".into(),
        ));
    }
    let dataset_id = catalog.create_dataset(
        "physical-recovery",
        None,
        Some("Physical inventory only; original dataset and snapshot identities are unavailable"),
    )?;
    let mut report = RecoveryReport {
        complete_logical_recovery: false,
        generation_id: None,
        datasets_recovered: 0,
        snapshots_recovered: 0,
        packs_recovered: 0,
        aliases_available: 0,
        missing_capsules: Vec::new(),
        duplicate_packs: Vec::new(),
        invalid_capsules: Vec::new(),
        warnings: vec![
            "Physical inventory only: no historical snapshot recovery is claimed.".into(),
        ],
    };
    let capsule_prefix = format!("{prefix}/capsules/");
    let mut continuation = None;
    let mut seen_tokens = BTreeSet::new();
    let mut seen_packs = BTreeSet::new();
    loop {
        let mut request = ListRequest::new(bucket)
            .with_prefix(&capsule_prefix)
            .with_max_keys(1000);
        request.continuation_token = continuation.clone();
        let page = storage.list(&request).await?;
        for summary in page.objects {
            let bytes = match storage.get_bytes(&summary.r#ref, MAX_REMOTE_OBJECT).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    report.invalid_capsules.push(summary.r#ref.key.clone());
                    report
                        .warnings
                        .push(format!("capsule download failed: {error}"));
                    continue;
                }
            };
            let capsule = match open_capsule(&bytes, keys) {
                Ok(capsule) => capsule,
                Err(error) => {
                    report.invalid_capsules.push(summary.r#ref.key.clone());
                    report
                        .warnings
                        .push(format!("capsule validation failed: {error}"));
                    continue;
                }
            };
            if !seen_packs.insert(capsule.pack_id) {
                report.duplicate_packs.push(capsule.pack_id);
                continue;
            }
            let index = PackIndex {
                pack_id: capsule.pack_id,
                vault_id: capsule.vault_id,
                created_unix: capsule.created_unix,
                records: capsule.records.clone(),
                total_plaintext_bytes: capsule.total_plaintext_bytes,
                total_compressed_bytes: capsule.total_compressed_bytes,
                total_encrypted_bytes: capsule.total_encrypted_bytes,
                pack_checksum: capsule.pack_checksum,
                xl_manifest: capsule.xl_manifest.clone(),
            };
            let mut insert = PackInsert::verified(
                capsule.object.bucket.clone(),
                capsule.object.key.clone(),
                capsule.storage_class,
                capsule.protection_mode,
            );
            insert.dataset_id = Some(dataset_id);
            insert.pack_file_size = Some(capsule.pack_file_size);
            insert.full_pack_checksum = Some(capsule.pack_checksum);
            insert.capsule = Some(CapsuleInput {
                capsule_id: capsule.capsule_id,
                bucket: summary.r#ref.bucket.clone(),
                object_key: summary.r#ref.key.clone(),
                checksum: Sha256::digest(&bytes).into(),
            });
            match catalog.insert_pack(&index, &insert) {
                Ok(()) => {
                    for replica in &capsule.replicas {
                        catalog.register_replica(
                            capsule.pack_id,
                            &replica.object.bucket,
                            &replica.object.key,
                            replica.storage_class,
                            if replica.verified {
                                crate::catalog::PackState::Verified
                            } else {
                                crate::catalog::PackState::Pending
                            },
                        )?;
                    }
                    report.packs_recovered += 1;
                    report.aliases_available += capsule.aliases.len() as u64;
                }
                Err(error) => {
                    report.invalid_capsules.push(summary.r#ref.key.clone());
                    report
                        .warnings
                        .push(format!("capsule import failed: {error}"));
                }
            }
        }
        continuation = page.next_continuation_token;
        let Some(token) = continuation.clone() else {
            break;
        };
        if !seen_tokens.insert(token) {
            return Err(Error::Storage("capsule listing continuation loop".into()));
        }
    }
    report.datasets_recovered = u64::from(report.packs_recovered > 0);
    if report.packs_recovered == 0 {
        catalog.delete_empty_dataset(dataset_id)?;
        report.datasets_recovered = 0;
    }
    Ok(report)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AffectedFile {
    pub snapshot_id: Uuid,
    pub path: String,
    pub content_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackAuditEntry {
    pub pack_id: Uuid,
    pub primary_present: bool,
    pub primary_size_matches: bool,
    pub capsule_present: bool,
    pub replicas_available: usize,
    pub recoverable_from_replica: bool,
    pub affected_files: Vec<AffectedFile>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackAuditReport {
    pub packs_checked: u64,
    pub healthy_packs: u64,
    pub degraded_packs: u64,
    pub unrecoverable_packs: u64,
    pub packs: Vec<PackAuditEntry>,
    pub checks_are_metadata_only: bool,
}

pub async fn audit_packs(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
) -> Result<PackAuditReport> {
    audit_packs_impl(catalog, storage, keys, None).await
}

pub async fn audit_packs_for_dataset(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    dataset_id: Uuid,
) -> Result<PackAuditReport> {
    audit_packs_impl(catalog, storage, keys, Some(dataset_id)).await
}

async fn audit_packs_impl(
    catalog: &Catalog,
    storage: &dyn ObjectStorage,
    keys: &Keyring,
    dataset_id: Option<Uuid>,
) -> Result<PackAuditReport> {
    let mut affected: BTreeMap<Uuid, Vec<AffectedFile>> = BTreeMap::new();
    for snapshot in catalog.list_retained_snapshots()? {
        if dataset_id.is_some_and(|dataset| snapshot.dataset_id != dataset) {
            continue;
        }
        for entry in catalog.list_namespace(snapshot.root_directory_id, MAX_PATH_DEPTH)? {
            if entry.kind != EntryKind::File {
                continue;
            }
            if let Some(content_id) = entry.content_id
                && let Some(location) = catalog.get_content(content_id)?.location
            {
                affected
                    .entry(location.pack_id)
                    .or_default()
                    .push(AffectedFile {
                        snapshot_id: snapshot.snapshot_id,
                        path: entry.path,
                        content_id,
                    });
            }
        }
    }
    let mut report = PackAuditReport {
        packs_checked: 0,
        healthy_packs: 0,
        degraded_packs: 0,
        unrecoverable_packs: 0,
        packs: Vec::new(),
        checks_are_metadata_only: true,
    };
    for pack in catalog.list_packs()? {
        if dataset_id.is_some_and(|dataset| pack.dataset_id != Some(dataset)) {
            continue;
        }
        let intentionally_deleted: Option<i64> = catalog
            .connection()
            .query_row(
                "SELECT 1 FROM compaction_deletions WHERE old_pack_id = ?1",
                params![pack.pack_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        if intentionally_deleted.is_some() {
            continue;
        }
        let object = ObjectRef::new(&pack.bucket, &pack.object_key);
        let mut entry = PackAuditEntry {
            pack_id: pack.pack_id,
            primary_present: false,
            primary_size_matches: false,
            capsule_present: false,
            replicas_available: 0,
            recoverable_from_replica: false,
            affected_files: affected.remove(&pack.pack_id).unwrap_or_default(),
            errors: Vec::new(),
        };
        match storage.head(&object).await {
            Ok(head) => {
                entry.primary_present = true;
                entry.primary_size_matches =
                    pack.pack_file_size.is_none_or(|size| head.size == size);
                if !entry.primary_size_matches {
                    entry
                        .errors
                        .push("primary object size differs from the catalog".into());
                }
            }
            Err(error) if is_not_found(&error) => {
                entry.errors.push("primary object is missing".into())
            }
            Err(error) => entry
                .errors
                .push(format!("primary metadata check failed: {error}")),
        }
        for replica in catalog.list_replicas(pack.pack_id)? {
            let replica_object = ObjectRef::new(&replica.bucket, &replica.object_key);
            match storage.head(&replica_object).await {
                Ok(head)
                    if replica.status == crate::catalog::PackState::Verified
                        && pack.pack_file_size.is_none_or(|size| head.size == size) =>
                {
                    entry.replicas_available += 1;
                }
                Ok(_) => entry
                    .errors
                    .push("replica size or verification state is invalid".into()),
                Err(error) => entry.errors.push(format!("replica check failed: {error}")),
            }
        }
        entry.recoverable_from_replica = entry.replicas_available > 0;
        if let Some(capsule) = catalog.get_capsule(pack.pack_id)? {
            let capsule_object = ObjectRef::new(capsule.bucket, capsule.object_key);
            match storage.get_bytes(&capsule_object, MAX_REMOTE_OBJECT).await {
                Ok(bytes) => {
                    let checksum: [u8; 32] = Sha256::digest(&bytes).into();
                    match open_capsule(&bytes, keys) {
                        Ok(opened)
                            if opened.pack_id == pack.pack_id && checksum == capsule.checksum =>
                        {
                            entry.capsule_present = true;
                        }
                        Ok(_) => entry
                            .errors
                            .push("capsule identity or checksum mismatch".into()),
                        Err(error) => entry
                            .errors
                            .push(format!("capsule authentication failed: {error}")),
                    }
                }
                Err(error) => entry.errors.push(format!("capsule check failed: {error}")),
            }
        } else {
            entry
                .errors
                .push("recovery capsule is not cataloged".into());
        }
        let primary_usable = entry.primary_present && entry.primary_size_matches;
        if !primary_usable && !entry.recoverable_from_replica {
            report.unrecoverable_packs += 1;
        } else if primary_usable && entry.capsule_present && entry.errors.is_empty() {
            report.healthy_packs += 1;
        } else {
            report.degraded_packs += 1;
        }
        report.packs_checked += 1;
        report.packs.push(entry);
    }
    Ok(report)
}
