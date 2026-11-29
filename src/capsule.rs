//! Independently encrypted, compressed per-pack recovery capsules.

use crate::catalog::NamespaceEntry;
use crate::crypto::{NONCE_LEN, open, random_nonce, seal};
use crate::keys::Keyring;
use crate::model::{CAPSULE_FORMAT_VERSION, ProtectionMode, StorageClass};
use crate::pack::PackIndex;
use crate::storage::ObjectRef;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use uuid::Uuid;

const MAGIC: &[u8; 8] = b"GPKCAP1\0";
const HEADER_LEN: usize = 8 + 2 + 1 + 1 + 16 + 16 + 16 + 8 + 8 + NONCE_LEN;
const MAX_PLAINTEXT_BYTES: usize = 64 * 1024 * 1024;
const MAX_ALIASES: usize = 1_000_000;
const AAD_DOMAIN: &[u8] = b"glacierpack/v1/capsule";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapsuleCompression {
    None,
    Zstd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapsuleReplica {
    pub object: ObjectRef,
    pub storage_class: StorageClass,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapsuleSpec {
    pub capsule_id: Uuid,
    pub object: ObjectRef,
    pub storage_class: StorageClass,
    pub protection_mode: ProtectionMode,
    pub pack_file_size: u64,
    pub pack_checksum: [u8; 32],
    pub aliases: Vec<NamespaceEntry>,
    pub replicas: Vec<CapsuleReplica>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackCapsule {
    pub format_version: u16,
    pub capsule_id: Uuid,
    pub pack_id: Uuid,
    pub vault_id: Uuid,
    pub created_unix: i64,
    pub object: ObjectRef,
    pub storage_class: StorageClass,
    pub protection_mode: ProtectionMode,
    pub pack_file_size: u64,
    pub pack_checksum: [u8; 32],
    pub total_plaintext_bytes: u64,
    pub total_compressed_bytes: u64,
    pub total_encrypted_bytes: u64,
    pub records: Vec<crate::pack::PackRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xl_manifest: Option<crate::pack::XlPackManifest>,
    pub aliases: Vec<NamespaceEntry>,
    pub replicas: Vec<CapsuleReplica>,
}

#[derive(Debug, Clone)]
pub struct SealedCapsule {
    pub capsule_id: Uuid,
    pub bytes: Vec<u8>,
    pub checksum: [u8; 32],
    pub compression: CapsuleCompression,
    pub plaintext_size: u64,
}

impl PackCapsule {
    pub fn validate(&self, keys: &Keyring) -> Result<()> {
        if self.format_version != CAPSULE_FORMAT_VERSION {
            return Err(Error::Unsupported(format!(
                "capsule format version {}",
                self.format_version
            )));
        }
        if self.vault_id != keys.vault_id() {
            return Err(Error::Authentication);
        }
        self.object.validate()?;
        if self.aliases.len() > MAX_ALIASES {
            return Err(Error::InvalidPack("too many capsule aliases".into()));
        }
        let content_ids: BTreeSet<Uuid> = self.records.iter().map(|r| r.content_id).collect();
        if content_ids.len() != self.records.len() {
            return Err(Error::Integrity(
                "a physical content is duplicated within one capsule".into(),
            ));
        }
        let mut records = self.records.clone();
        records.sort_by_key(|record| record.record_offset);
        let mut previous_end = None;
        let mut plaintext = 0_u64;
        let mut compressed = 0_u64;
        let mut encrypted = 0_u64;
        for record in &records {
            if record.record_length == 0 {
                return Err(Error::Integrity("zero-length record in capsule".into()));
            }
            if previous_end.is_some_and(|end| record.record_offset < end) {
                return Err(Error::Integrity("overlapping records in capsule".into()));
            }
            previous_end = Some(
                record
                    .record_offset
                    .checked_add(record.record_length)
                    .ok_or_else(|| Error::Integrity("capsule record range overflow".into()))?,
            );
            plaintext = plaintext
                .checked_add(record.original_size)
                .ok_or_else(|| Error::Integrity("capsule plaintext size overflow".into()))?;
            compressed = compressed
                .checked_add(record.compressed_size)
                .ok_or_else(|| Error::Integrity("capsule compressed size overflow".into()))?;
            let framing = crate::pack::GPK_RECORD_HEADER_LEN as u64;
            let payload = record
                .record_length
                .checked_sub(framing)
                .ok_or_else(|| Error::Integrity("invalid capsule record length".into()))?;
            encrypted = encrypted
                .checked_add(payload)
                .ok_or_else(|| Error::Integrity("capsule encrypted size overflow".into()))?;
        }
        for alias in &self.aliases {
            crate::catalog::validate_logical_path(&alias.path)?;
            if let Some(content_id) = alias.content_id
                && !content_ids.contains(&content_id)
            {
                return Err(Error::Integrity(
                    "capsule alias references content outside its pack".into(),
                ));
            }
        }
        for replica in &self.replicas {
            replica.object.validate()?;
        }
        if self.total_plaintext_bytes != plaintext
            || self.total_compressed_bytes != compressed
            || self.total_encrypted_bytes > encrypted
        {
            return Err(Error::Integrity(
                "capsule aggregate sizes are inconsistent".into(),
            ));
        }
        if let Some(manifest) = &self.xl_manifest {
            if self.records.len() != 1 || manifest.current()?.pack_id != self.pack_id {
                return Err(Error::Integrity("capsule XL identity mismatch".into()));
            }
            manifest.validate_record(&self.records[0])?;
        }
        Ok(())
    }
}

fn aad(vault_id: Uuid, pack_id: Uuid, capsule_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN.len() + 50);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(pack_id.as_bytes());
    aad.extend_from_slice(capsule_id.as_bytes());
    aad.extend_from_slice(&CAPSULE_FORMAT_VERSION.to_le_bytes());
    aad
}

pub fn seal_capsule(
    index: &PackIndex,
    spec: &CapsuleSpec,
    keys: &Keyring,
    compression_level: i32,
) -> Result<SealedCapsule> {
    if index.vault_id != keys.vault_id() {
        return Err(Error::Authentication);
    }
    if !(-7..=22).contains(&compression_level) {
        return Err(Error::Configuration(
            "invalid capsule compression level".into(),
        ));
    }
    let capsule = PackCapsule {
        format_version: CAPSULE_FORMAT_VERSION,
        capsule_id: spec.capsule_id,
        pack_id: index.pack_id,
        vault_id: index.vault_id,
        created_unix: index.created_unix,
        object: spec.object.clone(),
        storage_class: spec.storage_class,
        protection_mode: spec.protection_mode,
        pack_file_size: spec.pack_file_size,
        pack_checksum: spec.pack_checksum,
        total_plaintext_bytes: index.total_plaintext_bytes,
        total_compressed_bytes: index.total_compressed_bytes,
        total_encrypted_bytes: index.total_encrypted_bytes,
        records: index.records.clone(),
        xl_manifest: index.xl_manifest.clone(),
        aliases: spec.aliases.clone(),
        replicas: spec.replicas.clone(),
    };
    capsule.validate(keys)?;
    let plaintext = serde_json::to_vec(&capsule)?;
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(Error::InvalidPack("capsule plaintext is too large".into()));
    }
    let compressed = zstd::bulk::compress(&plaintext, compression_level)
        .map_err(|error| Error::Other(error.into()))?;
    let (compression, payload) = if compressed.len() < plaintext.len() {
        (CapsuleCompression::Zstd, compressed)
    } else {
        (CapsuleCompression::None, plaintext.clone())
    };
    let nonce = random_nonce();
    let aad = aad(index.vault_id, index.pack_id, spec.capsule_id);
    let ciphertext = seal(&keys.capsule_key(spec.capsule_id), &nonce, &aad, &payload)?;
    let mut bytes = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&CAPSULE_FORMAT_VERSION.to_le_bytes());
    bytes.push(match compression {
        CapsuleCompression::None => 0,
        CapsuleCompression::Zstd => 1,
    });
    bytes.push(0);
    bytes.extend_from_slice(spec.capsule_id.as_bytes());
    bytes.extend_from_slice(index.pack_id.as_bytes());
    bytes.extend_from_slice(index.vault_id.as_bytes());
    bytes.extend_from_slice(&(plaintext.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ciphertext);
    let checksum = Sha256::digest(&bytes).into();
    Ok(SealedCapsule {
        capsule_id: spec.capsule_id,
        bytes,
        checksum,
        compression,
        plaintext_size: plaintext.len() as u64,
    })
}

pub fn open_capsule(bytes: &[u8], keys: &Keyring) -> Result<PackCapsule> {
    if bytes.len() < HEADER_LEN + 16 || &bytes[..8] != MAGIC {
        return Err(Error::InvalidPack("invalid capsule header".into()));
    }
    let version = u16::from_le_bytes(
        bytes[8..10]
            .try_into()
            .map_err(|_| Error::InvalidPack("truncated capsule version".into()))?,
    );
    if version != CAPSULE_FORMAT_VERSION || bytes[11] != 0 {
        return Err(Error::Unsupported(format!(
            "capsule format version {version}"
        )));
    }
    let compression = match bytes[10] {
        0 => CapsuleCompression::None,
        1 => CapsuleCompression::Zstd,
        other => {
            return Err(Error::Unsupported(format!(
                "capsule compression algorithm {other}"
            )));
        }
    };
    let capsule_id = uuid_at(bytes, 12)?;
    let pack_id = uuid_at(bytes, 28)?;
    let vault_id = uuid_at(bytes, 44)?;
    if vault_id != keys.vault_id() {
        return Err(Error::Authentication);
    }
    let plaintext_size = u64_at(bytes, 60)?;
    let payload_size = u64_at(bytes, 68)?;
    if plaintext_size > MAX_PLAINTEXT_BYTES as u64
        || payload_size > MAX_PLAINTEXT_BYTES as u64
        || payload_size == 0
    {
        return Err(Error::InvalidPack("capsule size limit exceeded".into()));
    }
    let nonce: [u8; NONCE_LEN] = bytes[76..76 + NONCE_LEN]
        .try_into()
        .map_err(|_| Error::InvalidPack("truncated capsule nonce".into()))?;
    let ciphertext = &bytes[HEADER_LEN..];
    let expected_payload = usize::try_from(payload_size)
        .map_err(|_| Error::InvalidPack("capsule size does not fit this platform".into()))?;
    if ciphertext.len() != expected_payload + 16 {
        return Err(Error::InvalidPack("capsule payload length mismatch".into()));
    }
    let aad = aad(vault_id, pack_id, capsule_id);
    let payload = open(&keys.capsule_key(capsule_id), &nonce, &aad, ciphertext)?;
    let plaintext = match compression {
        CapsuleCompression::None => payload.to_vec(),
        CapsuleCompression::Zstd => zstd::bulk::decompress(&payload, plaintext_size as usize)
            .map_err(|_| Error::Integrity("capsule decompression failed".into()))?,
    };
    if plaintext.len() as u64 != plaintext_size {
        return Err(Error::Integrity("capsule plaintext length mismatch".into()));
    }
    let capsule: PackCapsule = serde_json::from_slice(&plaintext)?;
    if capsule.capsule_id != capsule_id
        || capsule.pack_id != pack_id
        || capsule.vault_id != vault_id
        || capsule.format_version != version
    {
        return Err(Error::Integrity("capsule identity mismatch".into()));
    }
    capsule.validate(keys)?;
    Ok(capsule)
}

fn uuid_at(bytes: &[u8], offset: usize) -> Result<Uuid> {
    let value: [u8; 16] = bytes
        .get(offset..offset + 16)
        .ok_or_else(|| Error::InvalidPack("truncated capsule UUID".into()))?
        .try_into()
        .map_err(|_| Error::InvalidPack("invalid capsule UUID".into()))?;
    Ok(Uuid::from_bytes(value))
}

fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or_else(|| Error::InvalidPack("truncated capsule length".into()))?
            .try_into()
            .map_err(|_| Error::InvalidPack("invalid capsule length".into()))?,
    ))
}
