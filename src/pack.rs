use crate::crypto::{
    AUTH_TAG_LEN, NONCE_LEN, copy_and_hash, frame_aad, frame_nonce, hash_reader, open,
    random_nonce, seal,
};
use crate::keys::Keyring;
use crate::model::{CompressionAlgorithm, EncryptionAlgorithm, FileMetadata, GPK_FORMAT_VERSION};
use crate::{Error, Result};
use crc32fast::Hasher as Crc32;
use rusqlite::{Connection, params};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::{Builder as TempBuilder, NamedTempFile};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const GPK_MAGIC: [u8; 8] = *b"GPKv1\r\n\x1a";
pub const GPK_HEADER_LEN: usize = 96;
pub const GPK_RECORD_HEADER_LEN: usize = 224;
pub const GPK_FOOTER_LEN: usize = 256;
pub const GPK_FOOTER_MAGIC: [u8; 8] = *b"GPKEND\r\n";
pub const DEFAULT_FRAME_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct PackBuildInput {
    pub source_path: PathBuf,
    pub content_id: Uuid,
    pub plaintext_sha256: [u8; 32],
    pub original_size: u64,
    pub metadata: FileMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRecord {
    pub record_id: Uuid,
    pub content_id: Uuid,
    pub plaintext_sha256: [u8; 32],
    pub original_size: u64,
    pub compressed_size: u64,
    pub record_offset: u64,
    pub record_length: u64,
    pub compression_algorithm: CompressionAlgorithm,
    pub encryption_algorithm: EncryptionAlgorithm,
    pub key_reference: String,
    #[serde(default)]
    pub dictionary_record_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackIndex {
    pub pack_id: Uuid,
    pub vault_id: Uuid,
    pub created_unix: i64,
    pub records: Vec<PackRecord>,
    pub total_plaintext_bytes: u64,
    pub total_compressed_bytes: u64,
    pub total_encrypted_bytes: u64,
    pub pack_checksum: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct BuiltPack {
    pub path: PathBuf,
    pub index: PackIndex,
    pub file_size: u64,
    /// SHA-256 of every pack byte before the fixed footer.
    pub full_pack_checksum: [u8; 32],
}

const INDEX_AAD: &[u8] = b"glacierpack/v1/pack-index";
const METADATA_AAD_PREFIX: &[u8] = b"glacierpack/v1/record-metadata";
const MAX_INDEX_PLAINTEXT: usize = 64 * 1024 * 1024;
const MAX_METADATA_PLAINTEXT: usize = 16 * 1024 * 1024;
const MAX_DATABASE_CIPHERTEXT: usize = 256 * 1024 * 1024;
const MAX_RECORDS: usize = 1_000_000;
const MAX_FRAME_SIZE: usize = 64 * 1024 * 1024;
const MAX_IN_MEMORY_RECORD: u64 = 512 * 1024 * 1024;
const ENCRYPTION_VERSION: u16 = 1;
const STREAM_BUFFER_SIZE: usize = 128 * 1024;
const DICTIONARY_BYTES: usize = 64 * 1024;
const MIN_DICTIONARY_INPUT: u64 = 4096;

#[derive(Debug)]
struct RecordHeader {
    record_id: Uuid,
    content_id: Uuid,
    plaintext_sha256: [u8; 32],
    compressed_sha256: [u8; 32],
    original_size: u64,
    compressed_size: u64,
    encrypted_len: u64,
    metadata_len: u64,
    frame_size: u32,
    frame_count: u32,
    content_nonce: [u8; NONCE_LEN],
    metadata_nonce: [u8; NONCE_LEN],
    compression: CompressionAlgorithm,
    encryption: EncryptionAlgorithm,
    key_version: u32,
    dictionary_record_id: Option<Uuid>,
}

impl RecordHeader {
    fn encode(&self) -> Result<[u8; GPK_RECORD_HEADER_LEN]> {
        let mut bytes = [0_u8; GPK_RECORD_HEADER_LEN];
        bytes[0..16].copy_from_slice(self.record_id.as_bytes());
        bytes[16..32].copy_from_slice(self.content_id.as_bytes());
        bytes[32..64].copy_from_slice(&self.plaintext_sha256);
        bytes[64..96].copy_from_slice(&self.compressed_sha256);
        put_u64(&mut bytes, 96, self.original_size)?;
        put_u64(&mut bytes, 104, self.compressed_size)?;
        put_u64(&mut bytes, 112, self.encrypted_len)?;
        put_u64(&mut bytes, 120, self.metadata_len)?;
        put_u32(&mut bytes, 128, self.frame_size)?;
        put_u32(&mut bytes, 132, self.frame_count)?;
        bytes[136..160].copy_from_slice(&self.content_nonce);
        bytes[160..184].copy_from_slice(&self.metadata_nonce);
        bytes[184] = compression_code(self.compression);
        bytes[185] = encryption_code(self.encryption);
        put_u16(&mut bytes, 186, GPK_FORMAT_VERSION)?;
        put_u32(&mut bytes, 188, self.key_version)?;
        if let Some(dictionary_id) = self.dictionary_record_id {
            bytes[192..208].copy_from_slice(dictionary_id.as_bytes());
        }
        let mut checksum = Crc32::new();
        checksum.update(&bytes[..220]);
        put_u32(&mut bytes, 220, checksum.finalize())?;
        Ok(bytes)
    }

    fn decode(bytes: &[u8; GPK_RECORD_HEADER_LEN]) -> Result<Self> {
        let mut checksum = Crc32::new();
        checksum.update(&bytes[..220]);
        if checksum.finalize() != get_u32(bytes, 220)? {
            return Err(invalid("record header CRC-32 mismatch"));
        }
        if get_u16(bytes, 186)? != GPK_FORMAT_VERSION {
            return Err(Error::Unsupported("record format version".into()));
        }
        let compression = match bytes[184] {
            0 => CompressionAlgorithm::None,
            1 => CompressionAlgorithm::Zstd,
            2 => CompressionAlgorithm::ZstdDictionary,
            other => return Err(Error::Unsupported(format!("compression algorithm {other}"))),
        };
        if bytes[208..220].iter().any(|byte| *byte != 0) {
            return Err(invalid("record header reserved bytes are nonzero"));
        }
        let dictionary_record_id = if bytes[192..208].iter().all(|byte| *byte == 0) {
            None
        } else {
            Some(Uuid::from_bytes(
                bytes[192..208]
                    .try_into()
                    .map_err(|_| invalid("record dictionary UUID"))?,
            ))
        };
        if (compression == CompressionAlgorithm::ZstdDictionary) != dictionary_record_id.is_some() {
            return Err(invalid(
                "record dictionary reference and compression mode disagree",
            ));
        }
        let encryption = match bytes[185] {
            0 => EncryptionAlgorithm::XChaCha20Poly1305,
            other => return Err(Error::Unsupported(format!("encryption algorithm {other}"))),
        };
        let frame_size = get_u32(bytes, 132 - 4)?;
        let frame_count = get_u32(bytes, 132)?;
        validate_frame_size(frame_size as usize)?;
        if frame_count == 0 {
            return Err(invalid("record has no authenticated final frame"));
        }
        let original_size = get_u64(bytes, 96)?;
        let compressed_size = get_u64(bytes, 104)?;
        let encrypted_len = get_u64(bytes, 112)?;
        let metadata_len = get_u64(bytes, 120)?;
        if metadata_len < AUTH_TAG_LEN as u64
            || metadata_len > (MAX_METADATA_PLAINTEXT + AUTH_TAG_LEN) as u64
        {
            return Err(invalid(
                "metadata envelope length is outside supported bounds",
            ));
        }
        let expected_encrypted = (compressed_size as usize)
            .checked_add(
                (frame_count as usize)
                    .checked_mul(AUTH_TAG_LEN)
                    .ok_or_else(|| invalid("frame count overflow"))?,
            )
            .ok_or_else(|| invalid("encrypted record length overflow"))?
            as u64;
        if encrypted_len != expected_encrypted {
            return Err(invalid("encrypted length does not match frame geometry"));
        }
        let maximum_compressed = if original_size == 0 {
            0
        } else {
            (frame_count as u64)
                .checked_sub(1)
                .and_then(|n| n.checked_mul(u64::from(frame_size)))
                .and_then(|n| n.checked_add(u64::from(frame_size)))
                .ok_or_else(|| invalid("compressed size overflow"))?
        };
        let minimum_compressed = if original_size == 0 {
            0
        } else {
            (frame_count as u64 - 1).saturating_mul(u64::from(frame_size)) + 1
        };
        if compressed_size < minimum_compressed || compressed_size > maximum_compressed {
            return Err(invalid("compressed size does not match frame geometry"));
        }
        if original_size == 0 && (frame_count != 1 || compressed_size != 0) {
            return Err(invalid("empty record must have one zero-length frame"));
        }
        let mut plaintext_sha256 = [0_u8; 32];
        plaintext_sha256.copy_from_slice(&bytes[32..64]);
        let mut compressed_sha256 = [0_u8; 32];
        compressed_sha256.copy_from_slice(&bytes[64..96]);
        let mut content_nonce = [0_u8; NONCE_LEN];
        content_nonce.copy_from_slice(&bytes[136..160]);
        let mut metadata_nonce = [0_u8; NONCE_LEN];
        metadata_nonce.copy_from_slice(&bytes[160..184]);
        Ok(Self {
            record_id: Uuid::from_bytes(
                bytes[0..16]
                    .try_into()
                    .map_err(|_| invalid("record UUID"))?,
            ),
            content_id: Uuid::from_bytes(
                bytes[16..32]
                    .try_into()
                    .map_err(|_| invalid("content UUID"))?,
            ),
            plaintext_sha256,
            compressed_sha256,
            original_size,
            compressed_size,
            encrypted_len,
            metadata_len,
            frame_size,
            frame_count,
            content_nonce,
            metadata_nonce,
            compression,
            encryption,
            key_version: get_u32(bytes, 188)?,
            dictionary_record_id,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Footer {
    index_offset: u64,
    index_length: u64,
    database_offset: u64,
    database_length: u64,
    index_sha256: [u8; 32],
    database_sha256: [u8; 32],
    pack_checksum: [u8; 32],
    record_count: u64,
}

impl Footer {
    fn encode(&self) -> Result<[u8; GPK_FOOTER_LEN]> {
        let mut bytes = [0_u8; GPK_FOOTER_LEN];
        bytes[..8].copy_from_slice(&GPK_FOOTER_MAGIC);
        put_u16(&mut bytes, 8, GPK_FORMAT_VERSION)?;
        put_u16(&mut bytes, 10, GPK_FOOTER_LEN as u16)?;
        put_u64(&mut bytes, 16, self.index_offset)?;
        put_u64(&mut bytes, 24, self.index_length)?;
        put_u64(&mut bytes, 32, self.database_offset)?;
        put_u64(&mut bytes, 40, self.database_length)?;
        bytes[48..80].copy_from_slice(&self.index_sha256);
        bytes[80..112].copy_from_slice(&self.database_sha256);
        bytes[112..144].copy_from_slice(&self.pack_checksum);
        put_u64(&mut bytes, 144, self.record_count)?;
        let mut checksum = Crc32::new();
        checksum.update(&bytes[..252]);
        put_u32(&mut bytes, 252, checksum.finalize())?;
        Ok(bytes)
    }

    fn decode(bytes: &[u8; GPK_FOOTER_LEN]) -> Result<Self> {
        if bytes[..8] != GPK_FOOTER_MAGIC {
            return Err(invalid("pack footer magic mismatch"));
        }
        if get_u16(bytes, 8)? != GPK_FORMAT_VERSION
            || get_u16(bytes, 10)? as usize != GPK_FOOTER_LEN
        {
            return Err(Error::Unsupported("pack footer version or length".into()));
        }
        let mut checksum = Crc32::new();
        checksum.update(&bytes[..252]);
        if checksum.finalize() != get_u32(bytes, 252)? {
            return Err(invalid("pack footer CRC-32 mismatch"));
        }
        let mut index_sha256 = [0_u8; 32];
        index_sha256.copy_from_slice(&bytes[48..80]);
        let mut database_sha256 = [0_u8; 32];
        database_sha256.copy_from_slice(&bytes[80..112]);
        let mut pack_checksum = [0_u8; 32];
        pack_checksum.copy_from_slice(&bytes[112..144]);
        Ok(Self {
            index_offset: get_u64(bytes, 16)?,
            index_length: get_u64(bytes, 24)?,
            database_offset: get_u64(bytes, 32)?,
            database_length: get_u64(bytes, 40)?,
            index_sha256,
            database_sha256,
            pack_checksum,
            record_count: get_u64(bytes, 144)?,
        })
    }
}

struct PackHeader {
    pack_id: Uuid,
    vault_id: Uuid,
    created_unix: i64,
    record_count: u64,
    records_length: u64,
}

impl PackHeader {
    fn encode(&self) -> Result<[u8; GPK_HEADER_LEN]> {
        let mut bytes = [0_u8; GPK_HEADER_LEN];
        bytes[..8].copy_from_slice(&GPK_MAGIC);
        put_u16(&mut bytes, 8, GPK_FORMAT_VERSION)?;
        put_u16(&mut bytes, 10, GPK_HEADER_LEN as u16)?;
        bytes[16..32].copy_from_slice(self.pack_id.as_bytes());
        bytes[32..48].copy_from_slice(self.vault_id.as_bytes());
        put_i64(&mut bytes, 48, self.created_unix)?;
        put_u16(&mut bytes, 56, ENCRYPTION_VERSION)?;
        put_u64(&mut bytes, 64, self.record_count)?;
        put_u64(&mut bytes, 72, self.records_length)?;
        let mut checksum = Crc32::new();
        checksum.update(&bytes[..92]);
        put_u32(&mut bytes, 92, checksum.finalize())?;
        Ok(bytes)
    }

    fn decode(bytes: &[u8; GPK_HEADER_LEN]) -> Result<Self> {
        if bytes[..8] != GPK_MAGIC {
            return Err(invalid("pack header magic mismatch"));
        }
        if get_u16(bytes, 8)? != GPK_FORMAT_VERSION
            || get_u16(bytes, 10)? as usize != GPK_HEADER_LEN
        {
            return Err(Error::Unsupported("pack header version or length".into()));
        }
        if get_u16(bytes, 56)? != ENCRYPTION_VERSION {
            return Err(Error::Unsupported("pack encryption version".into()));
        }
        let mut checksum = Crc32::new();
        checksum.update(&bytes[..92]);
        if checksum.finalize() != get_u32(bytes, 92)? {
            return Err(invalid("pack header CRC-32 mismatch"));
        }
        let record_count = get_u64(bytes, 64)?;
        if record_count > MAX_RECORDS as u64 {
            return Err(invalid("record count exceeds supported limit"));
        }
        Ok(Self {
            pack_id: Uuid::from_bytes(bytes[16..32].try_into().map_err(|_| invalid("pack UUID"))?),
            vault_id: Uuid::from_bytes(
                bytes[32..48]
                    .try_into()
                    .map_err(|_| invalid("vault UUID"))?,
            ),
            created_unix: get_i64(bytes, 48)?,
            record_count,
            records_length: get_u64(bytes, 72)?,
        })
    }
}

struct PackLayout {
    header: PackHeader,
    footer: Footer,
}

fn invalid(message: impl Into<String>) -> Error {
    Error::InvalidPack(message.into())
}

fn compression_code(value: CompressionAlgorithm) -> u8 {
    match value {
        CompressionAlgorithm::None => 0,
        CompressionAlgorithm::Zstd => 1,
        CompressionAlgorithm::ZstdDictionary => 2,
    }
}

fn encryption_code(value: EncryptionAlgorithm) -> u8 {
    match value {
        EncryptionAlgorithm::XChaCha20Poly1305 => 0,
    }
}

fn compression_name(value: CompressionAlgorithm) -> &'static str {
    match value {
        CompressionAlgorithm::None => "none",
        CompressionAlgorithm::Zstd => "zstd",
        CompressionAlgorithm::ZstdDictionary => "zstd-dictionary",
    }
}

fn encryption_name(value: EncryptionAlgorithm) -> &'static str {
    match value {
        EncryptionAlgorithm::XChaCha20Poly1305 => "xchacha20-poly1305",
    }
}

fn validate_frame_size(frame_size: usize) -> Result<()> {
    if frame_size == 0
        || frame_size > MAX_FRAME_SIZE
        || frame_size > u32::MAX as usize - AUTH_TAG_LEN
    {
        return Err(Error::Configuration(
            "frame size is outside supported bounds".into(),
        ));
    }
    Ok(())
}

fn key_reference_for(record_id: Uuid) -> String {
    format!("glacierpack/v1/record/{record_id}")
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs() as i64)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn metadata_aad(header_bytes: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(METADATA_AAD_PREFIX.len() + header_bytes.len());
    aad.extend_from_slice(METADATA_AAD_PREFIX);
    aad.extend_from_slice(header_bytes);
    aad
}

fn bin_encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    bincode::serde::encode_to_vec(value, bincode::config::standard())
        .map_err(|e| Error::Other(anyhow::anyhow!("encoding pack structure failed: {e}")))
}

fn bin_decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let (value, consumed) =
        bincode::serde::decode_from_slice::<T, _>(bytes, bincode::config::standard())
            .map_err(|e| Error::Other(anyhow::anyhow!("decoding pack structure failed: {e}")))?;
    if consumed != bytes.len() {
        return Err(invalid("trailing bytes after decoded structure"));
    }
    Ok(value)
}

fn read_at<const N: usize>(file: &mut File, offset: u64) -> Result<[u8; N]> {
    let mut buffer = [0_u8; N];
    file.seek(SeekFrom::Start(offset))
        .map_err(Error::IoDirect)?;
    file.read_exact(&mut buffer).map_err(Error::IoDirect)?;
    Ok(buffer)
}

fn read_vec_at(file: &mut File, offset: u64, length: usize) -> Result<Vec<u8>> {
    let mut buffer = vec![0_u8; length];
    file.seek(SeekFrom::Start(offset))
        .map_err(Error::IoDirect)?;
    file.read_exact(&mut buffer).map_err(Error::IoDirect)?;
    Ok(buffer)
}

fn hash_range(file: &mut File, offset: u64, length: u64) -> Result<[u8; 32]> {
    file.seek(SeekFrom::Start(offset))
        .map_err(Error::IoDirect)?;
    let mut remaining = length;
    let mut buffer = vec![0_u8; STREAM_BUFFER_SIZE];
    let mut hasher = Sha256::new();
    while remaining > 0 {
        let chunk = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..chunk])
            .map_err(Error::IoDirect)?;
        hasher.update(&buffer[..chunk]);
        remaining -= chunk as u64;
    }
    Ok(hasher.finalize().into())
}

fn hash_file(file: &mut NamedTempFile) -> Result<[u8; 32]> {
    file.as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(Error::IoDirect)?;
    let (digest, _) = hash_reader(file.as_file_mut()).map_err(Error::IoDirect)?;
    Ok(digest)
}

fn copy_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    hasher: &mut Sha256,
) -> Result<()> {
    let mut buffer = vec![0_u8; STREAM_BUFFER_SIZE];
    loop {
        let count = reader.read(&mut buffer).map_err(Error::IoDirect)?;
        if count == 0 {
            break;
        }
        writer
            .write_all(&buffer[..count])
            .map_err(Error::IoDirect)?;
        hasher.update(&buffer[..count]);
    }
    Ok(())
}

fn decompress_into<R: Read, W: Write>(
    reader: R,
    writer: &mut W,
    algorithm: CompressionAlgorithm,
    maximum_output: u64,
    dictionary: Option<&[u8]>,
) -> Result<()> {
    struct LimitedWriter<'a, W: Write> {
        inner: &'a mut W,
        remaining: u64,
    }
    impl<W: Write> Write for LimitedWriter<'_, W> {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            if buffer.len() as u64 > self.remaining {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "decompressed record exceeds its declared original size",
                ));
            }
            let written = self.inner.write(buffer)?;
            self.remaining -= written as u64;
            Ok(written)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }
    let mut writer = LimitedWriter {
        inner: writer,
        remaining: maximum_output,
    };
    match algorithm {
        CompressionAlgorithm::None => {
            let mut reader = reader;
            std::io::copy(&mut reader, &mut writer).map_err(Error::IoDirect)?;
        }
        CompressionAlgorithm::Zstd => {
            zstd::stream::copy_decode(reader, &mut writer).map_err(Error::IoDirect)?;
        }
        CompressionAlgorithm::ZstdDictionary => {
            let dictionary = dictionary.ok_or_else(|| {
                Error::Integrity("record requires its same-pack plaintext dictionary".into())
            })?;
            let mut decoder = zstd::stream::read::Decoder::with_dictionary(
                std::io::BufReader::new(reader),
                dictionary,
            )
            .map_err(Error::IoDirect)?;
            std::io::copy(&mut decoder, &mut writer).map_err(Error::IoDirect)?;
        }
    }
    Ok(())
}

struct HashingWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: Sha256,
    written: u64,
}

impl<'a, W: Write> HashingWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(self) -> ([u8; 32], u64) {
        (self.hasher.finalize().into(), self.written)
    }
}

impl<W: Write> Write for HashingWriter<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let count = self.inner.write(buffer)?;
        self.hasher.update(&buffer[..count]);
        self.written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct PreparedPayload {
    spool: NamedTempFile,
    size: u64,
    sha256: [u8; 32],
    algorithm: CompressionAlgorithm,
    dictionary_record_id: Option<Uuid>,
}

#[allow(clippy::too_many_arguments)]
fn write_record_body(
    out: &mut File,
    hasher: &mut Sha256,
    payload: &mut NamedTempFile,
    payload_size: u64,
    header_bytes: &[u8; GPK_RECORD_HEADER_LEN],
    header: &RecordHeader,
    key: &[u8; 32],
    frame_size: usize,
    metadata: &[u8],
) -> Result<()> {
    out.write_all(header_bytes).map_err(Error::IoDirect)?;
    hasher.update(header_bytes);
    let metadata_ciphertext = seal(
        key,
        &header.metadata_nonce,
        &metadata_aad(header_bytes),
        metadata,
    )?;
    out.write_all(&metadata_ciphertext)
        .map_err(Error::IoDirect)?;
    hasher.update(&metadata_ciphertext);
    payload
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(Error::IoDirect)?;
    let mut buffer = vec![0_u8; frame_size];
    let mut remaining = payload_size;
    let mut index = 0_u32;
    loop {
        let plaintext_len = remaining.min(frame_size as u64) as usize;
        payload
            .as_file_mut()
            .read_exact(&mut buffer[..plaintext_len])
            .map_err(Error::IoDirect)?;
        remaining -= plaintext_len as u64;
        let last = index + 1 == header.frame_count;
        let nonce = frame_nonce(&header.content_nonce, index);
        let aad = frame_aad(header_bytes, index, plaintext_len as u32, last);
        let ciphertext = seal(key, &nonce, &aad, &buffer[..plaintext_len])?;
        out.write_all(&ciphertext).map_err(Error::IoDirect)?;
        hasher.update(&ciphertext);
        index += 1;
        if last {
            break;
        }
    }
    Ok(())
}

fn prepare_payload(
    input: &PackBuildInput,
    compression_level: i32,
    dir: &Path,
    dictionary: Option<(Uuid, &[u8])>,
) -> Result<PreparedPayload> {
    let mut raw = TempBuilder::new()
        .prefix("gpk-raw")
        .tempfile_in(dir)
        .map_err(Error::IoDirect)?;
    let mut source =
        File::open(&input.source_path).map_err(|e| Error::io(&input.source_path, e))?;
    let (raw_sha, raw_size) = {
        let mut sink = raw.as_file_mut();
        copy_and_hash(&mut source, &mut sink).map_err(|e| Error::io(&input.source_path, e))?
    };
    if raw_sha != input.plaintext_sha256 {
        return Err(Error::Integrity(format!(
            "source file {} does not match its declared plaintext SHA-256",
            input.source_path.display()
        )));
    }
    if raw_size != input.original_size {
        return Err(Error::Integrity(format!(
            "source file {} does not match its declared size",
            input.source_path.display()
        )));
    }
    raw.as_file_mut().sync_all().map_err(Error::IoDirect)?;

    let mut best = PreparedPayload {
        spool: raw,
        size: raw_size,
        sha256: input.plaintext_sha256,
        algorithm: CompressionAlgorithm::None,
        dictionary_record_id: None,
    };
    if compression_level > 0 && input.original_size > 0 {
        let mut compressed = TempBuilder::new()
            .prefix("gpk-zstd")
            .tempfile_in(dir)
            .map_err(Error::IoDirect)?;
        best.spool
            .as_file_mut()
            .seek(SeekFrom::Start(0))
            .map_err(Error::IoDirect)?;
        zstd::stream::copy_encode(
            best.spool.as_file_mut(),
            compressed.as_file_mut(),
            compression_level,
        )
        .map_err(Error::IoDirect)?;
        compressed
            .as_file_mut()
            .sync_all()
            .map_err(Error::IoDirect)?;
        let size = compressed
            .as_file()
            .metadata()
            .map_err(Error::IoDirect)?
            .len();
        if size < best.size {
            let digest = hash_file(&mut compressed)?;
            best = PreparedPayload {
                spool: compressed,
                size,
                sha256: digest,
                algorithm: CompressionAlgorithm::Zstd,
                dictionary_record_id: None,
            };
        }
        if let Some((dictionary_id, dictionary_bytes)) = dictionary {
            let mut compressed = TempBuilder::new()
                .prefix("gpk-zstd-dict")
                .tempfile_in(dir)
                .map_err(Error::IoDirect)?;
            let mut dictionary_input =
                File::open(&input.source_path).map_err(|e| Error::io(&input.source_path, e))?;
            let mut encoder = zstd::stream::write::Encoder::with_dictionary(
                compressed.as_file_mut(),
                compression_level,
                dictionary_bytes,
            )
            .map_err(Error::IoDirect)?;
            std::io::copy(&mut dictionary_input, &mut encoder).map_err(Error::IoDirect)?;
            encoder.finish().map_err(Error::IoDirect)?;
            compressed
                .as_file_mut()
                .sync_all()
                .map_err(Error::IoDirect)?;
            let size = compressed
                .as_file()
                .metadata()
                .map_err(Error::IoDirect)?
                .len();
            if size < best.size {
                let digest = hash_file(&mut compressed)?;
                best = PreparedPayload {
                    spool: compressed,
                    size,
                    sha256: digest,
                    algorithm: CompressionAlgorithm::ZstdDictionary,
                    dictionary_record_id: Some(dictionary_id),
                };
            }
        }
    }
    Ok(best)
}

fn read_source_dictionary(input: &PackBuildInput) -> Result<Option<Vec<u8>>> {
    if input.original_size < MIN_DICTIONARY_INPUT {
        return Ok(None);
    }
    let length = usize::try_from(input.original_size.min(DICTIONARY_BYTES as u64))
        .map_err(|_| Error::Integrity("dictionary size does not fit this platform".into()))?;
    let mut file = File::open(&input.source_path).map_err(|e| Error::io(&input.source_path, e))?;
    file.seek(SeekFrom::End(-(length as i64)))
        .map_err(|e| Error::io(&input.source_path, e))?;
    let mut dictionary = vec![0_u8; length];
    file.read_exact(&mut dictionary)
        .map_err(|e| Error::io(&input.source_path, e))?;
    Ok(Some(dictionary))
}

/// Build a new immutable pack from the supplied inputs.
///
/// The pack is assembled in a temporary file in the destination directory and
/// atomically linked into place with no-clobber semantics; `output_path` must
/// not already exist. Each source is streamed to a spool while its full SHA-256
/// and size are validated against the input description. Compressed data is
/// only used when it is strictly smaller than the raw bytes.
pub fn build_pack(
    output_path: &Path,
    inputs: &[PackBuildInput],
    keyring: &Keyring,
    compression_level: i32,
    frame_size: usize,
) -> Result<BuiltPack> {
    build_pack_with_dictionary(
        output_path,
        inputs,
        keyring,
        compression_level,
        frame_size,
        false,
    )
}

pub fn build_pack_with_dictionary(
    output_path: &Path,
    inputs: &[PackBuildInput],
    keyring: &Keyring,
    compression_level: i32,
    frame_size: usize,
    dictionary_enabled: bool,
) -> Result<BuiltPack> {
    validate_frame_size(frame_size)?;
    if !(-7..=22).contains(&compression_level) {
        return Err(Error::Configuration(
            "compression level is outside the supported range".into(),
        ));
    }
    if inputs.len() > MAX_RECORDS {
        return Err(invalid("too many records for a single pack"));
    }
    if output_path.exists() {
        return Err(Error::UnsafeOperation(format!(
            "refusing to overwrite existing pack at {}",
            output_path.display()
        )));
    }
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    fs::create_dir_all(&parent).map_err(|e| Error::io(&parent, e))?;

    let pack_id = Uuid::new_v4();
    let vault_id = keyring.vault_id();
    let created_unix = now_unix();

    let mut record_spool = TempBuilder::new()
        .prefix("gpk-records")
        .tempfile_in(&parent)
        .map_err(Error::IoDirect)?;
    let mut records_hasher = Sha256::new();
    let mut records: Vec<PackRecord> = Vec::with_capacity(inputs.len());
    let mut records_length: u64 = 0;
    let mut total_plaintext: u64 = 0;
    let mut total_compressed: u64 = 0;
    let mut total_encrypted: u64 = 0;
    let base_record_id = inputs.first().map(|_| Uuid::new_v4());
    let base_dictionary = if dictionary_enabled && inputs.len() > 1 {
        inputs
            .first()
            .map(read_source_dictionary)
            .transpose()?
            .flatten()
    } else {
        None
    };

    for (input_index, input) in inputs.iter().enumerate() {
        let record_id = if input_index == 0 {
            base_record_id.unwrap_or_else(Uuid::new_v4)
        } else {
            Uuid::new_v4()
        };
        let record_key = keyring.record_key(record_id);
        let dictionary = if input_index > 0 {
            base_record_id.zip(base_dictionary.as_deref())
        } else {
            None
        };
        let mut prepared = prepare_payload(input, compression_level, &parent, dictionary)?;
        let metadata_bytes = bin_encode(&input.metadata)?;
        if metadata_bytes.len() > MAX_METADATA_PLAINTEXT {
            return Err(invalid("file metadata exceeds the supported size"));
        }
        let metadata_len = metadata_bytes.len() as u64 + AUTH_TAG_LEN as u64;
        let frame_count_u64 = if prepared.size == 0 {
            1
        } else {
            prepared.size.div_ceil(frame_size as u64)
        };
        let frame_count = u32::try_from(frame_count_u64)
            .map_err(|_| invalid("record requires more frames than supported"))?;
        let encrypted_len = prepared
            .size
            .checked_add(
                (frame_count as u64)
                    .checked_mul(AUTH_TAG_LEN as u64)
                    .ok_or_else(|| invalid("frame encryption length overflow"))?,
            )
            .ok_or_else(|| invalid("record encryption length overflow"))?;
        let header = RecordHeader {
            record_id,
            content_id: input.content_id,
            plaintext_sha256: input.plaintext_sha256,
            compressed_sha256: prepared.sha256,
            original_size: input.original_size,
            compressed_size: prepared.size,
            encrypted_len,
            metadata_len,
            frame_size: frame_size as u32,
            frame_count,
            content_nonce: random_nonce(),
            metadata_nonce: random_nonce(),
            compression: prepared.algorithm,
            encryption: EncryptionAlgorithm::XChaCha20Poly1305,
            key_version: u32::from(ENCRYPTION_VERSION),
            dictionary_record_id: prepared.dictionary_record_id,
        };
        let header_bytes = header.encode()?;
        let record_offset = GPK_HEADER_LEN as u64 + records_length;
        let record_length = (GPK_RECORD_HEADER_LEN as u64)
            .checked_add(metadata_len)
            .and_then(|n| n.checked_add(encrypted_len))
            .ok_or_else(|| invalid("record length overflow"))?;
        write_record_body(
            record_spool.as_file_mut(),
            &mut records_hasher,
            &mut prepared.spool,
            prepared.size,
            &header_bytes,
            &header,
            &record_key,
            frame_size,
            &metadata_bytes,
        )?;
        records_length = records_length
            .checked_add(record_length)
            .ok_or_else(|| invalid("record region length overflow"))?;
        total_plaintext = total_plaintext
            .checked_add(input.original_size)
            .ok_or_else(|| invalid("plaintext total overflow"))?;
        total_compressed = total_compressed
            .checked_add(prepared.size)
            .ok_or_else(|| invalid("compressed total overflow"))?;
        total_encrypted = total_encrypted
            .checked_add(encrypted_len)
            .ok_or_else(|| invalid("encrypted total overflow"))?;
        records.push(PackRecord {
            record_id,
            content_id: input.content_id,
            plaintext_sha256: input.plaintext_sha256,
            original_size: input.original_size,
            compressed_size: prepared.size,
            record_offset,
            record_length,
            compression_algorithm: prepared.algorithm,
            encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
            key_reference: key_reference_for(record_id),
            dictionary_record_id: prepared.dictionary_record_id,
        });
    }

    let record_count = inputs.len() as u64;
    let pack_header = PackHeader {
        pack_id,
        vault_id,
        created_unix,
        record_count,
        records_length,
    };
    let pack_header_bytes = pack_header.encode()?;

    let mut out = TempBuilder::new()
        .prefix("gpk-pack")
        .tempfile_in(&parent)
        .map_err(Error::IoDirect)?;
    out.write_all(&pack_header_bytes).map_err(Error::IoDirect)?;
    let mut body_hasher = Sha256::new();
    body_hasher.update(pack_header_bytes);
    record_spool
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(Error::IoDirect)?;
    copy_stream(
        record_spool.as_file_mut(),
        out.as_file_mut(),
        &mut body_hasher,
    )?;
    let index_offset = GPK_HEADER_LEN as u64 + records_length;
    let content_checksum: [u8; 32] = body_hasher.clone().finalize().into();

    let index = PackIndex {
        pack_id,
        vault_id,
        created_unix,
        records,
        total_plaintext_bytes: total_plaintext,
        total_compressed_bytes: total_compressed,
        total_encrypted_bytes: total_encrypted,
        pack_checksum: content_checksum,
    };

    let index_plaintext = bin_encode(&index)?;
    if index_plaintext.len() > MAX_INDEX_PLAINTEXT {
        return Err(invalid("pack index exceeds the supported size"));
    }
    let index_nonce = random_nonce();
    let index_key = keyring.pack_index_key(pack_id);
    let index_ciphertext = seal(&index_key, &index_nonce, INDEX_AAD, &index_plaintext)?;
    let mut index_envelope = Vec::with_capacity(NONCE_LEN + index_ciphertext.len());
    index_envelope.extend_from_slice(&index_nonce);
    index_envelope.extend_from_slice(&index_ciphertext);
    let index_length = index_envelope.len() as u64;
    let index_sha256 = sha256(&index_envelope);
    out.write_all(&index_envelope).map_err(Error::IoDirect)?;
    body_hasher.update(&index_envelope);

    let database_offset = index_offset
        .checked_add(index_length)
        .ok_or_else(|| invalid("pack database offset overflow"))?;
    let database_bytes = build_database(
        pack_id,
        vault_id,
        created_unix,
        &pack_header_bytes,
        index_sha256,
        &index,
        keyring,
    )?;
    if database_bytes.len() > MAX_DATABASE_CIPHERTEXT {
        return Err(invalid("pack database exceeds the supported size"));
    }
    let database_length = database_bytes.len() as u64;
    let database_sha256 = sha256(&database_bytes);
    out.write_all(&database_bytes).map_err(Error::IoDirect)?;
    body_hasher.update(&database_bytes);
    let pack_checksum: [u8; 32] = body_hasher.finalize().into();

    let footer = Footer {
        index_offset,
        index_length,
        database_offset,
        database_length,
        index_sha256,
        database_sha256,
        pack_checksum,
        record_count,
    };
    out.write_all(&footer.encode()?).map_err(Error::IoDirect)?;
    out.as_file_mut().flush().map_err(Error::IoDirect)?;
    out.as_file_mut().sync_all().map_err(Error::IoDirect)?;
    let file_size = out.as_file().metadata().map_err(Error::IoDirect)?.len();
    out.persist_noclobber(output_path).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::UnsafeOperation(format!(
                "refusing to overwrite existing pack at {}",
                output_path.display()
            ))
        } else {
            Error::IoDirect(error.error)
        }
    })?;

    Ok(BuiltPack {
        path: output_path.to_path_buf(),
        index,
        file_size,
        full_pack_checksum: pack_checksum,
    })
}

fn build_database(
    pack_id: Uuid,
    vault_id: Uuid,
    created_unix: i64,
    pack_header_bytes: &[u8],
    index_sha256: [u8; 32],
    index: &PackIndex,
    keyring: &Keyring,
) -> Result<Vec<u8>> {
    let dir = TempBuilder::new()
        .prefix("gpk-db")
        .tempdir()
        .map_err(Error::IoDirect)?;
    let path = dir.path().join("inventory.sqlite");
    let connection = Connection::open(&path)?;
    let key = keyring.pack_database_key(pack_id);
    let hex_key = hex::encode(&key[..]);
    connection.execute_batch(&format!("PRAGMA key = \"x'{hex_key}'\";"))?;
    let check: String = connection.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(Error::Integrity(format!(
            "pack database failed its initial integrity check: {check}"
        )));
    }
    connection.execute_batch(DATABASE_SCHEMA)?;
    connection.execute(
        "INSERT INTO pack_info (pack_id, vault_id, format_version, encryption_version, created_unix, \
         record_count, total_plaintext_bytes, total_compressed_bytes, total_encrypted_bytes) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            pack_id.to_string(),
            vault_id.to_string(),
            GPK_FORMAT_VERSION as i64,
            ENCRYPTION_VERSION as i64,
            created_unix,
            i64::try_from(index.records.len()).unwrap_or(i64::MAX),
            i64::try_from(index.total_plaintext_bytes).unwrap_or(i64::MAX),
            i64::try_from(index.total_compressed_bytes).unwrap_or(i64::MAX),
            i64::try_from(index.total_encrypted_bytes).unwrap_or(i64::MAX),
        ],
    )?;
    {
        let mut statement = connection.prepare(
            "INSERT INTO file_records (record_id, content_id, plaintext_sha256, original_size, \
             compressed_size, record_offset, record_length, compression_algorithm, \
             encryption_algorithm, key_reference) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )?;
        for record in &index.records {
            statement.execute(params![
                record.record_id.to_string(),
                record.content_id.to_string(),
                record.plaintext_sha256.as_slice(),
                i64::try_from(record.original_size).unwrap_or(i64::MAX),
                i64::try_from(record.compressed_size).unwrap_or(i64::MAX),
                i64::try_from(record.record_offset).unwrap_or(i64::MAX),
                i64::try_from(record.record_length).unwrap_or(i64::MAX),
                compression_name(record.compression_algorithm),
                encryption_name(record.encryption_algorithm),
                record.key_reference,
            ])?;
        }
    }
    connection.execute(
        "INSERT INTO pack_integrity (id, pack_checksum, index_sha256, header_sha256) \
         VALUES (1, ?1, ?2, ?3)",
        params![
            index.pack_checksum.as_slice(),
            index_sha256.as_slice(),
            sha256(pack_header_bytes).as_slice(),
        ],
    )?;
    connection.execute(
        "INSERT INTO pack_protection (id, encryption_version, compression_enabled, index_encrypted, \
         database_encrypted) VALUES (1, ?1, ?2, 1, 1)",
        params![
            ENCRYPTION_VERSION as i64,
            i64::from(
                index
                    .records
                    .iter()
                    .any(|r| r.compression_algorithm == CompressionAlgorithm::Zstd)
            ),
        ],
    )?;
    let check: String = connection.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(Error::Integrity(format!(
            "pack database failed its integrity check after population: {check}"
        )));
    }
    drop(connection);
    fs::read(&path).map_err(|e| Error::io(&path, e))
}

const DATABASE_SCHEMA: &str = "\
CREATE TABLE pack_info (
    pack_id TEXT NOT NULL PRIMARY KEY,
    vault_id TEXT NOT NULL,
    format_version INTEGER NOT NULL,
    encryption_version INTEGER NOT NULL,
    created_unix INTEGER NOT NULL,
    record_count INTEGER NOT NULL,
    total_plaintext_bytes INTEGER NOT NULL,
    total_compressed_bytes INTEGER NOT NULL,
    total_encrypted_bytes INTEGER NOT NULL
);
CREATE TABLE file_records (
    record_id TEXT NOT NULL PRIMARY KEY,
    content_id TEXT NOT NULL,
    plaintext_sha256 BLOB NOT NULL,
    original_size INTEGER NOT NULL,
    compressed_size INTEGER NOT NULL,
    record_offset INTEGER NOT NULL,
    record_length INTEGER NOT NULL,
    compression_algorithm TEXT NOT NULL,
    encryption_algorithm TEXT NOT NULL,
    key_reference TEXT NOT NULL
);
CREATE TABLE pack_integrity (
    id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    pack_checksum BLOB NOT NULL,
    index_sha256 BLOB NOT NULL,
    header_sha256 BLOB NOT NULL
);
CREATE TABLE pack_protection (
    id INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    encryption_version INTEGER NOT NULL,
    compression_enabled INTEGER NOT NULL,
    index_encrypted INTEGER NOT NULL,
    database_encrypted INTEGER NOT NULL
);
";

fn open_pack(pack_path: &Path) -> Result<(File, u64)> {
    let mut file = File::open(pack_path).map_err(|e| Error::io(pack_path, e))?;
    let size = file.metadata().map_err(|e| Error::io(pack_path, e))?.len();
    if size < (GPK_HEADER_LEN + GPK_FOOTER_LEN) as u64 {
        return Err(invalid("pack is smaller than its header and footer"));
    }
    file.seek(SeekFrom::Start(0)).map_err(Error::IoDirect)?;
    Ok((file, size))
}

fn read_layout(file: &mut File, size: u64) -> Result<PackLayout> {
    let header = PackHeader::decode(&read_at::<GPK_HEADER_LEN>(file, 0)?)?;
    let footer_offset = size - GPK_FOOTER_LEN as u64;
    let footer = Footer::decode(&read_at::<GPK_FOOTER_LEN>(file, footer_offset)?)?;
    if footer.index_offset < GPK_HEADER_LEN as u64 {
        return Err(invalid("pack index offset overlaps the pack header"));
    }
    if header.records_length != footer.index_offset - GPK_HEADER_LEN as u64 {
        return Err(invalid(
            "pack header and footer disagree about the record region",
        ));
    }
    let index_end = footer
        .index_offset
        .checked_add(footer.index_length)
        .ok_or_else(|| invalid("pack index offset overflow"))?;
    if index_end != footer.database_offset {
        return Err(invalid(
            "pack index and database regions are not contiguous",
        ));
    }
    let database_end = footer
        .database_offset
        .checked_add(footer.database_length)
        .ok_or_else(|| invalid("pack database offset overflow"))?;
    if database_end != footer_offset {
        return Err(invalid("pack database does not end at the footer"));
    }
    if footer.record_count != header.record_count {
        return Err(invalid(
            "pack header and footer disagree about the record count",
        ));
    }
    if footer.index_length > (MAX_INDEX_PLAINTEXT + NONCE_LEN + AUTH_TAG_LEN) as u64 {
        return Err(invalid("pack index exceeds the supported size"));
    }
    if footer.database_length > MAX_DATABASE_CIPHERTEXT as u64 {
        return Err(invalid("pack database exceeds the supported size"));
    }
    Ok(PackLayout { header, footer })
}

fn decode_index_envelope(
    envelope: &[u8],
    header: &PackHeader,
    keyring: &Keyring,
) -> Result<PackIndex> {
    if envelope.len() < NONCE_LEN + AUTH_TAG_LEN {
        return Err(invalid("pack index envelope is truncated"));
    }
    let (nonce_bytes, ciphertext) = envelope.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce_bytes
        .try_into()
        .map_err(|_| invalid("pack index nonce"))?;
    let key = keyring.pack_index_key(header.pack_id);
    let plaintext = open(&key, &nonce, INDEX_AAD, ciphertext)?;
    if plaintext.len() > MAX_INDEX_PLAINTEXT {
        return Err(invalid("pack index exceeds the supported size"));
    }
    let index: PackIndex = bin_decode(&plaintext)?;
    if index.pack_id != header.pack_id || index.vault_id != header.vault_id {
        return Err(Error::Integrity(
            "pack index identity does not match its header".into(),
        ));
    }
    if index.vault_id != keyring.vault_id() {
        return Err(Error::Authentication);
    }
    if index.records.len() as u64 != header.record_count {
        return Err(Error::Integrity(
            "pack index record count does not match its header".into(),
        ));
    }
    Ok(index)
}

/// Read and authenticate the embedded binary pack index.
pub fn read_index(pack_path: &Path, keyring: &Keyring) -> Result<PackIndex> {
    let (mut file, size) = open_pack(pack_path)?;
    let layout = read_layout(&mut file, size)?;
    let envelope = read_vec_at(
        &mut file,
        layout.footer.index_offset,
        layout.footer.index_length as usize,
    )?;
    if sha256(&envelope) != layout.footer.index_sha256 {
        return Err(Error::Integrity("pack index checksum mismatch".into()));
    }
    decode_index_envelope(&envelope, &layout.header, keyring)
}

/// Reconstruct the pack index by scanning record headers sequentially.
///
/// This never reads the embedded index or database, so it still succeeds after
/// the embedded index has been damaged, and it does not require any key.
pub fn scan_index(pack_path: &Path) -> Result<PackIndex> {
    let (mut file, size) = open_pack(pack_path)?;
    let header = PackHeader::decode(&read_at::<GPK_HEADER_LEN>(&mut file, 0)?)?;
    let records_end = (GPK_HEADER_LEN as u64)
        .checked_add(header.records_length)
        .ok_or_else(|| invalid("record region length overflow"))?;
    if records_end > size {
        return Err(invalid(
            "declared record region extends past the end of the file",
        ));
    }
    let mut offset = GPK_HEADER_LEN as u64;
    let mut records = Vec::new();
    let mut total_plaintext: u64 = 0;
    let mut total_compressed: u64 = 0;
    let mut total_encrypted: u64 = 0;
    while (records.len() as u64) < header.record_count {
        let header_bytes = read_at::<GPK_RECORD_HEADER_LEN>(&mut file, offset)?;
        let record_header = RecordHeader::decode(&header_bytes)?;
        let record_length = (GPK_RECORD_HEADER_LEN as u64)
            .checked_add(record_header.metadata_len)
            .and_then(|n| n.checked_add(record_header.encrypted_len))
            .ok_or_else(|| invalid("record length overflow"))?;
        let next = offset
            .checked_add(record_length)
            .ok_or_else(|| invalid("record offset overflow"))?;
        if next > records_end {
            return Err(invalid("record extends past the declared record region"));
        }
        total_plaintext = total_plaintext
            .checked_add(record_header.original_size)
            .ok_or_else(|| invalid("plaintext total overflow"))?;
        total_compressed = total_compressed
            .checked_add(record_header.compressed_size)
            .ok_or_else(|| invalid("compressed total overflow"))?;
        total_encrypted = total_encrypted
            .checked_add(record_header.encrypted_len)
            .ok_or_else(|| invalid("encrypted total overflow"))?;
        records.push(PackRecord {
            record_id: record_header.record_id,
            content_id: record_header.content_id,
            plaintext_sha256: record_header.plaintext_sha256,
            original_size: record_header.original_size,
            compressed_size: record_header.compressed_size,
            record_offset: offset,
            record_length,
            compression_algorithm: record_header.compression,
            encryption_algorithm: record_header.encryption,
            key_reference: key_reference_for(record_header.record_id),
            dictionary_record_id: record_header.dictionary_record_id,
        });
        offset = next;
    }
    if offset != records_end {
        return Err(invalid(
            "record region does not end where the header declares",
        ));
    }
    validate_dictionary_graph(&records)?;
    let pack_checksum = hash_range(&mut file, 0, records_end)?;
    Ok(PackIndex {
        pack_id: header.pack_id,
        vault_id: header.vault_id,
        created_unix: header.created_unix,
        records,
        total_plaintext_bytes: total_plaintext,
        total_compressed_bytes: total_compressed,
        total_encrypted_bytes: total_encrypted,
        pack_checksum,
    })
}

fn validate_dictionary_graph(records: &[PackRecord]) -> Result<()> {
    let mut seen: std::collections::BTreeMap<Uuid, &PackRecord> = std::collections::BTreeMap::new();
    for record in records {
        if let Some(dictionary_id) = record.dictionary_record_id {
            let Some(base) = seen.get(&dictionary_id) else {
                return Err(invalid(
                    "record dictionary is missing or points forward in the pack",
                ));
            };
            let base: &PackRecord = base;
            if base.dictionary_record_id.is_some()
                || base.compression_algorithm == CompressionAlgorithm::ZstdDictionary
            {
                return Err(invalid("record dictionary chaining is not supported"));
            }
        }
        seen.insert(record.record_id, record);
    }
    Ok(())
}

fn record_header_for(
    file: &mut File,
    record: &PackRecord,
    file_size: u64,
) -> Result<([u8; GPK_RECORD_HEADER_LEN], RecordHeader)> {
    let end = record
        .record_offset
        .checked_add(record.record_length)
        .ok_or_else(|| invalid("record bounds overflow"))?;
    if end > file_size {
        return Err(Error::Integrity("record lies outside the pack".into()));
    }
    let header_bytes = read_at::<GPK_RECORD_HEADER_LEN>(file, record.record_offset)?;
    let header = RecordHeader::decode(&header_bytes)?;
    if header.record_id != record.record_id
        || header.content_id != record.content_id
        || header.plaintext_sha256 != record.plaintext_sha256
        || header.original_size != record.original_size
        || header.compressed_size != record.compressed_size
        || header.dictionary_record_id != record.dictionary_record_id
        || GPK_RECORD_HEADER_LEN as u64 + header.metadata_len + header.encrypted_len
            != record.record_length
    {
        return Err(Error::Integrity(
            "record header disagrees with the pack index".into(),
        ));
    }
    Ok((header_bytes, header))
}

pub fn read_record_metadata_range(
    range_path: &Path,
    keyring: &Keyring,
    record: &PackRecord,
) -> Result<FileMetadata> {
    if record.record_offset != 0 {
        return Err(Error::InvalidPack(
            "standalone record ranges must use a zero relative offset".into(),
        ));
    }
    let mut file = File::open(range_path).map_err(|e| Error::io(range_path, e))?;
    let size = file.metadata().map_err(|e| Error::io(range_path, e))?.len();
    if size != record.record_length {
        return Err(Error::Integrity(
            "standalone record range length mismatch".into(),
        ));
    }
    read_record_metadata_impl(&mut file, keyring, record, size)
}

fn read_record_metadata_impl(
    file: &mut File,
    keyring: &Keyring,
    record: &PackRecord,
    file_size: u64,
) -> Result<FileMetadata> {
    let (header_bytes, header) = record_header_for(file, record, file_size)?;
    let metadata_offset = record
        .record_offset
        .checked_add(GPK_RECORD_HEADER_LEN as u64)
        .ok_or_else(|| invalid("metadata offset overflow"))?;
    let envelope = read_vec_at(file, metadata_offset, header.metadata_len as usize)?;
    let key = keyring.record_key(record.record_id);
    let plaintext = open(
        &key,
        &header.metadata_nonce,
        &metadata_aad(&header_bytes),
        &envelope,
    )?;
    if plaintext.len() > MAX_METADATA_PLAINTEXT {
        return Err(invalid("record metadata exceeds the supported size"));
    }
    bin_decode(&plaintext)
}

fn authenticate_metadata(
    file: &mut File,
    record_offset: u64,
    header: &RecordHeader,
    header_bytes: &[u8],
    key: &[u8; 32],
) -> Result<()> {
    let metadata_offset = record_offset
        .checked_add(GPK_RECORD_HEADER_LEN as u64)
        .ok_or_else(|| invalid("metadata offset overflow"))?;
    let envelope = read_vec_at(file, metadata_offset, header.metadata_len as usize)?;
    let aad = metadata_aad(header_bytes);
    open(key, &header.metadata_nonce, &aad, &envelope)?;
    Ok(())
}

fn decrypt_payload_to<W: Write>(
    file: &mut File,
    payload_offset: u64,
    header: &RecordHeader,
    header_bytes: &[u8],
    key: &[u8; 32],
    writer: &mut W,
) -> Result<([u8; 32], u64)> {
    file.seek(SeekFrom::Start(payload_offset))
        .map_err(Error::IoDirect)?;
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut remaining = header.compressed_size;
    let mut ciphertext = vec![0_u8; header.frame_size as usize + AUTH_TAG_LEN];
    for index in 0..header.frame_count {
        let plaintext_len = remaining.min(u64::from(header.frame_size)) as usize;
        let last = index + 1 == header.frame_count;
        let ciphertext_len = plaintext_len + AUTH_TAG_LEN;
        file.read_exact(&mut ciphertext[..ciphertext_len])
            .map_err(Error::IoDirect)?;
        let nonce = frame_nonce(&header.content_nonce, index);
        let aad = frame_aad(header_bytes, index, plaintext_len as u32, last);
        let plaintext = open(key, &nonce, &aad, &ciphertext[..ciphertext_len])?;
        writer.write_all(&plaintext).map_err(Error::IoDirect)?;
        hasher.update(&*plaintext);
        total = total
            .checked_add(plaintext.len() as u64)
            .ok_or_else(|| invalid("payload length overflow"))?;
        remaining -= plaintext_len as u64;
    }
    if remaining != 0 {
        return Err(invalid("record payload is shorter than declared"));
    }
    Ok((hasher.finalize().into(), total))
}

fn load_dictionary_with_index(
    pack_path: &Path,
    keyring: &Keyring,
    record: &PackRecord,
    index: &PackIndex,
) -> Result<Option<Vec<u8>>> {
    let Some(dictionary_id) = record.dictionary_record_id else {
        return Ok(None);
    };
    let base = index
        .records
        .iter()
        .find(|candidate| candidate.record_id == dictionary_id)
        .ok_or_else(|| invalid("dictionary base record is absent from the pack"))?;
    let directory = TempBuilder::new()
        .prefix("gpk-dictionary")
        .tempdir()
        .map_err(Error::IoDirect)?;
    let plaintext = directory.path().join("base.bin");
    extract_record(pack_path, keyring, base, &plaintext)?;
    let mut file = File::open(&plaintext).map_err(|e| Error::io(&plaintext, e))?;
    let length = file
        .metadata()
        .map_err(|e| Error::io(&plaintext, e))?
        .len()
        .min(DICTIONARY_BYTES as u64);
    file.seek(SeekFrom::End(-(length as i64)))
        .map_err(|e| Error::io(&plaintext, e))?;
    let mut dictionary = vec![0_u8; length as usize];
    file.read_exact(&mut dictionary)
        .map_err(|e| Error::io(&plaintext, e))?;
    Ok(Some(dictionary))
}

fn decompress_record(
    compressed: &[u8],
    header: &RecordHeader,
    dictionary: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>> {
    if header.compression == CompressionAlgorithm::None
        && header.compressed_size != header.original_size
    {
        return Err(Error::Integrity(
            "uncompressed record declares mismatched sizes".into(),
        ));
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(header.original_size as usize));
    decompress_into(
        compressed,
        &mut *plaintext,
        header.compression,
        header.original_size,
        dictionary,
    )?;
    if plaintext.len() as u64 != header.original_size {
        return Err(Error::Integrity("decompressed size mismatch".into()));
    }
    if sha256(plaintext.as_slice()) != header.plaintext_sha256 {
        return Err(Error::Integrity("plaintext checksum mismatch".into()));
    }
    Ok(plaintext)
}

fn verify_record(
    file: &mut File,
    record: &PackRecord,
    keyring: &Keyring,
    file_size: u64,
    dictionary: Option<&[u8]>,
) -> Result<()> {
    let (header_bytes, header) = record_header_for(file, record, file_size)?;
    let key = keyring.record_key(record.record_id);
    authenticate_metadata(file, record.record_offset, &header, &header_bytes, &key)?;
    let payload_offset = record
        .record_offset
        .checked_add(GPK_RECORD_HEADER_LEN as u64)
        .and_then(|n| n.checked_add(header.metadata_len))
        .ok_or_else(|| invalid("payload offset overflow"))?;
    let mut compressed = TempBuilder::new()
        .prefix("gpk-verify")
        .tempfile()
        .map_err(Error::IoDirect)?;
    let (digest, length) = decrypt_payload_to(
        file,
        payload_offset,
        &header,
        &header_bytes,
        &key,
        compressed.as_file_mut(),
    )?;
    if length != header.compressed_size || digest != header.compressed_sha256 {
        return Err(Error::Integrity(
            "compressed payload checksum mismatch".into(),
        ));
    }
    compressed
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(Error::IoDirect)?;
    let mut sink = std::io::sink();
    let mut plaintext = HashingWriter::new(&mut sink);
    decompress_into(
        compressed.as_file_mut(),
        &mut plaintext,
        header.compression,
        header.original_size,
        dictionary,
    )?;
    let (plaintext_digest, plaintext_size) = plaintext.finish();
    if plaintext_size != header.original_size || plaintext_digest != header.plaintext_sha256 {
        return Err(Error::Integrity("plaintext verification failed".into()));
    }
    Ok(())
}

/// Decrypt, decompress, and verify a single record, returning its plaintext.
///
/// Intended for bounded records; use [`extract_record`] for large files.
pub fn decode_record_bytes(
    pack_path: &Path,
    keyring: &Keyring,
    record: &PackRecord,
) -> Result<Zeroizing<Vec<u8>>> {
    let (mut file, size) = open_pack(pack_path)?;
    if record.original_size > MAX_IN_MEMORY_RECORD {
        return Err(Error::Configuration(
            "record is too large to decode in memory; use extract_record".into(),
        ));
    }
    let (header_bytes, header) = record_header_for(&mut file, record, size)?;
    let key = keyring.record_key(record.record_id);
    authenticate_metadata(
        &mut file,
        record.record_offset,
        &header,
        &header_bytes,
        &key,
    )?;
    let payload_offset = record
        .record_offset
        .checked_add(GPK_RECORD_HEADER_LEN as u64)
        .and_then(|n| n.checked_add(header.metadata_len))
        .ok_or_else(|| invalid("payload offset overflow"))?;
    let mut compressed = Zeroizing::new(Vec::with_capacity(header.compressed_size as usize));
    let (digest, length) = decrypt_payload_to(
        &mut file,
        payload_offset,
        &header,
        &header_bytes,
        &key,
        &mut *compressed,
    )?;
    if length != header.compressed_size || digest != header.compressed_sha256 {
        return Err(Error::Integrity(
            "compressed payload checksum mismatch".into(),
        ));
    }
    let index = scan_index(pack_path)?;
    let dictionary = load_dictionary_with_index(pack_path, keyring, record, &index)?;
    decompress_record(&compressed, &header, dictionary.as_deref())
}

/// Extract one record to `dest_path`, refusing to overwrite existing paths.
///
/// Every frame is authenticated and the complete plaintext SHA-256 and size are
/// validated before the temporary output is atomically linked into place.
pub fn extract_record(
    pack_path: &Path,
    keyring: &Keyring,
    record: &PackRecord,
    dest_path: &Path,
) -> Result<()> {
    let index = scan_index(pack_path)?;
    let dictionary = load_dictionary_with_index(pack_path, keyring, record, &index)?;
    extract_record_impl(
        pack_path,
        keyring,
        record,
        dest_path,
        false,
        dictionary.as_deref(),
    )
}

/// Extract a standalone complete-record range downloaded from an archive object.
pub fn extract_record_range(
    range_path: &Path,
    keyring: &Keyring,
    record: &PackRecord,
    dest_path: &Path,
) -> Result<()> {
    if record.record_offset != 0 {
        return Err(Error::InvalidPack(
            "standalone record ranges must use a zero relative offset".into(),
        ));
    }
    if record.dictionary_record_id.is_some() {
        return Err(Error::Unsupported(
            "dictionary-compressed ranges require extract_record_range_with_dictionary".into(),
        ));
    }
    extract_record_impl(range_path, keyring, record, dest_path, true, None)
}

pub fn extract_record_range_with_dictionary(
    range_path: &Path,
    keyring: &Keyring,
    record: &PackRecord,
    dest_path: &Path,
    dictionary: &[u8],
) -> Result<()> {
    if record.record_offset != 0 {
        return Err(Error::InvalidPack(
            "standalone record ranges must use a zero relative offset".into(),
        ));
    }
    extract_record_impl(
        range_path,
        keyring,
        record,
        dest_path,
        true,
        Some(dictionary),
    )
}

fn extract_record_impl(
    pack_path: &Path,
    keyring: &Keyring,
    record: &PackRecord,
    dest_path: &Path,
    standalone_range: bool,
    dictionary: Option<&[u8]>,
) -> Result<()> {
    if dest_path.exists() {
        return Err(Error::UnsafeOperation(format!(
            "refusing to overwrite existing path {}",
            dest_path.display()
        )));
    }
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    fs::create_dir_all(&parent).map_err(|e| Error::io(&parent, e))?;
    let (mut file, size) = if standalone_range {
        let file = File::open(pack_path).map_err(|e| Error::io(pack_path, e))?;
        let size = file.metadata().map_err(|e| Error::io(pack_path, e))?.len();
        if size != record.record_length {
            return Err(Error::Integrity(
                "standalone range length does not match the complete record".into(),
            ));
        }
        (file, size)
    } else {
        open_pack(pack_path)?
    };
    let (header_bytes, header) = record_header_for(&mut file, record, size)?;
    let key = keyring.record_key(record.record_id);
    authenticate_metadata(
        &mut file,
        record.record_offset,
        &header,
        &header_bytes,
        &key,
    )?;
    let payload_offset = record
        .record_offset
        .checked_add(GPK_RECORD_HEADER_LEN as u64)
        .and_then(|n| n.checked_add(header.metadata_len))
        .ok_or_else(|| invalid("payload offset overflow"))?;

    let mut spool = TempBuilder::new()
        .prefix("gpk-extract")
        .tempfile_in(&parent)
        .map_err(Error::IoDirect)?;
    let (digest, length) = decrypt_payload_to(
        &mut file,
        payload_offset,
        &header,
        &header_bytes,
        &key,
        spool.as_file_mut(),
    )?;
    if length != header.compressed_size || digest != header.compressed_sha256 {
        return Err(Error::Integrity(
            "compressed payload checksum mismatch".into(),
        ));
    }

    let mut out = TempBuilder::new()
        .prefix("gpk-out")
        .tempfile_in(&parent)
        .map_err(Error::IoDirect)?;
    spool
        .as_file_mut()
        .seek(SeekFrom::Start(0))
        .map_err(Error::IoDirect)?;
    let (plaintext_sha256, plaintext_len) = {
        let mut writer = HashingWriter::new(out.as_file_mut());
        decompress_into(
            spool.as_file_mut(),
            &mut writer,
            header.compression,
            header.original_size,
            dictionary,
        )?;
        writer.finish()
    };
    if plaintext_len != header.original_size || plaintext_sha256 != header.plaintext_sha256 {
        return Err(Error::Integrity(
            "extracted plaintext failed verification".into(),
        ));
    }
    out.as_file_mut().flush().map_err(Error::IoDirect)?;
    out.as_file_mut().sync_all().map_err(Error::IoDirect)?;
    out.persist_noclobber(dest_path).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::UnsafeOperation(format!(
                "refusing to overwrite existing path {}",
                dest_path.display()
            ))
        } else {
            Error::IoDirect(error.error)
        }
    })?;
    Ok(())
}

fn verify_database(
    database_bytes: &[u8],
    pack_id: Uuid,
    keyring: &Keyring,
    expected_records: usize,
) -> Result<()> {
    let dir = TempBuilder::new()
        .prefix("gpk-db-verify")
        .tempdir()
        .map_err(Error::IoDirect)?;
    let path = dir.path().join("inventory.sqlite");
    fs::write(&path, database_bytes).map_err(|e| Error::io(&path, e))?;
    let connection = Connection::open(&path)?;
    let key = keyring.pack_database_key(pack_id);
    let hex_key = hex::encode(&key[..]);
    connection.execute_batch(&format!("PRAGMA key = \"x'{hex_key}'\";"))?;
    let check: String = connection.query_row("PRAGMA integrity_check;", [], |row| row.get(0))?;
    if check != "ok" {
        return Err(Error::Integrity(format!(
            "pack database integrity check failed: {check}"
        )));
    }
    let count: i64 =
        connection.query_row("SELECT COUNT(*) FROM file_records", [], |row| row.get(0))?;
    if count as usize != expected_records {
        return Err(Error::Integrity(
            "pack database record count does not match the index".into(),
        ));
    }
    Ok(())
}

/// Verify a complete pack and return its authenticated index.
///
/// The footer is authoritative: it locates the index and database and holds the
/// whole-pack checksum (which excludes the footer itself). Verification
/// recomputes that checksum, checks the index and database digests, compares a
/// sequential scan against the embedded index, authenticates every record's
/// metadata and frames, re-verifies each plaintext SHA-256, and checks that the
/// embedded SQLCipher database passes `PRAGMA integrity_check`.
pub fn verify_pack(pack_path: &Path, keyring: &Keyring) -> Result<PackIndex> {
    let (mut file, size) = open_pack(pack_path)?;
    let layout = read_layout(&mut file, size)?;
    let footer_offset = size - GPK_FOOTER_LEN as u64;

    let recomputed = hash_range(&mut file, 0, footer_offset)?;
    if recomputed != layout.footer.pack_checksum {
        return Err(Error::Integrity("pack checksum mismatch".into()));
    }

    let index_envelope = read_vec_at(
        &mut file,
        layout.footer.index_offset,
        layout.footer.index_length as usize,
    )?;
    if sha256(&index_envelope) != layout.footer.index_sha256 {
        return Err(Error::Integrity("pack index checksum mismatch".into()));
    }
    let database_bytes = read_vec_at(
        &mut file,
        layout.footer.database_offset,
        layout.footer.database_length as usize,
    )?;
    if sha256(&database_bytes) != layout.footer.database_sha256 {
        return Err(Error::Integrity("pack database checksum mismatch".into()));
    }

    let index = decode_index_envelope(&index_envelope, &layout.header, keyring)?;

    let scanned = scan_index(pack_path)?;
    if scanned.records != index.records {
        return Err(Error::Integrity(
            "sequential scan disagrees with the embedded index".into(),
        ));
    }
    if index.records.len() as u64 != layout.footer.record_count {
        return Err(Error::Integrity("pack record count mismatch".into()));
    }

    let mut dictionaries = std::collections::BTreeMap::new();
    for record in &index.records {
        let dictionary = match record.dictionary_record_id {
            Some(dictionary_id) => {
                if let std::collections::btree_map::Entry::Vacant(entry) =
                    dictionaries.entry(dictionary_id)
                {
                    let loaded = load_dictionary_with_index(pack_path, keyring, record, &index)?;
                    entry.insert(loaded);
                }
                dictionaries.get(&dictionary_id).cloned().flatten()
            }
            None => None,
        };
        verify_record(&mut file, record, keyring, size, dictionary.as_deref())?;
    }

    verify_database(
        &database_bytes,
        layout.header.pack_id,
        keyring,
        index.records.len(),
    )?;
    Ok(index)
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) -> Result<()> {
    let target = bytes
        .get_mut(offset..offset + 2)
        .ok_or_else(|| invalid("binary field offset"))?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) -> Result<()> {
    let target = bytes
        .get_mut(offset..offset + 4)
        .ok_or_else(|| invalid("binary field offset"))?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_u64(bytes: &mut [u8], offset: usize, value: u64) -> Result<()> {
    let target = bytes
        .get_mut(offset..offset + 8)
        .ok_or_else(|| invalid("binary field offset"))?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn put_i64(bytes: &mut [u8], offset: usize, value: i64) -> Result<()> {
    let target = bytes
        .get_mut(offset..offset + 8)
        .ok_or_else(|| invalid("binary field offset"))?;
    target.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn get_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or_else(|| invalid("binary field offset"))?
            .try_into()
            .map_err(|_| invalid("u16 field"))?,
    ))
}

fn get_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or_else(|| invalid("binary field offset"))?
            .try_into()
            .map_err(|_| invalid("u32 field"))?,
    ))
}

fn get_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or_else(|| invalid("binary field offset"))?
            .try_into()
            .map_err(|_| invalid("u64 field"))?,
    ))
}

fn get_i64(bytes: &[u8], offset: usize) -> Result<i64> {
    Ok(i64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or_else(|| invalid("binary field offset"))?
            .try_into()
            .map_err(|_| invalid("i64 field"))?,
    ))
}

#[cfg(test)]
mod decompression_tests {
    use super::*;

    #[test]
    fn zstd_output_is_stopped_at_the_declared_limit() {
        let compressed = zstd::bulk::compress(&vec![0_u8; 100_000], 3).unwrap();
        let mut output = Vec::new();
        assert!(
            decompress_into(
                &compressed[..],
                &mut output,
                CompressionAlgorithm::Zstd,
                10,
                None
            )
            .is_err()
        );
        assert!(output.len() <= 10);
    }

    #[test]
    fn raw_output_is_stopped_at_the_declared_limit() {
        let mut output = Vec::new();
        assert!(
            decompress_into(
                &[1_u8; 100][..],
                &mut output,
                CompressionAlgorithm::None,
                10,
                None
            )
            .is_err()
        );
        assert!(output.len() <= 10);
    }
}
