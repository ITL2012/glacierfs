//! Shared deterministic, content-aware whole-file pack grouping.

use crate::model::{FileMetadata, SimilarityPolicy};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const MAX_FILES_PER_PACK: usize = 100_000;
pub const PACK_METADATA_RESERVE: u64 = 1024 * 1024;
const SAMPLE_BYTES: usize = 4096;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScannedFile {
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub source_path: PathBuf,
    pub content_id: Uuid,
    pub plaintext_sha256: [u8; 32],
    pub original_size: u64,
    pub metadata: FileMetadata,
    #[serde(default)]
    pub xl_part: Option<crate::pack::XlPart>,
}

pub fn group_files(
    files: &[ScannedFile],
    target_pack_size: u64,
    max_pack_size: u64,
    similarity: SimilarityPolicy,
) -> Result<Vec<Vec<ScannedFile>>> {
    group_files_with_record_cap(
        files,
        target_pack_size,
        max_pack_size,
        similarity,
        MAX_FILES_PER_PACK,
    )
}

pub fn group_files_with_record_cap(
    files: &[ScannedFile],
    target_pack_size: u64,
    max_pack_size: u64,
    similarity: SimilarityPolicy,
    record_cap: usize,
) -> Result<Vec<Vec<ScannedFile>>> {
    if record_cap == 0 || record_cap > MAX_FILES_PER_PACK {
        return Err(Error::Configuration("invalid pack record cap".into()));
    }
    if target_pack_size == 0 || target_pack_size > max_pack_size {
        return Err(Error::Configuration("invalid target/max pack size".into()));
    }
    let reserve = PACK_METADATA_RESERVE.min(max_pack_size / 100);
    let max_payload = max_pack_size
        .checked_sub(reserve)
        .filter(|payload| *payload > 0)
        .ok_or_else(|| Error::Configuration("maximum pack size is too small".into()))?;
    let mut ordered = files.to_vec();
    match similarity {
        SimilarityPolicy::SizeOnly => {}
        SimilarityPolicy::TypeAndSize => ordered.sort_by(|left, right| {
            type_key(&left.source_path)
                .cmp(&type_key(&right.source_path))
                .then_with(|| left.source_path.parent().cmp(&right.source_path.parent()))
                .then_with(|| left.original_size.cmp(&right.original_size))
                .then_with(|| left.source_path.cmp(&right.source_path))
        }),
        SimilarityPolicy::ContentSimhash => {
            let mut fingerprints = std::collections::BTreeMap::new();
            for file in &ordered {
                fingerprints.insert(file.content_id, content_simhash(file)?);
            }
            ordered.sort_by(|left, right| {
                type_key(&left.source_path)
                    .cmp(&type_key(&right.source_path))
                    .then_with(|| {
                        fingerprints[&left.content_id].cmp(&fingerprints[&right.content_id])
                    })
                    .then_with(|| left.original_size.cmp(&right.original_size))
                    .then_with(|| left.source_path.cmp(&right.source_path))
            });
        }
    }
    let mut groups = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0_u64;
    for file in ordered {
        if file.original_size > max_payload {
            return Err(Error::Unsupported(format!(
                "file plus pack framing exceeds the maximum single-object size: {}",
                file.source_path.display()
            )));
        }
        let exceeds_target = !current.is_empty()
            && (current_bytes.saturating_add(file.original_size) > target_pack_size
                || current.len() >= record_cap);
        if exceeds_target {
            groups.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(file.original_size);
        current.push(file);
        if current_bytes >= target_pack_size || current.len() >= record_cap {
            groups.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
    }
    if !current.is_empty() {
        groups.push(current);
    }
    Ok(groups)
}

fn type_key(path: &Path) -> String {
    path.extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn content_simhash(file: &ScannedFile) -> Result<u64> {
    let mut input = File::open(&file.source_path).map_err(|e| Error::io(&file.source_path, e))?;
    let mut samples = Vec::new();
    let size = file.original_size;
    for offset in [0, size / 2, size.saturating_sub(SAMPLE_BYTES as u64)] {
        input
            .seek(SeekFrom::Start(offset))
            .map_err(|e| Error::io(&file.source_path, e))?;
        let sample_len = usize::try_from((size - offset).min(SAMPLE_BYTES as u64))
            .map_err(|_| Error::Integrity("SimHash sample size overflow".into()))?;
        let mut sample = vec![0_u8; sample_len];
        input
            .read_exact(&mut sample)
            .map_err(|e| Error::io(&file.source_path, e))?;
        samples.extend_from_slice(&sample);
    }
    let mut weights = [0_i32; 64];
    for chunk in samples.chunks(8) {
        let mut bytes = [0_u8; 8];
        bytes[..chunk.len()].copy_from_slice(chunk);
        let value = u64::from_le_bytes(bytes);
        for (bit, weight) in weights.iter_mut().enumerate() {
            if value & (1_u64 << bit) == 0 {
                *weight -= 1;
            } else {
                *weight += 1;
            }
        }
    }
    let mut result = 0_u64;
    for (bit, weight) in weights.iter().enumerate() {
        if *weight > 0 {
            result |= 1_u64 << bit;
        }
    }
    if samples.is_empty() {
        Ok(u64::from_le_bytes(
            Sha256::digest([])[..8].try_into().unwrap_or([0; 8]),
        ))
    } else {
        Ok(result)
    }
}
