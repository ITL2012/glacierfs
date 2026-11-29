use crate::config::Config;
use crate::pack::{XlPackManifest, XlPackReference, XlPart};
use crate::packing::{PACK_METADATA_RESERVE, ScannedFile};
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug)]
struct XlFilePlan {
    groups: Vec<Vec<ScannedFile>>,
    manifests: BTreeMap<Uuid, XlPackManifest>,
    part_files: Vec<PathBuf>,
}

#[derive(Debug)]
pub struct XlPlan {
    pub groups: Vec<Vec<ScannedFile>>,
    pub manifests: BTreeMap<Uuid, XlPackManifest>,
    pub part_files: Vec<PathBuf>,
    pub files_split: u64,
}

pub fn plan_groups(files: &[ScannedFile], config: &Config) -> Result<XlPlan> {
    let reserve = PACK_METADATA_RESERVE.min(config.packing.max_pack_size / 100);
    let capacity = config
        .packing
        .target_pack_size
        .min(config.packing.max_pack_size.saturating_sub(reserve));
    if capacity == 0 {
        return Err(Error::Configuration("XL part capacity is zero".into()));
    }
    let mut ordinary = Vec::new();
    let mut oversized = Vec::new();
    for file in files {
        if file.original_size > capacity {
            oversized.push(file);
        } else {
            ordinary.push(file.clone());
        }
    }
    let mut groups = crate::packing::group_files_with_record_cap(
        &ordinary,
        config.packing.target_pack_size,
        config.packing.max_pack_size,
        config.packing.similarity_policy,
        config.packing.max_records_per_pack,
    )?;
    let mut manifests = BTreeMap::new();
    let mut part_files = Vec::new();
    let files_split = oversized.len() as u64;
    for file in oversized {
        let part_plan = split_file(file, config, capacity)?;
        groups.extend(part_plan.groups);
        manifests.extend(part_plan.manifests);
        part_files.extend(part_plan.part_files);
    }
    Ok(XlPlan {
        groups,
        manifests,
        part_files,
        files_split,
    })
}

fn split_file(file: &ScannedFile, config: &Config, capacity: u64) -> Result<XlFilePlan> {
    let part_count = file.original_size.div_ceil(capacity);
    let part_count = u32::try_from(part_count)
        .map_err(|_| Error::Unsupported("XL file has too many parts".into()))?;
    let mut references = Vec::new();
    let mut offset = 0_u64;
    for part_index in 0..part_count {
        let part_length = (file.original_size - offset).min(capacity);
        let pack_id = xl_uuid(b"pack", file.content_id, part_index);
        let record_id = xl_uuid(b"record", file.content_id, part_index);
        let previous_pack_id =
            (part_index > 0).then(|| xl_uuid(b"pack", file.content_id, part_index - 1));
        let next_pack_id = (part_index + 1 < part_count)
            .then(|| xl_uuid(b"pack", file.content_id, part_index + 1));
        references.push(XlPackReference {
            pack_id,
            record_id,
            part_index,
            part_offset: offset,
            part_length,
            previous_pack_id,
            next_pack_id,
        });
        offset += part_length;
    }
    let mut groups = Vec::new();
    let mut manifests = BTreeMap::new();
    let mut part_files = Vec::new();
    fs::create_dir_all(&config.encryption.scratch_directory)
        .map_err(|e| Error::io(&config.encryption.scratch_directory, e))?;
    for reference in &references {
        let path = config.encryption.scratch_directory.join(format!(
            "xl-{}-{:08}.part",
            file.content_id, reference.part_index
        ));
        let part_sha256 = prepare_part(file, reference, &path)?;
        let manifest = XlPackManifest {
            series_id: file.content_id,
            whole_file_sha256: file.plaintext_sha256,
            whole_file_size: file.original_size,
            part: XlPart {
                part_index: reference.part_index,
                part_count,
            },
            part_offset: reference.part_offset,
            part_plaintext_sha256: part_sha256,
            required_packs: references.clone(),
        };
        manifest.validate()?;
        groups.push(vec![ScannedFile {
            source_path: path.clone(),
            content_id: file.content_id,
            plaintext_sha256: part_sha256,
            original_size: reference.part_length,
            metadata: file.metadata.clone(),
            xl_part: Some(manifest.part.clone()),
        }]);
        manifests.insert(reference.pack_id, manifest);
        part_files.push(path);
    }
    Ok(XlFilePlan {
        groups,
        manifests,
        part_files,
    })
}

fn prepare_part(file: &ScannedFile, reference: &XlPackReference, path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        let existing = hash_file(path)?;
        let source = hash_range(file, reference)?;
        if existing != source {
            return Err(Error::Integrity(format!(
                "existing XL part {} does not match the source range",
                path.display()
            )));
        }
        return Ok(existing.0);
    }
    let mut input =
        fs::File::open(&file.source_path).map_err(|e| Error::io(&file.source_path, e))?;
    input
        .seek(SeekFrom::Start(reference.part_offset))
        .map_err(|e| Error::io(&file.source_path, e))?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Error::io(path, e))?;
    let mut hasher = Sha256::new();
    let mut remaining = reference.part_length;
    let mut buffer = vec![0_u8; 1024 * 1024];
    while remaining > 0 {
        let length = remaining.min(buffer.len() as u64) as usize;
        input
            .read_exact(&mut buffer[..length])
            .map_err(|e| Error::io(&file.source_path, e))?;
        output
            .write_all(&buffer[..length])
            .map_err(|e| Error::io(path, e))?;
        hasher.update(&buffer[..length]);
        remaining -= length as u64;
    }
    output.sync_all().map_err(|e| Error::io(path, e))?;
    Ok(hasher.finalize().into())
}

fn hash_file(path: &Path) -> Result<([u8; 32], u64)> {
    let mut file = fs::File::open(path).map_err(|e| Error::io(path, e))?;
    let (digest, size) = crate::crypto::hash_reader(&mut file).map_err(|e| Error::io(path, e))?;
    Ok((digest, size))
}

fn hash_range(file: &ScannedFile, reference: &XlPackReference) -> Result<([u8; 32], u64)> {
    let mut input =
        fs::File::open(&file.source_path).map_err(|e| Error::io(&file.source_path, e))?;
    input
        .seek(SeekFrom::Start(reference.part_offset))
        .map_err(|e| Error::io(&file.source_path, e))?;
    let mut hasher = Sha256::new();
    let mut remaining = reference.part_length;
    let mut buffer = vec![0_u8; 1024 * 1024];
    while remaining > 0 {
        let length = remaining.min(buffer.len() as u64) as usize;
        input
            .read_exact(&mut buffer[..length])
            .map_err(|e| Error::io(&file.source_path, e))?;
        hasher.update(&buffer[..length]);
        remaining -= length as u64;
    }
    Ok((hasher.finalize().into(), reference.part_length))
}

fn xl_uuid(domain: &[u8], content_id: Uuid, part_index: u32) -> Uuid {
    let digest = Sha256::new()
        .chain_update(b"glacierpack/v1/xl-")
        .chain_update(domain)
        .chain_update(content_id.as_bytes())
        .chain_update(part_index.to_le_bytes())
        .finalize();
    Uuid::from_bytes(digest[..16].try_into().expect("SHA-256 prefix is a UUID"))
}
