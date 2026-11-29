use crate::config::Config;
use crate::io_control::{ControlledReader, ControlledWriter, IoController, IoKind};
use crate::packing::ScannedFile;
use crate::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::{Builder as TempBuilder, NamedTempFile};
use uuid::Uuid;

#[derive(Debug)]
pub struct CompressionSpool {
    raw: NamedTempFile,
    compressed: Option<NamedTempFile>,
    pub content_id: Uuid,
    pub plaintext_sha256: [u8; 32],
    pub original_size: u64,
    pub compression_level: i32,
    pub compressed_size: Option<u64>,
    pub compressed_sha256: Option<[u8; 32]>,
}

impl CompressionSpool {
    pub fn create(
        input: &ScannedFile,
        compression_level: i32,
        directory: &Path,
        controller: Option<Arc<IoController>>,
        workers: usize,
    ) -> Result<Self> {
        let mut raw = TempBuilder::new()
            .prefix("gpk-shared-raw")
            .tempfile_in(directory)
            .map_err(Error::IoDirect)?;
        let source =
            File::open(&input.source_path).map_err(|e| Error::io(&input.source_path, e))?;
        let mut reader: Box<dyn Read> = if let Some(controller) = &controller {
            Box::new(ControlledReader::new(
                source,
                controller.clone(),
                IoKind::Source,
                workers,
            ))
        } else {
            Box::new(source)
        };
        let mut writer: Box<dyn Write> = if let Some(controller) = &controller {
            Box::new(ControlledWriter::new(
                raw.as_file_mut(),
                controller.clone(),
                workers,
            ))
        } else {
            Box::new(raw.as_file_mut())
        };
        let (digest, size) = copy_and_hash(&mut reader, &mut writer)?;
        drop(writer);
        if digest != input.plaintext_sha256 || size != input.original_size {
            return Err(Error::Integrity(format!(
                "shared spool source {} changed from its scanned identity",
                input.source_path.display()
            )));
        }
        raw.as_file_mut().sync_all().map_err(Error::IoDirect)?;
        let mut compressed = None;
        let mut compressed_size = None;
        let mut compressed_sha256 = None;
        if compression_level > 0 && input.original_size > 0 {
            let mut candidate = TempBuilder::new()
                .prefix("gpk-shared-zstd")
                .tempfile_in(directory)
                .map_err(Error::IoDirect)?;
            raw.as_file_mut()
                .seek(SeekFrom::Start(0))
                .map_err(Error::IoDirect)?;
            let writer: Box<dyn Write> = if let Some(controller) = &controller {
                Box::new(ControlledWriter::new(
                    candidate.as_file_mut(),
                    controller.clone(),
                    workers,
                ))
            } else {
                Box::new(candidate.as_file_mut())
            };
            zstd::stream::copy_encode(raw.as_file_mut(), writer, compression_level)
                .map_err(Error::IoDirect)?;
            candidate
                .as_file_mut()
                .sync_all()
                .map_err(Error::IoDirect)?;
            let size = candidate
                .as_file()
                .metadata()
                .map_err(Error::IoDirect)?
                .len();
            if size < input.original_size {
                candidate
                    .as_file_mut()
                    .seek(SeekFrom::Start(0))
                    .map_err(Error::IoDirect)?;
                let (digest, read) = crate::crypto::hash_reader(candidate.as_file_mut())?;
                if read != size {
                    return Err(Error::Integrity(
                        "shared compressed spool size changed".into(),
                    ));
                }
                compressed = Some(candidate);
                compressed_size = Some(size);
                compressed_sha256 = Some(digest);
            }
        }
        Ok(Self {
            raw,
            compressed,
            content_id: input.content_id,
            plaintext_sha256: input.plaintext_sha256,
            original_size: input.original_size,
            compression_level,
            compressed_size,
            compressed_sha256,
        })
    }

    pub fn matches(
        &self,
        content_id: Uuid,
        plaintext_sha256: [u8; 32],
        original_size: u64,
        compression_level: i32,
    ) -> bool {
        self.content_id == content_id
            && self.plaintext_sha256 == plaintext_sha256
            && self.original_size == original_size
            && self.compression_level == compression_level
    }

    pub fn raw_path(&self) -> &Path {
        self.raw.path()
    }

    pub fn compressed_path(&self) -> Option<&Path> {
        self.compressed.as_ref().map(NamedTempFile::path)
    }

    pub fn reopen_raw(&self) -> Result<File> {
        self.raw.as_file().try_clone().map_err(Error::IoDirect)
    }
}

pub fn build_shared_spools(
    files: &[ScannedFile],
    config: &Config,
    controller: Option<Arc<IoController>>,
) -> Result<BTreeMap<Uuid, Arc<CompressionSpool>>> {
    let mut eligible = Vec::new();
    let mut budget = config.performance.shared_spool_plaintext_budget;
    if !config.cache.hot_cache_enabled || config.packing.compression_level <= 0 {
        return Ok(BTreeMap::new());
    }
    for file in files {
        if file.original_size == 0 || file.original_size > budget {
            continue;
        }
        budget -= file.original_size;
        eligible.push(file.clone());
    }
    if eligible.is_empty() {
        return Ok(BTreeMap::new());
    }
    std::fs::create_dir_all(&config.encryption.scratch_directory)
        .map_err(|e| Error::io(&config.encryption.scratch_directory, e))?;
    let workers = config.performance.pack_workers.max(1);
    let create = |file: ScannedFile| {
        let spool = CompressionSpool::create(
            &file,
            config.packing.compression_level,
            &config.encryption.scratch_directory,
            controller.clone(),
            workers,
        )?;
        Ok((file.content_id, Arc::new(spool)))
    };
    use rayon::prelude::*;
    if workers == 1 {
        return eligible.into_iter().map(create).collect();
    }
    rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .build()
        .map_err(|error| Error::Other(error.into()))?
        .install(|| eligible.into_par_iter().map(create).collect())
}

fn copy_and_hash(reader: &mut dyn Read, writer: &mut dyn Write) -> Result<([u8; 32], u64)> {
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer).map_err(Error::IoDirect)?;
        if read == 0 {
            break;
        }
        writer.write_all(&buffer[..read]).map_err(Error::IoDirect)?;
        hasher.update(&buffer[..read]);
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| Error::Integrity("shared spool size overflow".into()))?;
    }
    Ok((hasher.finalize().into(), total))
}

pub fn shared_spool_paths(
    spools: &BTreeMap<Uuid, Arc<CompressionSpool>>,
) -> BTreeMap<Uuid, (PathBuf, Option<PathBuf>)> {
    spools
        .iter()
        .map(|(id, spool)| {
            (
                *id,
                (
                    spool.raw_path().to_path_buf(),
                    spool.compressed_path().map(Path::to_path_buf),
                ),
            )
        })
        .collect()
}
