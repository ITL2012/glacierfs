//! Read-only filesystem indexing and dry-run packetization with measured metrics.

use crate::catalog::EntryKind;
use crate::config::Config;
use crate::model::{SimilarityPolicy, StorageClass};
use crate::pack::{GPK_FOOTER_LEN, GPK_HEADER_LEN, GPK_RECORD_HEADER_LEN, PackBuildInput};
use crate::packing::ScannedFile;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PlanAccuracy {
    Estimated,
    ExactTemporaryBuild,
}

#[derive(Debug, Clone)]
pub struct PacketPlanOptions {
    pub target_pack_size: u64,
    pub max_pack_size: u64,
    pub compression_level: i32,
    pub frame_size: usize,
    pub similarity_policy: SimilarityPolicy,
    pub dictionary_enabled: bool,
    pub accuracy: PlanAccuracy,
    pub metadata: crate::pack::PackMetadataOptions,
    pub progress_file: Option<PathBuf>,
    pub stop_after_packs: Option<u64>,
}

impl PacketPlanOptions {
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self {
            target_pack_size: config.packing.target_pack_size,
            max_pack_size: config.packing.max_pack_size,
            compression_level: config.packing.compression_level,
            frame_size: config.packing.compression_frame_size,
            similarity_policy: config.packing.similarity_policy,
            dictionary_enabled: config.packing.dictionary_enabled,
            accuracy: PlanAccuracy::Estimated,
            metadata: crate::pack::PackMetadataOptions::from_config(config),
            progress_file: None,
            stop_after_packs: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedFile {
    pub content_id: Uuid,
    pub paths: Vec<PathBuf>,
    pub original_size: u64,
    pub plaintext_sha256: [u8; 32],
    pub compressed_size: u64,
    pub compression_algorithm: crate::model::CompressionAlgorithm,
    pub compression_savings_bytes: u64,
    #[serde(default)]
    pub xl_part: Option<crate::pack::XlPart>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlannedPack {
    pub plan_index: u64,
    pub files: Vec<PlannedFile>,
    pub file_count: u64,
    pub original_bytes: u64,
    pub compressed_bytes: u64,
    pub encrypted_record_bytes: u64,
    pub total_pack_bytes: u64,
    pub pack_overhead_bytes: u64,
    pub binary_index_bytes: u64,
    pub sqlite_inventory_bytes: u64,
    pub binary_index_compressed: bool,
    pub largest_file_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketPlanReport {
    pub generated_at_unix: i64,
    pub accuracy: PlanAccuracy,
    pub similarity_policy: SimilarityPolicy,
    pub target_pack_size: u64,
    pub max_pack_size: u64,
    pub logical_files: u64,
    pub unique_contents: u64,
    pub duplicate_files_eliminated: u64,
    pub skipped_files: u64,
    pub skipped_bytes: u64,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub duplicate_bytes: u64,
    pub pack_count: u64,
    pub compressed_bytes: u64,
    pub encrypted_record_bytes: u64,
    pub physical_pack_bytes: u64,
    pub pack_overhead_bytes: u64,
    pub binary_index_bytes: u64,
    pub sqlite_inventory_bytes: u64,
    pub compressed_index_packs: u64,
    pub glacier_metadata_bytes: u64,
    pub billable_archive_bytes: u64,
    pub compression_savings_bytes: u64,
    pub net_savings_bytes: i128,
    pub packing_efficiency: f64,
    pub largest_pack_bytes: u64,
    pub largest_pack_file_count: u64,
    pub cross_file_compression_enabled: bool,
    pub dictionary_compressed_files: u64,
    pub uploaded_bytes: u64,
    pub packs: Vec<PlannedPack>,
    pub notes: Vec<String>,
}

struct PlannedFileBuilder {
    file: ScannedFile,
    paths: Vec<PathBuf>,
}

pub fn plan_packets(
    config: &Config,
    source: &Path,
    options: &PacketPlanOptions,
) -> Result<PacketPlanReport> {
    plan_packets_inner(config, source, options, None, None)
}

pub fn plan_packets_with_decider(
    config: &Config,
    source: &Path,
    options: &PacketPlanOptions,
    manifest_path: &Path,
) -> Result<PacketPlanReport> {
    let decider = crate::decider::load_selection(manifest_path, None)?;
    let selection = crate::selection::Selection::from_decider(&decider);
    plan_packets_inner(config, source, options, Some(&selection), None)
}

pub fn plan_packets_with_selection(
    config: &Config,
    source: &Path,
    options: &PacketPlanOptions,
    selection: &crate::selection::Selection,
) -> Result<PacketPlanReport> {
    plan_packets_inner(config, source, options, Some(selection), None)
}

pub fn plan_packets_with_selection_and_progress(
    config: &Config,
    source: &Path,
    options: &PacketPlanOptions,
    selection: &crate::selection::Selection,
    catalog: Option<&crate::catalog::Catalog>,
) -> Result<PacketPlanReport> {
    plan_packets_inner(config, source, options, Some(selection), catalog)
}

fn plan_packets_inner(
    config: &Config,
    source: &Path,
    options: &PacketPlanOptions,
    selection: Option<&crate::selection::Selection>,
    catalog: Option<&crate::catalog::Catalog>,
) -> Result<PacketPlanReport> {
    let progress = options
        .progress_file
        .as_deref()
        .map(|path| crate::progress::ProgressReporter::open(path, "packet-plan"))
        .transpose()?;
    let result = plan_packets_with_progress(
        config,
        source,
        options,
        selection,
        catalog,
        progress.as_ref(),
    );
    if let Some(progress) = progress
        && let Err(error) = &result
    {
        progress.fail(error.code())?;
    }
    result
}

fn plan_packets_with_progress(
    config: &Config,
    source: &Path,
    options: &PacketPlanOptions,
    selection: Option<&crate::selection::Selection>,
    catalog: Option<&crate::catalog::Catalog>,
    progress: Option<&crate::progress::ProgressReporter>,
) -> Result<PacketPlanReport> {
    config.validate()?;
    if options.target_pack_size == 0 || options.target_pack_size > options.max_pack_size {
        return Err(Error::Configuration(
            "invalid packet-plan target/max size".into(),
        ));
    }
    let scanned = crate::backup::scan_source_with_performance_and_evidence_and_progress(
        config.vault.id,
        source,
        selection,
        &config.performance,
        catalog,
        progress,
    )?;
    let mut unique: BTreeMap<Uuid, PlannedFileBuilder> = BTreeMap::new();
    for entry in &scanned.entries {
        if entry.kind != EntryKind::File {
            continue;
        }
        let digest = entry
            .plaintext_sha256
            .ok_or_else(|| Error::Integrity("scanned file has no digest".into()))?;
        let original_size = entry
            .original_size
            .ok_or_else(|| Error::Integrity("scanned file has no size".into()))?;
        let content_id = entry.content_id.unwrap_or_else(|| {
            crate::catalog::content_id_for(config.vault.id, &digest, original_size)
        });
        let file = scanned.files.get(&content_id).ok_or_else(|| {
            Error::Integrity("scanned content is missing from the file map".into())
        })?;
        unique
            .entry(content_id)
            .or_insert_with(|| PlannedFileBuilder {
                file: file.clone(),
                paths: Vec::new(),
            })
            .paths
            .push(PathBuf::from(&entry.path));
    }
    let files: Vec<ScannedFile> = unique.values().map(|entry| entry.file.clone()).collect();
    let fingerprint = packet_fingerprint(config, options, &scanned)?;
    let xl_plan = crate::xl::plan_groups(&files, config)?;
    let groups = xl_plan.groups;
    let xl_manifests = xl_plan.manifests;
    let xl_part_files = xl_plan.part_files;
    let mut packs = if let Some(progress) = progress {
        let resume = progress.resume()?;
        if resume
            .snapshot
            .scan_fingerprint
            .as_deref()
            .is_some_and(|stored| stored != fingerprint)
        {
            return Err(Error::UnsafeOperation(
                "source or policy changed; use a new progress file".into(),
            ));
        }
        resume.completed_packs
    } else {
        Vec::new()
    };
    if packs.len() > groups.len()
        || packs
            .iter()
            .enumerate()
            .any(|(index, pack)| pack.plan_index != index as u64)
    {
        return Err(Error::Integrity(
            "completed-pack checkpoint does not match the planned sequence".into(),
        ));
    }
    let unique_bytes = unique
        .values()
        .map(|entry| entry.file.original_size)
        .sum::<u64>();
    if let Some(progress) = progress {
        progress.scan_completed(fingerprint, unique.len() as u64, unique_bytes)?;
        progress.start_stage("plan")?;
        progress.set_totals(Some(groups.len() as u64), Some(unique_bytes))?;
        let resumed_bytes = packs.iter().map(|pack| pack.original_bytes).sum();
        progress.advance(packs.len() as u64, resumed_bytes)?;
    }
    let exact_scratch = if options.accuracy == PlanAccuracy::ExactTemporaryBuild {
        std::fs::create_dir_all(&config.encryption.scratch_directory)
            .map_err(|e| Error::io(&config.encryption.scratch_directory, e))?;
        Some(
            tempfile::Builder::new()
                .prefix("gpk-packet-plan")
                .tempdir_in(&config.encryption.scratch_directory)
                .map_err(Error::IoDirect)?,
        )
    } else {
        None
    };
    let keys = crate::keys::Keyring::from_master(Uuid::new_v4(), [0; 32]);
    for (index, group) in groups.into_iter().enumerate() {
        if index < packs.len() {
            continue;
        }
        if let Some(limit) = options.stop_after_packs
            && packs.len() >= limit as usize
        {
            return Err(Error::Other(anyhow::anyhow!(
                "planned interruption after {limit} packs"
            )));
        }
        let pack = plan_pack(
            &unique,
            group,
            index as u64,
            options,
            exact_scratch.as_ref().map(|directory| directory.path()),
            &keys,
            &xl_manifests,
        )?;
        if let Some(progress) = progress {
            progress.pack_completed(&pack)?;
        }
        packs.push(pack);
    }
    for path in xl_part_files {
        let _ = std::fs::remove_file(path);
    }
    let compressed_bytes = packs.iter().map(|pack| pack.compressed_bytes).sum::<u64>();
    let physical_pack_bytes = packs.iter().map(|pack| pack.total_pack_bytes).sum::<u64>();
    let glacier_metadata_bytes = if matches!(
        config.vault.storage_class,
        StorageClass::GlacierDeepArchive | StorageClass::GlacierFlexibleRetrieval
    ) {
        packs.len() as u64 * 40 * 1024
    } else {
        0
    };
    let billable_archive_bytes = physical_pack_bytes.saturating_add(glacier_metadata_bytes);
    let logical_files = scanned.logical_files;
    let unique_contents = unique.len() as u64;
    let mut notes = vec![
        "No objects are uploaded. Exact mode builds and verifies temporary encrypted packs, then deletes them.".into(),
        if options.dictionary_enabled {
            "Same-pack dictionary compression is enabled and used only when strictly smaller than independent compression.".into()
        } else {
            "Each record is independently compressed. Similarity ordering does not by itself create cross-file compression savings.".into()
        },
        "Duplicate aliases remain separate logical paths but share one physical content record.".into(),
    ];
    if options.accuracy == PlanAccuracy::Estimated {
        notes.push("Estimated pack totals include an approximate index/SQLite overhead; use --exact for measured totals.".into());
        if options.dictionary_enabled {
            notes.push("Dictionary savings are evaluated only by exact temporary pack construction, not by estimated mode.".into());
        }
    }
    if let Some(progress) = progress {
        progress.complete()?;
    }
    Ok(PacketPlanReport {
        generated_at_unix: crate::storage::now_unix(),
        accuracy: options.accuracy,
        similarity_policy: options.similarity_policy,
        target_pack_size: options.target_pack_size,
        max_pack_size: options.max_pack_size,
        logical_files,
        unique_contents,
        duplicate_files_eliminated: logical_files.saturating_sub(unique_contents),
        skipped_files: scanned.skipped_files,
        skipped_bytes: scanned.skipped_bytes,
        logical_bytes: scanned.total_bytes,
        unique_bytes,
        duplicate_bytes: scanned.total_bytes.saturating_sub(unique_bytes),
        pack_count: packs.len() as u64,
        compressed_bytes,
        encrypted_record_bytes: packs.iter().map(|pack| pack.encrypted_record_bytes).sum(),
        physical_pack_bytes,
        pack_overhead_bytes: physical_pack_bytes.saturating_sub(compressed_bytes),
        binary_index_bytes: packs.iter().map(|pack| pack.binary_index_bytes).sum(),
        sqlite_inventory_bytes: packs.iter().map(|pack| pack.sqlite_inventory_bytes).sum(),
        compressed_index_packs: packs
            .iter()
            .filter(|pack| pack.binary_index_compressed)
            .count() as u64,
        glacier_metadata_bytes,
        billable_archive_bytes,
        compression_savings_bytes: unique_bytes.saturating_sub(compressed_bytes),
        net_savings_bytes: i128::from(unique_bytes) - i128::from(billable_archive_bytes),
        packing_efficiency: if physical_pack_bytes == 0 {
            1.0
        } else {
            unique_bytes as f64 / physical_pack_bytes as f64
        },
        largest_pack_bytes: packs
            .iter()
            .map(|pack| pack.total_pack_bytes)
            .max()
            .unwrap_or(0),
        largest_pack_file_count: packs.iter().map(|pack| pack.file_count).max().unwrap_or(0),
        cross_file_compression_enabled: options.dictionary_enabled,
        dictionary_compressed_files: packs
            .iter()
            .flat_map(|pack| &pack.files)
            .filter(|file| {
                file.compression_algorithm == crate::model::CompressionAlgorithm::ZstdDictionary
            })
            .count() as u64,
        uploaded_bytes: 0,
        packs,
        notes,
    })
}

fn hash_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn packet_fingerprint(
    config: &Config,
    options: &PacketPlanOptions,
    scanned: &crate::backup::ScannedSource,
) -> Result<String> {
    let mut hasher = Sha256::new();
    hash_field(&mut hasher, b"glacierfs/v1/packet-plan");
    hash_field(&mut hasher, &serde_json::to_vec(config)?);
    hash_field(&mut hasher, format!("{:?}", options.accuracy).as_bytes());
    hash_field(&mut hasher, options.similarity_policy.name().as_bytes());
    hash_field(&mut hasher, &options.target_pack_size.to_le_bytes());
    hash_field(&mut hasher, &options.max_pack_size.to_le_bytes());
    hash_field(&mut hasher, &options.compression_level.to_le_bytes());
    hash_field(&mut hasher, &options.frame_size.to_le_bytes());
    hash_field(&mut hasher, &[u8::from(options.dictionary_enabled)]);
    hash_field(&mut hasher, &serde_json::to_vec(&scanned.entries)?);
    hash_field(&mut hasher, &serde_json::to_vec(&scanned.files)?);
    Ok(hex::encode(hasher.finalize()))
}

fn plan_pack(
    unique: &BTreeMap<Uuid, PlannedFileBuilder>,
    group: Vec<ScannedFile>,
    plan_index: u64,
    options: &PacketPlanOptions,
    exact_scratch: Option<&Path>,
    keys: &crate::keys::Keyring,
    xl_manifests: &BTreeMap<Uuid, crate::pack::XlPackManifest>,
) -> Result<PlannedPack> {
    let mut files = Vec::new();
    let mut encrypted_record_bytes = 0_u64;
    let mut total_pack_bytes;
    let binary_index_bytes;
    let sqlite_inventory_bytes;
    let binary_index_compressed;
    if let Some(scratch) = exact_scratch {
        let inputs: Vec<PackBuildInput> = group
            .iter()
            .map(|file| PackBuildInput {
                source_path: file.source_path.clone(),
                content_id: file.content_id,
                plaintext_sha256: file.plaintext_sha256,
                original_size: file.original_size,
                metadata: file.metadata.clone(),
                xl_part: file.xl_part.clone(),
            })
            .collect();
        let path = scratch.join(format!("plan-{plan_index}.gpk"));
        let built = crate::pack::build_pack_with_dictionary_and_spools(
            &path,
            &inputs,
            keys,
            options.compression_level,
            options.frame_size,
            options.dictionary_enabled,
            &BTreeMap::new(),
            None,
            1,
            options.metadata,
            xl_manifests,
        )?;
        crate::pack::verify_pack(&built.path, keys)?;
        if built.file_size > options.max_pack_size {
            return Err(Error::UnsafeOperation(format!(
                "planned pack {plan_index} exceeds the maximum pack size"
            )));
        }
        for record in &built.index.records {
            let builder = &unique[&record.content_id];
            files.push(PlannedFile {
                content_id: record.content_id,
                paths: builder.paths.clone(),
                original_size: record.original_size,
                plaintext_sha256: record.plaintext_sha256,
                compressed_size: record.compressed_size,
                compression_algorithm: record.compression_algorithm,
                compression_savings_bytes: record
                    .original_size
                    .saturating_sub(record.compressed_size),
                xl_part: built
                    .index
                    .xl_manifest
                    .as_ref()
                    .map(|manifest| manifest.part.clone()),
            });
        }
        encrypted_record_bytes = built.index.total_encrypted_bytes;
        total_pack_bytes = built.file_size;
        binary_index_bytes = built.binary_index_bytes;
        sqlite_inventory_bytes = built.database_bytes;
        binary_index_compressed = built.binary_index_compressed;
    } else {
        let mut estimated_index_bytes = 40_u64;
        total_pack_bytes =
            (GPK_HEADER_LEN + GPK_FOOTER_LEN) as u64 + u64::from(options.metadata.sqlite_page_size);
        for file in &group {
            let compressed_size = estimate_compressed_size(file, options.compression_level)?;
            let builder = &unique[&file.content_id];
            let metadata_size =
                bincode::serde::encode_to_vec(&file.metadata, bincode::config::standard())
                    .map_err(|error| Error::Other(error.into()))?
                    .len() as u64;
            let frames = if compressed_size == 0 {
                1
            } else {
                compressed_size.div_ceil(options.frame_size as u64)
            };
            encrypted_record_bytes = encrypted_record_bytes
                .saturating_add(compressed_size.saturating_add(frames.saturating_mul(16)));
            total_pack_bytes = total_pack_bytes
                .saturating_add(GPK_RECORD_HEADER_LEN as u64)
                .saturating_add(metadata_size + 16)
                .saturating_add(compressed_size)
                .saturating_add(frames * 16)
                .saturating_add(192);
            estimated_index_bytes = estimated_index_bytes.saturating_add(192);
            files.push(PlannedFile {
                content_id: file.content_id,
                paths: builder.paths.clone(),
                original_size: file.original_size,
                plaintext_sha256: file.plaintext_sha256,
                compressed_size,
                compression_algorithm: crate::model::CompressionAlgorithm::Zstd,
                compression_savings_bytes: file.original_size.saturating_sub(compressed_size),
                xl_part: file.xl_part.clone(),
            });
        }
        binary_index_bytes = estimated_index_bytes;
        sqlite_inventory_bytes = u64::from(options.metadata.sqlite_page_size);
        binary_index_compressed = false;
    }
    let original_bytes = group.iter().map(|file| file.original_size).sum();
    let compressed_bytes = files.iter().map(|file| file.compressed_size).sum();
    let largest_file_bytes = group
        .iter()
        .map(|file| file.original_size)
        .max()
        .unwrap_or(0);
    Ok(PlannedPack {
        plan_index,
        file_count: files.len() as u64,
        original_bytes,
        compressed_bytes,
        encrypted_record_bytes,
        total_pack_bytes,
        pack_overhead_bytes: total_pack_bytes.saturating_sub(compressed_bytes),
        binary_index_bytes,
        sqlite_inventory_bytes,
        binary_index_compressed,
        largest_file_bytes,
        files,
    })
}

fn estimate_compressed_size(file: &ScannedFile, level: i32) -> Result<u64> {
    struct CountingWriter(u64);
    impl std::io::Write for CountingWriter {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0 += buffer.len() as u64;
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let input = File::open(&file.source_path).map_err(|e| Error::io(&file.source_path, e))?;
    let mut output = CountingWriter(0);
    zstd::stream::copy_encode(input, &mut output, level)
        .map_err(|e| Error::io(&file.source_path, e))?;
    Ok(output.0.min(file.original_size))
}
