//! Read-only, deterministic profiling of a source workload.
//!
//! The profiler deliberately does not retain the source root. Every path in the
//! returned profile is relative to that root, so serializing a profile does not
//! disclose an absolute source path.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const SMALL_FILE_THRESHOLD_BYTES: u64 = 1024 * 1024;
const HASH_BUFFER_SIZE: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileProfile {
    /// Path relative to the profiled root, never an absolute source path.
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub path: PathBuf,
    /// Number of bytes actually read while hashing the file.
    pub size: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub size: u64,
    pub sha256: [u8; 32],
    pub file_count: u64,
    pub deduplicated_bytes: u64,
    #[serde(with = "crate::path_encoding::pathbuf_vec_serde")]
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeBucket {
    pub label: String,
    pub min_bytes: u64,
    /// Exclusive upper bound; `None` denotes the unbounded final bucket.
    pub max_bytes: Option<u64>,
    pub file_count: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SmallFileCounts {
    pub under_4_kib: u64,
    pub under_64_kib: u64,
    pub under_1_mib: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryProfile {
    /// Relative directory path. The empty path is the profiled root.
    #[serde(with = "crate::path_encoding::pathbuf_serde")]
    pub path: PathBuf,
    /// Aggregate including all descendant directories.
    pub file_count: u64,
    pub total_bytes: u64,
    /// Aggregate for files directly in this directory only.
    pub direct_file_count: u64,
    pub direct_total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkloadProfile {
    pub generated_at_unix: i64,
    pub estimated_changed_bytes_per_backup: Option<u64>,
    pub expected_snapshot_retention_months: Option<u32>,
    /// Logical regular-file bytes, including duplicate copies.
    pub total_bytes: u64,
    pub file_count: u64,
    /// Physical bytes and files remaining after `(SHA-256, size)` deduplication.
    pub unique_bytes: u64,
    pub unique_file_count: u64,
    pub duplicate_file_count: u64,
    pub duplicate_bytes: u64,
    pub size_histogram: Vec<SizeBucket>,
    pub small_file_count: u64,
    pub small_file_threshold: u64,
    pub small_file_counts: SmallFileCounts,
    pub median_file_size: f64,
    pub average_file_size: f64,
    pub largest_file_size: u64,
    /// Sizes of every logical file, in deterministic relative-path order.
    pub file_sizes: Vec<u64>,
    /// Sizes supplied to packing after whole-file content deduplication.
    /// Indices in restore workloads refer to this sequence.
    pub unique_file_sizes: Vec<u64>,
    pub files: Vec<FileProfile>,
    pub duplicate_groups: Vec<DuplicateGroup>,
    pub directories: Vec<DirectoryProfile>,
}

impl Default for WorkloadProfile {
    fn default() -> Self {
        Self {
            generated_at_unix: 0,
            estimated_changed_bytes_per_backup: None,
            expected_snapshot_retention_months: None,
            total_bytes: 0,
            file_count: 0,
            unique_bytes: 0,
            unique_file_count: 0,
            duplicate_file_count: 0,
            duplicate_bytes: 0,
            size_histogram: empty_histogram(),
            small_file_count: 0,
            small_file_threshold: SMALL_FILE_THRESHOLD_BYTES,
            small_file_counts: SmallFileCounts::default(),
            median_file_size: 0.0,
            average_file_size: 0.0,
            largest_file_size: 0,
            file_sizes: Vec::new(),
            unique_file_sizes: Vec::new(),
            files: Vec::new(),
            duplicate_groups: Vec::new(),
            directories: Vec::new(),
        }
    }
}

impl WorkloadProfile {
    /// Construct a profile of already-unique physical file sizes.
    ///
    /// This is useful for simulations that do not need paths or hashes. Real
    /// source trees should always be measured with [`profile_path`].
    #[must_use]
    pub fn from_unique_file_sizes(sizes: Vec<u64>) -> Self {
        let total_bytes = sizes.iter().copied().sum();
        let file_count = sizes.len() as u64;
        let mut profile = Self {
            total_bytes,
            file_count,
            unique_bytes: total_bytes,
            unique_file_count: file_count,
            median_file_size: median(&sizes),
            average_file_size: if sizes.is_empty() {
                0.0
            } else {
                total_bytes as f64 / file_count as f64
            },
            largest_file_size: sizes.iter().copied().max().unwrap_or(0),
            small_file_count: sizes
                .iter()
                .filter(|&&size| size < SMALL_FILE_THRESHOLD_BYTES)
                .count() as u64,
            small_file_counts: SmallFileCounts {
                under_4_kib: sizes.iter().filter(|&&size| size < 4 * 1024).count() as u64,
                under_64_kib: sizes.iter().filter(|&&size| size < 64 * 1024).count() as u64,
                under_1_mib: sizes
                    .iter()
                    .filter(|&&size| size < SMALL_FILE_THRESHOLD_BYTES)
                    .count() as u64,
            },
            file_sizes: sizes.clone(),
            unique_file_sizes: sizes,
            ..Self::default()
        };
        profile.size_histogram = histogram(&profile.file_sizes);
        profile
    }

    /// The exact physical sizes used by the pack simulator.
    #[must_use]
    pub fn packing_file_sizes(&self) -> &[u64] {
        if self.unique_file_sizes.is_empty() && !self.file_sizes.is_empty() {
            &self.file_sizes
        } else {
            &self.unique_file_sizes
        }
    }

    #[must_use]
    pub fn duplicate_ratio(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            self.duplicate_bytes as f64 / self.total_bytes as f64
        }
    }

    #[must_use]
    pub fn total_files(&self) -> u64 {
        self.file_count
    }

    #[must_use]
    pub fn duplicate_group_count(&self) -> usize {
        self.duplicate_groups.len()
    }
}

#[derive(Default)]
struct DirectoryTotals {
    file_count: u64,
    total_bytes: u64,
    direct_file_count: u64,
    direct_total_bytes: u64,
}

/// Measure all regular files beneath `path` without following symbolic links.
///
/// Duplicate detection is based on the actual bytes read and their SHA-256,
/// combined with the measured size; names and metadata are not used as content
/// identities. Special files and symbolic links are excluded. The walk and all
/// emitted collections have deterministic ordering.
pub fn profile_path(path: &Path) -> Result<WorkloadProfile> {
    let mut profile = WorkloadProfile {
        generated_at_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|error| Error::Other(error.into()))?
            .as_secs() as i64,
        ..WorkloadProfile::default()
    };
    let mut directories: BTreeMap<PathBuf, DirectoryTotals> = BTreeMap::new();
    let mut content_groups: BTreeMap<(u64, [u8; 32]), Vec<usize>> = BTreeMap::new();
    let mut unique_seen: BTreeMap<(u64, [u8; 32]), usize> = BTreeMap::new();
    let root_is_directory = std::fs::symlink_metadata(path)
        .map_err(|error| Error::io(path, error))?
        .is_dir();

    if root_is_directory {
        directories.insert(PathBuf::new(), DirectoryTotals::default());
    }

    let walker = WalkDir::new(path).follow_links(false).sort_by_file_name();
    for entry in walker {
        let entry = entry.map_err(|error| walk_error(path, error))?;
        if !entry.file_type().is_file() {
            continue;
        }

        let relative = entry.path().strip_prefix(path).unwrap_or_else(|_| {
            // A single-file root has an empty strip_prefix result. Its name is
            // still a useful relative logical path.
            Path::new("")
        });
        let relative = if relative.as_os_str().is_empty() {
            entry
                .path()
                .file_name()
                .map(PathBuf::from)
                .unwrap_or_default()
        } else {
            relative.to_path_buf()
        };

        let (size, sha256) = hash_file(entry.path())?;
        let file_index = profile.files.len();
        profile.files.push(FileProfile {
            path: relative.clone(),
            size,
            sha256,
        });
        profile.file_sizes.push(size);
        profile.total_bytes = profile
            .total_bytes
            .checked_add(size)
            .ok_or_else(|| Error::Configuration("workload byte count overflow".into()))?;
        profile.file_count = profile
            .file_count
            .checked_add(1)
            .ok_or_else(|| Error::Configuration("workload regular-file count overflow".into()))?;
        profile.largest_file_size = profile.largest_file_size.max(size);

        content_groups
            .entry((size, sha256))
            .or_default()
            .push(file_index);
        if let std::collections::btree_map::Entry::Vacant(entry) = unique_seen.entry((size, sha256))
        {
            entry.insert(profile.unique_file_sizes.len());
            profile.unique_file_sizes.push(size);
            profile.unique_bytes = profile.unique_bytes.checked_add(size).ok_or_else(|| {
                Error::Configuration("unique workload byte count overflow".into())
            })?;
        }

        let direct_directory = relative.parent().unwrap_or(Path::new("")).to_path_buf();
        let mut ancestor = Some(direct_directory.as_path());
        while let Some(directory) = ancestor {
            let totals = directories.entry(directory.to_path_buf()).or_default();
            totals.file_count += 1;
            totals.total_bytes += size;
            if directory == direct_directory {
                totals.direct_file_count += 1;
                totals.direct_total_bytes += size;
            }
            if directory.as_os_str().is_empty() {
                break;
            }
            ancestor = directory.parent();
        }
    }

    profile.unique_file_count = profile.unique_file_sizes.len() as u64;
    profile.duplicate_file_count = profile.file_count - profile.unique_file_count;
    profile.duplicate_bytes = profile.total_bytes - profile.unique_bytes;
    profile.median_file_size = median(&profile.file_sizes);
    profile.average_file_size = if profile.file_count == 0 {
        0.0
    } else {
        profile.total_bytes as f64 / profile.file_count as f64
    };
    profile.small_file_count = profile
        .file_sizes
        .iter()
        .filter(|&&size| size < profile.small_file_threshold)
        .count() as u64;
    profile.small_file_counts = SmallFileCounts {
        under_4_kib: profile
            .file_sizes
            .iter()
            .filter(|&&size| size < 4 * 1024)
            .count() as u64,
        under_64_kib: profile
            .file_sizes
            .iter()
            .filter(|&&size| size < 64 * 1024)
            .count() as u64,
        under_1_mib: profile.small_file_count,
    };
    profile.size_histogram = histogram(&profile.file_sizes);

    for ((size, sha256), indices) in content_groups {
        if indices.len() < 2 {
            continue;
        }
        let copies = indices.len() as u64;
        profile.duplicate_groups.push(DuplicateGroup {
            size,
            sha256,
            file_count: copies,
            deduplicated_bytes: size * (copies - 1),
            paths: indices
                .into_iter()
                .map(|index| profile.files[index].path.clone())
                .collect(),
        });
    }

    profile.directories = directories
        .into_iter()
        .map(|(path, totals)| DirectoryProfile {
            path,
            file_count: totals.file_count,
            total_bytes: totals.total_bytes,
            direct_file_count: totals.direct_file_count,
            direct_total_bytes: totals.direct_total_bytes,
        })
        .collect();

    Ok(profile)
}

fn hash_file(path: &Path) -> Result<(u64, [u8; 32])> {
    let mut file = File::open(path).map_err(|error| Error::io(path, error))?;
    if !file
        .metadata()
        .map_err(|error| Error::io(path, error))?
        .is_file()
    {
        return Err(Error::UnsafeOperation(format!(
            "regular file changed type while profiling: {}",
            path.display()
        )));
    }

    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_SIZE];
    let mut size = 0_u64;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| Error::io(path, error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| Error::Configuration("file size overflow while profiling".into()))?;
    }
    Ok((size, hasher.finalize().into()))
}

fn walk_error(root: &Path, error: walkdir::Error) -> Error {
    let path = error.path().unwrap_or(root).to_path_buf();
    let message = error.to_string();
    match error.into_io_error() {
        Some(error) => Error::io(path, error),
        None => Error::io(path, std::io::Error::other(message)),
    }
}

fn median(sizes: &[u64]) -> f64 {
    if sizes.is_empty() {
        return 0.0;
    }
    let mut sorted = sizes.to_vec();
    sorted.sort_unstable();
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        sorted[middle - 1] as f64 / 2.0 + sorted[middle] as f64 / 2.0
    } else {
        sorted[middle] as f64
    }
}

fn empty_histogram() -> Vec<SizeBucket> {
    histogram(&[])
}

fn histogram(sizes: &[u64]) -> Vec<SizeBucket> {
    const BUCKETS: &[(&str, u64, Option<u64>)] = &[
        ("0 B", 0, Some(1)),
        ("[1 B, 4 KiB)", 1, Some(4 * 1024)),
        ("[4 KiB, 64 KiB)", 4 * 1024, Some(64 * 1024)),
        ("[64 KiB, 1 MiB)", 64 * 1024, Some(1024 * 1024)),
        ("[1 MiB, 16 MiB)", 1024 * 1024, Some(16 * 1024 * 1024)),
        (
            "[16 MiB, 256 MiB)",
            16 * 1024 * 1024,
            Some(256 * 1024 * 1024),
        ),
        (
            "[256 MiB, 1 GiB)",
            256 * 1024 * 1024,
            Some(1024 * 1024 * 1024),
        ),
        (
            "[1 GiB, 5 GiB)",
            1024 * 1024 * 1024,
            Some(5 * 1024 * 1024 * 1024),
        ),
        ("[5 GiB, infinity)", 5 * 1024 * 1024 * 1024, None),
    ];

    BUCKETS
        .iter()
        .map(|(label, minimum, maximum)| {
            let matching = sizes
                .iter()
                .filter(|&&size| size >= *minimum && maximum.is_none_or(|maximum| size < maximum));
            let mut file_count = 0_u64;
            let mut total_bytes = 0_u64;
            for size in matching {
                file_count += 1;
                total_bytes += size;
            }
            SizeBucket {
                label: (*label).to_owned(),
                min_bytes: *minimum,
                max_bytes: *maximum,
                file_count,
                total_bytes,
            }
        })
        .collect()
}
