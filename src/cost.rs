//! Regional pricing, whole-file pack simulation, and cost/risk optimization.

use crate::model::{ProtectionMode, SimilarityPolicy, StorageClass};
use crate::profile::WorkloadProfile;
use crate::storage::RestoreTier;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const CANDIDATE_PACK_SIZES: [u64; 7] = [
    256 * MIB,
    512 * MIB,
    GIB,
    2 * GIB,
    5 * GIB,
    10 * GIB,
    20 * GIB,
];
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const GLACIER_ARCHIVE_METADATA: u64 = 32 * 1024;
const GLACIER_STANDARD_METADATA: u64 = 8 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClassPricing {
    pub storage_gb_month: Option<f64>,
    pub put_per_1000: Option<f64>,
    pub restore_request_per_1000: Option<f64>,
    pub retrieval_bulk_gb: Option<f64>,
    pub retrieval_standard_gb: Option<f64>,
    pub retrieval_expedited_gb: Option<f64>,
    pub temporary_restore_gb_month: Option<f64>,
}

impl ClassPricing {
    fn retrieval_gb(&self, tier: RestoreTier) -> Option<f64> {
        match tier {
            RestoreTier::Bulk => self.retrieval_bulk_gb,
            RestoreTier::Standard => self.retrieval_standard_gb,
            RestoreTier::Expedited => self.retrieval_expedited_gb,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegionalPricing {
    pub region: String,
    pub currency: String,
    pub source: String,
    pub retrieved_at: String,
    pub standard_storage_gb_month: Option<f64>,
    pub standard_put_per_1000: Option<f64>,
    pub standard_get_per_1000: Option<f64>,
    pub internet_egress_gb: Option<f64>,
    pub interregion_transfer_gb: Option<f64>,
    pub classes: BTreeMap<String, ClassPricing>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl RegionalPricing {
    #[must_use]
    pub fn unknown(region: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            currency: "USD".into(),
            source: "manual-overrides".into(),
            retrieved_at: "UNKNOWN".into(),
            standard_storage_gb_month: None,
            standard_put_per_1000: None,
            standard_get_per_1000: None,
            internet_egress_gb: None,
            interregion_transfer_gb: None,
            classes: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    pub fn set_class(&mut self, class: StorageClass, pricing: ClassPricing) {
        self.classes.insert(class.s3_name().into(), pricing);
    }

    pub fn class(&self, class: StorageClass) -> ClassPricing {
        self.classes
            .get(class.s3_name())
            .cloned()
            .unwrap_or_default()
    }

    pub fn validate(&self) -> Result<()> {
        if self.region.is_empty() || self.currency.is_empty() || self.source.is_empty() {
            return Err(Error::Configuration(
                "pricing region/currency/source is required".into(),
            ));
        }
        let mut values = vec![
            self.standard_storage_gb_month,
            self.standard_put_per_1000,
            self.standard_get_per_1000,
            self.internet_egress_gb,
            self.interregion_transfer_gb,
        ];
        for pricing in self.classes.values() {
            values.extend([
                pricing.storage_gb_month,
                pricing.put_per_1000,
                pricing.restore_request_per_1000,
                pricing.retrieval_bulk_gb,
                pricing.retrieval_standard_gb,
                pricing.retrieval_expedited_gb,
                pricing.temporary_restore_gb_month,
            ]);
        }
        if values
            .into_iter()
            .flatten()
            .any(|value| !value.is_finite() || value < 0.0)
        {
            return Err(Error::Configuration(
                "prices must be finite and non-negative".into(),
            ));
        }
        Ok(())
    }

    /// Load simple override CSV: `storage_class,field,value`. The first line may
    /// be a header. Region/source/date are supplied separately in TOML or JSON.
    pub fn apply_csv_overrides(&mut self, path: &Path) -> Result<()> {
        let text = fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        for (line_number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(',').map(str::trim).collect();
            if fields.len() != 3 {
                return Err(Error::Configuration(format!(
                    "pricing CSV line {} must contain storage_class,field,value",
                    line_number + 1
                )));
            }
            if line_number == 0 && fields[2].eq_ignore_ascii_case("value") {
                continue;
            }
            let value = fields[2].parse::<f64>().map_err(|_| {
                Error::Configuration(format!("invalid price on CSV line {}", line_number + 1))
            })?;
            self.set_field(fields[0], fields[1], value)?;
        }
        self.validate()
    }

    pub fn set_field(&mut self, class: &str, field: &str, value: f64) -> Result<()> {
        if !value.is_finite() || value < 0.0 {
            return Err(Error::Configuration(
                "price must be finite and non-negative".into(),
            ));
        }
        match (class, field) {
            ("STANDARD", "storage_gb_month") => self.standard_storage_gb_month = Some(value),
            ("STANDARD", "put_per_1000") => self.standard_put_per_1000 = Some(value),
            ("STANDARD", "get_per_1000") => self.standard_get_per_1000 = Some(value),
            ("NETWORK", "internet_egress_gb") => self.internet_egress_gb = Some(value),
            ("NETWORK", "interregion_transfer_gb") => self.interregion_transfer_gb = Some(value),
            _ => {
                let pricing = self.classes.entry(class.into()).or_default();
                match field {
                    "storage_gb_month" => pricing.storage_gb_month = Some(value),
                    "put_per_1000" => pricing.put_per_1000 = Some(value),
                    "restore_request_per_1000" => pricing.restore_request_per_1000 = Some(value),
                    "retrieval_bulk_gb" => pricing.retrieval_bulk_gb = Some(value),
                    "retrieval_standard_gb" => pricing.retrieval_standard_gb = Some(value),
                    "retrieval_expedited_gb" => pricing.retrieval_expedited_gb = Some(value),
                    "temporary_restore_gb_month" => {
                        pricing.temporary_restore_gb_month = Some(value)
                    }
                    _ => {
                        return Err(Error::Configuration(format!(
                            "unknown pricing field {class},{field}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreWorkload {
    pub individual_file_restores_per_month: f64,
    pub directory_restores_per_month: f64,
    pub whole_snapshot_restores_per_year: f64,
    pub fraction_of_packs_restored: f64,
    pub expected_cache_hit_rate: f64,
    pub preferred_tier: String,
    pub maximum_restore_latency_seconds: Option<u64>,
}

impl Default for RestoreWorkload {
    fn default() -> Self {
        Self {
            individual_file_restores_per_month: 0.0,
            directory_restores_per_month: 0.0,
            whole_snapshot_restores_per_year: 0.0,
            fraction_of_packs_restored: 1.0,
            expected_cache_hit_rate: 0.0,
            preferred_tier: "Bulk".into(),
            maximum_restore_latency_seconds: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostOptions {
    pub storage_class: StorageClass,
    pub similarity_policy: SimilarityPolicy,
    pub protection_mode: ProtectionMode,
    pub restore: RestoreWorkload,
    pub backups_per_month: f64,
    pub changed_bytes_per_backup: u64,
    pub hot_cache_bytes: u64,
    pub restored_copy_days: u32,
    pub internet_egress_fraction: f64,
    pub multipart_part_size: u64,
    pub capsule_bytes_per_pack: u64,
    pub catalog_generation_bytes: u64,
    pub catalog_generations_retained: u32,
    pub maximum_failure_blast_radius_bytes: Option<u64>,
}

impl CostOptions {
    #[must_use]
    pub fn conservative(storage_class: StorageClass) -> Self {
        Self {
            storage_class,
            similarity_policy: SimilarityPolicy::TypeAndSize,
            protection_mode: ProtectionMode::Protected,
            restore: RestoreWorkload::default(),
            backups_per_month: 1.0,
            changed_bytes_per_backup: 0,
            hot_cache_bytes: 0,
            restored_copy_days: 7,
            internet_egress_fraction: 1.0,
            multipart_part_size: 64 * MIB,
            capsule_bytes_per_pack: 4 * 1024,
            catalog_generation_bytes: 1024 * 1024,
            catalog_generations_retained: 12,
            maximum_failure_blast_radius_bytes: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostLine {
    pub component: String,
    pub monthly: Option<f64>,
    pub annual: Option<f64>,
    pub assumption: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayoutMeasurement {
    #[default]
    Estimated,
    ExactPacketPlan,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackLayout {
    #[serde(default)]
    pub measurement: LayoutMeasurement,
    pub target_pack_size: u64,
    pub pack_count: u64,
    pub pack_sizes: Vec<u64>,
    pub largest_pack_bytes: u64,
    pub largest_pack_files: u64,
    pub average_pack_bytes: f64,
    #[serde(default)]
    pub average_record_bytes: Option<f64>,
    pub archived_payload_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackSimulation {
    pub layout: PackLayout,
    pub initial_backup_cost: Option<f64>,
    pub expected_monthly_cost: Option<f64>,
    pub expected_annual_cost: Option<f64>,
    pub monthly_restore_requests: f64,
    pub monthly_retrieval_bytes: f64,
    pub early_deletion_exposure_bytes: f64,
    pub minimum_storage_days: u16,
    pub lines: Vec<CostLine>,
    pub unknown_components: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptimizationReport {
    pub region: String,
    pub currency: String,
    pub pricing_source: String,
    pub pricing_retrieved_at: String,
    pub candidates: Vec<PackSimulation>,
    pub cheapest_candidate: Option<usize>,
    pub cheapest_within_risk_candidate: Option<usize>,
    pub best_balanced_candidate: Option<usize>,
    pub fastest_restoration_candidate: Option<usize>,
    pub pareto_front: Vec<usize>,
    pub assumptions: Vec<String>,
}

pub fn simulate_pack_layout(profile: &WorkloadProfile, target: u64) -> Result<PackLayout> {
    simulate_pack_layout_ordered(profile, target, SimilarityPolicy::SizeOnly)
}

pub fn simulate_pack_layout_ordered(
    profile: &WorkloadProfile,
    target: u64,
    similarity: SimilarityPolicy,
) -> Result<PackLayout> {
    if target == 0 {
        return Err(Error::Configuration("pack target must be positive".into()));
    }
    let mut pack_sizes = Vec::new();
    let mut pack_files = Vec::new();
    let mut current_size = 0_u64;
    let mut current_files = 0_u64;
    for size in ordered_profile_sizes(profile, similarity)? {
        if current_files > 0 && current_size.saturating_add(size) > target {
            pack_sizes.push(current_size);
            pack_files.push(current_files);
            current_size = 0;
            current_files = 0;
        }
        current_size = current_size.saturating_add(size);
        current_files += 1;
        if size >= target {
            pack_sizes.push(current_size);
            pack_files.push(current_files);
            current_size = 0;
            current_files = 0;
        }
    }
    if current_files > 0 {
        pack_sizes.push(current_size);
        pack_files.push(current_files);
    }
    let archived_payload_bytes = pack_sizes.iter().sum();
    let pack_count = pack_sizes.len() as u64;
    Ok(PackLayout {
        measurement: LayoutMeasurement::Estimated,
        target_pack_size: target,
        pack_count,
        largest_pack_bytes: pack_sizes.iter().copied().max().unwrap_or(0),
        largest_pack_files: pack_files.iter().copied().max().unwrap_or(0),
        average_pack_bytes: if pack_count == 0 {
            0.0
        } else {
            archived_payload_bytes as f64 / pack_count as f64
        },
        average_record_bytes: None,
        pack_sizes,
        archived_payload_bytes,
    })
}

fn ordered_profile_sizes(
    profile: &WorkloadProfile,
    similarity: SimilarityPolicy,
) -> Result<Vec<u64>> {
    match similarity {
        SimilarityPolicy::SizeOnly => Ok(profile.packing_file_sizes().to_vec()),
        SimilarityPolicy::ContentSimhash => Err(Error::Unsupported(
            "cost simulation needs measured SimHash fingerprints; use packet-plan for content-aware measurement".into(),
        )),
        SimilarityPolicy::TypeAndSize => {
            if profile.files.is_empty() {
                return Ok(profile.packing_file_sizes().to_vec());
            }
            let mut unique = BTreeMap::new();
            for file in &profile.files {
                unique.entry((file.size, file.sha256)).or_insert_with(|| file.path.clone());
            }
            let mut entries: Vec<(String, String, u64, String)> = unique
                .into_iter()
                .map(|((size, _), path)| {
                    let path = path.to_string_lossy().replace('\\', "/");
                    let extension = std::path::Path::new(&path)
                        .extension()
                        .and_then(|extension| extension.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let parent = std::path::Path::new(&path)
                        .parent()
                        .unwrap_or(std::path::Path::new(""))
                        .to_string_lossy()
                        .into_owned();
                    (extension, parent, size, path)
                })
                .collect();
            entries.sort();
            Ok(entries.into_iter().map(|(_, _, size, _)| size).collect())
        }
    }
}

fn priced(quantity: f64, unit_price: Option<f64>) -> Option<f64> {
    if quantity == 0.0 {
        Some(0.0)
    } else {
        unit_price.map(|price| quantity * price)
    }
}

fn sum_money(values: impl IntoIterator<Item = Option<f64>>) -> Option<f64> {
    values
        .into_iter()
        .try_fold(0.0, |total, value| value.map(|value| total + value))
}

fn line(component: &str, monthly: Option<f64>, assumption: impl Into<String>) -> CostLine {
    CostLine {
        component: component.into(),
        monthly,
        annual: monthly.map(|value| value * 12.0),
        assumption: assumption.into(),
    }
}

pub fn simulate_candidate(
    profile: &WorkloadProfile,
    target: u64,
    pricing: &RegionalPricing,
    options: &CostOptions,
) -> Result<PackSimulation> {
    let layout = simulate_pack_layout_ordered(profile, target, options.similarity_policy)?;
    simulate_candidate_with_layout(profile, &layout, pricing, options)
}

pub fn simulate_exact_packet_plan(
    profile: &WorkloadProfile,
    plan: &crate::planner::PacketPlanReport,
    pricing: &RegionalPricing,
    options: &CostOptions,
) -> Result<PackSimulation> {
    if plan.accuracy != crate::planner::PlanAccuracy::ExactTemporaryBuild {
        return Err(Error::Configuration(
            "exact cost simulation requires packet-plan --exact output".into(),
        ));
    }
    if plan.pack_count != plan.packs.len() as u64
        || plan.physical_pack_bytes
            != plan
                .packs
                .iter()
                .map(|pack| pack.total_pack_bytes)
                .sum::<u64>()
        || profile.unique_file_count != plan.unique_contents
    {
        return Err(Error::Integrity(
            "exact packet plan and workload profile are inconsistent".into(),
        ));
    }
    let average_pack_bytes = if plan.pack_count == 0 {
        0.0
    } else {
        plan.physical_pack_bytes as f64 / plan.pack_count as f64
    };
    let average_record_bytes = if plan.unique_contents == 0 {
        None
    } else {
        Some(plan.encrypted_record_bytes as f64 / plan.unique_contents as f64)
    };
    let layout = PackLayout {
        measurement: LayoutMeasurement::ExactPacketPlan,
        target_pack_size: plan.target_pack_size,
        pack_count: plan.pack_count,
        pack_sizes: plan
            .packs
            .iter()
            .map(|pack| pack.total_pack_bytes)
            .collect(),
        largest_pack_bytes: plan.largest_pack_bytes,
        largest_pack_files: plan.largest_pack_file_count,
        average_pack_bytes,
        average_record_bytes,
        archived_payload_bytes: plan.physical_pack_bytes,
    };
    simulate_candidate_with_layout(profile, &layout, pricing, options)
}

fn simulate_candidate_with_layout(
    profile: &WorkloadProfile,
    layout: &PackLayout,
    pricing: &RegionalPricing,
    options: &CostOptions,
) -> Result<PackSimulation> {
    pricing.validate()?;
    if !options.backups_per_month.is_finite()
        || options.backups_per_month <= 0.0
        || options.multipart_part_size == 0
        || !options.internet_egress_fraction.is_finite()
        || !(0.0..=1.0).contains(&options.internet_egress_fraction)
        || !options.restore.expected_cache_hit_rate.is_finite()
        || !(0.0..=1.0).contains(&options.restore.expected_cache_hit_rate)
        || !options.restore.fraction_of_packs_restored.is_finite()
        || !(0.0..=1.0).contains(&options.restore.fraction_of_packs_restored)
    {
        return Err(Error::Configuration(
            "invalid cost workload or fraction".into(),
        ));
    }
    let class = pricing.class(options.storage_class);
    let tier = if options.storage_class == StorageClass::GlacierInstantRetrieval {
        RestoreTier::Standard
    } else {
        crate::restore::parse_tier(&options.restore.preferred_tier)?
    };
    if options.storage_class != StorageClass::GlacierInstantRetrieval {
        crate::restore::validate_retrieval_tier(options.storage_class, tier)?;
    }
    let replicas = if options.protection_mode == ProtectionMode::Mirror {
        2.0
    } else {
        1.0
    };
    let objects = layout.pack_count as f64;
    let cold_restore_misses = 1.0 - options.restore.expected_cache_hit_rate;
    let average_pack = layout.average_pack_bytes;
    let directory_packs = average_directory_packs(profile, layout);
    let file_requests = options.restore.individual_file_restores_per_month * cold_restore_misses;
    let directory_requests =
        options.restore.directory_restores_per_month * cold_restore_misses * directory_packs;
    let whole_requests = if options.storage_class == StorageClass::GlacierInstantRetrieval {
        0.0
    } else {
        options.restore.whole_snapshot_restores_per_year / 12.0
            * options.restore.fraction_of_packs_restored
            * objects
    };
    let restore_requests = file_requests + directory_requests + whole_requests;
    let file_retrieval = file_requests * average_pack;
    let directory_retrieval = directory_requests * average_pack;
    let whole_retrieval = options.restore.whole_snapshot_restores_per_year / 12.0
        * options.restore.fraction_of_packs_restored
        * layout.archived_payload_bytes as f64;
    let retrieval_bytes = file_retrieval + directory_retrieval + whole_retrieval;
    let average_file = layout.average_record_bytes.unwrap_or_else(|| {
        if profile.unique_file_count == 0 {
            0.0
        } else {
            profile.unique_bytes as f64 / profile.unique_file_count as f64
        }
    });
    let average_directory_bytes = average_directory_bytes(profile);
    let download_bytes = file_requests * average_file
        + options.restore.directory_restores_per_month
            * cold_restore_misses
            * average_directory_bytes
        + whole_retrieval;
    let archive_metadata = if matches!(
        options.storage_class,
        StorageClass::GlacierFlexibleRetrieval | StorageClass::GlacierDeepArchive
    ) {
        layout.pack_count.saturating_mul(GLACIER_ARCHIVE_METADATA)
    } else {
        0
    };
    let standard_metadata = if matches!(
        options.storage_class,
        StorageClass::GlacierFlexibleRetrieval | StorageClass::GlacierDeepArchive
    ) {
        layout.pack_count.saturating_mul(GLACIER_STANDARD_METADATA)
    } else {
        0
    };
    let archive_storage_bytes = layout
        .archived_payload_bytes
        .saturating_add(archive_metadata) as f64
        * replicas;
    let metadata_storage_bytes = standard_metadata as f64 * replicas;
    let capsule_bytes = layout
        .pack_count
        .saturating_mul(options.capsule_bytes_per_pack);
    let catalog_bytes = options
        .catalog_generation_bytes
        .saturating_mul(u64::from(options.catalog_generations_retained));
    let sidecar_bytes = capsule_bytes.saturating_add(catalog_bytes) as f64 * replicas;
    let standard_storage_bytes =
        metadata_storage_bytes + sidecar_bytes + options.hot_cache_bytes as f64;
    let minimum_days = options.storage_class.minimum_storage_days();
    let minimum_months = f64::from(minimum_days) / 30.0;
    let backup_age_months = 1.0 / options.backups_per_month;
    let remaining_early_months = (minimum_months - backup_age_months).max(0.0);
    let replaced_bytes = options.changed_bytes_per_backup as f64 * options.backups_per_month;
    let early_billable_byte_months = replaced_bytes * remaining_early_months * replicas;
    let early_exposure_bytes = if remaining_early_months > 0.0 {
        replaced_bytes
    } else {
        0.0
    };

    let mut lines = vec![
        line(
            "archive-storage",
            priced(archive_storage_bytes / GIB as f64, class.storage_gb_month),
            format!("payload plus 32 KiB/object where applicable; {replicas} archive copy/copies"),
        ),
        line(
            "standard-metadata-cache-catalog-storage",
            priced(
                standard_storage_bytes / GIB as f64,
                pricing.standard_storage_gb_month,
            ),
            "8 KiB/object where applicable, encrypted capsules/catalog generations, and configured hot bytes",
        ),
        line(
            "glacier-restore-requests",
            priced(restore_requests / 1000.0, class.restore_request_per_1000),
            "cold individual files consolidate to one pack; directory estimate uses measured directory sizes",
        ),
        line(
            "glacier-retrieval",
            priced(retrieval_bytes / GIB as f64, class.retrieval_gb(tier)),
            format!("full-pack retrieval using {} tier", tier.s3_name()),
        ),
        line(
            "temporary-restored-copy-storage",
            if options.storage_class == StorageClass::GlacierInstantRetrieval {
                Some(0.0)
            } else {
                priced(
                    retrieval_bytes / GIB as f64 * f64::from(options.restored_copy_days) / 30.0,
                    class.temporary_restore_gb_month,
                )
            },
            format!(
                "{} days of temporary restored copies",
                options.restored_copy_days
            ),
        ),
        line(
            "internet-egress",
            priced(
                download_bytes / GIB as f64 * options.internet_egress_fraction,
                pricing.internet_egress_gb,
            ),
            "record-range download bytes, not full-pack retrieval bytes; ingress and DELETE are zero",
        ),
        line(
            "early-deletion-exposure",
            priced(
                early_billable_byte_months / GIB as f64,
                class.storage_gb_month,
            ),
            format!(
                "steady-state replacement every {backup_age_months:.3} months; minimum {minimum_days} days"
            ),
        ),
    ];

    let cache_reads = options.restore.individual_file_restores_per_month
        + options.restore.directory_restores_per_month;
    let cache_writes = if options.hot_cache_bytes > 0 {
        file_requests + directory_requests
    } else {
        0.0
    };
    lines.push(line(
        "hot-cache-requests",
        sum_money([
            priced(cache_reads / 1000.0, pricing.standard_get_per_1000),
            priced(cache_writes / 1000.0, pricing.standard_put_per_1000),
        ]),
        "one hot read attempt per file/directory workload and hot population after cold misses",
    ));

    let monthly_new_packs = if layout.target_pack_size == 0 {
        0.0
    } else {
        replaced_bytes / layout.target_pack_size as f64
    };
    let monthly_archive_parts = replaced_bytes / options.multipart_part_size as f64 * replicas;
    lines.push(line(
        "recurring-archive-upload-requests",
        priced(monthly_archive_parts / 1000.0, class.put_per_1000),
        "estimated multipart part PUTs for changed bytes; actual pack boundaries vary",
    ));
    let monthly_metadata_puts = options.backups_per_month * (monthly_new_packs + 4.0) * replicas;
    lines.push(line(
        "recurring-catalog-cache-upload-requests",
        priced(
            monthly_metadata_puts / 1000.0,
            pricing.standard_put_per_1000,
        ),
        "new capsules plus snapshot/catalog/commit/root objects per backup",
    ));
    lines.push(line(
        "mirror-interregion-transfer",
        if options.protection_mode == ProtectionMode::Mirror {
            priced(replaced_bytes / GIB as f64, pricing.interregion_transfer_gb)
        } else {
            Some(0.0)
        },
        "changed bytes replicated monthly; same-Region service transfer assumptions must match deployment",
    ));

    let initial_archive_parts: f64 = layout
        .pack_sizes
        .iter()
        .map(|size| (*size).max(1).div_ceil(options.multipart_part_size) as f64)
        .sum();
    let initial_backup_cost = sum_money([
        priced(
            initial_archive_parts * replicas / 1000.0,
            class.put_per_1000,
        ),
        priced(
            (objects + 4.0) * replicas / 1000.0,
            pricing.standard_put_per_1000,
        ),
        if options.protection_mode == ProtectionMode::Mirror {
            priced(
                layout.archived_payload_bytes as f64 / GIB as f64,
                pricing.interregion_transfer_gb,
            )
        } else {
            Some(0.0)
        },
    ]);
    let expected_monthly_cost = sum_money(lines.iter().map(|line| line.monthly));
    let expected_annual_cost = match (expected_monthly_cost, initial_backup_cost) {
        (Some(monthly), Some(initial)) => Some(monthly * 12.0 + initial),
        _ => None,
    };
    let mut unknown_components: Vec<String> = lines
        .iter()
        .filter(|line| line.monthly.is_none())
        .map(|line| line.component.clone())
        .collect();
    if initial_backup_cost.is_none() {
        unknown_components.push("initial-backup".into());
    }
    Ok(PackSimulation {
        layout: layout.clone(),
        initial_backup_cost,
        expected_monthly_cost,
        expected_annual_cost,
        monthly_restore_requests: restore_requests,
        monthly_retrieval_bytes: retrieval_bytes,
        early_deletion_exposure_bytes: early_exposure_bytes,
        minimum_storage_days: minimum_days,
        lines,
        unknown_components,
    })
}

fn average_directory_bytes(profile: &WorkloadProfile) -> f64 {
    let directories: Vec<&crate::profile::DirectoryProfile> = profile
        .directories
        .iter()
        .filter(|directory| directory.file_count > 0)
        .collect();
    if directories.is_empty() {
        profile.average_file_size
    } else {
        directories
            .iter()
            .map(|directory| directory.total_bytes as f64)
            .sum::<f64>()
            / directories.len() as f64
    }
}

fn average_directory_packs(profile: &WorkloadProfile, layout: &PackLayout) -> f64 {
    if layout.pack_count == 0 {
        return 0.0;
    }
    let bytes = average_directory_bytes(profile);
    (bytes / layout.target_pack_size as f64)
        .ceil()
        .max(1.0)
        .min(layout.pack_count as f64)
}

pub fn optimize_packing(
    profile: &WorkloadProfile,
    pricing: &RegionalPricing,
    options: &CostOptions,
) -> Result<OptimizationReport> {
    let candidates: Vec<PackSimulation> = CANDIDATE_PACK_SIZES
        .iter()
        .map(|target| simulate_candidate(profile, *target, pricing, options))
        .collect::<Result<_>>()?;
    let cheapest = minimum_by(
        candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                candidate.expected_annual_cost.map(|cost| (index, cost))
            }),
    );
    let cheapest_within_risk = minimum_by(candidates.iter().enumerate().filter_map(
        |(index, candidate)| {
            if options
                .maximum_failure_blast_radius_bytes
                .is_some_and(|limit| candidate.layout.largest_pack_bytes > limit)
            {
                None
            } else {
                candidate.expected_annual_cost.map(|cost| (index, cost))
            }
        },
    ));
    let best_balanced = balanced_candidate(&candidates, options.maximum_failure_blast_radius_bytes);
    let fastest_restoration_candidate = candidates
        .iter()
        .enumerate()
        .min_by(|(_, left), (_, right)| {
            left.monthly_retrieval_bytes
                .total_cmp(&right.monthly_retrieval_bytes)
                .then_with(|| {
                    left.layout
                        .average_pack_bytes
                        .total_cmp(&right.layout.average_pack_bytes)
                })
        })
        .map(|(index, _)| index);
    let mut pareto_front = Vec::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let Some(cost) = candidate.expected_annual_cost else {
            continue;
        };
        let dominated = candidates.iter().any(|other| {
            other.expected_annual_cost.is_some_and(|other_cost| {
                (other_cost <= cost
                    && other.layout.largest_pack_bytes < candidate.layout.largest_pack_bytes)
                    || (other_cost < cost
                        && other.layout.largest_pack_bytes <= candidate.layout.largest_pack_bytes)
            })
        });
        if !dominated {
            pareto_front.push(index);
        }
    }
    Ok(OptimizationReport {
        region: pricing.region.clone(),
        currency: pricing.currency.clone(),
        pricing_source: pricing.source.clone(),
        pricing_retrieved_at: pricing.retrieved_at.clone(),
        candidates,
        cheapest_candidate: cheapest,
        cheapest_within_risk_candidate: cheapest_within_risk,
        best_balanced_candidate: best_balanced,
        fastest_restoration_candidate,
        pareto_front,
        assumptions: vec![
            "Compression savings are not assumed; measured unique plaintext bytes are used for packing and billing.".into(),
            "Container framing is excluded from simulation estimates; real packs include authenticated indexes and SQLCipher databases.".into(),
            "Directory restore pack counts are estimated from measured aggregate directory sizes, not a directory-to-pack access trace.".into(),
            "The annual figure is first-year cost: recurring monthly cost times 12 plus initial upload requests and configured replication.".into(),
            "UNKNOWN prices are never treated as zero; candidates with required unknown charges are not ranked as cheapest.".into(),
            "Restore latency is not estimated without a measured service/network profile; fastest uses retrieval volume then average pack size.".into(),
            "The balanced score is 60% normalized annual cost and 40% normalized failure blast radius within the configured risk limit.".into(),
        ],
    })
}

fn minimum_by(values: impl Iterator<Item = (usize, f64)>) -> Option<usize> {
    values
        .min_by(|(left_index, left), (right_index, right)| {
            left.total_cmp(right)
                .then_with(|| left_index.cmp(right_index))
        })
        .map(|(index, _)| index)
}

fn balanced_candidate(candidates: &[PackSimulation], risk_limit: Option<u64>) -> Option<usize> {
    let eligible: Vec<(usize, f64, f64)> = candidates
        .iter()
        .enumerate()
        .filter(|(_, candidate)| {
            risk_limit.is_none_or(|limit| candidate.layout.largest_pack_bytes <= limit)
        })
        .filter_map(|(index, candidate)| {
            candidate
                .expected_annual_cost
                .map(|cost| (index, cost, candidate.layout.largest_pack_bytes as f64))
        })
        .collect();
    let min_cost = eligible
        .iter()
        .map(|item| item.1)
        .fold(f64::INFINITY, f64::min);
    let max_cost = eligible
        .iter()
        .map(|item| item.1)
        .fold(f64::NEG_INFINITY, f64::max);
    let min_risk = eligible
        .iter()
        .map(|item| item.2)
        .fold(f64::INFINITY, f64::min);
    let max_risk = eligible
        .iter()
        .map(|item| item.2)
        .fold(f64::NEG_INFINITY, f64::max);
    eligible
        .into_iter()
        .map(|(index, cost, risk)| {
            let normalized_cost = normalize(cost, min_cost, max_cost);
            let normalized_risk = normalize(risk, min_risk, max_risk);
            (index, 0.6 * normalized_cost + 0.4 * normalized_risk)
        })
        .min_by(|(left_index, left), (right_index, right)| {
            left.total_cmp(right)
                .then_with(|| left_index.cmp(right_index))
        })
        .map(|(index, _)| index)
}

fn normalize(value: f64, minimum: f64, maximum: f64) -> f64 {
    if maximum == minimum {
        0.0
    } else {
        (value - minimum) / (maximum - minimum)
    }
}

pub fn parse_price_products(
    region: &str,
    source: &str,
    retrieved_at: &str,
    documents: &[String],
) -> Result<RegionalPricing> {
    if documents.is_empty() {
        return Err(Error::PriceUnknown(format!(
            "Price List returned no AmazonS3 products for {region}"
        )));
    }
    let mut pricing = RegionalPricing::unknown(region);
    pricing.source = source.into();
    pricing.retrieved_at = retrieved_at.into();
    let mut conflicts = std::collections::BTreeSet::new();
    for document in documents {
        let value: serde_json::Value = serde_json::from_str(document)?;
        let product = &value["product"];
        if product["attributes"]["regionCode"]
            .as_str()
            .is_some_and(|code| code != region)
        {
            continue;
        }
        let attributes = product["attributes"].clone();
        let Some(offers) = value["terms"]["OnDemand"].as_object() else {
            continue;
        };
        for offer in offers.values() {
            let Some(dimensions) = offer["priceDimensions"].as_object() else {
                continue;
            };
            for dimension in dimensions.values() {
                if dimension["beginRange"]
                    .as_str()
                    .is_some_and(|begin| begin.parse::<f64>().is_ok_and(|value| value > 0.0))
                {
                    continue;
                }
                let Some(unit) = dimension["unit"].as_str() else {
                    continue;
                };
                let Some(raw_price) = dimension["pricePerUnit"]["USD"].as_str() else {
                    continue;
                };
                let Ok(price) = raw_price.parse::<f64>() else {
                    continue;
                };
                apply_price_dimension(
                    &mut pricing,
                    &attributes,
                    dimension["description"].as_str().unwrap_or(""),
                    unit,
                    price,
                    &mut conflicts,
                );
            }
        }
    }
    for conflict in conflicts {
        pricing.warnings.push(format!(
            "conflicting AWS price dimensions left UNKNOWN: {conflict}"
        ));
    }
    pricing.validate()?;
    Ok(pricing)
}

fn apply_price_dimension(
    pricing: &mut RegionalPricing,
    attributes: &serde_json::Value,
    description: &str,
    unit: &str,
    price: f64,
    conflicts: &mut std::collections::BTreeSet<String>,
) {
    let usage = attributes["usagetype"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    let family = attributes["productFamily"]
        .as_str()
        .unwrap_or("")
        .to_ascii_lowercase();
    if unit == "GB" && family.contains("data transfer") {
        if usage.contains("regional") && usage.contains("out") {
            merge_price(
                &mut pricing.interregion_transfer_gb,
                price,
                "interregion-transfer",
                conflicts,
            );
        } else if usage.contains("out") && usage.contains("bytes") {
            merge_price(
                &mut pricing.internet_egress_gb,
                price,
                "internet-egress",
                conflicts,
            );
        }
        return;
    }
    let class_text = format!(
        "{} {} {} {}",
        attributes["storageClass"].as_str().unwrap_or(""),
        attributes["volumeType"].as_str().unwrap_or(""),
        usage,
        description.to_ascii_lowercase()
    )
    .to_ascii_lowercase();
    let class = if class_text.contains("deep archive") || class_text.contains("gda") {
        Some(StorageClass::GlacierDeepArchive)
    } else if class_text.contains("instant retrieval") || class_text.contains("glacier_ir") {
        Some(StorageClass::GlacierInstantRetrieval)
    } else if class_text.contains("glacier") {
        Some(StorageClass::GlacierFlexibleRetrieval)
    } else {
        None
    };
    if let Some(class) = class {
        let name = class.s3_name();
        let mut class_pricing = pricing.classes.get(name).cloned().unwrap_or_default();
        if unit == "GB-Mo" && (usage.contains("restore") || usage.contains("restored")) {
            merge_price(
                &mut class_pricing.temporary_restore_gb_month,
                price,
                &format!("{name}-temporary"),
                conflicts,
            );
        } else if unit == "GB-Mo" && usage.contains("timedstorage") {
            merge_price(
                &mut class_pricing.storage_gb_month,
                price,
                &format!("{name}-storage"),
                conflicts,
            );
        } else if unit == "GB" && usage.contains("retrieval") {
            if usage.contains("bulk") {
                merge_price(
                    &mut class_pricing.retrieval_bulk_gb,
                    price,
                    &format!("{name}-bulk"),
                    conflicts,
                );
            } else if usage.contains("expedited") {
                merge_price(
                    &mut class_pricing.retrieval_expedited_gb,
                    price,
                    &format!("{name}-expedited"),
                    conflicts,
                );
            } else {
                merge_price(
                    &mut class_pricing.retrieval_standard_gb,
                    price,
                    &format!("{name}-standard"),
                    conflicts,
                );
            }
        } else if unit == "Requests" && (usage.contains("retrieval") || usage.contains("restore")) {
            merge_price(
                &mut class_pricing.restore_request_per_1000,
                price * 1000.0,
                &format!("{name}-restore-request"),
                conflicts,
            );
        } else if unit == "Requests" && (usage.contains("tier1") || usage.contains("put")) {
            merge_price(
                &mut class_pricing.put_per_1000,
                price * 1000.0,
                &format!("{name}-put"),
                conflicts,
            );
        }
        pricing.classes.insert(name.into(), class_pricing);
        return;
    }
    let standard = class_text.contains("general purpose")
        || class_text.contains("standard")
        || usage.contains("requests-tier");
    if !standard {
        return;
    }
    if unit == "GB-Mo" && usage.contains("timedstorage") {
        merge_price(
            &mut pricing.standard_storage_gb_month,
            price,
            "standard-storage",
            conflicts,
        );
    } else if unit == "Requests" && usage.contains("tier1") {
        merge_price(
            &mut pricing.standard_put_per_1000,
            price * 1000.0,
            "standard-put",
            conflicts,
        );
    } else if unit == "Requests" && usage.contains("tier2") {
        merge_price(
            &mut pricing.standard_get_per_1000,
            price * 1000.0,
            "standard-get",
            conflicts,
        );
    }
}

fn merge_price(
    slot: &mut Option<f64>,
    value: f64,
    key: &str,
    conflicts: &mut std::collections::BTreeSet<String>,
) {
    if conflicts.contains(key) {
        return;
    }
    if slot.is_some_and(|existing| (existing - value).abs() > f64::EPSILON) {
        *slot = None;
        conflicts.insert(key.into());
    } else {
        *slot = Some(value);
    }
}

#[cfg(feature = "aws")]
pub async fn fetch_regional_pricing(config: &crate::config::Config) -> Result<RegionalPricing> {
    use aws_sdk_pricing::types::{Filter, FilterType};
    let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new("us-east-1"));
    if let Some(profile) = &config.network.aws_profile {
        loader = loader.profile_name(profile.clone());
    }
    let client = aws_sdk_pricing::Client::from_conf(
        aws_sdk_pricing::config::Builder::from(&loader.load().await).build(),
    );
    let filter = Filter::builder()
        .r#type(FilterType::TermMatch)
        .field("regionCode")
        .value(&config.network.pricing_region)
        .build()
        .map_err(|error| Error::Configuration(format!("invalid pricing filter: {error}")))?;
    let mut documents = Vec::new();
    let mut next_token = None;
    let mut seen_tokens = std::collections::BTreeSet::new();
    loop {
        let output = client
            .get_products()
            .service_code("AmazonS3")
            .format_version("aws_v1")
            .max_results(100)
            .filters(filter.clone())
            .set_next_token(next_token.clone())
            .send()
            .await
            .map_err(|error| {
                Error::PriceUnknown(format!("AWS Price List GetProducts failed: {error}"))
            })?;
        documents.extend_from_slice(output.price_list());
        next_token = output.next_token.clone();
        let Some(token) = next_token.clone() else {
            break;
        };
        if !seen_tokens.insert(token) {
            return Err(Error::PriceUnknown("AWS Price List pagination loop".into()));
        }
    }
    parse_price_products(
        &config.network.pricing_region,
        "AWS Price List Query API / AmazonS3 GetProducts",
        &format!("unix-seconds:{}", crate::storage::now_unix()),
        &documents,
    )
}
