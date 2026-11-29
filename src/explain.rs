use crate::catalog::Catalog;
use crate::config::Config;
use crate::cost::{CostOptions, PackSimulation, RegionalPricing};
use crate::model::StorageClass;
use crate::planner::{PacketPlanOptions, PacketPlanReport, PlanAccuracy};
use crate::profile::WorkloadProfile;
use crate::selection::Selection;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreAssumptions {
    pub tier: String,
    pub maximum_wait_seconds: u64,
    pub restored_copy_days: u32,
    pub cold_read_policy: String,
    pub coalesce_gap_bytes: u64,
    pub coalesce_max_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionExplanation {
    pub completed_retained_snapshots: u64,
    pub minimum_snapshots: u32,
    pub maximum_snapshots: Option<u32>,
    pub historical_candidates: Vec<Uuid>,
    pub deletion_is_automatic: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeletionExplanation {
    pub allow_gc_execute: bool,
    pub object_lock_enabled: bool,
    pub minimum_storage_days: u16,
    pub early_deletion_exposure_bytes: f64,
    pub physical_deletion_executed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigExplainReport {
    pub schema_version: u16,
    pub resolved_config_sha256: String,
    pub dataset_id: Option<Uuid>,
    pub backend: String,
    pub selected_files: u64,
    pub selected_bytes: u64,
    pub packet_plan: PacketPlanReport,
    pub cost: PackSimulation,
    pub restore: RestoreAssumptions,
    pub retention: RetentionExplanation,
    pub deletion: DeletionExplanation,
    pub iam_actions: Vec<String>,
    pub warnings: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn explain_config(
    catalog: &Catalog,
    config: &Config,
    dataset_id: Option<Uuid>,
    source: &Path,
    selection: Option<&Selection>,
    profile: &WorkloadProfile,
    accuracy: PlanAccuracy,
    pricing: &RegionalPricing,
) -> Result<ConfigExplainReport> {
    let config = if let Some(dataset_id) = dataset_id {
        config.for_dataset(catalog, dataset_id)?
    } else {
        config.clone()
    };
    let normalized = toml::to_string(&config).map_err(|error| Error::Other(error.into()))?;
    let resolved_config_sha256: [u8; 32] = Sha256::digest(normalized.as_bytes()).into();
    let mut options = PacketPlanOptions::from_config(&config);
    options.accuracy = accuracy;
    let packet_plan = crate::planner::plan_packets_with_selection(
        &config,
        source,
        &options,
        selection.unwrap_or(&Selection::default()),
    )?;
    let mut cost_options = CostOptions::conservative(config.vault.storage_class);
    cost_options.protection_mode = config.vault.protection_mode;
    cost_options.multipart_part_size = config.network.multipart_part_size as u64;
    cost_options.changed_bytes_per_backup = profile
        .estimated_changed_bytes_per_backup
        .unwrap_or(profile.unique_bytes);
    if config.cache.hot_cache_enabled {
        cost_options.hot_cache_bytes = profile.unique_bytes.min(config.cache.maximum_bytes);
    }
    let cost = if accuracy == PlanAccuracy::ExactTemporaryBuild {
        crate::cost::simulate_exact_packet_plan(profile, &packet_plan, pricing, &cost_options)?
    } else {
        crate::cost::simulate_candidate(
            profile,
            config.packing.target_pack_size,
            pricing,
            &cost_options,
        )?
    };
    let (completed_retained_snapshots, historical_candidates) = if let Some(dataset_id) = dataset_id
    {
        let snapshots: Vec<_> = catalog
            .list_snapshots(dataset_id)?
            .into_iter()
            .filter(|snapshot| {
                snapshot.status == crate::catalog::SnapshotStatus::Complete && snapshot.retained
            })
            .collect();
        let candidates = config.retention.maximum_snapshots.map_or(0, |maximum| {
            snapshots.len().saturating_sub(maximum as usize)
        });
        (
            snapshots.len() as u64,
            snapshots
                .iter()
                .take(candidates)
                .map(|snapshot| snapshot.snapshot_id)
                .collect(),
        )
    } else {
        (0, Vec::new())
    };
    let mut iam_actions = vec![
        "s3:ListBucket".into(),
        "s3:GetObject".into(),
        "s3:PutObject".into(),
        "s3:GetBucketVersioning".into(),
        "s3:ListBucketVersions".into(),
    ];
    if config.vault.storage_class != StorageClass::GlacierInstantRetrieval {
        iam_actions.push("s3:RestoreObject".into());
    }
    if config.retention.allow_gc_execute {
        iam_actions.push("s3:DeleteObjectVersion".into());
    }
    let mut warnings = vec![
        "The review artifact contains logical paths; protect it as sensitive metadata.".into(),
        "No bucket settings, lifecycle rules, retention records, or objects are changed by this report".into(),
    ];
    if config.network.backend_label != "amazon-s3" {
        warnings.push("S3-compatible endpoint semantics, IAM actions, Glacier behavior, and prices are not portable".into());
    }
    if cost.expected_annual_cost.is_none() {
        warnings.push("Some costs are UNKNOWN because required regional prices are missing".into());
    }
    Ok(ConfigExplainReport {
        schema_version: 1,
        resolved_config_sha256: hex::encode(resolved_config_sha256),
        dataset_id,
        backend: config.network.backend_label,
        selected_files: packet_plan.logical_files,
        selected_bytes: packet_plan.logical_bytes,
        packet_plan,
        restore: RestoreAssumptions {
            tier: config.restore.tier,
            maximum_wait_seconds: config.restore.maximum_wait_seconds,
            restored_copy_days: config.restore.restored_copy_days,
            cold_read_policy: format!("{:?}", config.restore.cold_read_policy),
            coalesce_gap_bytes: config.restore.coalesce_gap_bytes,
            coalesce_max_bytes: config.restore.coalesce_max_bytes,
        },
        retention: RetentionExplanation {
            completed_retained_snapshots,
            minimum_snapshots: config.retention.minimum_snapshots,
            maximum_snapshots: config.retention.maximum_snapshots,
            historical_candidates,
            deletion_is_automatic: false,
        },
        deletion: DeletionExplanation {
            allow_gc_execute: config.retention.allow_gc_execute,
            object_lock_enabled: config.vault.object_lock_enabled,
            minimum_storage_days: config.vault.storage_class.minimum_storage_days(),
            early_deletion_exposure_bytes: cost.early_deletion_exposure_bytes,
            physical_deletion_executed: false,
        },
        iam_actions,
        warnings,
        cost,
    })
}
