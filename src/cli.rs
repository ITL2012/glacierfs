use crate::{Error, Result};
use crate::{backup, bulk_restore, cache, catalog, config, cost, keys, recovery, restore, storage};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;
use zeroize::Zeroizing;

static STATUS_SCHEMA: AtomicBool = AtomicBool::new(false);
static STATUS_EVENTS: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Parser)]
#[command(
    name = "glacierfs",
    version,
    about = "Encrypted file-atomic S3 Glacier backup filesystem"
)]
pub struct Cli {
    #[arg(long, global = true)]
    pub json: bool,
    #[arg(long, global = true)]
    pub status_schema: bool,
    #[arg(long, global = true)]
    pub status_events: bool,
    #[arg(long, global = true, env = "GLACIERFS_CONFIG")]
    pub config: Option<PathBuf>,
    #[arg(long, global = true, env = "GLACIERFS_RECOVERY_BUNDLE")]
    pub recovery_bundle: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        env = "GLACIERPACK_PASSPHRASE_ENV",
        default_value = "GLACIERFS_RECOVERY_PASSPHRASE"
    )]
    pub passphrase_env: String,
    #[arg(long, global = true, env = "GLACIERFS_RECOVERY_PASSPHRASE_FILE")]
    pub passphrase_file: Option<PathBuf>,
    #[arg(long, global = true)]
    pub journal: Option<PathBuf>,
    #[arg(long, global = true)]
    pub progress_file: Option<PathBuf>,
    /// Explicitly test-only filesystem object store; never an S3 durability target.
    #[arg(long, global = true)]
    pub local_store: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Init(InitArgs),
    Benchmark {
        root: PathBuf,
        #[arg(long, default_value = "all")]
        profile: String,
        #[arg(long)]
        files: Option<usize>,
        #[arg(long)]
        file_size: Option<u64>,
        #[arg(long, default_value_t = 4)]
        restore_samples: usize,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    Profile {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    PacketPlan {
        path: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long)]
        target_size: Option<u64>,
        #[arg(long)]
        max_size: Option<u64>,
        #[arg(long, default_value = "type-and-size")]
        similarity: String,
        #[arg(long)]
        exact: bool,
        #[command(flatten)]
        selection: SelectionArgs,
        #[arg(long)]
        dictionary: bool,
    },
    Backup {
        path: PathBuf,
        #[arg(long)]
        dataset: Option<String>,
        #[command(flatten)]
        selection: SelectionArgs,
        #[arg(long)]
        dictionary: bool,
    },
    Snapshots {
        #[arg(long)]
        dataset: Option<String>,
    },
    DatasetProfile {
        dataset: String,
        #[arg(long)]
        profile: Option<PathBuf>,
        #[arg(long)]
        clear: bool,
    },
    RetentionPlan {
        #[arg(long)]
        dataset: Option<String>,
    },
    Find {
        pattern: String,
        #[arg(long)]
        snapshot: Option<Uuid>,
        #[arg(long)]
        dataset: Option<String>,
    },
    Inspect {
        #[arg(long)]
        path: String,
        #[arg(long)]
        snapshot: Option<Uuid>,
        #[arg(long)]
        dataset: Option<String>,
    },
    PackInspect {
        pack_id: Uuid,
    },
    RepairPack {
        pack_id: Uuid,
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        force: bool,
    },
    Protection {
        pack_id: Uuid,
    },
    RestorePlan {
        snapshot_id: Uuid,
        #[arg(long)]
        path: Option<String>,
    },
    BulkRestorePlan {
        snapshot_id: Uuid,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long)]
        tier: Option<String>,
        #[arg(long)]
        concurrency: Option<usize>,
        #[arg(long)]
        scratch_directory: Option<PathBuf>,
    },
    BulkRestore {
        job_id: Uuid,
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        approve_plan: Option<String>,
        #[arg(long)]
        allow_unknown_costs: bool,
        #[arg(long)]
        retry_failed_requests: bool,
        #[arg(long)]
        max_cold_restores: Option<u64>,
        #[arg(long)]
        max_full_pack_restore_bytes: Option<u64>,
        #[arg(long)]
        max_download_bytes: Option<u64>,
        #[arg(long)]
        max_range_requests: Option<u64>,
        #[arg(long)]
        max_metadata_requests: Option<u64>,
    },
    BulkRestoreStatus {
        job_id: Uuid,
    },
    Restore {
        snapshot_id: Uuid,
        #[arg(long, conflicts_with = "all")]
        path: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        destination: PathBuf,
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        tier: Option<String>,
    },
    Verify,
    IntegrityAudit {
        #[arg(long, default_value = "scheduled")]
        mode: String,
        #[arg(long)]
        dataset: Option<String>,
        #[arg(long)]
        restore_budget_bytes: Option<u64>,
        #[arg(long)]
        download_budget_bytes: Option<u64>,
        #[arg(long)]
        request_budget: Option<u32>,
    },
    CatalogRebuild {
        #[arg(long)]
        destination: Option<PathBuf>,
        #[arg(long)]
        capsules_only: bool,
    },
    CatalogReconcile,
    DedupAudit {
        #[arg(long)]
        snapshot: Option<Uuid>,
        #[arg(long)]
        dataset: Option<String>,
    },
    PackAudit,
    RecoveryDrill {
        root: PathBuf,
        #[arg(long)]
        output: Option<PathBuf>,
    },
    ConfigExplain {
        path: PathBuf,
        #[arg(long)]
        dataset: Option<String>,
        #[arg(long, conflicts_with = "fetch_pricing")]
        pricing: Option<PathBuf>,
        #[arg(long)]
        fetch_pricing: bool,
        #[arg(long)]
        exact: bool,
        #[command(flatten)]
        selection: SelectionArgs,
    },
    CostReport {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, conflicts_with = "fetch_pricing")]
        pricing: Option<PathBuf>,
        #[arg(long)]
        fetch_pricing: bool,
        #[arg(long)]
        exact_plan: Option<PathBuf>,
    },
    OptimizePacking {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, conflicts_with = "fetch_pricing")]
        pricing: Option<PathBuf>,
        #[arg(long)]
        fetch_pricing: bool,
        #[arg(long)]
        exact_plan: Option<PathBuf>,
    },
    CacheStats,
    Gc {
        #[arg(long)]
        dry_run: bool,
    },
    Compact {
        #[arg(long)]
        pack_id: Option<Uuid>,
        #[arg(long)]
        pricing: Option<PathBuf>,
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        allow_early_deletion: bool,
    },
    CompactDelete {
        job_id: Uuid,
        #[arg(long)]
        execute: bool,
        #[arg(long)]
        allow_early_deletion: bool,
        #[arg(long, env = "GLACIERFS_GC_APPROVAL")]
        approval_token: Option<String>,
    },
    Mount {
        dataset: String,
        mountpoint: PathBuf,
        #[arg(long)]
        snapshot: Option<Uuid>,
    },
    Unmount {
        mountpoint: PathBuf,
    },
    Prefetch {
        snapshot_id: Uuid,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        tier: Option<String>,
        #[arg(long)]
        execute: bool,
    },
}

#[derive(Debug, Args, Default)]
pub struct SelectionArgs {
    #[arg(long, conflicts_with = "decider_db")]
    pub decider_manifest: Option<PathBuf>,
    #[arg(long)]
    pub decider_db: Option<PathBuf>,
    #[arg(long, requires = "decider_db")]
    pub decider_classifications: Option<PathBuf>,
    #[arg(long)]
    pub include_list: Vec<PathBuf>,
    #[arg(long)]
    pub exclude_list: Vec<PathBuf>,
    #[arg(long)]
    pub include: Vec<String>,
    #[arg(long)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[arg(long)]
    pub home: Option<PathBuf>,
    #[arg(long, default_value = "us-east-1")]
    pub region: String,
    #[arg(long, default_value = "")]
    pub archive_bucket: String,
    #[arg(long, default_value = "")]
    pub cache_bucket: String,
    #[arg(long, default_value = "")]
    pub catalog_bucket: String,
}

struct Context {
    config: config::Config,
    keys: keys::Keyring,
    catalog: catalog::Catalog,
    storage: Arc<dyn storage::ObjectStorage>,
    backend: storage::BackendKind,
}

pub async fn run(cli: Cli) -> anyhow::Result<()> {
    STATUS_SCHEMA.store(cli.status_schema, Ordering::Relaxed);
    STATUS_EVENTS.store(cli.status_events, Ordering::Relaxed);
    if matches!(cli.command, Command::Init(_)) {
        let Command::Init(args) = &cli.command else {
            unreachable!()
        };
        let value = initialize(&cli, args)?;
        emit(cli.json, &value)?;
        return Ok(());
    }
    match &cli.command {
        Command::Benchmark {
            root,
            profile,
            files,
            file_size,
            restore_samples,
            output,
        } => {
            let reports = if profile == "all" {
                let mut reports = Vec::new();
                for selected in crate::benchmark::BenchmarkProfile::ALL {
                    reports.push(
                        crate::benchmark::run_benchmark(&crate::benchmark::BenchmarkConfig {
                            root: root.join(format!("{selected:?}")),
                            profile: selected,
                            file_count: *files,
                            file_size: *file_size,
                            restore_samples: *restore_samples,
                        })
                        .await?,
                    );
                }
                reports
            } else {
                vec![
                    crate::benchmark::run_benchmark(&crate::benchmark::BenchmarkConfig {
                        root: root.clone(),
                        profile: crate::benchmark::BenchmarkProfile::parse(profile)?,
                        file_count: *files,
                        file_size: *file_size,
                        restore_samples: *restore_samples,
                    })
                    .await?,
                ]
            };
            if let Some(output) = output {
                keys::write_private_new(output, &serde_json::to_vec_pretty(&reports)?)?;
            }
            emit(cli.json, &reports)?;
            return Ok(());
        }
        Command::Profile { path, output } => {
            let profile = crate::profile::profile_path(path)?;
            if let Some(output) = output {
                let data = serde_json::to_vec_pretty(&profile)?;
                keys::write_private_new(output, &data)?;
            }
            emit(cli.json, &profile)?;
            return Ok(());
        }
        Command::PacketPlan {
            path,
            output,
            target_size,
            max_size,
            similarity,
            exact,
            selection,
            dictionary,
        } => {
            let config = config::Config::load(&config_path(&cli)).unwrap_or_else(|_| {
                config::Config::new(&std::env::temp_dir().join("glacierfs"), Uuid::new_v4())
            });
            let mut options = crate::planner::PacketPlanOptions::from_config(&config);
            options.target_pack_size = target_size.unwrap_or(options.target_pack_size);
            options.max_pack_size = max_size.unwrap_or(options.max_pack_size);
            options.similarity_policy = crate::model::SimilarityPolicy::parse(similarity)?;
            options.dictionary_enabled |= *dictionary;
            options.progress_file = cli.progress_file.clone();
            if *exact {
                options.accuracy = crate::planner::PlanAccuracy::ExactTemporaryBuild;
            }
            let selection = load_selection_args(selection)?;
            let catalog = optional_plan_catalog(&cli, &config)?;
            let report = crate::planner::plan_packets_with_selection_and_progress(
                &config,
                path,
                &options,
                &selection,
                catalog.as_ref(),
            )?;
            if let Some(output) = output {
                if output.exists()
                    && options.progress_file.is_some()
                    && crate::progress::ProgressReporter::open(
                        options.progress_file.as_deref().unwrap(),
                        "packet-plan",
                    )?
                    .snapshot()?
                    .state
                        == crate::progress::ProgressState::Completed
                {
                    let existing: crate::planner::PacketPlanReport =
                        serde_json::from_slice(&std::fs::read(output)?)?;
                    emit(cli.json, &existing)?;
                    return Ok(());
                }
                keys::write_private_new(output, &serde_json::to_vec_pretty(&report)?)?;
            }
            emit(cli.json, &report)?;
            return Ok(());
        }
        Command::ConfigExplain {
            path,
            dataset,
            pricing,
            fetch_pricing,
            exact,
            selection,
        } => {
            let context = open_context(&cli).await?;
            let dataset_id = match dataset.as_deref() {
                Some(dataset) => {
                    let datasets = select_datasets(&context.catalog, Some(dataset))?;
                    if datasets.len() != 1 {
                        return Err(Error::Configuration(
                            "config-explain requires exactly one matching dataset".into(),
                        )
                        .into());
                    }
                    Some(datasets[0].dataset_id)
                }
                None => None,
            };
            let profile = crate::profile::profile_path(path)?;
            let mut pricing = if let Some(pricing_path) = pricing {
                load_regional_pricing(&cli, pricing_path)?
            } else {
                cost::RegionalPricing::unknown(&context.config.network.pricing_region)
            };
            if *fetch_pricing {
                #[cfg(feature = "aws")]
                {
                    pricing = cost::fetch_regional_pricing(&context.config).await?;
                }
                #[cfg(not(feature = "aws"))]
                {
                    return Err(Error::Unsupported(
                        "--fetch-pricing requires the aws feature".into(),
                    )
                    .into());
                }
            }
            let selection = load_selection_args(selection)?;
            let accuracy = if *exact {
                crate::planner::PlanAccuracy::ExactTemporaryBuild
            } else {
                crate::planner::PlanAccuracy::Estimated
            };
            let report = crate::explain::explain_config(
                &context.catalog,
                &context.config,
                dataset_id,
                path,
                Some(&selection),
                &profile,
                accuracy,
                &pricing,
            )?;
            emit(cli.json, &report)?;
            return Ok(());
        }
        Command::CostReport {
            profile,
            pricing,
            fetch_pricing,
            exact_plan,
        } => {
            let (profile, pricing) =
                cost_inputs_with_fetch(&cli, profile, pricing.as_deref(), *fetch_pricing).await?;
            let options =
                cost::CostOptions::conservative(crate::model::StorageClass::GlacierDeepArchive);
            if let Some(plan) = exact_plan {
                let plan: crate::planner::PacketPlanReport =
                    serde_json::from_slice(&std::fs::read(plan).map_err(|e| Error::io(plan, e))?)?;
                let report = cost::simulate_exact_packet_plan(&profile, &plan, &pricing, &options)?;
                emit(cli.json, &report)?;
            } else {
                let config = config::Config::load(&config_path(&cli)).ok();
                let target = config.as_ref().map_or(20 * 1024 * 1024 * 1024, |config| {
                    config.packing.target_pack_size
                });
                let report = cost::simulate_candidate(&profile, target, &pricing, &options)?;
                emit(cli.json, &report)?;
            }
            return Ok(());
        }
        Command::OptimizePacking {
            profile,
            pricing,
            fetch_pricing,
            exact_plan,
        } => {
            let (profile, pricing) =
                cost_inputs_with_fetch(&cli, profile, pricing.as_deref(), *fetch_pricing).await?;
            let options =
                cost::CostOptions::conservative(crate::model::StorageClass::GlacierDeepArchive);
            if let Some(plan) = exact_plan {
                let plan: crate::planner::PacketPlanReport =
                    serde_json::from_slice(&std::fs::read(plan).map_err(|e| Error::io(plan, e))?)?;
                let report = cost::simulate_exact_packet_plan(&profile, &plan, &pricing, &options)?;
                emit(cli.json, &report)?;
            } else {
                let report = cost::optimize_packing(&profile, &pricing, &options)?;
                emit(cli.json, &report)?;
            }
            return Ok(());
        }
        _ => {}
    }
    let context = open_context(&cli).await?;
    dispatch(&cli, context).await?;
    Ok(())
}

async fn dispatch(cli: &Cli, context: Context) -> Result<()> {
    match &cli.command {
        Command::Backup {
            path,
            dataset,
            selection,
            dictionary,
        } => {
            let dataset_id = dataset_for_backup(&context, path, dataset.as_deref())?;
            let selection = load_selection_args(selection)?;
            let mut config = context.config.clone();
            config.packing.dictionary_enabled |= *dictionary;
            let report = if let Some(progress_path) = &cli.progress_file {
                let progress = crate::progress::ProgressReporter::open(progress_path, "backup")?;
                backup::backup_path_with_selection_and_progress(
                    &context.catalog,
                    &context.keys,
                    context.storage.as_ref(),
                    &config,
                    dataset_id,
                    path,
                    &selection,
                    &progress,
                )
                .await?
            } else {
                backup::backup_path_with_selection(
                    &context.catalog,
                    &context.keys,
                    context.storage.as_ref(),
                    &config,
                    dataset_id,
                    path,
                    &selection,
                )
                .await?
            };
            emit(cli.json, &BackendReport::new(context.backend, report))?;
        }
        Command::Snapshots { dataset } => {
            let datasets = select_datasets(&context.catalog, dataset.as_deref())?;
            let mut snapshots = Vec::new();
            for dataset in datasets {
                snapshots.extend(context.catalog.list_snapshots(dataset.dataset_id)?);
            }
            emit(cli.json, &snapshots)?;
        }
        Command::DatasetProfile {
            dataset,
            profile,
            clear,
        } => {
            let datasets = select_datasets(&context.catalog, Some(dataset))?;
            if datasets.len() != 1 {
                return Err(Error::Configuration(
                    "dataset-profile requires exactly one matching dataset".into(),
                ));
            }
            let dataset_id = datasets[0].dataset_id;
            if *clear {
                context.catalog.delete_dataset_profile(dataset_id)?;
                emit(
                    cli.json,
                    &serde_json::json!({"dataset_id": dataset_id, "cleared": true}),
                )?;
            } else if let Some(path) = profile {
                let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
                let profile: config::DatasetProfile = if path
                    .extension()
                    .is_some_and(|extension| extension == "json")
                {
                    serde_json::from_str(&text)?
                } else {
                    toml::from_str(&text).map_err(|error| Error::Other(error.into()))?
                };
                let previous = context.catalog.dataset_profile(dataset_id)?;
                context.catalog.set_dataset_profile(dataset_id, &profile)?;
                let resolved = match context.config.for_dataset(&context.catalog, dataset_id) {
                    Ok(resolved) => resolved,
                    Err(error) => {
                        if let Some(previous) = previous {
                            context
                                .catalog
                                .set_dataset_profile(dataset_id, &previous.profile)?;
                        } else {
                            context.catalog.delete_dataset_profile(dataset_id)?;
                        }
                        return Err(error);
                    }
                };
                emit(
                    cli.json,
                    &serde_json::json!({"dataset_id": dataset_id, "profile": profile, "resolved": resolved}),
                )?;
            } else {
                let profile = context.catalog.dataset_profile(dataset_id)?;
                let resolved = context.config.for_dataset(&context.catalog, dataset_id)?;
                emit(
                    cli.json,
                    &serde_json::json!({"dataset_id": dataset_id, "profile": profile, "resolved": resolved}),
                )?;
            }
        }
        Command::RetentionPlan { dataset } => {
            let datasets = select_datasets(&context.catalog, dataset.as_deref())?;
            let mut reports = Vec::new();
            for dataset in datasets {
                let resolved = context
                    .config
                    .for_dataset(&context.catalog, dataset.dataset_id)?;
                let snapshots: Vec<_> = context
                    .catalog
                    .list_snapshots(dataset.dataset_id)?
                    .into_iter()
                    .filter(|snapshot| {
                        snapshot.status == catalog::SnapshotStatus::Complete && snapshot.retained
                    })
                    .collect();
                let maximum = resolved.retention.maximum_snapshots;
                let candidates = maximum.map_or(0, |maximum| {
                    snapshots.len().saturating_sub(maximum as usize)
                });
                reports.push(serde_json::json!({
                    "dataset_id": dataset.dataset_id,
                    "completed_snapshots": snapshots.len(),
                    "minimum_snapshots": resolved.retention.minimum_snapshots,
                    "maximum_snapshots": maximum,
                    "candidates": snapshots.iter().take(candidates).map(|snapshot| snapshot.snapshot_id).collect::<Vec<_>>(),
                    "deletion_is_automatic": false,
                    "note": "Dry-run only; snapshot deletion requires a separate explicit operation"
                }));
            }
            emit(cli.json, &reports)?;
        }
        Command::Find {
            pattern,
            snapshot,
            dataset,
        } => {
            let snapshot = select_snapshot(&context.catalog, *snapshot, dataset.as_deref())?;
            let record = context.catalog.get_snapshot(snapshot)?;
            let entries = context
                .catalog
                .find_paths(record.root_directory_id, pattern)?;
            emit(cli.json, &entries)?;
        }
        Command::Inspect {
            path,
            snapshot,
            dataset,
        } => {
            let snapshot = select_snapshot(&context.catalog, *snapshot, dataset.as_deref())?;
            let record = context.catalog.get_snapshot(snapshot)?;
            let entry = context
                .catalog
                .lookup_path(record.root_directory_id, path)?;
            emit(cli.json, &entry)?;
        }
        Command::PackInspect { pack_id } => {
            let pack = context.catalog.get_pack(*pack_id)?;
            let records = context.catalog.list_pack_records(*pack_id)?;
            let capsule = context.catalog.get_capsule(*pack_id)?;
            emit(
                cli.json,
                &serde_json::json!({
                    "pack": pack,
                    "records": records,
                    "capsule": capsule,
                }),
            )?;
        }
        Command::RepairPack {
            pack_id,
            execute,
            force,
        } => {
            if !execute {
                return Err(Error::UnsafeOperation(
                    "repair-pack requires --execute after pack-audit".into(),
                ));
            }
            let pack = context.catalog.get_pack(*pack_id)?;
            let dataset_id = pack
                .dataset_id
                .ok_or_else(|| Error::Configuration("repair requires a pack dataset".into()))?;
            let dataset_config = context.config.for_dataset(&context.catalog, dataset_id)?;
            let report = crate::repair::repair_pack_with_force(
                &context.catalog,
                &context.keys,
                context.storage.as_ref(),
                &dataset_config,
                *pack_id,
                *force,
            )
            .await?;
            emit(cli.json, &report)?;
        }
        Command::Protection { pack_id } => {
            let pack = context.catalog.get_pack(*pack_id)?;
            let replicas = context.catalog.list_replicas(*pack_id)?;
            emit(
                cli.json,
                &serde_json::json!({"pack": pack, "replicas": replicas}),
            )?;
        }
        Command::RestorePlan { snapshot_id, path } => {
            reject_legacy_remote_recovery(context.backend, "restore-plan")?;
            let plan = restore::plan_restore(
                &context.catalog,
                context.storage.as_ref(),
                *snapshot_id,
                path.as_deref(),
            )
            .await?;
            emit(cli.json, &plan)?;
        }
        Command::BulkRestorePlan {
            snapshot_id,
            path,
            destination,
            tier,
            concurrency,
            scratch_directory,
        } => {
            let snapshot = context.catalog.get_snapshot(*snapshot_id)?;
            let dataset_config = context
                .config
                .for_dataset(&context.catalog, snapshot.dataset_id)?;
            let policy = bulk_restore::BulkRecoveryPolicy {
                tier: tier.clone().unwrap_or(dataset_config.restore.tier),
                restored_copy_days: dataset_config.restore.restored_copy_days,
                poll_seconds: dataset_config.restore.poll_seconds,
                maximum_wait_seconds: dataset_config.restore.maximum_wait_seconds,
                coalesce_gap_bytes: dataset_config.restore.coalesce_gap_bytes,
                coalesce_max_bytes: dataset_config.restore.coalesce_max_bytes,
                concurrency: concurrency
                    .unwrap_or(dataset_config.restore.bulk_recovery_concurrency),
                scratch_directory: scratch_directory
                    .clone()
                    .unwrap_or(dataset_config.encryption.scratch_directory),
            };
            let plan = bulk_restore::plan_bulk_recovery(
                &context.catalog,
                *snapshot_id,
                path.as_deref(),
                destination,
                &policy,
            )?;
            emit(cli.json, &plan)?;
        }
        Command::BulkRestoreStatus { job_id } => {
            let status = bulk_restore::bulk_recovery_status(&context.catalog, *job_id)?;
            emit(cli.json, &status)?;
        }
        Command::BulkRestore {
            job_id,
            execute,
            approve_plan,
            allow_unknown_costs,
            retry_failed_requests,
            max_cold_restores,
            max_full_pack_restore_bytes,
            max_download_bytes,
            max_range_requests,
            max_metadata_requests,
        } => {
            if !execute {
                return Err(Error::UnsafeOperation(
                    "bulk-restore requires --execute and an exact plan approval; use bulk-restore-status for a local-only status check"
                        .into(),
                ));
            }
            if context.backend != storage::BackendKind::Local
                && !context.config.restore.allow_recovery_execute
            {
                return Err(Error::UnsafeOperation(
                    "bulk recovery execution is disabled; set restore.allow_recovery_execute = true only after reviewing the plan"
                        .into(),
                ));
            }
            let approval = approve_plan.as_deref().ok_or_else(|| {
                Error::UnsafeOperation("bulk-restore --execute requires --approve-plan".into())
            })?;
            let budget = bulk_restore::RecoveryBudget {
                cold_restore_requests: required_budget(*max_cold_restores, "--max-cold-restores")?,
                full_pack_restore_bytes: required_budget(
                    *max_full_pack_restore_bytes,
                    "--max-full-pack-restore-bytes",
                )?,
                download_bytes: required_budget(*max_download_bytes, "--max-download-bytes")?,
                range_requests: required_budget(*max_range_requests, "--max-range-requests")?,
                metadata_requests: required_budget(
                    *max_metadata_requests,
                    "--max-metadata-requests",
                )?,
            };
            let progress = cli
                .progress_file
                .as_ref()
                .map(|path| {
                    crate::progress::ProgressReporter::open(path, &format!("bulk-restore-{job_id}"))
                })
                .transpose()?;
            let report = bulk_restore::execute_bulk_recovery(
                &context.catalog,
                context.storage.as_ref(),
                &context.keys,
                *job_id,
                approval,
                budget,
                *allow_unknown_costs,
                *retry_failed_requests,
                progress.as_ref(),
            )
            .await?;
            emit(cli.json, &report)?;
        }
        Command::Restore {
            snapshot_id,
            path,
            all,
            destination,
            execute,
            tier,
        } => {
            reject_legacy_remote_recovery(context.backend, "restore")?;
            if !execute {
                return Err(Error::UnsafeOperation(
                    "restore requires --execute; use restore-plan for a dry run".into(),
                ));
            }
            let selection = restore_selection(*all, path.as_deref())?;
            let plan = restore::plan_restore(
                &context.catalog,
                context.storage.as_ref(),
                *snapshot_id,
                selection,
            )
            .await?;
            let snapshot = context.catalog.get_snapshot(*snapshot_id)?;
            let dataset_config = context
                .config
                .for_dataset(&context.catalog, snapshot.dataset_id)?;
            let mut restore_config = dataset_config.restore.clone();
            if let Some(tier) = tier {
                restore_config.tier = tier.clone();
            }
            let options = restore::RestoreOptions::from_config(
                &restore_config,
                dataset_config.encryption.scratch_directory.clone(),
            )?;
            let report = if let Some(progress_path) = &cli.progress_file {
                let progress = crate::progress::ProgressReporter::open(progress_path, "restore")?;
                restore::execute_restore_with_progress(
                    &context.catalog,
                    context.storage.as_ref(),
                    &context.keys,
                    &plan,
                    destination,
                    &options,
                    Some(&progress),
                )
                .await?
            } else {
                restore::execute_restore(
                    &context.catalog,
                    context.storage.as_ref(),
                    &context.keys,
                    &plan,
                    destination,
                    &options,
                )
                .await?
            };
            emit(cli.json, &report)?;
        }
        Command::Verify => {
            let catalog_report = context.catalog.integrity_check()?;
            let pack_report =
                recovery::audit_packs(&context.catalog, context.storage.as_ref(), &context.keys)
                    .await?;
            emit(
                cli.json,
                &serde_json::json!({
                    "catalog": catalog_report,
                    "packs": pack_report,
                }),
            )?;
        }
        Command::IntegrityAudit {
            mode,
            dataset,
            restore_budget_bytes,
            download_budget_bytes,
            request_budget,
        } => {
            let dataset_id = match dataset.as_deref() {
                Some(dataset) => {
                    let datasets = select_datasets(&context.catalog, Some(dataset))?;
                    if datasets.len() != 1 {
                        return Err(Error::Configuration(
                            "integrity-audit requires exactly one matching dataset".into(),
                        ));
                    }
                    Some(datasets[0].dataset_id)
                }
                None => None,
            };
            let mut config = if let Some(dataset_id) = dataset_id {
                context.config.for_dataset(&context.catalog, dataset_id)?
            } else {
                context.config.clone()
            };
            if let Some(budget) = restore_budget_bytes {
                config.integrity.restore_budget_bytes = *budget;
            }
            if let Some(budget) = download_budget_bytes {
                config.integrity.download_budget_bytes = *budget;
            }
            if let Some(budget) = request_budget {
                config.integrity.request_budget = *budget;
            }
            if mode == "scheduled" {
                let reports = if let Some(dataset_id) = dataset_id {
                    crate::integrity::run_scheduled_integrity_for_dataset(
                        &context.catalog,
                        context.storage.as_ref(),
                        &context.keys,
                        &config,
                        dataset_id,
                    )
                    .await?
                } else {
                    crate::integrity::run_scheduled_integrity(
                        &context.catalog,
                        context.storage.as_ref(),
                        &context.keys,
                        &config,
                    )
                    .await?
                };
                emit(cli.json, &reports)?;
            } else {
                let audit_mode = crate::integrity::IntegrityAuditMode::parse(mode)?;
                let report = if let Some(dataset_id) = dataset_id {
                    crate::integrity::run_integrity_audit_for_dataset(
                        &context.catalog,
                        context.storage.as_ref(),
                        &context.keys,
                        &config,
                        audit_mode,
                        dataset_id,
                    )
                    .await?
                } else {
                    crate::integrity::run_integrity_audit(
                        &context.catalog,
                        context.storage.as_ref(),
                        &context.keys,
                        &config,
                        audit_mode,
                    )
                    .await?
                };
                emit(cli.json, &report)?;
            }
        }
        Command::CatalogRebuild {
            destination,
            capsules_only,
        } => {
            let report = rebuild_command(&context, destination.as_deref(), *capsules_only).await?;
            emit(cli.json, &report)?;
        }
        Command::CatalogReconcile => {
            let local =
                recovery::audit_packs(&context.catalog, context.storage.as_ref(), &context.keys)
                    .await?;
            let remote = recovery::load_latest_catalog(
                context.storage.as_ref(),
                &context.keys,
                &context.config.buckets.catalog,
                &context.config.buckets.catalog_prefix,
            )
            .await;
            emit(
                cli.json,
                &serde_json::json!({
                    "local_audit": local,
                    "remote_catalog_available": remote.is_ok(),
                    "remote_error": remote.err().map(|error| error.to_string()),
                }),
            )?;
        }
        Command::DedupAudit { snapshot, dataset } => {
            let snapshot = select_snapshot(&context.catalog, *snapshot, dataset.as_deref())?;
            let report = dedup_audit(&context.catalog, snapshot)?;
            emit(cli.json, &report)?;
        }
        Command::PackAudit => {
            let report =
                recovery::audit_packs(&context.catalog, context.storage.as_ref(), &context.keys)
                    .await?;
            emit(cli.json, &report)?;
        }
        Command::RecoveryDrill { root, output } => {
            let report = crate::drill::run_recovery_drills(
                &context.config,
                &context.keys,
                &local_catalog_key(&context.keys),
                root,
            )
            .await?;
            if let Some(output) = output {
                keys::write_private_new(output, &serde_json::to_vec_pretty(&report)?)?;
            }
            emit(cli.json, &report)?;
        }
        Command::CacheStats => {
            let cache = cache::Cache::new(context.config.cache.clone(), Arc::new(context.keys))?;
            emit(cli.json, &cache.stats()?)?;
        }
        Command::Gc { dry_run } => {
            if !dry_run {
                return Err(Error::UnsafeOperation(
                    "only gc --dry-run is supported until version-aware physical reclamation is explicitly configured".into(),
                ));
            }
            emit(cli.json, &gc_plan(&context)?)?;
        }
        Command::Compact {
            pack_id,
            pricing,
            execute,
            allow_early_deletion,
        } => {
            let pricing = pricing
                .as_deref()
                .map(|path| load_regional_pricing(cli, path))
                .transpose()?;
            let mut policy = crate::compaction::CompactionPolicy {
                allow_early_deletion: *allow_early_deletion,
                deleted_pack_grace_days: context.config.retention.deleted_pack_grace_days,
                minimum_obsolete_fraction: context
                    .config
                    .retention
                    .compaction_minimum_obsolete_fraction,
                minimum_obsolete_bytes: context.config.retention.compaction_minimum_obsolete_bytes,
                ..crate::compaction::CompactionPolicy::default()
            };
            if !execute {
                let plan = crate::compaction::plan_compaction(
                    &context.catalog,
                    &context.config,
                    pricing.as_ref(),
                    &policy,
                )
                .await?;
                emit(cli.json, &plan)?;
            } else {
                let pack_id = (*pack_id).ok_or_else(|| {
                    Error::Configuration("compact --execute requires --pack-id".into())
                })?;
                let pack = context.catalog.get_pack(pack_id)?;
                let dataset_id = pack.dataset_id.ok_or_else(|| {
                    Error::Configuration("compaction requires a pack dataset".into())
                })?;
                let dataset_config = context.config.for_dataset(&context.catalog, dataset_id)?;
                policy.minimum_obsolete_fraction = dataset_config
                    .retention
                    .compaction_minimum_obsolete_fraction;
                policy.minimum_obsolete_bytes =
                    dataset_config.retention.compaction_minimum_obsolete_bytes;
                policy.deleted_pack_grace_days = dataset_config.retention.deleted_pack_grace_days;
                let job = crate::compaction::prepare_compaction(
                    &context.catalog,
                    context.storage.as_ref(),
                    &dataset_config,
                    pricing.as_ref(),
                    &policy,
                    pack_id,
                )
                .await?;
                let report = crate::compaction::execute_compaction_with_review(
                    &context.catalog,
                    &context.keys,
                    context.storage.as_ref(),
                    &dataset_config,
                    job.job_id,
                    pricing.as_ref(),
                    &policy,
                )
                .await?;
                emit(cli.json, &report)?;
            }
        }
        Command::CompactDelete {
            job_id,
            execute,
            allow_early_deletion,
            approval_token,
        } => {
            if !execute {
                emit(
                    cli.json,
                    &serde_json::json!({
                        "job_id": job_id,
                        "dry_run": true,
                        "physical_deletion_executed": false,
                    }),
                )?;
            } else {
                let legacy_approval;
                let approval_token = if approval_token.is_some() {
                    approval_token.as_deref()
                } else {
                    legacy_approval = std::env::var("GLACIERPACK_GC_APPROVAL").ok();
                    legacy_approval.as_deref()
                };
                let token = approval_token.ok_or_else(|| {
                    Error::UnsafeOperation(
                        "compact-delete --execute requires GLACIERFS_GC_APPROVAL".into(),
                    )
                })?;
                let policy = crate::compaction::CompactionPolicy {
                    allow_early_deletion: *allow_early_deletion,
                    deleted_pack_grace_days: context.config.retention.deleted_pack_grace_days,
                    ..crate::compaction::CompactionPolicy::default()
                };
                let report = crate::compaction::delete_compacted_pack(
                    &context.catalog,
                    context.storage.as_ref(),
                    &context.config,
                    &policy,
                    *job_id,
                    token,
                )
                .await?;
                emit(cli.json, &report)?;
            }
        }
        Command::Prefetch {
            snapshot_id,
            path,
            tier,
            execute,
        } => {
            reject_legacy_remote_recovery(context.backend, "prefetch")?;
            let plan = restore::plan_restore(
                &context.catalog,
                context.storage.as_ref(),
                *snapshot_id,
                path.as_deref(),
            )
            .await?;
            let snapshot = context.catalog.get_snapshot(*snapshot_id)?;
            let dataset_config = context
                .config
                .for_dataset(&context.catalog, snapshot.dataset_id)?;
            let mut restore_config = dataset_config.restore.clone();
            if let Some(tier) = tier {
                restore_config.tier = tier.clone();
            }
            let mut options = restore::RestoreOptions::from_config(
                &restore_config,
                dataset_config.encryption.scratch_directory.clone(),
            )?;
            options.cold_read_policy = dataset_config.cache.cold_read_policy;
            if !execute {
                emit(
                    cli.json,
                    &serde_json::json!({
                        "dry_run": true,
                        "restore_requests_submitted": false,
                        "unique_packs": plan.unique_packs,
                        "already_available_packs": plan.already_available_packs,
                        "new_restore_requests": plan.new_restore_requests,
                        "total_full_pack_bytes": plan.total_full_pack_bytes,
                        "cost_estimate": "UNKNOWN",
                        "note": "legacy prefetch is local-test-only; use the guarded bulk recovery commands for remote execution"
                    }),
                )?;
            } else {
                let report = restore::prefetch_restores(
                    &context.catalog,
                    context.storage.as_ref(),
                    &plan,
                    &options,
                )
                .await?;
                emit(cli.json, &report)?;
            }
        }
        Command::Mount {
            dataset,
            mountpoint,
            snapshot,
        } => {
            #[cfg(all(feature = "fuse", target_os = "linux"))]
            {
                let snapshot_id = select_snapshot(&context.catalog, *snapshot, Some(dataset))?;
                let snapshot = context.catalog.get_snapshot(snapshot_id)?;
                let config = context
                    .config
                    .for_dataset(&context.catalog, snapshot.dataset_id)?;
                crate::fuse::mount_snapshot(
                    context.catalog,
                    Arc::new(context.keys),
                    context.storage,
                    config,
                    snapshot_id,
                    mountpoint,
                )
                .await?;
                emit(cli.json, &serde_json::json!({"mounted": mountpoint}))?;
            }
            #[cfg(not(all(feature = "fuse", target_os = "linux")))]
            {
                let _ = (dataset, mountpoint, snapshot);
                return Err(Error::Unsupported(
                    "FUSE mounting requires Linux and --features fuse".into(),
                ));
            }
        }
        Command::Unmount { mountpoint } => {
            #[cfg(all(feature = "fuse", target_os = "linux"))]
            {
                crate::fuse::unmount(mountpoint)?;
                emit(cli.json, &serde_json::json!({"unmounted": mountpoint}))?;
            }
            #[cfg(not(all(feature = "fuse", target_os = "linux")))]
            {
                let _ = mountpoint;
                return Err(Error::Unsupported(
                    "unmount requires Linux and --features fuse".into(),
                ));
            }
        }
        Command::Init(_)
        | Command::Benchmark { .. }
        | Command::ConfigExplain { .. }
        | Command::Profile { .. }
        | Command::PacketPlan { .. }
        | Command::CostReport { .. }
        | Command::OptimizePacking { .. } => unreachable!(),
    }
    Ok(())
}

#[derive(Serialize)]
struct BackendReport<T: Serialize> {
    backend: &'static str,
    #[serde(flatten)]
    report: T,
}

impl<T: Serialize> BackendReport<T> {
    fn new(backend: storage::BackendKind, report: T) -> Self {
        Self {
            backend: backend.describe(),
            report,
        }
    }
}

fn emit<T: Serialize>(json: bool, value: &T) -> Result<()> {
    if STATUS_SCHEMA.load(Ordering::Relaxed) {
        let envelope = serde_json::json!({
            "schema_version": 1,
            "generated_at_unix": storage::now_unix(),
            "data": value,
        });
        if json {
            println!("{}", serde_json::to_string(&envelope)?);
        } else {
            println!("{}", serde_json::to_string_pretty(&envelope)?);
        }
    } else if json {
        println!("{}", serde_json::to_string(value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

pub fn status_event(stage: &str, durability: crate::model::Durability) {
    if !STATUS_EVENTS.load(Ordering::Relaxed) {
        return;
    }
    let event = serde_json::json!({
        "schema_version": 1,
        "generated_at_unix": storage::now_unix(),
        "stage": stage,
        "durability": durability,
    });
    crate::telemetry::record_durability(durability);
    eprintln!("{event}");
}

fn load_selection_args(args: &SelectionArgs) -> Result<crate::selection::Selection> {
    let mut selection = if let Some(manifest) = &args.decider_manifest {
        let decider = crate::decider::load_selection(manifest, None)?;
        crate::selection::Selection::from_decider(&decider)
    } else if let Some(database) = &args.decider_db {
        let decider =
            crate::decider::load_db_selection(database, args.decider_classifications.as_deref())?;
        crate::selection::Selection::from_decider(&decider)
    } else {
        crate::selection::Selection::default()
    };
    for path in &args.include_list {
        selection.apply(crate::selection::RuleSet::from_path(
            path,
            crate::selection::RuleAction::Include,
        )?)?;
    }
    for path in &args.exclude_list {
        selection.apply(crate::selection::RuleSet::from_path(
            path,
            crate::selection::RuleAction::Exclude,
        )?)?;
    }
    for pattern in &args.include {
        selection.apply(crate::selection::RuleSet {
            rules: vec![crate::selection::inline_rule(
                crate::selection::RuleAction::Include,
                pattern,
            )?],
            ..crate::selection::RuleSet::default()
        })?;
    }
    for pattern in &args.exclude {
        selection.apply(crate::selection::RuleSet {
            rules: vec![crate::selection::inline_rule(
                crate::selection::RuleAction::Exclude,
                pattern,
            )?],
            ..crate::selection::RuleSet::default()
        })?;
    }
    Ok(selection)
}

fn home_directory() -> PathBuf {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let current = base.join(".glacierfs");
    let legacy = base.join(".glacierpack");
    if current.exists() || !legacy.exists() {
        current
    } else {
        legacy
    }
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .or_else(|| std::env::var_os("GLACIERPACK_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| home_directory().join("config.toml"))
}

fn local_catalog_key(keys: &keys::Keyring) -> [u8; 32] {
    let key = keys.derive("glacierpack/v1/local-catalog", keys.vault_id());
    *key
}

fn recovery_passphrase(cli: &Cli) -> Result<Zeroizing<String>> {
    if let Some(path) = &cli.passphrase_file {
        let metadata = std::fs::metadata(path).map_err(|e| Error::io(path, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(Error::UnsafeOperation(format!(
                    "passphrase file {} is accessible by group or other users",
                    path.display()
                )));
            }
        }
        let value = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        return Ok(Zeroizing::new(
            value.trim_end_matches(['\r', '\n']).to_string(),
        ));
    }
    let requested = if cli.passphrase_env == "GLACIERFS_RECOVERY_PASSPHRASE" {
        std::env::var("GLACIERPACK_PASSPHRASE_ENV").unwrap_or_else(|_| cli.passphrase_env.clone())
    } else {
        cli.passphrase_env.clone()
    };
    if let Ok(value) = std::env::var(&requested) {
        return Ok(Zeroizing::new(value));
    }
    if requested == "GLACIERFS_RECOVERY_PASSPHRASE"
        && let Ok(value) = std::env::var("GLACIERPACK_RECOVERY_PASSPHRASE")
    {
        return Ok(Zeroizing::new(value));
    }
    Err(Error::Configuration(format!(
        "recovery passphrase environment variable {requested} is not set; secrets are not accepted as CLI arguments"
    )))
}

fn initialize(cli: &Cli, args: &InitArgs) -> Result<serde_json::Value> {
    let home = args.home.clone().unwrap_or_else(home_directory);
    let config_path = home.join("config.toml");
    let bundle_path = home.join("offline-recovery-bundle.json");
    let catalog_path = home.join("catalog.db");
    for path in [&config_path, &bundle_path, &catalog_path] {
        if path.exists() {
            return Err(Error::UnsafeOperation(format!(
                "refusing to overwrite initialization path {}",
                path.display()
            )));
        }
    }
    let passphrase = recovery_passphrase(cli)?;
    if passphrase.len() < 12 {
        return Err(Error::Configuration(
            "recovery passphrase must contain at least 12 bytes".into(),
        ));
    }
    let vault_id = Uuid::new_v4();
    let (keys, _) = keys::Keyring::create(vault_id);
    keys.save_bundle(&bundle_path, &passphrase, keys::KdfParams::default())?;
    let mut config = config::Config::new(&home, vault_id);
    config.buckets.archive = args.archive_bucket.clone();
    config.buckets.cache = args.cache_bucket.clone();
    config.buckets.catalog = args.catalog_bucket.clone();
    config.network.region = args.region.clone();
    config.network.pricing_region = args.region.clone();
    config.save_new(&config_path)?;
    std::fs::create_dir_all(&config.encryption.scratch_directory)
        .map_err(|e| Error::io(&config.encryption.scratch_directory, e))?;
    std::fs::create_dir_all(&config.cache.local_directory)
        .map_err(|e| Error::io(&config.cache.local_directory, e))?;
    let catalog = catalog::Catalog::open(&catalog_path, vault_id, &local_catalog_key(&keys))?;
    catalog.integrity_check()?;
    Ok(serde_json::json!({
        "vault_id": vault_id,
        "config": config_path,
        "offline_recovery_bundle": bundle_path,
        "local_catalog": catalog_path,
        "status": "initialized; keep the offline recovery bundle and passphrase separately"
    }))
}

fn optional_plan_catalog(cli: &Cli, config: &config::Config) -> Result<Option<catalog::Catalog>> {
    if !config.performance.scan_reuse_enabled {
        return Ok(None);
    }
    let bundle = cli
        .recovery_bundle
        .clone()
        .unwrap_or_else(|| config.encryption.recovery_bundle.clone());
    let passphrase = recovery_passphrase(cli)?;
    let keys = keys::Keyring::load_bundle(&bundle, &passphrase)?;
    if keys.vault_id() != config.vault.id {
        return Err(Error::Configuration(
            "recovery bundle and configuration belong to different vaults".into(),
        ));
    }
    if let Some(parent) = config.encryption.local_catalog.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    Ok(Some(catalog::Catalog::open(
        &config.encryption.local_catalog,
        config.vault.id,
        &local_catalog_key(&keys),
    )?))
}

async fn open_context(cli: &Cli) -> Result<Context> {
    let config = config::Config::load(&config_path(cli))?;
    crate::telemetry::init(&config)?;
    let bundle = cli
        .recovery_bundle
        .clone()
        .or_else(|| std::env::var_os("GLACIERPACK_RECOVERY_BUNDLE").map(PathBuf::from))
        .unwrap_or_else(|| config.encryption.recovery_bundle.clone());
    let passphrase = recovery_passphrase(cli)?;
    let keys = keys::Keyring::load_bundle(&bundle, &passphrase)?;
    if keys.vault_id() != config.vault.id {
        return Err(Error::Configuration(
            "recovery bundle and configuration belong to different vaults".into(),
        ));
    }
    if let Some(parent) = config.encryption.local_catalog.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
    }
    let catalog = catalog::Catalog::open(
        &config.encryption.local_catalog,
        config.vault.id,
        &local_catalog_key(&keys),
    )?;
    let (storage, backend): (Arc<dyn storage::ObjectStorage>, storage::BackendKind) =
        if let Some(root) = &cli.local_store {
            let local = storage::LocalStorage::open(root)?;
            let storage: Arc<dyn storage::ObjectStorage> = if let Some(path) = &cli.journal {
                Arc::new(crate::journal::JournalStorage::new(
                    local,
                    crate::journal::ActionJournal::create(path)?,
                ))
            } else {
                Arc::new(local)
            };
            let backend = storage.kind();
            (storage, backend)
        } else {
            if cli.journal.is_some() {
                return Err(Error::UnsafeOperation(
                    "--journal requires --local-store; refusing to construct an AWS backend".into(),
                ));
            }
            #[cfg(feature = "aws")]
            {
                let s3 = storage::S3Storage::from_config(&config).await?;
                let storage: Arc<dyn storage::ObjectStorage> = if let Some(controller) =
                    crate::io_control::IoController::from_performance(
                        &config.performance,
                        config.network.rate_limit_bytes_per_second,
                    )? {
                    Arc::new(crate::measurement::MeasuredStorage::with_io_controller(
                        s3, controller,
                    ))
                } else {
                    Arc::new(crate::measurement::MeasuredStorage::new(s3))
                };
                let backend = storage.kind();
                (storage, backend)
            }
            #[cfg(not(feature = "aws"))]
            {
                return Err(Error::Unsupported(
                    "this build has no AWS backend; use --local-store only for tests".into(),
                ));
            }
        };
    Ok(Context {
        config,
        keys,
        catalog,
        storage,
        backend,
    })
}

async fn cost_inputs_with_fetch(
    cli: &Cli,
    profile: &Path,
    pricing: Option<&Path>,
    fetch: bool,
) -> Result<(crate::profile::WorkloadProfile, cost::RegionalPricing)> {
    let (profile, pricing) = load_cost_inputs(cli, profile, pricing)?;
    if !fetch {
        return Ok((profile, pricing));
    }
    #[cfg(feature = "aws")]
    {
        let config = config::Config::load(&config_path(cli))?;
        let fetched = cost::fetch_regional_pricing(&config).await?;
        Ok((profile, fetched))
    }
    #[cfg(not(feature = "aws"))]
    {
        Err(Error::Unsupported(
            "--fetch-pricing requires the aws feature".into(),
        ))
    }
}

fn load_regional_pricing(cli: &Cli, path: &Path) -> Result<cost::RegionalPricing> {
    if path.extension().is_some_and(|extension| extension == "csv") {
        let region = config::Config::load(&config_path(cli))
            .map(|config| config.network.pricing_region)
            .unwrap_or_else(|_| "us-east-1".into());
        let mut pricing = cost::RegionalPricing::unknown(region);
        pricing.apply_csv_overrides(path)?;
        Ok(pricing)
    } else {
        let pricing: cost::RegionalPricing =
            serde_json::from_slice(&std::fs::read(path).map_err(|e| Error::io(path, e))?)?;
        pricing.validate()?;
        Ok(pricing)
    }
}

fn load_cost_inputs(
    cli: &Cli,
    profile_path: &Path,
    pricing_path: Option<&Path>,
) -> Result<(crate::profile::WorkloadProfile, cost::RegionalPricing)> {
    let profile = serde_json::from_slice(
        &std::fs::read(profile_path).map_err(|e| Error::io(profile_path, e))?,
    )?;
    let region = config::Config::load(&config_path(cli))
        .map(|config| config.network.pricing_region)
        .unwrap_or_else(|_| "us-east-1".into());
    let Some(path) = pricing_path else {
        return Ok((profile, cost::RegionalPricing::unknown(region)));
    };
    let pricing = if path.extension().is_some_and(|extension| extension == "csv") {
        let mut pricing = cost::RegionalPricing::unknown(region);
        pricing.apply_csv_overrides(path)?;
        pricing
    } else {
        let pricing: cost::RegionalPricing =
            serde_json::from_slice(&std::fs::read(path).map_err(|e| Error::io(path, e))?)?;
        pricing.validate()?;
        pricing
    };
    Ok((profile, pricing))
}

fn select_datasets(
    catalog: &catalog::Catalog,
    selector: Option<&str>,
) -> Result<Vec<catalog::DatasetRecord>> {
    let datasets = catalog.list_datasets()?;
    let Some(selector) = selector else {
        return Ok(datasets);
    };
    let uuid = Uuid::parse_str(selector).ok();
    let selected: Vec<_> = datasets
        .into_iter()
        .filter(|dataset| Some(dataset.dataset_id) == uuid || dataset.name == selector)
        .collect();
    if selected.is_empty() {
        return Err(Error::Configuration(format!(
            "dataset {selector:?} was not found"
        )));
    }
    Ok(selected)
}

fn dataset_for_backup(context: &Context, source: &Path, selector: Option<&str>) -> Result<Uuid> {
    let canonical = source.canonicalize().map_err(|e| Error::io(source, e))?;
    let source_text = canonical.to_string_lossy().into_owned();
    if let Some(selector) = selector {
        let uuid = Uuid::parse_str(selector).ok();
        let matching: Vec<_> = context
            .catalog
            .list_datasets()?
            .into_iter()
            .filter(|dataset| Some(dataset.dataset_id) == uuid || dataset.name == selector)
            .collect();
        if matching.len() > 1 {
            return Err(Error::Configuration("dataset selector is ambiguous".into()));
        }
        if let Some(dataset) = matching.first() {
            if dataset
                .source_root
                .as_deref()
                .is_some_and(|existing| existing != source_text)
            {
                return Err(Error::UnsafeOperation(
                    "dataset already belongs to a different source root".into(),
                ));
            }
            return Ok(dataset.dataset_id);
        }
        if uuid.is_some() {
            return Err(Error::Configuration(format!(
                "dataset UUID {selector} was not found"
            )));
        }
        return context
            .catalog
            .create_dataset(selector, Some(&source_text), None);
    }
    if let Some(dataset) = context
        .catalog
        .list_datasets()?
        .into_iter()
        .find(|dataset| dataset.source_root.as_deref() == Some(&source_text))
    {
        return Ok(dataset.dataset_id);
    }
    let name = canonical
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("backup");
    context
        .catalog
        .create_dataset(name, Some(&source_text), None)
}

fn select_snapshot(
    catalog: &catalog::Catalog,
    snapshot: Option<Uuid>,
    dataset: Option<&str>,
) -> Result<Uuid> {
    if let Some(snapshot) = snapshot {
        return Ok(snapshot);
    }
    let datasets = select_datasets(catalog, dataset)?;
    if datasets.len() != 1 {
        return Err(Error::Configuration(
            "select a dataset when the vault contains multiple datasets".into(),
        ));
    }
    catalog
        .latest_complete_snapshot(datasets[0].dataset_id)?
        .ok_or_else(|| Error::NotArchived("dataset has no completed snapshot".into()))
}

fn required_budget(value: Option<u64>, name: &str) -> Result<u64> {
    value.ok_or_else(|| {
        Error::UnsafeOperation(format!(
            "bulk-restore --execute requires an explicit finite {name}; zero means no spending"
        ))
    })
}

fn reject_legacy_remote_recovery(backend: storage::BackendKind, command: &str) -> Result<()> {
    if backend != storage::BackendKind::Local {
        return Err(Error::UnsafeOperation(format!(
            "legacy {command} is disabled on remote backends because it has no durable plan approval or hard request budgets; use bulk-restore-plan, bulk-restore, and bulk-restore-status"
        )));
    }
    Ok(())
}

fn restore_selection(all: bool, path: Option<&str>) -> Result<Option<&str>> {
    match (all, path) {
        (true, None) => Ok(None),
        (false, Some(path)) => Ok(Some(path)),
        _ => Err(Error::Configuration(
            "select exactly one restore scope: --all or --path".into(),
        )),
    }
}

fn dedup_audit(catalog: &catalog::Catalog, snapshot_id: Uuid) -> Result<serde_json::Value> {
    let snapshot = catalog.get_snapshot(snapshot_id)?;
    let entries = catalog.list_namespace(snapshot.root_directory_id, catalog::MAX_PATH_DEPTH)?;
    let files: Vec<_> = entries
        .iter()
        .filter(|entry| entry.kind == catalog::EntryKind::File)
        .collect();
    let contents: std::collections::BTreeSet<_> =
        files.iter().filter_map(|entry| entry.content_id).collect();
    let packs: std::collections::BTreeSet<_> = contents
        .iter()
        .filter_map(|content| catalog.get_content(*content).ok())
        .filter_map(|content| content.location)
        .map(|location| location.pack_id)
        .collect();
    let physical_records = packs
        .iter()
        .map(|pack| {
            catalog
                .list_pack_records(*pack)
                .map(|records| records.len() as u64)
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .sum::<u64>();
    Ok(serde_json::json!({
        "snapshot_id": snapshot_id,
        "logical_files": files.len(),
        "unique_contents": contents.len(),
        "duplicate_aliases_eliminated": files.len().saturating_sub(contents.len()),
        "required_packs": packs.len(),
        "physical_records_in_required_packs": physical_records,
    }))
}

fn gc_plan(context: &Context) -> Result<serde_json::Value> {
    let now = storage::now_unix();
    let grace_seconds = i64::from(context.config.retention.deleted_pack_grace_days) * 86_400;
    let mut eligible = Vec::new();
    let mut blocked = Vec::new();
    for pack_id in context.catalog.unreachable_pack_ids()? {
        let pack = context.catalog.get_pack(pack_id)?;
        let age = now.saturating_sub(pack.created_unix);
        let minimum_seconds = i64::from(pack.storage_class.minimum_storage_days()) * 86_400;
        let references = context.catalog.list_retention_references(pack_id)?;
        let mut reasons = Vec::new();
        if age < grace_seconds {
            reasons.push("deleted-pack grace period has not elapsed");
        }
        if age < minimum_seconds {
            reasons.push("Glacier minimum storage duration has not elapsed");
        }
        if !references.is_empty() {
            reasons.push("explicit retention references remain");
        }
        let value = serde_json::json!({
            "pack_id": pack_id,
            "bytes": pack.pack_file_size,
            "age_seconds": age,
            "reasons": reasons,
        });
        if reasons.is_empty() {
            eligible.push(value);
        } else {
            blocked.push(value);
        }
    }
    Ok(serde_json::json!({
        "dry_run": true,
        "eligible": eligible,
        "blocked": blocked,
        "physical_deletion_executed": false,
        "note": "Versioned object generations and early-deletion charges require separate explicit execution review"
    }))
}

async fn rebuild_command(
    context: &Context,
    destination: Option<&Path>,
    capsules_only: bool,
) -> Result<recovery::RecoveryReport> {
    let path = destination
        .map(Path::to_path_buf)
        .unwrap_or_else(|| context.config.encryption.local_catalog.clone());
    let target = if path == context.config.encryption.local_catalog {
        None
    } else {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        }
        Some(catalog::Catalog::open(
            &path,
            context.config.vault.id,
            &local_catalog_key(&context.keys),
        )?)
    };
    let catalog = target.as_ref().unwrap_or(&context.catalog);
    if capsules_only {
        return recovery::rebuild_from_capsules(
            catalog,
            context.storage.as_ref(),
            &context.keys,
            &context.config.buckets.catalog,
            &context.config.buckets.catalog_prefix,
        )
        .await;
    }
    match recovery::load_latest_catalog_metadata(
        context.storage.as_ref(),
        &context.keys,
        &context.config.buckets.catalog,
        &context.config.buckets.catalog_prefix,
    )
    .await
    {
        Ok((remote, pointer)) => {
            recovery::import_remote_catalog_streaming(
                catalog,
                context.storage.as_ref(),
                &context.keys,
                &context.config.buckets.catalog,
                &context.config.buckets.catalog_prefix,
                &remote,
                &pointer,
            )
            .await
        }
        Err(error) if storage::is_not_found(&error) => {
            recovery::rebuild_from_capsules(
                catalog,
                context.storage.as_ref(),
                &context.keys,
                &context.config.buckets.catalog,
                &context.config.buckets.catalog_prefix,
            )
            .await
        }
        Err(error) => Err(error),
    }
}
