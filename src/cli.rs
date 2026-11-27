use crate::{Error, Result};
use crate::{backup, cache, catalog, config, cost, keys, recovery, restore, storage};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(
    name = "glacierpack",
    version,
    about = "Encrypted file-atomic S3 Glacier backup filesystem"
)]
pub struct Cli {
    #[arg(long, global = true)]
    pub json: bool,
    #[arg(long, global = true, env = "GLACIERPACK_CONFIG")]
    pub config: Option<PathBuf>,
    #[arg(long, global = true, env = "GLACIERPACK_RECOVERY_BUNDLE")]
    pub recovery_bundle: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        env = "GLACIERPACK_PASSPHRASE_ENV",
        default_value = "GLACIERPACK_RECOVERY_PASSPHRASE"
    )]
    pub passphrase_env: String,
    /// Explicitly test-only filesystem object store; never an S3 durability target.
    #[arg(long, global = true)]
    pub local_store: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    Init(InitArgs),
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
        #[arg(long)]
        decider_manifest: Option<PathBuf>,
        #[arg(long)]
        dictionary: bool,
    },
    Backup {
        path: PathBuf,
        #[arg(long)]
        dataset: Option<String>,
        #[arg(long)]
        decider_manifest: Option<PathBuf>,
        #[arg(long)]
        dictionary: bool,
    },
    Snapshots {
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
    Protection {
        pack_id: Uuid,
    },
    RestorePlan {
        snapshot_id: Uuid,
        #[arg(long)]
        path: Option<String>,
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
    CostReport {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, conflicts_with = "fetch_pricing")]
        pricing: Option<PathBuf>,
        #[arg(long)]
        fetch_pricing: bool,
    },
    OptimizePacking {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long, conflicts_with = "fetch_pricing")]
        pricing: Option<PathBuf>,
        #[arg(long)]
        fetch_pricing: bool,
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
        #[arg(long, env = "GLACIERPACK_GC_APPROVAL")]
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
    },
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
    if matches!(cli.command, Command::Init(_)) {
        let Command::Init(args) = &cli.command else {
            unreachable!()
        };
        let value = initialize(&cli, args)?;
        emit(cli.json, &value)?;
        return Ok(());
    }
    match &cli.command {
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
            decider_manifest,
            dictionary,
        } => {
            let config = config::Config::load(&config_path(&cli)).unwrap_or_else(|_| {
                config::Config::new(&std::env::temp_dir().join("glacierpack"), Uuid::new_v4())
            });
            let mut options = crate::planner::PacketPlanOptions::from_config(&config);
            options.target_pack_size = target_size.unwrap_or(options.target_pack_size);
            options.max_pack_size = max_size.unwrap_or(options.max_pack_size);
            options.similarity_policy = crate::model::SimilarityPolicy::parse(similarity)?;
            options.dictionary_enabled |= *dictionary;
            if *exact {
                options.accuracy = crate::planner::PlanAccuracy::ExactTemporaryBuild;
            }
            let report = if let Some(manifest) = decider_manifest {
                crate::planner::plan_packets_with_decider(&config, path, &options, manifest)?
            } else {
                crate::planner::plan_packets(&config, path, &options)?
            };
            if let Some(output) = output {
                keys::write_private_new(output, &serde_json::to_vec_pretty(&report)?)?;
            }
            emit(cli.json, &report)?;
            return Ok(());
        }
        Command::CostReport {
            profile,
            pricing,
            fetch_pricing,
        } => {
            let (profile, pricing) =
                cost_inputs_with_fetch(&cli, profile, pricing.as_deref(), *fetch_pricing).await?;
            let options =
                cost::CostOptions::conservative(crate::model::StorageClass::GlacierDeepArchive);
            let config = config::Config::load(&config_path(&cli)).ok();
            let target = config.as_ref().map_or(2 * 1024 * 1024 * 1024, |config| {
                config.packing.target_pack_size
            });
            let report = cost::simulate_candidate(&profile, target, &pricing, &options)?;
            emit(cli.json, &report)?;
            return Ok(());
        }
        Command::OptimizePacking {
            profile,
            pricing,
            fetch_pricing,
        } => {
            let (profile, pricing) =
                cost_inputs_with_fetch(&cli, profile, pricing.as_deref(), *fetch_pricing).await?;
            let options =
                cost::CostOptions::conservative(crate::model::StorageClass::GlacierDeepArchive);
            let report = cost::optimize_packing(&profile, &pricing, &options)?;
            emit(cli.json, &report)?;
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
            decider_manifest,
            dictionary,
        } => {
            let dataset_id = dataset_for_backup(&context, path, dataset.as_deref())?;
            let mut config = context.config.clone();
            config.packing.dictionary_enabled |= *dictionary;
            let report = if let Some(manifest) = decider_manifest {
                backup::backup_path_with_decider(
                    &context.catalog,
                    &context.keys,
                    context.storage.as_ref(),
                    &config,
                    dataset_id,
                    path,
                    manifest,
                )
                .await?
            } else {
                backup::backup_path(
                    &context.catalog,
                    &context.keys,
                    context.storage.as_ref(),
                    &config,
                    dataset_id,
                    path,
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
        Command::Protection { pack_id } => {
            let pack = context.catalog.get_pack(*pack_id)?;
            let replicas = context.catalog.list_replicas(*pack_id)?;
            emit(
                cli.json,
                &serde_json::json!({"pack": pack, "replicas": replicas}),
            )?;
        }
        Command::RestorePlan { snapshot_id, path } => {
            let plan = restore::plan_restore(
                &context.catalog,
                context.storage.as_ref(),
                *snapshot_id,
                path.as_deref(),
            )
            .await?;
            emit(cli.json, &plan)?;
        }
        Command::Restore {
            snapshot_id,
            path,
            all,
            destination,
            execute,
            tier,
        } => {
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
            let mut restore_config = context.config.restore.clone();
            if let Some(tier) = tier {
                restore_config.tier = tier.clone();
            }
            let options = restore::RestoreOptions::from_config(
                &restore_config,
                context.config.encryption.scratch_directory.clone(),
            )?;
            let report = restore::execute_restore(
                &context.catalog,
                context.storage.as_ref(),
                &context.keys,
                &plan,
                destination,
                &options,
            )
            .await?;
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
            let policy = crate::compaction::CompactionPolicy {
                allow_early_deletion: *allow_early_deletion,
                deleted_pack_grace_days: context.config.retention.deleted_pack_grace_days,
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
                let job = crate::compaction::prepare_compaction(
                    &context.catalog,
                    context.storage.as_ref(),
                    &context.config,
                    pricing.as_ref(),
                    &policy,
                    pack_id,
                )
                .await?;
                let report = crate::compaction::execute_compaction(
                    &context.catalog,
                    &context.keys,
                    context.storage.as_ref(),
                    &context.config,
                    job.job_id,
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
                let token = approval_token.as_deref().ok_or_else(|| {
                    Error::UnsafeOperation(
                        "compact-delete --execute requires GLACIERPACK_GC_APPROVAL".into(),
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
        } => {
            let plan = restore::plan_restore(
                &context.catalog,
                context.storage.as_ref(),
                *snapshot_id,
                path.as_deref(),
            )
            .await?;
            let mut restore_config = context.config.restore.clone();
            if let Some(tier) = tier {
                restore_config.tier = tier.clone();
            }
            let mut options = restore::RestoreOptions::from_config(
                &restore_config,
                context.config.encryption.scratch_directory.clone(),
            )?;
            options.cold_read_policy = context.config.cache.cold_read_policy;
            let count = restore::prefetch_restores(
                &context.catalog,
                context.storage.as_ref(),
                &plan,
                &options,
            )
            .await?;
            emit(
                cli.json,
                &serde_json::json!({"packs_requested_or_available": count}),
            )?;
        }
        Command::Mount {
            dataset,
            mountpoint,
            snapshot,
        } => {
            #[cfg(all(feature = "fuse", target_os = "linux"))]
            {
                let snapshot_id = select_snapshot(&context.catalog, *snapshot, Some(dataset))?;
                let config = context.config.clone();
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
    if json {
        println!("{}", serde_json::to_string(value)?);
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

fn home_directory() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".glacierpack")
}

fn config_path(cli: &Cli) -> PathBuf {
    cli.config
        .clone()
        .unwrap_or_else(|| home_directory().join("config.toml"))
}

fn local_catalog_key(keys: &keys::Keyring) -> [u8; 32] {
    let key = keys.derive("glacierpack/v1/local-catalog", keys.vault_id());
    *key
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
    let passphrase = Zeroizing::new(std::env::var(&cli.passphrase_env).map_err(|_| {
        Error::Configuration(format!(
            "set {} to the recovery passphrase; secrets are not accepted as CLI arguments",
            cli.passphrase_env
        ))
    })?);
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

async fn open_context(cli: &Cli) -> Result<Context> {
    let config = config::Config::load(&config_path(cli))?;
    let bundle = cli
        .recovery_bundle
        .clone()
        .unwrap_or_else(|| config.encryption.recovery_bundle.clone());
    let passphrase = Zeroizing::new(std::env::var(&cli.passphrase_env).map_err(|_| {
        Error::Configuration(format!(
            "recovery passphrase environment variable {} is not set",
            cli.passphrase_env
        ))
    })?);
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
            (
                Arc::new(storage::LocalStorage::open(root)?),
                storage::BackendKind::Local,
            )
        } else {
            #[cfg(feature = "aws")]
            {
                (
                    Arc::new(storage::S3Storage::from_config(&config).await?),
                    storage::BackendKind::S3,
                )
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
    match recovery::load_latest_catalog(
        context.storage.as_ref(),
        &context.keys,
        &context.config.buckets.catalog,
        &context.config.buckets.catalog_prefix,
    )
    .await
    {
        Ok((remote, pointer)) => recovery::import_remote_catalog(catalog, &remote, &pointer),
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
