use crate::backup::backup_path;
use crate::catalog::Catalog;
use crate::config::Config;
use crate::keys::Keyring;
use crate::measurement::{MeasuredStorage, StorageMetrics};
use crate::model::ProtectionMode;
use crate::pack::{GPK_FOOTER_LEN, extract_record, scan_index, verify_pack};
use crate::recovery::{audit_packs, rebuild_from_capsules, recover_latest_catalog};
use crate::restore::{RestoreOptions, execute_restore, plan_restore};
use crate::storage::{ListRequest, LocalStorage, ObjectRef, ObjectStorage};
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Instant;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DrillScenario {
    LocalCatalogLoss,
    RemoteCatalogLoss,
    CapsuleLoss,
    EmbeddedIndexLoss,
    ReplicaLoss,
}

impl DrillScenario {
    pub const ALL: [Self; 5] = [
        Self::LocalCatalogLoss,
        Self::RemoteCatalogLoss,
        Self::CapsuleLoss,
        Self::EmbeddedIndexLoss,
        Self::ReplicaLoss,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::LocalCatalogLoss => "local-catalog-loss",
            Self::RemoteCatalogLoss => "remote-catalog-loss",
            Self::CapsuleLoss => "capsule-loss",
            Self::EmbeddedIndexLoss => "embedded-index-loss",
            Self::ReplicaLoss => "replica-loss",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrillScenarioReport {
    pub scenario: DrillScenario,
    pub backend: String,
    pub passed: bool,
    pub logical_recovery: bool,
    pub files_restored: u64,
    pub records_verified: u64,
    pub source_files: u64,
    pub all_hashes_match: bool,
    pub elapsed_ms: u64,
    pub metrics: StorageMetrics,
    pub estimated_cost_usd: Option<f64>,
    pub cost_status: String,
    pub notes: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DrillReport {
    pub schema_version: u16,
    pub backend: String,
    pub live_aws_executed: bool,
    pub all_acceptance_criteria_met: bool,
    pub scenarios: Vec<DrillScenarioReport>,
}

struct Fixture {
    config: Config,
    catalog: Catalog,
    storage: LocalStorage,
    snapshot_id: Uuid,
    expected: BTreeMap<String, Vec<u8>>,
}

pub async fn run_recovery_drills(
    base: &Config,
    keys: &Keyring,
    catalog_key: &[u8; 32],
    root: &Path,
) -> Result<DrillReport> {
    if root.exists()
        && fs::read_dir(root)
            .map_err(|e| Error::io(root, e))?
            .next()
            .is_some()
    {
        return Err(Error::UnsafeOperation(
            "recovery drill root must be empty; refusing to alter existing files".into(),
        ));
    }
    let mut scenarios = Vec::new();
    for scenario in DrillScenario::ALL {
        let directory = root.join(scenario.name());
        let started = Instant::now();
        let result = run_scenario(base, keys, catalog_key, &directory, scenario).await;
        scenarios.push(match result {
            Ok(mut report) => {
                report.elapsed_ms = started.elapsed().as_millis() as u64;
                report
            }
            Err(error) => DrillScenarioReport {
                scenario,
                backend: "local-test-only".into(),
                passed: false,
                logical_recovery: false,
                files_restored: 0,
                records_verified: 0,
                source_files: 0,
                all_hashes_match: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                metrics: StorageMetrics::default(),
                estimated_cost_usd: None,
                cost_status: "UNKNOWN: local test backend has no AWS charges".into(),
                notes: Vec::new(),
                error: Some(error.to_string()),
            },
        });
    }
    let all_acceptance_criteria_met = scenarios.iter().all(|scenario| scenario.passed);
    Ok(DrillReport {
        schema_version: 1,
        backend: "local-test-only".into(),
        live_aws_executed: false,
        all_acceptance_criteria_met,
        scenarios,
    })
}

async fn run_scenario(
    base: &Config,
    keys: &Keyring,
    catalog_key: &[u8; 32],
    root: &Path,
    scenario: DrillScenario,
) -> Result<DrillScenarioReport> {
    let fixture = create_fixture(base, keys, catalog_key, root).await?;
    let mut notes = Vec::new();
    match scenario {
        DrillScenario::RemoteCatalogLoss => {
            fixture
                .storage
                .delete(
                    &ObjectRef::new(
                        &fixture.config.buckets.catalog,
                        format!(
                            "{}/pointers/catalog-root.json",
                            fixture.config.buckets.catalog_prefix
                        ),
                    ),
                    None,
                )
                .await?;
        }
        DrillScenario::CapsuleLoss => {
            let prefix = format!("{}/capsules/", fixture.config.buckets.catalog_prefix);
            let page = fixture
                .storage
                .list(&ListRequest::new(&fixture.config.buckets.catalog).with_prefix(&prefix))
                .await?;
            for object in page.objects {
                fixture.storage.delete(&object.r#ref, None).await?;
            }
            notes.push("Only drill-owned capsule objects were removed.".into());
        }
        DrillScenario::ReplicaLoss => {
            let pack = fixture.catalog.list_packs()?.remove(0);
            let replica = fixture.catalog.list_replicas(pack.pack_id)?.remove(0);
            fixture
                .storage
                .delete(&ObjectRef::new(&replica.bucket, &replica.object_key), None)
                .await?;
            notes.push("The independent mirror is absent; the verified primary must still recover every file.".into());
        }
        DrillScenario::LocalCatalogLoss | DrillScenario::EmbeddedIndexLoss => {}
    }
    let storage = MeasuredStorage::new(fixture.storage);
    let mut logical_recovery = false;
    let mut files_restored = 0_u64;
    let mut records_verified = 0_u64;
    let all_hashes_match;
    match scenario {
        DrillScenario::RemoteCatalogLoss => {
            let recovered = Catalog::in_memory(fixture.config.vault.id, catalog_key)?;
            let report = rebuild_from_capsules(
                &recovered,
                &storage,
                keys,
                &fixture.config.buckets.catalog,
                &fixture.config.buckets.catalog_prefix,
            )
            .await?;
            if report.complete_logical_recovery {
                return Err(Error::Integrity(
                    "capsule-only drill unexpectedly claimed logical recovery".into(),
                ));
            }
            for pack in recovered.list_packs()? {
                let path = root.join(format!("physical-{}.gpk", pack.pack_id));
                storage
                    .get_range(
                        &ObjectRef::new(&pack.bucket, &pack.object_key),
                        0,
                        pack.pack_file_size.unwrap_or(0),
                        &path,
                    )
                    .await?;
                let index = verify_pack(&path, keys)?;
                for record in index.records {
                    if !fixture
                        .expected
                        .values()
                        .any(|data| Sha256::digest(data).as_slice() == record.plaintext_sha256)
                    {
                        return Err(Error::Integrity(
                            "physical drill recovered an unknown plaintext hash".into(),
                        ));
                    }
                    records_verified += 1;
                }
            }
            all_hashes_match = records_verified == fixture.expected.len() as u64;
            notes.push(
                "Capsule-only recovery is physical-only; no snapshot reconstruction is claimed."
                    .into(),
            );
        }
        DrillScenario::EmbeddedIndexLoss => {
            let pack = fixture.catalog.list_packs()?.remove(0);
            let bytes = storage
                .get_bytes(
                    &ObjectRef::new(&pack.bucket, &pack.object_key),
                    pack.pack_file_size.unwrap_or(0),
                )
                .await?;
            let mut damaged = bytes;
            let footer = damaged.len() - GPK_FOOTER_LEN;
            let index_offset = read_u64(&damaged, footer + 16)? as usize;
            let index_length = read_u64(&damaged, footer + 24)? as usize;
            damaged[index_offset..index_offset + index_length].fill(0);
            let path = root.join("index-damaged.gpk");
            fs::write(&path, &damaged).map_err(|e| Error::io(&path, e))?;
            if verify_pack(&path, keys).is_ok() {
                return Err(Error::Integrity(
                    "index-loss fixture unexpectedly passed embedded-index verification".into(),
                ));
            }
            let index = scan_index(&path)?;
            for (position, record) in index.records.iter().enumerate() {
                let output = root.join(format!("sequential-{position}"));
                extract_record(&path, keys, record, &output)?;
                let plaintext = fs::read(&output).map_err(|e| Error::io(&output, e))?;
                if !fixture
                    .expected
                    .values()
                    .any(|expected| *expected == plaintext)
                {
                    return Err(Error::Integrity(
                        "sequential drill recovered unexpected plaintext".into(),
                    ));
                }
                records_verified += 1;
            }
            files_restored = records_verified;
            all_hashes_match = records_verified == fixture.expected.len() as u64;
            notes.push("The embedded inventory was damaged only in the drill-owned local copy; sequential record recovery was used.".into());
        }
        DrillScenario::LocalCatalogLoss
        | DrillScenario::CapsuleLoss
        | DrillScenario::ReplicaLoss => {
            let recovered = Catalog::in_memory(fixture.config.vault.id, catalog_key)?;
            let report = recover_latest_catalog(
                &recovered,
                &storage,
                keys,
                &fixture.config.buckets.catalog,
                &fixture.config.buckets.catalog_prefix,
            )
            .await?;
            logical_recovery = report.complete_logical_recovery;
            let plan = plan_restore(&recovered, &storage, fixture.snapshot_id, None).await?;
            let destination = root.join("restored");
            let options = RestoreOptions::from_config(
                &fixture.config.restore,
                fixture.config.encryption.scratch_directory.clone(),
            )?;
            let restored =
                execute_restore(&recovered, &storage, keys, &plan, &destination, &options).await?;
            files_restored = restored.files_restored;
            all_hashes_match = verify_restored(&destination, &fixture.expected)?;
            if scenario != DrillScenario::LocalCatalogLoss {
                let audit = audit_packs(&recovered, &storage, keys).await?;
                if audit.degraded_packs == 0 {
                    return Err(Error::Integrity(
                        "drill damage was not reflected by the metadata audit".into(),
                    ));
                }
            }
        }
    }
    let source_files = fixture.expected.len() as u64;
    let passed = all_hashes_match
        && match scenario {
            DrillScenario::RemoteCatalogLoss => records_verified == source_files,
            _ => logical_recovery || scenario == DrillScenario::EmbeddedIndexLoss,
        }
        && (scenario == DrillScenario::RemoteCatalogLoss || files_restored == source_files);
    Ok(DrillScenarioReport {
        scenario,
        backend: "local-test-only".into(),
        passed,
        logical_recovery,
        files_restored,
        records_verified,
        source_files,
        all_hashes_match,
        elapsed_ms: 0,
        metrics: storage.metrics(),
        estimated_cost_usd: None,
        cost_status: "UNKNOWN: local test backend has no AWS charges".into(),
        notes,
        error: None,
    })
}

async fn create_fixture(
    _base: &Config,
    keys: &Keyring,
    catalog_key: &[u8; 32],
    root: &Path,
) -> Result<Fixture> {
    let home = root.join("home");
    let source = root.join("source");
    fs::create_dir_all(&home).map_err(|e| Error::io(&home, e))?;
    fs::create_dir_all(source.join("nested")).map_err(|e| Error::io(&source, e))?;
    let mut config = Config::new(&home, keys.vault_id());
    config.buckets.archive = "archive".into();
    config.buckets.cache = "cache".into();
    config.buckets.catalog = "catalog".into();
    config.buckets.mirror_archive = Some("mirror".into());
    config.vault.protection_mode = ProtectionMode::Mirror;
    config.cache.hot_cache_enabled = false;
    config.packing.target_pack_size = 64 * 1024;
    config.packing.max_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    config.restore.poll_seconds = 0;
    config.restore.maximum_wait_seconds = 10;
    let expected = BTreeMap::from([
        ("alpha.txt".into(), b"alpha drill payload".repeat(64)),
        ("empty.txt".into(), Vec::new()),
        (
            "nested/beta.json".into(),
            br#"{"drill":true,"value":17}"#.repeat(64),
        ),
    ]);
    for (name, data) in &expected {
        fs::write(source.join(name), data).map_err(|e| Error::io(source.join(name), e))?;
    }
    let catalog = Catalog::open(
        &config.encryption.local_catalog,
        config.vault.id,
        catalog_key,
    )?;
    let storage = LocalStorage::open(root.join("objects"))?;
    let dataset = catalog.create_dataset("recovery-drill", None, None)?;
    let backup = backup_path(&catalog, keys, &storage, &config, dataset, &source).await?;
    Ok(Fixture {
        config,
        catalog,
        storage,
        snapshot_id: backup.snapshot_id,
        expected,
    })
}

fn verify_restored(destination: &Path, expected: &BTreeMap<String, Vec<u8>>) -> Result<bool> {
    for (name, plaintext) in expected {
        let path = destination.join(name);
        if fs::read(&path).map_err(|e| Error::io(&path, e))? != *plaintext {
            return Ok(false);
        }
    }
    Ok(true)
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or_else(|| Error::Integrity("truncated drill pack footer".into()))?
            .try_into()
            .map_err(|_| Error::Integrity("invalid drill pack footer".into()))?,
    ))
}
