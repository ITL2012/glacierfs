use glacierpack::cost::{
    CANDIDATE_PACK_SIZES, ClassPricing, CostOptions, RegionalPricing, RestoreWorkload,
    optimize_packing, simulate_candidate, simulate_pack_layout,
};
use glacierpack::model::{ProtectionMode, StorageClass};
use glacierpack::profile::WorkloadProfile;
use tempfile::TempDir;

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

fn complete_pricing() -> RegionalPricing {
    let mut pricing = RegionalPricing::unknown("us-east-1");
    pricing.source = "test-fixture".into();
    pricing.retrieved_at = "2026-11-26".into();
    pricing.standard_storage_gb_month = Some(0.023);
    pricing.standard_put_per_1000 = Some(0.005);
    pricing.standard_get_per_1000 = Some(0.0004);
    pricing.internet_egress_gb = Some(0.09);
    pricing.interregion_transfer_gb = Some(0.02);
    pricing.set_class(
        StorageClass::GlacierDeepArchive,
        ClassPricing {
            storage_gb_month: Some(0.00099),
            put_per_1000: Some(0.05),
            restore_request_per_1000: Some(0.03),
            retrieval_bulk_gb: Some(0.0025),
            retrieval_standard_gb: Some(0.02),
            retrieval_expedited_gb: None,
            temporary_restore_gb_month: Some(0.023),
        },
    );
    pricing.set_class(
        StorageClass::GlacierFlexibleRetrieval,
        ClassPricing {
            storage_gb_month: Some(0.0036),
            put_per_1000: Some(0.05),
            restore_request_per_1000: Some(0.03),
            retrieval_bulk_gb: Some(0.0025),
            retrieval_standard_gb: Some(0.01),
            retrieval_expedited_gb: Some(0.03),
            temporary_restore_gb_month: Some(0.023),
        },
    );
    pricing
}

fn line(simulation: &glacierpack::cost::PackSimulation, name: &str) -> f64 {
    simulation
        .lines
        .iter()
        .find(|line| line.component == name)
        .unwrap()
        .monthly
        .unwrap()
}

#[test]
fn whole_files_are_never_split_between_candidate_packs() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![300, 200, 400, 600]);
    let layout = simulate_pack_layout(&profile, 512).unwrap();
    assert_eq!(layout.pack_sizes, vec![500, 400, 600]);
    assert_eq!(layout.pack_count, 3);
    assert_eq!(layout.archived_payload_bytes, 1500);
    assert_eq!(layout.largest_pack_bytes, 600);
    assert!(CANDIDATE_PACK_SIZES.contains(&(20 * GIB)));
}

#[test]
fn glacier_metadata_is_split_between_archive_and_standard_storage() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![MIB]);
    let pricing = complete_pricing();
    let options = CostOptions::conservative(StorageClass::GlacierDeepArchive);
    let simulation = simulate_candidate(&profile, 2 * GIB, &pricing, &options).unwrap();
    let archive = line(&simulation, "archive-storage");
    let expected_archive = (MIB + 32 * 1024) as f64 / GIB as f64 * 0.00099;
    assert!((archive - expected_archive).abs() < 1e-12);
    let standard = line(&simulation, "standard-metadata-cache-catalog-storage");
    let expected_standard_bytes = 8 * 1024 + 4 * 1024 + 12 * 1024 * 1024;
    let expected_standard = expected_standard_bytes as f64 / GIB as f64 * 0.023;
    assert!((standard - expected_standard).abs() < 1e-12);
}

#[test]
fn early_deletion_uses_remaining_minimum_duration() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![GIB]);
    let pricing = complete_pricing();
    let mut options = CostOptions::conservative(StorageClass::GlacierDeepArchive);
    options.changed_bytes_per_backup = GIB;
    options.backups_per_month = 1.0;
    let simulation = simulate_candidate(&profile, GIB, &pricing, &options).unwrap();
    let early = line(&simulation, "early-deletion-exposure");
    assert!((early - 5.0 * 0.00099).abs() < 1e-12);
    assert_eq!(simulation.minimum_storage_days, 180);
    assert_eq!(simulation.early_deletion_exposure_bytes, GIB as f64);
}

#[test]
fn mirror_doubles_archive_storage_and_charges_replication() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![GIB]);
    let pricing = complete_pricing();
    let mut single = CostOptions::conservative(StorageClass::GlacierDeepArchive);
    single.changed_bytes_per_backup = GIB;
    let mut mirror = single.clone();
    mirror.protection_mode = ProtectionMode::Mirror;
    let one = simulate_candidate(&profile, GIB, &pricing, &single).unwrap();
    let two = simulate_candidate(&profile, GIB, &pricing, &mirror).unwrap();
    assert!((line(&two, "archive-storage") - 2.0 * line(&one, "archive-storage")).abs() < 1e-12);
    assert!(line(&two, "mirror-interregion-transfer") > 0.0);
    assert!(two.initial_backup_cost.unwrap() > one.initial_backup_cost.unwrap());
}

#[test]
fn required_unknown_prices_are_not_treated_as_zero() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![GIB]);
    let mut pricing = complete_pricing();
    pricing
        .classes
        .get_mut("DEEP_ARCHIVE")
        .unwrap()
        .storage_gb_month = None;
    let options = CostOptions::conservative(StorageClass::GlacierDeepArchive);
    let simulation = simulate_candidate(&profile, GIB, &pricing, &options).unwrap();
    assert_eq!(simulation.expected_monthly_cost, None);
    assert!(
        simulation
            .unknown_components
            .contains(&"archive-storage".into())
    );
    let report = optimize_packing(&profile, &pricing, &options).unwrap();
    assert_eq!(report.cheapest_candidate, None);
}

#[test]
fn smaller_packs_reduce_individual_restore_volume() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![64 * MIB; 256]);
    let pricing = complete_pricing();
    let mut options = CostOptions::conservative(StorageClass::GlacierDeepArchive);
    options.restore = RestoreWorkload {
        individual_file_restores_per_month: 10.0,
        preferred_tier: "Bulk".into(),
        ..RestoreWorkload::default()
    };
    let small = simulate_candidate(&profile, 256 * MIB, &pricing, &options).unwrap();
    let large = simulate_candidate(&profile, 2 * GIB, &pricing, &options).unwrap();
    assert!(small.monthly_retrieval_bytes < large.monthly_retrieval_bytes);
    assert_eq!(small.monthly_restore_requests, 10.0);
    assert_eq!(large.monthly_restore_requests, 10.0);
    let report = optimize_packing(&profile, &pricing, &options).unwrap();
    assert!(report.fastest_restoration_candidate.is_some());
    assert!(!report.pareto_front.is_empty());
}

#[test]
fn unsupported_restore_tiers_and_invalid_prices_are_rejected() {
    let profile = WorkloadProfile::from_unique_file_sizes(vec![1]);
    let pricing = complete_pricing();
    let mut options = CostOptions::conservative(StorageClass::GlacierDeepArchive);
    options.restore.preferred_tier = "Expedited".into();
    assert!(simulate_candidate(&profile, GIB, &pricing, &options).is_err());
    let mut invalid = RegionalPricing::unknown("test");
    invalid.standard_storage_gb_month = Some(-1.0);
    assert!(invalid.validate().is_err());
}

#[test]
fn csv_overrides_set_only_named_prices() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("prices.csv");
    std::fs::write(
        &path,
        "storage_class,field,value\nDEEP_ARCHIVE,storage_gb_month,0.001\nNETWORK,internet_egress_gb,0.08\n",
    )
    .unwrap();
    let mut pricing = RegionalPricing::unknown("eu-west-1");
    pricing.apply_csv_overrides(&path).unwrap();
    assert_eq!(
        pricing
            .class(StorageClass::GlacierDeepArchive)
            .storage_gb_month,
        Some(0.001)
    );
    assert_eq!(pricing.internet_egress_gb, Some(0.08));
    assert_eq!(pricing.standard_storage_gb_month, None);
}

fn price_product(usage: &str, unit: &str, price: &str, class: &str) -> String {
    serde_json::json!({
        "product": {
            "productFamily": "Storage",
            "attributes": {
                "regionCode": "us-east-1",
                "usagetype": usage,
                "storageClass": class,
            }
        },
        "terms": {
            "OnDemand": {
                "offer": {
                    "priceDimensions": {
                        "dimension": {
                            "unit": unit,
                            "description": usage,
                            "beginRange": "0",
                            "pricePerUnit": {"USD": price}
                        }
                    }
                }
            }
        }
    })
    .to_string()
}

#[test]
fn official_product_documents_map_known_prices_and_leave_conflicts_unknown() {
    use glacierpack::cost::parse_price_products;
    let documents = vec![
        price_product(
            "TimedStorage-GDA-ByteHrs",
            "GB-Mo",
            "0.00099",
            "Amazon S3 Glacier Deep Archive",
        ),
        price_product(
            "Retrieval-GDA-Bulk",
            "GB",
            "0.0025",
            "Amazon S3 Glacier Deep Archive",
        ),
        price_product(
            "Requests-GDA-Retrieval",
            "Requests",
            "0.00003",
            "Amazon S3 Glacier Deep Archive",
        ),
        price_product("Requests-Tier1", "Requests", "0.000005", "General Purpose"),
    ];
    let pricing = parse_price_products("us-east-1", "test-products", "now", &documents).unwrap();
    let deep = pricing.class(StorageClass::GlacierDeepArchive);
    assert_eq!(deep.storage_gb_month, Some(0.00099));
    assert_eq!(deep.retrieval_bulk_gb, Some(0.0025));
    assert!((deep.restore_request_per_1000.unwrap() - 0.03).abs() < 1e-12);
    assert_eq!(pricing.standard_put_per_1000, Some(0.005));

    let conflicting = vec![
        price_product(
            "TimedStorage-GDA-ByteHrs",
            "GB-Mo",
            "0.001",
            "Amazon S3 Glacier Deep Archive",
        ),
        price_product(
            "TimedStorage-GDA-ByteHrs",
            "GB-Mo",
            "0.002",
            "Amazon S3 Glacier Deep Archive",
        ),
    ];
    let pricing = parse_price_products("us-east-1", "test-products", "now", &conflicting).unwrap();
    assert_eq!(
        pricing
            .class(StorageClass::GlacierDeepArchive)
            .storage_gb_month,
        None
    );
    assert!(!pricing.warnings.is_empty());
    assert!(parse_price_products("us-east-1", "test", "now", &[]).is_err());
}
