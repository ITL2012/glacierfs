use glacierfs::cost::{
    CostOptions, LayoutMeasurement, RegionalPricing, simulate_exact_packet_plan,
};
use glacierfs::model::StorageClass;
use glacierfs::planner::{PacketPlanOptions, PlanAccuracy, plan_packets};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

#[test]
fn exact_packet_plan_prices_measured_layout_and_rejects_estimates() {
    let root = TempDir::new().unwrap();
    let source = root.path().join("source");
    fs::create_dir_all(&source).unwrap();
    let repeated = b"exact physical plan payload".repeat(100);
    fs::write(source.join("a.txt"), &repeated).unwrap();
    fs::write(source.join("alias.txt"), &repeated).unwrap();
    fs::write(source.join("other.txt"), vec![3_u8; 20_000]).unwrap();
    let profile = glacierfs::profile::profile_path(&source).unwrap();
    let home = root.path().join("home");
    let mut config = glacierfs::config::Config::new(&home, Uuid::new_v4());
    config.packing.target_pack_size = 64 * 1024;
    config.packing.max_pack_size = 1024 * 1024;
    config.packing.compression_frame_size = 64 * 1024;
    let mut options = PacketPlanOptions::from_config(&config);
    options.accuracy = PlanAccuracy::ExactTemporaryBuild;
    let exact = plan_packets(&config, &source, &options).unwrap();
    let simulation = simulate_exact_packet_plan(
        &profile,
        &exact,
        &complete_pricing(),
        &CostOptions::conservative(StorageClass::GlacierDeepArchive),
    )
    .unwrap();
    assert_eq!(
        simulation.layout.measurement,
        LayoutMeasurement::ExactPacketPlan
    );
    assert_eq!(
        simulation.layout.archived_payload_bytes,
        exact.physical_pack_bytes
    );
    assert_eq!(
        simulation.layout.pack_sizes,
        exact
            .packs
            .iter()
            .map(|pack| pack.total_pack_bytes)
            .collect::<Vec<_>>()
    );
    assert!(simulation.layout.average_record_bytes.unwrap() > 0.0);
    assert!(simulation.initial_backup_cost.is_some());
    options.accuracy = PlanAccuracy::Estimated;
    let estimated = plan_packets(&config, &source, &options).unwrap();
    assert!(
        simulate_exact_packet_plan(
            &profile,
            &estimated,
            &complete_pricing(),
            &CostOptions::conservative(StorageClass::GlacierDeepArchive),
        )
        .is_err()
    );
}

fn complete_pricing() -> RegionalPricing {
    let mut pricing = RegionalPricing::unknown("us-east-1");
    pricing.standard_storage_gb_month = Some(0.023);
    pricing.standard_put_per_1000 = Some(0.005);
    pricing.standard_get_per_1000 = Some(0.0004);
    pricing.internet_egress_gb = Some(0.09);
    pricing.interregion_transfer_gb = Some(0.02);
    pricing.set_class(
        StorageClass::GlacierDeepArchive,
        glacierfs::cost::ClassPricing {
            storage_gb_month: Some(0.00099),
            put_per_1000: Some(0.05),
            restore_request_per_1000: Some(0.03),
            retrieval_bulk_gb: Some(0.0025),
            retrieval_standard_gb: Some(0.02),
            retrieval_expedited_gb: None,
            temporary_restore_gb_month: Some(0.023),
        },
    );
    pricing
}
