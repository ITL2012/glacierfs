use glacierfs::config::PerformanceConfig;
use glacierfs::io_control::{IoController, IoKind};
use std::time::Duration;

#[test]
fn default_io_behavior_has_no_controller_or_throttling() {
    assert!(
        IoController::from_performance(&PerformanceConfig::default(), None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn measured_latency_reduces_workers_and_media_profiles_cap_them() {
    let config = PerformanceConfig {
        adaptive_io: true,
        source_latency_target_ms: 5,
        ..PerformanceConfig::default()
    };
    let controller = IoController::from_performance(&config, None)
        .unwrap()
        .unwrap();
    for _ in 0..32 {
        controller.record(IoKind::Source, 1024 * 1024, Duration::from_millis(100), 8);
    }
    assert!(controller.recommended_workers(IoKind::Source, 8) < 8);
    assert!(controller.measured_latency_ms(IoKind::Source).unwrap() >= 90.0);
    assert!(controller.measured_throughput_bps(IoKind::Source).unwrap() > 0.0);

    let rotational = IoController::from_performance(
        &PerformanceConfig {
            source_io_profile: "rotational".into(),
            ..PerformanceConfig::default()
        },
        None,
    )
    .unwrap()
    .unwrap();
    assert_eq!(rotational.recommended_workers(IoKind::Source, 16), 2);
    assert_eq!(rotational.recommended_workers(IoKind::Network, 16), 16);
}

#[test]
fn controlled_reads_still_return_exact_input_and_record_measurements() {
    let controller = IoController::from_performance(
        &PerformanceConfig {
            adaptive_io: true,
            source_read_limit_bytes_per_second: Some(1024 * 1024 * 1024),
            ..PerformanceConfig::default()
        },
        None,
    )
    .unwrap()
    .unwrap();
    let input = b"measured complete input".repeat(100);
    let mut reader = glacierfs::io_control::ControlledReader::new(
        input.as_slice(),
        controller.clone(),
        IoKind::Source,
        4,
    );
    let mut output = Vec::new();
    std::io::Read::read_to_end(&mut reader, &mut output).unwrap();
    assert_eq!(output, input);
    assert!(controller.measured_latency_ms(IoKind::Source).is_some());
}
