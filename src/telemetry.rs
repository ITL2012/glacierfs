#[cfg(not(feature = "telemetry"))]
pub fn init(config: &crate::config::Config) -> crate::Result<()> {
    if config.telemetry.enabled {
        return Err(crate::Error::Unsupported(
            "telemetry is enabled in configuration but this binary lacks the telemetry feature"
                .into(),
        ));
    }
    Ok(())
}

#[cfg(not(feature = "telemetry"))]
pub fn shutdown() {}

#[cfg(not(feature = "telemetry"))]
pub fn record_request(
    _operation: &str,
    _elapsed: std::time::Duration,
    _bytes: u64,
    _success: bool,
) {
}

#[cfg(not(feature = "telemetry"))]
pub fn record_queue_depth(_stage: &str, _depth: u64) {}

#[cfg(not(feature = "telemetry"))]
pub fn record_durability(_state: crate::model::Durability) {}

#[cfg(not(feature = "telemetry"))]
pub fn record_integrity_failure(_kind: &str) {}

#[cfg(feature = "telemetry")]
mod enabled {
    use crate::config::Config;
    use crate::{Error, Result};
    use opentelemetry::metrics::{Counter, Histogram};
    use opentelemetry::{KeyValue, global};
    use opentelemetry_otlp::WithExportConfig;
    use opentelemetry_sdk::metrics::SdkMeterProvider;
    use std::sync::OnceLock;
    use std::time::Duration;

    struct Instruments {
        provider: SdkMeterProvider,
        requests: Counter<u64>,
        bytes: Counter<u64>,
        failures: Counter<u64>,
        durability: Counter<u64>,
        latency_ms: Histogram<f64>,
        queue_depth: Histogram<u64>,
    }

    static INSTRUMENTS: OnceLock<Instruments> = OnceLock::new();

    pub fn init(config: &Config) -> Result<()> {
        if !config.telemetry.enabled || INSTRUMENTS.get().is_some() {
            return Ok(());
        }
        let endpoint = config.telemetry.otlp_endpoint.as_deref().ok_or_else(|| {
            Error::Configuration("telemetry requires an explicit OTLP endpoint".into())
        })?;
        let exporter = opentelemetry_otlp::MetricExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint)
            .build()
            .map_err(|error| Error::Other(error.into()))?;
        let provider = SdkMeterProvider::builder()
            .with_periodic_exporter(exporter)
            .build();
        global::set_meter_provider(provider.clone());
        let meter = global::meter(Box::leak(
            config.telemetry.service_name.clone().into_boxed_str(),
        ));
        let instruments = Instruments {
            provider,
            requests: meter.u64_counter("glacierfs.requests").build(),
            bytes: meter.u64_counter("glacierfs.bytes").build(),
            failures: meter.u64_counter("glacierfs.integrity.failures").build(),
            durability: meter
                .u64_counter("glacierfs.durability.transitions")
                .build(),
            latency_ms: meter.f64_histogram("glacierfs.request.latency.ms").build(),
            queue_depth: meter.u64_histogram("glacierfs.queue.depth").build(),
        };
        let _ = INSTRUMENTS.set(instruments);
        Ok(())
    }

    fn operation_label(operation: &str) -> &'static str {
        match operation {
            "scan" => "scan",
            "hash" => "hash",
            "build" => "build",
            "upload" => "upload",
            "restore" => "restore",
            "verify" => "verify",
            "catalog" => "catalog",
            _ => "network",
        }
    }

    pub fn record_request(operation: &str, elapsed: Duration, bytes: u64, success: bool) {
        let Some(instruments) = INSTRUMENTS.get() else {
            return;
        };
        let attributes = [
            KeyValue::new("operation", operation_label(operation)),
            KeyValue::new("outcome", if success { "success" } else { "failure" }),
        ];
        instruments.requests.add(1, &attributes);
        instruments.bytes.add(bytes, &attributes);
        instruments
            .latency_ms
            .record(elapsed.as_secs_f64() * 1000.0, &attributes);
        if !success {
            instruments.failures.add(1, &attributes);
        }
    }

    pub fn record_queue_depth(stage: &str, depth: u64) {
        if let Some(instruments) = INSTRUMENTS.get() {
            instruments
                .queue_depth
                .record(depth, &[KeyValue::new("stage", operation_label(stage))]);
        }
    }

    pub fn record_durability(state: crate::model::Durability) {
        let Some(instruments) = INSTRUMENTS.get() else {
            return;
        };
        let state = match state {
            crate::model::Durability::LocalOnly => "local-only",
            crate::model::Durability::S3Staged => "s3-staged",
            crate::model::Durability::BackupPending => "backup-pending",
            crate::model::Durability::ArchivedAndVerified => "archived-and-verified",
        };
        instruments
            .durability
            .add(1, &[KeyValue::new("state", state)]);
    }

    pub fn record_integrity_failure(kind: &str) {
        if let Some(instruments) = INSTRUMENTS.get() {
            let kind = match kind {
                "pack" => "pack",
                "catalog" => "catalog",
                "record" => "record",
                "cache" => "cache",
                _ => "other",
            };
            instruments.failures.add(1, &[KeyValue::new("kind", kind)]);
        }
    }

    pub fn shutdown() {
        if let Some(instruments) = INSTRUMENTS.get() {
            let _ = instruments.provider.shutdown();
        }
    }
}

#[cfg(feature = "telemetry")]
pub use enabled::{
    init, record_durability, record_integrity_failure, record_queue_depth, record_request, shutdown,
};
