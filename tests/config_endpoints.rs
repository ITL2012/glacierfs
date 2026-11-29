use glacierfs::config::Config;
use glacierfs::storage::BackendKind;
use tempfile::TempDir;
use uuid::Uuid;

#[test]
fn s3_compatible_endpoints_validate_tls_signing_and_backend_labels() {
    let root = TempDir::new().unwrap();
    let mut config = Config::new(root.path(), Uuid::new_v4());
    config.network.endpoint_url = Some("https://localhost:9000".into());
    config.network.force_path_style = true;
    config.network.signing_region = Some("us-east-1".into());
    config.network.backend_label = "minio".into();
    config.validate().unwrap();
    assert_eq!(BackendKind::S3Compatible.describe(), "s3-compatible");
    assert!(!BackendKind::S3Compatible.is_s3());

    config.network.endpoint_url = Some("http://localhost:9000".into());
    assert!(config.validate().is_err());
    config.network.allow_insecure_tls = true;
    config.validate().unwrap();
    config.network.endpoint_url = Some("https://user:secret@localhost:9000".into());
    assert!(config.validate().is_err());
}

#[test]
fn telemetry_requires_explicit_secure_endpoint_and_error_codes_are_stable() {
    let root = TempDir::new().unwrap();
    let mut config = Config::new(root.path(), Uuid::new_v4());
    config.telemetry.enabled = true;
    assert!(config.validate().is_err());
    config.telemetry.otlp_endpoint = Some("http://localhost:4317".into());
    assert!(config.validate().is_err());
    config.telemetry.allow_insecure_tls = true;
    config.validate().unwrap();
    assert_eq!(glacierfs::Error::Authentication.code(), "authentication");
    assert_eq!(
        glacierfs::Error::Configuration("bad".into()).code(),
        "configuration"
    );
    assert_eq!(
        glacierfs::Error::NotArchived("missing".into()).code(),
        "not-archived"
    );
}
