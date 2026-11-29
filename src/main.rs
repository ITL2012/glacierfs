use clap::Parser;
use glacierfs::cli::{Cli, run};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(if cli.json { "warn" } else { "info" }));
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if cli.json {
        subscriber.json().init();
    } else {
        subscriber.init();
    }
    let structured_errors = cli.json || cli.status_schema;
    let result = run(cli).await;
    glacierfs::telemetry::shutdown();
    match result {
        Ok(()) => Ok(()),
        Err(error) if structured_errors => {
            let code = error
                .downcast_ref::<glacierfs::Error>()
                .map_or("other", glacierfs::Error::code);
            eprintln!(
                "{}",
                serde_json::json!({
                    "schema_version": 1,
                    "generated_at_unix": glacierfs::storage::now_unix(),
                    "error": {"code": code, "message": error.to_string()},
                })
            );
            std::process::exit(1);
        }
        Err(error) => Err(error),
    }
}
