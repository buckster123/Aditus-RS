use aditus::AditusPaths;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    aditus::load_knobs_file();
    let bind = std::env::var("ADITUS_BIND").unwrap_or_else(|_| "127.0.0.1:8797".into());
    let paths = AditusPaths::from_env();
    aditus_api::serve(&bind, paths).await?;
    Ok(())
}
