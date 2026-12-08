use std::sync::Arc;

use clap::Parser;
use ddns::{DHTTP_NAME_SERVICE, H3Resolver};
use futures::StreamExt;

#[derive(Debug, Parser)]
struct Options {
    #[arg(long, default_value_t = DHTTP_NAME_SERVICE.to_owned())]
    server_origin: String,
    #[arg(long)]
    host: String,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let options = Options::parse();
    qdns::NameService::add(Arc::new(qdns::SystemDNS));
    dhttp::init().await?;
    let resolver = H3Resolver::new(options.server_origin.parse()?)?;
    let records = resolver.lookup(&options.host, "443", None).await?;
    for (source, endpoint) in records.collect::<Vec<_>>().await {
        println!("{source}: {endpoint}");
    }
    Ok(())
}
