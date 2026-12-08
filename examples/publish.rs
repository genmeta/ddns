use std::{net::SocketAddr, sync::Arc};

use clap::Parser;
use ddns::{DHTTP_NAME_SERVICE, DdnsPublisher};
use qdns::EndpointAddr;

#[path = "support/identity.rs"]
mod identity;

#[derive(Debug, Parser)]
struct Options {
    #[arg(long)]
    identity: String,
    #[arg(long, default_value_t = DHTTP_NAME_SERVICE.to_owned())]
    server_origin: String,
    #[arg(long, value_delimiter = ',', num_args = 1..)]
    addr: Vec<SocketAddr>,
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
    let endpoint = identity::load_identity(&options.identity)?;
    let publisher = DdnsPublisher::new(options.server_origin.parse()?, &endpoint)?;
    let lease = publisher
        .publish(options.addr.into_iter().map(EndpointAddr::direct))
        .await?;
    println!("published {}: lease {lease:?}", publisher.name());
    Ok(())
}
