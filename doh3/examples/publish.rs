use std::net::SocketAddr;

use clap::Parser;
use ddns::{EndpointAddr, Publish};
use dhttp::{Endpoint, Load};
use doh3::H3NameService;

mod support {
    pub mod network;
}
use support::network;

#[derive(Debug, Parser)]
struct Options {
    #[arg(long)]
    identity: String,
    #[arg(long, default_value_t = network::DHTTP_NAME_SERVICE.to_owned())]
    server_origin: String,
    #[arg(long, value_delimiter = ',', num_args = 1..)]
    addr: Vec<SocketAddr>,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let options = Options::parse();
    let service = H3NameService::with_server(&options.server_origin)?;
    let addrs = options.addr.into_iter().map(EndpointAddr::direct).collect();
    network::init().await?;
    let owner = Endpoint::load(&options.identity).await?;
    let lease = service.publish(addrs, owner.clone()).await?;
    println!("published {} with lease {lease:?}", owner.name());
    Ok(())
}
