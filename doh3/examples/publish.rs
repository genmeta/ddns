use std::net::SocketAddr;

use clap::Parser;
use ddns::{EndpointAddr, Publish};
use doh3::Doh3;

mod support {
    pub mod identity;
    pub mod network;
}
use support::{identity, network};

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
    let service = Doh3::with_server(&options.server_origin)?;
    let owner = identity::load_identity(&options.identity)?;
    let addrs = options.addr.into_iter().map(EndpointAddr::direct).collect();
    network::init().await?;
    let result = service.publish(addrs, owner.clone()).await;
    dhttp::shutdown().await?;
    println!("published {} with lease {:?}", owner.name(), result?);
    Ok(())
}
