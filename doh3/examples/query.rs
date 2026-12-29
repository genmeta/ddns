use clap::Parser;
use ddns::Resolve;
use doh3::Doh3;

mod support {
    pub mod network;
}
use support::network;

#[derive(Debug, Parser)]
struct Options {
    #[arg(long, default_value_t = network::DHTTP_NAME_SERVICE.to_owned())]
    server_origin: String,
    #[arg(long)]
    host: String,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let options = Options::parse();
    let service = Doh3::with_server(&options.server_origin)?;
    network::init().await?;
    let result = service.resolve(&options.host, None, None).await;
    dhttp::shutdown().await?;
    for (id, bindings) in result? {
        for address in bindings.into_values().flat_map(|result| result.addresses) {
            println!(
                "primary={} sequence={} {address}",
                id.is_primary(),
                id.sequence()
            );
        }
    }
    Ok(())
}
