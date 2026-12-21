use std::net::IpAddr;

use clap::Parser;
use ddns::Resolve;
use dmns::MulticastNameService;

#[derive(Debug, Parser)]
struct Args {
    #[arg(long)]
    ip: IpAddr,
    #[arg(long)]
    host: String,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let interfaces = netwatcher::list_interfaces()?;
    let mut matches = interfaces
        .values()
        .filter(|interface| interface.ips.iter().any(|entry| entry.ip == args.ip));
    let interface = matches.next().ok_or("no interface for this IP")?;
    if matches.next().is_some() {
        return Err("ambiguous interface for this IP".into());
    }
    let mdns = MulticastNameService::with(|_, _| None)?;
    mdns.rejoin(interface.index, args.ip)?;
    for (id, bindings) in mdns.resolve(&args.host, None, None).await? {
        for address in bindings.into_values().flatten() {
            println!(
                "primary={} sequence={} {address}",
                id.is_primary(),
                id.sequence()
            );
        }
    }
    mdns.quit();
    Ok(())
}
