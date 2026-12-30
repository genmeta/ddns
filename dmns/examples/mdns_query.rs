use std::{net::IpAddr, path::PathBuf, sync::Arc};

use clap::Parser;
use ddns::Resolve;
use dmns::MulticastNameService;
use rustls_pki_types::{CertificateDer, pem::PemObject};

#[derive(Debug, Parser)]
struct Args {
    #[arg(long)]
    ip: IpAddr,
    #[arg(long)]
    host: String,
    /// Trusted PEM roots for signed replies. Without roots only unsigned answers are accepted.
    #[arg(long)]
    roots: Option<PathBuf>,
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
    let roots = match args.roots {
        Some(path) => CertificateDer::pem_file_iter(path)?.collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };
    let mdns = MulticastNameService::with(
        |_, _, _| None,
        roots.into(),
        Arc::new(rustls::crypto::ring::default_provider()),
    )?;
    mdns.join(interface.index, args.ip)?;
    for (id, bindings) in mdns.resolve(&args.host, None, None).await? {
        for address in bindings.into_values().flat_map(|result| result.addresses) {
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
