use std::{net::SocketAddr, path::PathBuf};

use clap::Parser;
use ddns::EndpointAddr;
use dhttp::{AsServer, Endpoint, Router};
use doh3::NameServer;
use dquic::Dock;
use qtls::{CertificateDer, PemObject, PrivateKeyDer};

#[derive(Debug, Parser)]
struct Options {
    /// Ordinary DNS name covered by the server certificate.
    #[arg(long)]
    host: String,
    /// Bind a concrete local IP and UDP port, e.g. 127.0.0.1:4433.
    #[arg(long)]
    bind: SocketAddr,
    #[arg(long)]
    cert: PathBuf,
    #[arg(long)]
    key: PathBuf,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let options = Options::parse();
    let scope = EndpointAddr::direct(options.bind)
        .scope()
        .ok_or("expected a loopback, private or public unicast IP")?;
    let chain = CertificateDer::pem_file_iter(options.cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = qtls::load_private_key(PrivateKeyDer::from_pem_file(options.key)?)?;
    // Endpoint::load expands DHTTP names. Keep this ordinary DNS name unchanged.
    let origin = Endpoint::new(&options.host, chain, key, Vec::new());
    dhttp::init().await?;
    let socket = Dock::global().use_socket(options.bind)?;
    let mut router = Router::default();
    NameServer::default().mount(&mut router)?;
    origin.serve(router);
    origin.listen(scope).await?;
    println!("serving {} on {}", origin.name(), socket.address());
    std::future::pending().await
}
