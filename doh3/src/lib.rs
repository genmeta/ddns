//! Lookup and publication of individually signed E records over HTTP/3 through dhttp.

pub(crate) mod client;
pub(crate) mod publisher;
mod server;

use std::io;

pub use client::{BuildError, EncodeAuthorityError, H3NameService};
pub use server::NameServer;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(crate) const PUBLISH: &str = "/api/v2/publish";
pub(crate) const LOOKUP: &str = "/api/v2/lookup";
pub(crate) const LEASE: &str = "dhttp-dns-lease-millis";
pub(crate) const CONTENT_TYPE: &str = "application/octet-stream";
pub(crate) const TTL: u32 = 300;
pub(crate) const DNS_PACKET_LIMIT: usize = u16::MAX as usize;
pub(crate) const MAX_LOOKUP_RESPONSE_BYTES: usize = 1024 * 1024;

pub(crate) async fn read_body_limited(
    body: impl AsyncRead + Unpin,
    limit: usize,
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    body.take(limit as u64 + 1).read_to_end(&mut bytes).await?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DDNS body exceeds {limit} bytes"),
        ));
    }
    Ok(bytes)
}
