//! Dual-stack multicast DNS for DDNS E records.

mod name;
mod service;
mod socket;

use std::{collections::HashMap, io, sync::Arc, time::Duration};

use dbasis::{Endpoint, Family};
use ddns::{AddrResult, HostId, Resolve};
pub use name::MulticastNameExt;
pub use service::MulticastNameService;

/// Local DNS suffix including the leading dot.
pub const DHTTP_MDNS_SERVICE_DOMAIN: &str = match option_env!("DHTTP_MDNS_SERVICE_DOMAIN") {
    Some(domain) => domain,
    None => "._dhttp.local",
};

#[derive(Debug, snafu::Snafu)]
#[non_exhaustive]
pub enum MdnsBindError {
    #[snafu(display("invalid mDNS service name"))]
    InvalidServiceName,
    #[snafu(display("mDNS requires a Tokio runtime"))]
    NoRuntime,
    #[snafu(display("failed to bind mDNS on {family}"))]
    Bind { family: Family, source: io::Error },
}

impl Resolve for MulticastNameService {
    async fn resolve(
        &self,
        servname: &str,
        family: Option<Family>,
        caller: Option<Arc<Endpoint>>,
    ) -> io::Result<HashMap<HostId, AddrResult>> {
        if family.is_some() || caller.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mDNS requires family and caller to be None",
            ));
        }
        self.query(servname, Duration::from_millis(300)).await
    }
}
