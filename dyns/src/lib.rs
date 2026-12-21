//! DNS messages, DDNS E records and independent name service interfaces.

pub mod io;
pub mod stamp;
mod sys;
pub mod util;

use std::{collections::HashMap, io::Result, net::IpAddr, sync::Arc, time::Duration};

pub use io::{self as wire, E};
pub use qbase::{
    endpoint::Endpoint,
    net::{Family, addr::EndpointAddr},
    varint::VarInt,
};
use smallvec::SmallVec;
pub use stamp::{Credential, Signer};
pub use sys::SystemDns;
pub use util::DhttpNameExt;

/// Identifies one host under a service name by its certificate usage and sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HostId {
    is_primary: bool,
    sequence: VarInt,
}

impl HostId {
    pub fn new(is_primary: bool, sequence: VarInt) -> Self {
        Self {
            is_primary,
            sequence,
        }
    }

    pub fn is_primary(&self) -> bool {
        self.is_primary
    }

    pub fn sequence(&self) -> VarInt {
        self.sequence
    }
}

/// Distinct endpoint addresses for a single host.
pub type Addresses = SmallVec<[EndpointAddr; 4]>;

/// A host's endpoint addresses grouped by local IP.
/// mDNS uses `Some(ip)`. Unrestricted lookups use `None`.
pub type AddrResult = HashMap<Option<IpAddr>, Addresses>;

/// Resolve a service name to address lists by host and local IP. A DHTTP suffix
/// such as `:7` selects a certificate sequence. Each address carries its own port.
pub trait Resolve: Send + Sync {
    /// A successful query may return no matching addresses. Multicast services
    /// take their family from the bound IP and require both options to be `None`.
    fn resolve(
        &self,
        servname: &str,
        family: Option<Family>,
        caller: Option<Arc<Endpoint>>,
    ) -> impl Future<Output = Result<HashMap<HostId, AddrResult>>> + Send;
}

/// Publish a complete snapshot for a named endpoint.
pub trait Publish: Send + Sync {
    /// Returns the granted lease. An empty snapshot withdraws the records
    /// and must receive a zero lease.
    fn publish(
        &self,
        addrs: Vec<EndpointAddr>,
        owner: Arc<Endpoint>,
    ) -> impl Future<Output = Result<Duration>> + Send;
}

/// A name service that supports both resolution and publication.
pub trait NameService: Resolve + Publish {}

impl<T: Resolve + Publish> NameService for T {}
