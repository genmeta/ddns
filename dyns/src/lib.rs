//! DNS messages, DDNS E records and independent name service interfaces.

pub mod io;
pub mod stamp;
mod sys;
pub mod util;

use std::{collections::HashMap, io::Result, net::IpAddr, sync::Arc, time::Duration};

use derive_more::Deref;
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

/// A host's endpoint addresses and the local interface they apply to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deref)]
pub struct AddrResult {
    #[deref]
    pub addresses: Addresses,
    /// The local IP bound by mDNS, or `None` for an unrestricted lookup.
    pub bound: Option<IpAddr>,
}

/// Resolve a service name to one address list per host. A DHTTP suffix such as
/// `:7` selects a certificate sequence. Each address carries its own port.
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
